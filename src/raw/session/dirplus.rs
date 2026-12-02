//! The body of a readdirplus reply.

use std::os::unix::ffi::OsStrExt;
use std::pin::pin;

use bincode::Options;
use futures_util::stream::{Stream, StreamExt};

use crate::helper::*;
use crate::raw::abi::*;
use crate::raw::filesystem::Filesystem;
use crate::raw::reply::DirectoryEntryPlus;
use crate::raw::request::Request;
use crate::{Inode, Result};

/// Append to `buf` the entries of `entries` that fit in `max_size` bytes.
///
/// The kernel counts a lookup for every entry it receives, as for a lookup,
/// except `.`, `..` and an entry without an inode. The first entry that does
/// not fit is given back with [`Filesystem::forget`], and `entries` is not
/// polled again. When `entries` yields an error, no reply carries the entries
/// already appended, so they are given back too.
pub(super) async fn fill<FS, S>(
    fs: &FS,
    req: Request,
    entries: S,
    max_size: usize,
    buf: &mut Vec<u8>,
) -> Result<()>
where
    FS: Filesystem,
    S: Stream<Item = Result<DirectoryEntryPlus>>,
{
    let start = buf.len();
    let mut entries = pin!(entries);
    let mut counted: Vec<(Inode, u64)> = Vec::new();

    while let Some(entry) = entries.next().await {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                if !counted.is_empty() {
                    fs.batch_forget(req, &counted).await;
                }
                return Err(err);
            }
        };

        let name = &entry.name;
        let dirent_plus_size = FUSE_DIRENTPLUS_SIZE + name.len();
        let padding_size = get_padding_size(dirent_plus_size);

        if buf.len() - start + dirent_plus_size + padding_size > max_size {
            if counts_lookup(&entry) {
                fs.forget(req, entry.attr.ino, 1).await;
            }
            break;
        }

        let dirent_plus = fuse_direntplus {
            entry_out: fuse_entry_out {
                nodeid: entry.attr.ino,
                generation: entry.generation,
                entry_valid: entry.entry_ttl.as_secs(),
                attr_valid: entry.attr_ttl.as_secs(),
                entry_valid_nsec: entry.entry_ttl.subsec_nanos(),
                attr_valid_nsec: entry.attr_ttl.subsec_nanos(),
                attr: entry.attr.into(),
            },
            dirent: fuse_dirent {
                ino: entry.inode,
                off: entry.offset as u64,
                namelen: name.len() as u32,
                // learn from fuse-rs and golang bazil.org fuse DirentType
                r#type: mode_from_kind_and_perm(entry.kind, 0) >> 12,
            },
        };

        get_bincode_config()
            .serialize_into(&mut *buf, &dirent_plus)
            .expect("serialize direntplus");
        buf.extend_from_slice(name.as_bytes());
        buf.resize(buf.len() + padding_size, 0);

        if counts_lookup(&entry) {
            counted.push((entry.attr.ino, 1));
        }
    }

    Ok(())
}

/// Whether the kernel counts a lookup for `entry` when it receives it.
fn counts_lookup(entry: &DirectoryEntryPlus) -> bool {
    let name = entry.name.as_encoded_bytes();
    entry.attr.ino != 0 && name != b"." && name != b".."
}

#[cfg(all(test, feature = "tokio-runtime"))]
mod tests {
    use std::ffi::OsString;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    use futures_util::stream;

    use super::*;
    use crate::raw::reply::{FileAttr, ReplyInit};
    use crate::{FileType, Timestamp};

    /// Records what it is given back.
    #[derive(Default)]
    struct Forgets(Mutex<Vec<(Inode, u64)>>);

    impl Filesystem for Forgets {
        async fn init(&self, _req: Request) -> Result<ReplyInit> {
            Ok(ReplyInit::default())
        }

        async fn destroy(&self, _req: Request) {}

        #[cfg(feature = "file-lock")]
        async fn getlk(
            &self,
            _req: Request,
            _at: Inode,
            _fh: u64,
            _lock_owner: u64,
            _start: u64,
            _end: u64,
            _type: u32,
            _pid: u32,
        ) -> Result<crate::raw::reply::ReplyLock> {
            Err(libc::ENOSYS.into())
        }

        #[cfg(feature = "file-lock")]
        async fn setlk(
            &self,
            _req: Request,
            _at: Inode,
            _fh: u64,
            _lock_owner: u64,
            _start: u64,
            _end: u64,
            _type: u32,
            _pid: u32,
            _block: bool,
        ) -> Result<()> {
            Err(libc::ENOSYS.into())
        }

        async fn forget(&self, _req: Request, inode: Inode, nlookup: u64) {
            self.0.lock().unwrap().push((inode, nlookup));
        }

        async fn batch_forget(&self, _req: Request, inodes: &[(Inode, u64)]) {
            self.0.lock().unwrap().extend_from_slice(inodes);
        }
    }

    impl Forgets {
        fn given_back(&self) -> Vec<(Inode, u64)> {
            self.0.lock().unwrap().clone()
        }
    }

    fn entry(inode: Inode, name: &str) -> DirectoryEntryPlus {
        let now = Timestamp::new(0, 0);
        DirectoryEntryPlus {
            inode,
            generation: 0,
            kind: FileType::RegularFile,
            name: OsString::from(name),
            offset: inode as i64,
            attr: FileAttr {
                ino: inode,
                size: 0,
                blocks: 0,
                atime: now,
                mtime: now,
                ctime: now,
                kind: FileType::RegularFile,
                perm: 0o644,
                nlink: 1,
                uid: 0,
                gid: 0,
                rdev: 0,
                blksize: 4096,
            },
            entry_ttl: Duration::from_secs(1),
            attr_ttl: Duration::from_secs(1),
        }
    }

    /// The size one entry named `name` takes in a reply.
    fn size_of(name: &str) -> usize {
        let size = FUSE_DIRENTPLUS_SIZE + name.len();
        size + get_padding_size(size)
    }

    /// The inodes in a filled reply body.
    fn inodes_in(mut buf: &[u8]) -> Vec<Inode> {
        let mut inodes = Vec::new();
        while !buf.is_empty() {
            // The entry's nodeid leads it, and its name length is the
            // second to last field before the name.
            inodes.push(u64::from_le_bytes(buf[..8].try_into().unwrap()));
            let at = FUSE_DIRENTPLUS_SIZE - 8;
            let namelen = u32::from_le_bytes(buf[at..at + 4].try_into().unwrap());
            let size = FUSE_DIRENTPLUS_SIZE + namelen as usize;
            buf = &buf[size + get_padding_size(size)..];
        }
        inodes
    }

    #[tokio::test]
    async fn the_entry_that_does_not_fit_is_given_back_and_no_more_are_read() {
        let fs = Forgets::default();
        let polled = AtomicUsize::new(0);
        let entries = stream::iter(2..1000).map(|inode| {
            polled.fetch_add(1, Ordering::Relaxed);
            Ok(entry(inode, &format!("f{inode:03}")))
        });
        let mut buf = Vec::new();
        let max_size = 3 * size_of("f000") + 1;

        fill(&fs, Request::default(), entries, max_size, &mut buf)
            .await
            .unwrap();

        assert_eq!(inodes_in(&buf), [2, 3, 4]);
        assert_eq!(fs.given_back(), [(5, 1)]);
        assert_eq!(polled.load(Ordering::Relaxed), 4);
    }

    #[tokio::test]
    async fn entries_the_kernel_does_not_count_are_not_given_back() {
        let fs = Forgets::default();
        let entries = [entry(1, "."), entry(1, ".."), entry(0, "unknown")];
        for left_out in entries {
            let mut buf = Vec::new();
            let all = stream::iter([Ok(entry(2, "a")), Ok(left_out)]);
            fill(&fs, Request::default(), all, size_of("a"), &mut buf)
                .await
                .unwrap();
            assert_eq!(inodes_in(&buf), [2]);
        }
        assert!(fs.given_back().is_empty(), "{:?}", fs.given_back());
    }

    #[tokio::test]
    async fn an_error_gives_back_what_was_filled() {
        let fs = Forgets::default();
        let entries = stream::iter([
            Ok(entry(2, "a")),
            Ok(entry(1, "..")),
            Ok(entry(3, "b")),
            Err(libc::EIO.into()),
        ]);
        let mut buf = Vec::new();

        let filled = fill(&fs, Request::default(), entries, 4096, &mut buf).await;

        assert!(filled.is_err());
        assert_eq!(fs.given_back(), [(2, 1), (3, 1)]);
    }
}
