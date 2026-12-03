//! notify kernel.

use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::sync::Weak;

use bincode::Options;
use bytes::{Buf, Bytes};
use futures_channel::mpsc::UnboundedSender;
use futures_util::future::Either;
use futures_util::sink::SinkExt;

use crate::helper::get_bincode_config;
use crate::raw::abi::{
    fuse_notify_code, fuse_notify_delete_out, fuse_notify_inval_entry_out,
    fuse_notify_inval_inode_out, fuse_notify_poll_wakeup_out, fuse_notify_retrieve_out,
    fuse_notify_store_out, fuse_out_header, FUSE_NOTIFY_DELETE_OUT_SIZE,
    FUSE_NOTIFY_INVAL_ENTRY_OUT_SIZE, FUSE_NOTIFY_INVAL_INODE_OUT_SIZE,
    FUSE_NOTIFY_POLL_WAKEUP_OUT_SIZE, FUSE_NOTIFY_RETRIEVE_OUT_SIZE, FUSE_NOTIFY_STORE_OUT_SIZE,
    FUSE_OUT_HEADER_SIZE,
};
use crate::raw::FuseData;

/// The kernel reads a name in a notification up to a NUL it requires, and
/// refuses the notification without it.
fn name_with_nul(name: &OsString) -> Bytes {
    let mut bytes = Vec::with_capacity(name.len() + 1);
    bytes.extend_from_slice(name.as_bytes());
    bytes.push(0);
    Bytes::from(bytes)
}

#[derive(Debug, Clone)]
/// notify kernel there are something need to handle.
pub struct Notify {
    sender: UnboundedSender<FuseData>,
    /// The session's connection, which goes away when the session ends.
    device: Option<Weak<dyn AsFd + Send + Sync>>,
    passthrough: bool,
}

impl Notify {
    pub(crate) fn new(sender: UnboundedSender<FuseData>) -> Self {
        Self {
            sender,
            device: None,
            passthrough: false,
        }
    }

    pub(crate) fn with_device(
        mut self,
        device: Weak<dyn AsFd + Send + Sync>,
        passthrough: bool,
    ) -> Self {
        self.device = Some(device);
        self.passthrough = passthrough;
        self
    }

    /// A copy of the session's `/dev/fuse` descriptor, for the passthrough backing ioctls.
    /// Fails with `NotConnected` outside `init` and once the session has ended.
    pub fn device(&self) -> io::Result<OwnedFd> {
        let connection = self.device.as_ref().and_then(Weak::upgrade);
        let Some(connection) = connection else {
            return Err(io::ErrorKind::NotConnected.into());
        };
        connection.as_fd().try_clone_to_owned()
    }

    /// Whether the kernel agreed to FUSE passthrough at `init`.
    pub fn passthrough(&self) -> bool {
        self.passthrough
    }

    /// notify kernel there are something need to handle. If notify failed, the `kind` will be
    /// return in `Err`.
    async fn notify(&mut self, kind: NotifyKind) -> Result<(), NotifyKind> {
        let data = match &kind {
            NotifyKind::Wakeup { kh } => {
                let out_header = fuse_out_header {
                    len: (FUSE_OUT_HEADER_SIZE + FUSE_NOTIFY_POLL_WAKEUP_OUT_SIZE) as u32,
                    error: fuse_notify_code::FUSE_POLL as i32,
                    unique: 0,
                };

                let wakeup_out = fuse_notify_poll_wakeup_out { kh: *kh };

                let mut data =
                    Vec::with_capacity(FUSE_OUT_HEADER_SIZE + FUSE_NOTIFY_POLL_WAKEUP_OUT_SIZE);

                get_bincode_config()
                    .serialize_into(&mut data, &out_header)
                    .expect("vec size is not enough");
                get_bincode_config()
                    .serialize_into(&mut data, &wakeup_out)
                    .expect("vec size is not enough");

                Either::Left(data)
            }

            NotifyKind::InvalidInode { inode, offset, len } => {
                let out_header = fuse_out_header {
                    len: (FUSE_OUT_HEADER_SIZE + FUSE_NOTIFY_INVAL_INODE_OUT_SIZE) as u32,
                    error: fuse_notify_code::FUSE_NOTIFY_INVAL_INODE as i32,
                    unique: 0,
                };

                let invalid_inode_out = fuse_notify_inval_inode_out {
                    ino: *inode,
                    off: *offset,
                    len: *len,
                };

                let mut data =
                    Vec::with_capacity(FUSE_OUT_HEADER_SIZE + FUSE_NOTIFY_INVAL_INODE_OUT_SIZE);

                get_bincode_config()
                    .serialize_into(&mut data, &out_header)
                    .expect("vec size is not enough");
                get_bincode_config()
                    .serialize_into(&mut data, &invalid_inode_out)
                    .expect("vec size is not enough");

                Either::Left(data)
            }

            NotifyKind::InvalidEntry { parent, name } => {
                let out_header = fuse_out_header {
                    len: (FUSE_OUT_HEADER_SIZE + FUSE_NOTIFY_INVAL_ENTRY_OUT_SIZE + name.len() + 1)
                        as u32,
                    error: fuse_notify_code::FUSE_NOTIFY_INVAL_ENTRY as i32,
                    unique: 0,
                };

                let invalid_entry_out = fuse_notify_inval_entry_out {
                    parent: *parent,
                    namelen: name.len() as _,
                    _padding: 0,
                };

                let mut data =
                    Vec::with_capacity(FUSE_OUT_HEADER_SIZE + FUSE_NOTIFY_INVAL_ENTRY_OUT_SIZE);

                get_bincode_config()
                    .serialize_into(&mut data, &out_header)
                    .expect("vec size is not enough");
                get_bincode_config()
                    .serialize_into(&mut data, &invalid_entry_out)
                    .expect("vec size is not enough");

                Either::Right((data, name_with_nul(name)))
            }

            NotifyKind::Delete {
                parent,
                child,
                name,
            } => {
                let out_header = fuse_out_header {
                    len: (FUSE_OUT_HEADER_SIZE + FUSE_NOTIFY_DELETE_OUT_SIZE + name.len() + 1)
                        as u32,
                    error: fuse_notify_code::FUSE_NOTIFY_DELETE as i32,
                    unique: 0,
                };

                let delete_out = fuse_notify_delete_out {
                    parent: *parent,
                    child: *child,
                    namelen: name.len() as _,
                    _padding: 0,
                };

                let mut data =
                    Vec::with_capacity(FUSE_OUT_HEADER_SIZE + FUSE_NOTIFY_DELETE_OUT_SIZE);

                get_bincode_config()
                    .serialize_into(&mut data, &out_header)
                    .expect("vec size is not enough");
                get_bincode_config()
                    .serialize_into(&mut data, &delete_out)
                    .expect("vec size is not enough");

                Either::Right((data, name_with_nul(name)))
            }

            NotifyKind::Store {
                inode,
                offset,
                data,
            } => {
                let out_header = fuse_out_header {
                    len: (FUSE_OUT_HEADER_SIZE + FUSE_NOTIFY_STORE_OUT_SIZE) as u32,
                    error: fuse_notify_code::FUSE_NOTIFY_STORE as i32,
                    unique: 0,
                };

                let store_out = fuse_notify_store_out {
                    nodeid: *inode,
                    offset: *offset,
                    size: data.len() as _,
                    _padding: 0,
                };

                let mut data_buf =
                    Vec::with_capacity(FUSE_OUT_HEADER_SIZE + FUSE_NOTIFY_STORE_OUT_SIZE);

                get_bincode_config()
                    .serialize_into(&mut data_buf, &out_header)
                    .expect("vec size is not enough");
                get_bincode_config()
                    .serialize_into(&mut data_buf, &store_out)
                    .expect("vec size is not enough");

                Either::Right((data_buf, data.clone()))
            }

            NotifyKind::Retrieve {
                notify_unique,
                inode,
                offset,
                size,
            } => {
                let out_header = fuse_out_header {
                    len: (FUSE_OUT_HEADER_SIZE + FUSE_NOTIFY_RETRIEVE_OUT_SIZE) as u32,
                    error: fuse_notify_code::FUSE_NOTIFY_RETRIEVE as i32,
                    unique: 0,
                };

                let retrieve_out = fuse_notify_retrieve_out {
                    notify_unique: *notify_unique,
                    nodeid: *inode,
                    offset: *offset,
                    size: *size,
                    _padding: 0,
                };

                let mut data =
                    Vec::with_capacity(FUSE_OUT_HEADER_SIZE + FUSE_NOTIFY_RETRIEVE_OUT_SIZE);

                get_bincode_config()
                    .serialize_into(&mut data, &out_header)
                    .expect("vec size is not enough");
                get_bincode_config()
                    .serialize_into(&mut data, &retrieve_out)
                    .expect("vec size is not enough");

                Either::Left(data)
            }
        };

        self.sender.send(data).await.or(Err(kind))
    }

    /// try to notify kernel the IO is ready, kernel can wakeup the waiting program.
    pub async fn wakeup(mut self, kh: u64) {
        let _ = self.notify(NotifyKind::Wakeup { kh }).await;
    }

    /// try to notify the cache invalidation about an inode.
    pub async fn invalid_inode(mut self, inode: u64, offset: i64, len: i64) {
        let _ = self
            .notify(NotifyKind::InvalidInode { inode, offset, len })
            .await;
    }

    /// try to notify the invalidation about a directory entry.
    pub async fn invalid_entry(mut self, parent: u64, name: OsString) {
        let _ = self.notify(NotifyKind::InvalidEntry { parent, name }).await;
    }

    /// try to notify a directory entry has been deleted.
    pub async fn delete(mut self, parent: u64, child: u64, name: OsString) {
        let _ = self
            .notify(NotifyKind::Delete {
                parent,
                child,
                name,
            })
            .await;
    }

    /// try to push the data in an inode for updating the kernel cache.
    pub async fn store(mut self, inode: u64, offset: u64, mut data: impl Buf) {
        let _ = self
            .notify(NotifyKind::Store {
                inode,
                offset,
                data: data.copy_to_bytes(data.remaining()),
            })
            .await;
    }

    /// try to retrieve data in an inode from the kernel cache.
    pub async fn retrieve(mut self, notify_unique: u64, inode: u64, offset: u64, size: u32) {
        let _ = self
            .notify(NotifyKind::Retrieve {
                notify_unique,
                inode,
                offset,
                size,
            })
            .await;
    }
}

#[derive(Debug)]
/// the kind of notify.
enum NotifyKind {
    /// notify the IO is ready.
    Wakeup { kh: u64 },

    // TODO need check is right or not
    /// notify the cache invalidation about an inode.
    InvalidInode { inode: u64, offset: i64, len: i64 },

    /// notify the invalidation about a directory entry.
    InvalidEntry { parent: u64, name: OsString },

    /// notify a directory entry has been deleted.
    Delete {
        parent: u64,
        child: u64,
        name: OsString,
    },

    /// push the data in an inode for updating the kernel cache.
    Store {
        inode: u64,
        offset: u64,
        data: Bytes,
    },

    /// retrieve data in an inode from the kernel cache.
    Retrieve {
        notify_unique: u64,
        inode: u64,
        offset: u64,
        size: u32,
    },
}

#[cfg(test)]
mod tests {
    use std::future::Future;

    use futures_channel::mpsc::unbounded;
    use futures_util::FutureExt;

    use super::*;

    /// What `send` writes to the kernel through a notifier.
    fn written<F: Future<Output = ()>>(send: impl FnOnce(Notify) -> F) -> Vec<u8> {
        let (sender, mut receiver) = unbounded();
        send(Notify::new(sender))
            .now_or_never()
            .expect("an unbounded send never waits");
        match receiver.try_recv().unwrap() {
            Either::Left(data) => data,
            Either::Right((mut data, extra)) => {
                data.extend_from_slice(&extra);
                data
            }
        }
    }

    /// Checks `data` as the kernel does (fs/fuse/notify.c): the length in the
    /// header is all of it, and the name of `namelen` bytes ends in a NUL.
    fn assert_kernel_takes(data: &[u8], arg_size: usize, name: &[u8]) {
        let len = u32::from_le_bytes(data[..4].try_into().unwrap()) as usize;
        assert_eq!(len, data.len());
        let namelen_at = FUSE_OUT_HEADER_SIZE + arg_size - 8;
        let namelen = u32::from_le_bytes(data[namelen_at..namelen_at + 4].try_into().unwrap());
        assert_eq!(namelen as usize, name.len());
        assert_eq!(data.len(), FUSE_OUT_HEADER_SIZE + arg_size + name.len() + 1);
        let at = FUSE_OUT_HEADER_SIZE + arg_size;
        assert_eq!(&data[at..at + name.len()], name);
        assert_eq!(data.last(), Some(&0));
    }

    #[test]
    fn an_entry_invalidation_ends_its_name_with_a_nul() {
        let data = written(|notify| notify.invalid_entry(1, "notes.txt".into()));
        assert_kernel_takes(&data, FUSE_NOTIFY_INVAL_ENTRY_OUT_SIZE, b"notes.txt");
    }

    #[test]
    fn the_device_is_given_only_while_the_session_holds_it() {
        let (sender, _receiver) = unbounded();
        assert!(Notify::new(sender.clone()).device().is_err());

        let connection = std::sync::Arc::new(std::fs::File::open("/dev/null").unwrap());
        let device: Weak<std::fs::File> = std::sync::Arc::downgrade(&connection);
        let notify = Notify::new(sender).with_device(device, true);
        let copy = notify.clone();
        let given = notify.device().unwrap();
        let same = |fd: &OwnedFd| {
            use std::os::unix::fs::MetadataExt;
            let file = std::fs::File::from(fd.try_clone().unwrap());
            let meta = file.metadata().unwrap();
            (meta.dev(), meta.ino(), meta.rdev())
        };
        assert_eq!(
            same(&given),
            same(&connection.as_fd().try_clone_to_owned().unwrap())
        );

        // A copy of the notifier kept past the session gives nothing, and the
        // descriptor it gave earlier stays its holder's own.
        drop(connection);
        drop(notify);
        assert_eq!(
            copy.device().unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        same(&given);
    }

    #[test]
    fn a_delete_ends_its_name_with_a_nul() {
        let data = written(|notify| notify.delete(1, 7, "notes.txt".into()));
        assert_kernel_takes(&data, FUSE_NOTIFY_DELETE_OUT_SIZE, b"notes.txt");
    }
}
