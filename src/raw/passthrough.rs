//! FUSE passthrough (Linux 6.9+): an open replied with
//! [`FOPEN_PASSTHROUGH`](crate::raw::flags::FOPEN_PASSTHROUGH) and a backing id reads and writes
//! a file the server registered, inside the kernel.
//!
//! Registering a backing file needs `CAP_SYS_ADMIN` in the initial user namespace. A server
//! without it hands the session's `/dev/fuse` descriptor
//! ([`Notify::device`](crate::notify::Notify::device)) to a privileged helper that calls
//! [`backing_open`] for it.
//!
//! The kernel reopens a backing file with the flags of each open that uses it and the
//! registering process's credentials, without a permission check. Register only files the
//! caller may open with any flags, or files from a read-only mount.

use crate::raw::abi::{FUSE_INIT_EXT, FUSE_PASSTHROUGH_FLAGS2, FUSE_WRITEBACK_CACHE};

/// Whether to answer `init` with passthrough: the kernel offers it, and write back caching,
/// which the kernel does not combine with passthrough, is off.
pub(crate) fn negotiate(in_flags: u32, in_flags2: u32, reply_flags: u32) -> bool {
    in_flags & FUSE_INIT_EXT != 0
        && in_flags2 & FUSE_PASSTHROUGH_FLAGS2 != 0
        && reply_flags & FUSE_WRITEBACK_CACHE == 0
}

#[cfg(feature = "passthrough")]
pub use ioctl::{
    backing_close, backing_open, FUSE_DEV_IOC_BACKING_CLOSE, FUSE_DEV_IOC_BACKING_OPEN,
};

#[cfg(feature = "passthrough")]
mod ioctl {
    use std::io;
    use std::os::fd::{AsRawFd, BorrowedFd};

    #[repr(C)]
    struct FuseBackingMap {
        fd: i32,
        flags: u32,
        padding: u64,
    }

    const fn iow(nr: u32, size: usize) -> u32 {
        // _IOW(FUSE_DEV_IOC_MAGIC = 229, nr, size)
        (1 << 30) | ((size as u32) << 16) | (229 << 8) | nr
    }

    /// `_IOW(229, 1, struct fuse_backing_map)`.
    pub const FUSE_DEV_IOC_BACKING_OPEN: u32 = iow(1, std::mem::size_of::<FuseBackingMap>());
    /// `_IOW(229, 2, uint32_t)`.
    pub const FUSE_DEV_IOC_BACKING_CLOSE: u32 = iow(2, std::mem::size_of::<u32>());

    /// Register `file` as a backing file of the FUSE connection `device` and return its id,
    /// for [`ReplyOpen::backing_id`](crate::raw::reply::ReplyOpen::backing_id).
    pub fn backing_open(device: BorrowedFd<'_>, file: BorrowedFd<'_>) -> io::Result<i32> {
        let map = FuseBackingMap {
            fd: file.as_raw_fd(),
            flags: 0,
            padding: 0,
        };
        // SAFETY: `map` outlives the call and matches the kernel's struct fuse_backing_map.
        let id = unsafe {
            libc::ioctl(
                device.as_raw_fd(),
                FUSE_DEV_IOC_BACKING_OPEN as _,
                &map as *const FuseBackingMap,
            )
        };
        if id < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(id)
    }

    /// Drop the backing id `id` of `device`. Opens already using it keep their file.
    pub fn backing_close(device: BorrowedFd<'_>, id: i32) -> io::Result<()> {
        let id = id as u32;
        // SAFETY: `id` outlives the call and is the uint32_t the kernel reads.
        let res = unsafe {
            libc::ioctl(
                device.as_raw_fd(),
                FUSE_DEV_IOC_BACKING_CLOSE as _,
                &id as *const u32,
            )
        };
        if res < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helper::get_bincode_config;
    use crate::raw::abi::{fuse_init_in_ext, fuse_init_out, fuse_open_out, FUSE_INIT_IN_SIZE};
    use crate::raw::reply::ReplyOpen;
    use bincode::Options;

    const PASSTHROUGH: u32 = FUSE_PASSTHROUGH_FLAGS2;

    #[test]
    fn negotiates_only_when_the_kernel_offers_it_without_write_back() {
        assert!(negotiate(FUSE_INIT_EXT, PASSTHROUGH, 0));
        assert!(
            !negotiate(0, PASSTHROUGH, 0),
            "flags2 is unset without FUSE_INIT_EXT"
        );
        assert!(
            !negotiate(FUSE_INIT_EXT, 0, 0),
            "kernel without passthrough"
        );
        assert!(!negotiate(FUSE_INIT_EXT, PASSTHROUGH, FUSE_WRITEBACK_CACHE));
    }

    #[test]
    fn passthrough_is_bit_37() {
        assert_eq!((PASSTHROUGH as u64) << 32, 1u64 << 37);
    }

    #[test]
    fn reads_flags2_after_the_short_init_in() {
        let mut data = vec![0u8; FUSE_INIT_IN_SIZE];
        data.extend_from_slice(&PASSTHROUGH.to_le_bytes());
        data.extend_from_slice(&[0u8; 44]);
        let ext: fuse_init_in_ext = get_bincode_config()
            .deserialize(&data[FUSE_INIT_IN_SIZE..])
            .unwrap();
        assert_eq!(ext.flags2, PASSTHROUGH);
    }

    #[test]
    fn open_out_carries_the_backing_id() {
        let out = fuse_open_out::from(ReplyOpen {
            fh: 7,
            flags: crate::raw::flags::FOPEN_PASSTHROUGH,
            backing_id: 3,
        });
        let bytes = get_bincode_config().serialize(&out).unwrap();
        assert_eq!(bytes.len(), 16);
        assert_eq!(&bytes[8..12], &(1u32 << 7).to_le_bytes());
        assert_eq!(&bytes[12..16], &3i32.to_le_bytes());
    }

    #[test]
    fn init_out_puts_flags2_and_stack_depth_where_the_kernel_reads_them() {
        let out = fuse_init_out {
            major: 7,
            minor: 31,
            max_readahead: 0,
            flags: FUSE_INIT_EXT,
            max_background: 0,
            congestion_threshold: 0,
            max_write: 0,
            time_gran: 0,
            max_pages: 0,
            map_alignment: 0,
            flags2: PASSTHROUGH,
            max_stack_depth: 1,
            unused: [0; 6],
        };
        let bytes = get_bincode_config().serialize(&out).unwrap();
        assert_eq!(bytes.len(), 64);
        assert_eq!(&bytes[32..36], &PASSTHROUGH.to_le_bytes());
        assert_eq!(&bytes[36..40], &1u32.to_le_bytes());
    }

    #[cfg(feature = "passthrough")]
    #[test]
    fn ioctl_numbers_match_the_kernel() {
        assert_eq!(FUSE_DEV_IOC_BACKING_OPEN, 0x4010_e501);
        assert_eq!(FUSE_DEV_IOC_BACKING_CLOSE, 0x4004_e502);
    }

    #[cfg(feature = "passthrough")]
    #[test]
    fn backing_open_refuses_a_descriptor_that_is_not_dev_fuse() {
        use std::os::fd::AsFd;
        let null = std::fs::File::open("/dev/null").unwrap();
        let err = backing_open(null.as_fd(), null.as_fd()).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOTTY));
    }
}
