//! Guest physical memory: one host mapping that KVM maps into the guest.
//!
//! RAM is at guest physical addresses from 0 up to `LOW_RAM_END` (3 GiB), and what there is
//! beyond that from `HIGH_RAM_BASE` (4 GiB) up, as on a PC: the addresses in between are for
//! the framebuffer, the PCI devices' BARs and the IOAPIC. The host mapping is one piece, the
//! high RAM right after the low; `ranges` says where each is.
//!
//! Guest RAM is anonymous memory, or a memfd when another process serves the guest's queues
//! (a vhost-user device such as virtiofsd), which maps all of it, writable. A framebuffer is a
//! sealed memfd, so another process, such as `hyperlens view`, can map it too, read-only.

use std::ffi::CStr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::ptr::{self, NonNull};
use std::sync::Arc;
use std::sync::atomic::AtomicU16;

use thiserror::Error;

pub const PAGE_SIZE: usize = 4096;

/// Where RAM below 4 GiB ends, and the device addresses begin.
pub const LOW_RAM_END: u64 = 0xc000_0000;
/// Where the RAM beyond `LOW_RAM_END` bytes goes.
pub const HIGH_RAM_BASE: u64 = 1 << 32;

/// A piece of RAM that's contiguous in guest physical addresses: `len` bytes at `gpa`, which
/// are `offset` bytes into the host mapping (and its memfd, if it has one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RamRange {
    pub gpa: u64,
    pub len: u64,
    pub offset: u64,
}

#[derive(Debug, Error)]
pub enum MemoryError {
    #[error("guest memory size {0:#x} must be a non-zero multiple of {PAGE_SIZE:#x}")]
    BadSize(usize),
    #[error("mmap of {size:#x} bytes failed: {source}")]
    Mmap { size: usize, source: std::io::Error },
    #[error("guest access of {len:#x} bytes at {gpa:#x} is outside guest RAM ({size:#x} bytes)")]
    OutOfBounds { gpa: u64, len: usize, size: usize },
    #[error("guest address {0:#x} is not aligned for an atomic access")]
    Misaligned(u64),
    #[error("this memory is mapped read-only")]
    ReadOnly,
    #[error("shared memory: {0}")]
    Shared(std::io::Error),
    #[error(
        "the shared memory is smaller than {0:#x} bytes, or not sealed against shrinking, so it \
         could vanish from under the mapping"
    )]
    NotSealed(usize),
}

/// The seals a shared mapping gets: its size is fixed, and no one can map it writable again or
/// write to it but the mapping made first.
const SEALS: libc::c_int =
    libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_FUTURE_WRITE | libc::F_SEAL_SEAL;
/// The seals RAM in a memfd gets: its size is fixed, so a process mapping it can't lose its
/// pages, but it can map it writable, as a vhost-user backend has to.
const RAM_SEALS: libc::c_int = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;

/// Guest RAM: `size` bytes, at guest physical addresses from 0, past `LOW_RAM_END` from
/// `HIGH_RAM_BASE`.
///
/// The vCPU writes to this memory behind Rust's back while it runs, so accesses go through raw
/// pointer copies and never hand out long-lived slices. Clones share the mapping, which lasts
/// until the last one drops: a device thread can then still finish an access after the VM is
/// gone.
#[derive(Clone)]
pub struct GuestMemory {
    map: Arc<Mapping>,
}

struct Mapping {
    host: NonNull<u8>,
    size: usize,
    writable: bool,
    /// The memfd behind a shared mapping.
    fd: Option<OwnedFd>,
}

// SAFETY: the mapping is plain memory owned by no thread; accesses are raw copies, the same
// kind of access the guest makes concurrently.
unsafe impl Send for Mapping {}
// SAFETY: as above.
unsafe impl Sync for Mapping {}

impl GuestMemory {
    pub fn new(size: usize) -> Result<Self, MemoryError> {
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE;
        Self::map(size, true, flags, None)
    }

    /// Writable memory in a memfd named `name`, which `fd` hands to other processes. They can
    /// map it only read-only, and can't change its size (see `SEALS`).
    pub fn shared(size: usize, name: &CStr) -> Result<Self, MemoryError> {
        Self::memfd(size, name, SEALS)
    }

    /// Writable memory in a memfd named `name`, which `fd` hands to other processes, which can
    /// map it writable too: guest RAM that a vhost-user backend reads and writes. It asks for
    /// transparent huge pages, which anonymous memory gets without asking where they're on.
    pub fn shared_ram(size: usize, name: &CStr) -> Result<Self, MemoryError> {
        let mem = Self::memfd(size, name, RAM_SEALS)?;
        // SAFETY: advice on the mapping `mem` owns; it changes no contents.
        unsafe { libc::madvise(mem.map.host.as_ptr().cast(), size, libc::MADV_HUGEPAGE) };
        Ok(mem)
    }

    fn memfd(size: usize, name: &CStr, seals: libc::c_int) -> Result<Self, MemoryError> {
        if size == 0 || !size.is_multiple_of(PAGE_SIZE) {
            return Err(MemoryError::BadSize(size));
        }
        let last_error = || MemoryError::Shared(std::io::Error::last_os_error());
        // SAFETY: `name` is NUL-terminated; the result is checked below.
        let raw = unsafe {
            libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
        };
        if raw < 0 {
            return Err(last_error());
        }
        // SAFETY: `raw` is a new file descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: plain syscall on a valid descriptor.
        if unsafe { libc::ftruncate(fd.as_raw_fd(), size as libc::off_t) } < 0 {
            return Err(last_error());
        }
        let raw = fd.as_raw_fd();
        let mem = Self::map(size, true, libc::MAP_SHARED, Some(fd))?;
        // After mapping it: F_SEAL_FUTURE_WRITE leaves the mapping made before it writable.
        // SAFETY: plain syscall on a valid descriptor, which `mem` keeps open.
        if unsafe { libc::fcntl(raw, libc::F_ADD_SEALS, seals) } < 0 {
            return Err(last_error());
        }
        Ok(mem)
    }

    /// Maps `size` bytes of memory another process shared with `shared`, read-only. It has to
    /// be sealed against shrinking: a file that shrank under the mapping would kill this process
    /// with SIGBUS on the next read.
    pub fn map_shared(fd: OwnedFd, size: usize) -> Result<Self, MemoryError> {
        // SAFETY: plain syscall on a valid descriptor.
        let seals = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS) };
        let file = std::fs::File::from(fd.try_clone().map_err(MemoryError::Shared)?);
        let len = file.metadata().map_err(MemoryError::Shared)?.len();
        if seals < 0 || seals & libc::F_SEAL_SHRINK == 0 || len < size as u64 {
            return Err(MemoryError::NotSealed(size));
        }
        Self::map(size, false, libc::MAP_SHARED, Some(fd))
    }

    fn map(
        size: usize,
        writable: bool,
        flags: libc::c_int,
        fd: Option<OwnedFd>,
    ) -> Result<Self, MemoryError> {
        if size == 0 || !size.is_multiple_of(PAGE_SIZE) {
            return Err(MemoryError::BadSize(size));
        }
        let prot = if writable { libc::PROT_READ | libc::PROT_WRITE } else { libc::PROT_READ };
        let raw = fd.as_ref().map_or(-1, AsRawFd::as_raw_fd);
        // SAFETY: a new mapping with no address hint; the result is checked below.
        let addr = unsafe { libc::mmap(ptr::null_mut(), size, prot, flags, raw, 0) };
        if addr == libc::MAP_FAILED {
            return Err(MemoryError::Mmap { size, source: std::io::Error::last_os_error() });
        }
        let host = NonNull::new(addr.cast::<u8>()).expect("mmap returned null without MAP_FIXED");
        Ok(Self { map: Arc::new(Mapping { host, size, writable, fd }) })
    }

    /// The memfd behind memory from `shared`, `shared_ram` or `map_shared`.
    pub fn fd(&self) -> Option<BorrowedFd<'_>> {
        self.map.fd.as_ref().map(AsFd::as_fd)
    }

    /// How many bytes of RAM there are, below and above the hole together.
    pub fn size(&self) -> usize {
        self.map.size
    }

    /// The host virtual address of the mapping, which starts with guest physical address 0.
    pub fn host_addr(&self) -> u64 {
        self.map.host.as_ptr() as u64
    }

    /// The pieces of RAM, in order: below 4 GiB, and above it if there's that much.
    pub fn ranges(&self) -> Vec<RamRange> {
        let size = self.map.size as u64;
        let low = size.min(LOW_RAM_END);
        let mut ranges = vec![RamRange { gpa: 0, len: low, offset: 0 }];
        if size > low {
            ranges.push(RamRange { gpa: HIGH_RAM_BASE, len: size - low, offset: low });
        }
        ranges
    }

    /// The end of the highest RAM address.
    pub fn end(&self) -> u64 {
        self.ranges().last().map_or(0, |r| r.gpa + r.len)
    }

    /// Whether `gpa..gpa + len` is all RAM, in one piece.
    pub fn contains(&self, gpa: u64, len: u64) -> bool {
        usize::try_from(len).is_ok_and(|len| self.check(gpa, len).is_ok())
    }

    /// Where `gpa..gpa + len` is in the mapping, if it's all RAM, in one piece.
    fn check(&self, gpa: u64, len: usize) -> Result<usize, MemoryError> {
        let oob = || MemoryError::OutOfBounds { gpa, len, size: self.map.size };
        let end = gpa.checked_add(len as u64).ok_or_else(oob)?;
        let size = self.map.size as u64;
        let low = size.min(LOW_RAM_END);
        let offset = if end <= low {
            gpa
        } else if gpa >= HIGH_RAM_BASE && end - HIGH_RAM_BASE <= size - low {
            gpa - HIGH_RAM_BASE + low
        } else {
            return Err(oob());
        };
        usize::try_from(offset).map_err(|_| oob())
    }

    /// Whether `gpa..gpa + len` lies in guest memory, for checking a range the guest named
    /// before making room for it.
    pub fn check_range(&self, gpa: u64, len: usize) -> Result<(), MemoryError> {
        self.check(gpa, len).map(drop)
    }

    /// The host address of guest memory `gpa..gpa + len`, for handing it straight to a system
    /// call such as `preadv`, which saves copying through a buffer. The pointer stays valid as
    /// long as `self` (or a clone) does. `writable` asks for memory the call may write to.
    pub fn host_ptr(&self, gpa: u64, len: usize, writable: bool) -> Result<*mut u8, MemoryError> {
        if writable && !self.map.writable {
            return Err(MemoryError::ReadOnly);
        }
        let start = self.check(gpa, len)?;
        // SAFETY: `check` proved start..start+len lies inside the mapping.
        Ok(unsafe { self.map.host.as_ptr().add(start) })
    }

    pub fn write(&mut self, gpa: u64, data: &[u8]) -> Result<(), MemoryError> {
        if !self.map.writable {
            return Err(MemoryError::ReadOnly);
        }
        let start = self.check(gpa, data.len())?;
        // SAFETY: `check` proved start..start+len lies inside the mapping.
        unsafe {
            ptr::copy_nonoverlapping(data.as_ptr(), self.map.host.as_ptr().add(start), data.len())
        };
        Ok(())
    }

    pub fn read(&self, gpa: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
        let start = self.check(gpa, buf.len())?;
        // SAFETY: `check` proved start..start+len lies inside the mapping.
        unsafe {
            ptr::copy_nonoverlapping(self.map.host.as_ptr().add(start), buf.as_mut_ptr(), buf.len())
        };
        Ok(())
    }

    /// The 16-bit word at `gpa` as an atomic, for indexes the guest updates concurrently, such as
    /// a virtqueue's.
    pub fn atomic_u16(&self, gpa: u64) -> Result<&AtomicU16, MemoryError> {
        if !gpa.is_multiple_of(2) {
            return Err(MemoryError::Misaligned(gpa));
        }
        // A store through it would fault.
        if !self.map.writable {
            return Err(MemoryError::ReadOnly);
        }
        let start = self.check(gpa, 2)?;
        // SAFETY: in bounds (checked) and 2-aligned, since the mapping is page-aligned; the
        // mapping outlives `&self`. The guest's accesses to it are atomic too.
        Ok(unsafe { AtomicU16::from_ptr(self.map.host.as_ptr().add(start).cast()) })
    }

    pub fn write_u64(&mut self, gpa: u64, value: u64) -> Result<(), MemoryError> {
        self.write(gpa, &value.to_le_bytes())
    }

    pub fn read_u64(&self, gpa: u64) -> Result<u64, MemoryError> {
        let mut buf = [0u8; 8];
        self.read(gpa, &mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: unmaps exactly the region mmap returned in `new`.
        unsafe { libc::munmap(self.host.as_ptr().cast(), self.size) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_sizes() {
        assert!(matches!(GuestMemory::new(0), Err(MemoryError::BadSize(0))));
        assert!(matches!(GuestMemory::new(PAGE_SIZE + 1), Err(MemoryError::BadSize(_))));
    }

    #[test]
    fn round_trips_and_starts_zeroed() {
        let mut mem = GuestMemory::new(4 * PAGE_SIZE).unwrap();
        assert_eq!(mem.read_u64(0x1000).unwrap(), 0);
        mem.write_u64(0x1000, 0xdead_beef_cafe_f00d).unwrap();
        assert_eq!(mem.read_u64(0x1000).unwrap(), 0xdead_beef_cafe_f00d);
        mem.write(0x2ffe, b"hi").unwrap();
        let mut buf = [0u8; 2];
        mem.read(0x2ffe, &mut buf).unwrap();
        assert_eq!(&buf, b"hi");
    }

    #[test]
    fn rejects_out_of_bounds() {
        let mut mem = GuestMemory::new(PAGE_SIZE).unwrap();
        assert!(mem.write(PAGE_SIZE as u64 - 1, b"ab").is_err());
        assert!(mem.write(PAGE_SIZE as u64, b"").is_ok());
        assert!(mem.read_u64(u64::MAX - 3).is_err());
        assert!(mem.write_u64(PAGE_SIZE as u64 - 8, 1).is_ok());
    }

    /// RAM past 3 GiB is at 4 GiB, after the hole for devices, and an access can't span it.
    #[test]
    fn puts_ram_past_3_gib_above_4_gib() {
        let size = LOW_RAM_END as usize + 2 * PAGE_SIZE;
        let mut mem = GuestMemory::new(size).unwrap();
        let low = RamRange { gpa: 0, len: LOW_RAM_END, offset: 0 };
        let high = RamRange { gpa: HIGH_RAM_BASE, len: 0x2000, offset: LOW_RAM_END };
        assert_eq!(mem.ranges(), [low, high]);
        assert_eq!(mem.end(), HIGH_RAM_BASE + 0x2000);
        mem.write_u64(HIGH_RAM_BASE + 0x1ff8, 5).unwrap();
        let at = mem.host_ptr(HIGH_RAM_BASE, 0x2000, false).unwrap() as u64;
        assert_eq!(at, mem.host_addr() + LOW_RAM_END);
        // SAFETY: inside the mapping, aligned.
        assert_eq!(unsafe { *((at + 0x1ff8) as *const u64) }, 5);
        assert!(mem.contains(LOW_RAM_END - 8, 8) && !mem.contains(LOW_RAM_END - 8, 16));
        assert!(!mem.contains(LOW_RAM_END, 8) && !mem.contains(HIGH_RAM_BASE - 8, 8));
        assert!(!mem.contains(HIGH_RAM_BASE + 0x1ff8, 16));
        assert!(mem.read_u64(HIGH_RAM_BASE + 0x2000).is_err());
        let small = GuestMemory::new(PAGE_SIZE).unwrap();
        assert_eq!(small.ranges(), [RamRange { gpa: 0, len: 0x1000, offset: 0 }]);
    }

    /// Another process maps shared RAM writable, as a vhost-user backend does, and each sees
    /// the other's writes; no one can change its size.
    #[test]
    fn shares_ram_writable() {
        let mut mem = GuestMemory::shared_ram(2 * PAGE_SIZE, c"test-ram").unwrap();
        let fd = mem.fd().unwrap().try_clone_to_owned().unwrap();
        // SAFETY: a new shared mapping of the memfd, unmapped below.
        let other = unsafe {
            let prot = libc::PROT_READ | libc::PROT_WRITE;
            libc::mmap(ptr::null_mut(), 2 * PAGE_SIZE, prot, libc::MAP_SHARED, fd.as_raw_fd(), 0)
        };
        assert_ne!(other, libc::MAP_FAILED);
        mem.write_u64(0x1008, 7).unwrap();
        // SAFETY: inside the mapping just made, and aligned.
        unsafe {
            assert_eq!(*other.cast::<u64>().add(0x201), 7);
            *other.cast::<u64>().add(2) = 9;
        }
        assert_eq!(mem.read_u64(0x10).unwrap(), 9);
        // SAFETY: the mapping made above.
        unsafe { libc::munmap(other, 2 * PAGE_SIZE) };
        // SAFETY: plain syscall on a valid descriptor.
        assert!(unsafe { libc::ftruncate(fd.as_raw_fd(), PAGE_SIZE as libc::off_t) } < 0);
    }
}
