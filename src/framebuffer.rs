//! A linear framebuffer: memory the guest draws in and the host reads, with no device behind it.
//!
//! The loader describes it to Linux in the zero page's `screen_info`, as a boot loader does after
//! setting a VESA mode, and marks it reserved in the e820 map. Linux's built-in simpledrm driver
//! (or simplefb or vesafb, whichever the kernel has) then makes it `/dev/fb0`. Pixels are 32-bit
//! XRGB in little-endian order, so each is the bytes blue, green, red, unused.

use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use thiserror::Error;

use crate::memory::{GuestMemory, MemoryError, PAGE_SIZE};

/// Where the framebuffer sits in guest physical memory: above the RAM below 4 GiB
/// (`memory::LOW_RAM_END`) and below the PCI BARs (`pci::MMIO_BASE`).
pub const FRAMEBUFFER_ADDR: u64 = 0xd000_0000;
/// The room it has there.
const MAX_SIZE: u64 = 0x1000_0000;
pub const BYTES_PER_PIXEL: usize = 4;
/// The refresh rate a screen has unless it's given one, in Hz.
pub const DEFAULT_REFRESH: u16 = 60;
/// The highest refresh rate a screen may have, in Hz.
pub const MAX_REFRESH: u16 = 1000;

#[derive(Debug, Error)]
pub enum FramebufferError {
    #[error(
        "a {width}x{height} framebuffer is too large; at most {MAX_SIZE:#x} bytes and \
             16383 pixels across"
    )]
    TooLarge { width: u16, height: u16 },
    #[error("a framebuffer needs a non-zero width and height, not {width}x{height}")]
    Empty { width: u16, height: u16 },
    #[error("a screen refreshes 1 to {MAX_REFRESH} times a second, not {0}")]
    Refresh(u16),
    #[error(transparent)]
    Memory(#[from] MemoryError),
}

/// The framebuffer's geometry, as the loader tells the guest, and how often the screen
/// refreshes: what a virtio GPU's EDID offers the guest, and how often the window redraws.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mode {
    pub width: u16,
    pub height: u16,
    /// In Hz.
    pub refresh: u16,
}

impl Mode {
    pub fn new(width: u16, height: u16) -> Result<Self, FramebufferError> {
        if width == 0 || height == 0 {
            return Err(FramebufferError::Empty { width, height });
        }
        let mode = Self { width, height, refresh: DEFAULT_REFRESH };
        // `screen_info` holds the stride in 16 bits.
        if mode.stride() > usize::from(u16::MAX) || mode.size() as u64 > MAX_SIZE {
            return Err(FramebufferError::TooLarge { width, height });
        }
        Ok(mode)
    }

    /// The same size, refreshing `hz` times a second.
    pub fn with_refresh(self, hz: u16) -> Result<Self, FramebufferError> {
        if !(1..=MAX_REFRESH).contains(&hz) {
            return Err(FramebufferError::Refresh(hz));
        }
        Ok(Self { refresh: hz, ..self })
    }

    /// Bytes from the start of one row to the start of the next.
    pub fn stride(&self) -> usize {
        usize::from(self.width) * BYTES_PER_PIXEL
    }

    /// Bytes the framebuffer takes, rounded up to whole pages.
    pub fn size(&self) -> usize {
        (self.stride() * usize::from(self.height)).next_multiple_of(PAGE_SIZE)
    }
}

/// The framebuffer's memory. Clones share it, so the host can keep reading it from another
/// thread, and after the VM is gone. It's a memfd, so `hyperlens view` can map it too.
#[derive(Clone)]
pub struct Framebuffer {
    mode: Mode,
    mem: GuestMemory,
    shown: Arc<Shown>,
}

/// The pictures a device (a virtio GPU) has put in the framebuffer, so the window can draw each
/// as it comes, rather than look for changes: the guest draws in a plain framebuffer itself, and
/// nothing says when.
#[derive(Default)]
struct Shown {
    /// Whether a device puts the pictures there.
    tracked: AtomicBool,
    count: AtomicU64,
    /// Called after each one.
    wake: Mutex<Option<Box<dyn Fn() + Send>>>,
}

impl Framebuffer {
    pub fn new(mode: Mode) -> Result<Self, FramebufferError> {
        let mem = GuestMemory::shared(mode.size(), c"hyperlens-framebuffer")?;
        Ok(Self { mode, mem, shown: Arc::default() })
    }

    /// The framebuffer another process made with `new` and passed on as `fd`, mapped read-only.
    pub fn from_shared(mode: Mode, fd: OwnedFd) -> Result<Self, FramebufferError> {
        Ok(Self { mode, mem: GuestMemory::map_shared(fd, mode.size())?, shown: Arc::default() })
    }

    /// For a device: it puts the pictures in, and says when with `shown`.
    pub(crate) fn track(&self) {
        self.shown.tracked.store(true, Ordering::Relaxed);
    }

    /// For a device: a picture is in, whole.
    pub(crate) fn shown(&self) {
        self.shown.count.fetch_add(1, Ordering::Release);
        if let Some(wake) = &*self.shown.wake.lock().unwrap_or_else(|e| e.into_inner()) {
            wake();
        }
    }

    /// How many pictures a device has put in, if one does.
    pub fn pictures(&self) -> Option<u64> {
        let shown = &self.shown;
        shown.tracked.load(Ordering::Relaxed).then(|| shown.count.load(Ordering::Acquire))
    }

    /// Calls `wake` after each picture a device puts in, from the device's thread.
    pub fn on_shown(&self, wake: impl Fn() + Send + 'static) {
        *self.shown.wake.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(wake));
    }

    /// The memfd behind the framebuffer, to pass to another process.
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.mem.fd().expect("a framebuffer is shared memory")
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Host virtual address of the first pixel, for `KVM_SET_USER_MEMORY_REGION`.
    pub(crate) fn host_addr(&self) -> u64 {
        self.mem.host_addr()
    }

    /// Copies the whole picture, `stride * height` bytes, into `frame`. The guest may be drawing
    /// meanwhile, so a frame can be torn.
    pub fn read(&self, frame: &mut [u8]) {
        let len = self.mode.stride() * usize::from(self.mode.height);
        self.mem.read(0, &mut frame[..len]).expect("the mapping holds a whole frame");
    }

    /// Draws as the guest would, for tests.
    #[cfg(test)]
    pub(crate) fn write_for_test(&self, offset: usize, data: &[u8]) {
        self.mem.clone().write(offset as u64, data).expect("in the framebuffer");
    }

    /// Writes `data` at `offset` bytes from the first pixel, as a device showing a picture does.
    pub(crate) fn write_at(&self, offset: usize, data: &[u8]) -> Result<(), MemoryError> {
        self.mem.clone().write(offset as u64, data)
    }

    /// Copies the bytes at `offset` from the first pixel into `buf`.
    pub fn read_at(&self, offset: usize, buf: &mut [u8]) -> Result<(), MemoryError> {
        self.mem.read(offset as u64, buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_the_mode() {
        let mode = Mode::new(640, 400).unwrap();
        assert_eq!((mode.stride(), mode.size()), (2560, 2560 * 400));
        assert_eq!(Mode::new(3, 1).unwrap().size(), PAGE_SIZE);
        assert!(matches!(Mode::new(0, 400), Err(FramebufferError::Empty { .. })));
        assert!(matches!(Mode::new(16384, 1), Err(FramebufferError::TooLarge { .. })));
        assert!(Mode::new(16383, 4096).is_ok());
        assert!(matches!(Mode::new(16383, 4097), Err(FramebufferError::TooLarge { .. })));
    }

    #[test]
    fn reads_back_what_was_written() {
        let fb = Framebuffer::new(Mode::new(2, 2).unwrap()).unwrap();
        let mut mem = fb.mem.clone();
        mem.write(0, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]).unwrap();
        let mut frame = [0; 16];
        fb.read(&mut frame);
        assert_eq!(frame[15], 16);
        let mut px = [0; 4];
        fb.read_at(4, &mut px).unwrap();
        assert_eq!(px, [5, 6, 7, 8]);
    }
}
