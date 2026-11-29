//! A split virtqueue (virtio 1.x, section 2.7): the driver offers buffers in the available ring,
//! the device returns them in the used ring.
//!
//! The guest updates the rings while we read them, from its own vCPU or (for input) while
//! another host thread fills buffers. The ring indexes are therefore read and written as atomics:
//! an acquire load of the available index before the entries it covers, a release store of the
//! used index after the entries and the data. Neither indirect descriptors nor event indexes are
//! offered, so neither appears here.

use std::sync::atomic::{Ordering, fence};

use thiserror::Error;

use crate::memory::{GuestMemory, MemoryError};

pub const MAX_SIZE: u16 = 256;
/// The driver doesn't want an interrupt when we use a buffer.
const AVAIL_F_NO_INTERRUPT: u16 = 1;
const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2;
const DESC_SIZE: u64 = 16;
const USED_ELEM_SIZE: u64 = 8;

#[derive(Debug, Error)]
pub enum QueueError {
    #[error(transparent)]
    Memory(#[from] MemoryError),
    #[error("descriptor index {0} is outside the queue")]
    BadIndex(u16),
    #[error("descriptor chain is longer than the queue")]
    Loop,
    #[error("the available ring skipped ahead by {0} entries")]
    Overrun(u16),
}

/// One buffer of a chain: guest-physical address and length, and whether the device writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Buffer {
    pub addr: u64,
    pub len: u32,
    pub writable: bool,
}

/// A descriptor chain the driver made available, identified by its head for the used ring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    pub head: u16,
    pub buffers: Vec<Buffer>,
}

impl Chain {
    /// Copies the device-readable buffers out of guest memory, in order.
    ///
    /// The guest picks the lengths, up to 4 GiB a buffer, so they're checked before anything is
    /// allocated: each buffer has to lie in guest memory, and all of them together can't be
    /// more than it, which only buffers overlapping each other would be.
    pub fn read_all(&self, mem: &GuestMemory) -> Result<Vec<u8>, MemoryError> {
        let readable = || self.buffers.iter().filter(|b| !b.writable);
        let mut total = 0usize;
        for b in readable() {
            mem.check_range(b.addr, b.len as usize)?;
            total = total.saturating_add(b.len as usize);
        }
        if total > mem.size() {
            let gpa = readable().next().map_or(0, |b| b.addr);
            return Err(MemoryError::OutOfBounds { gpa, len: total, size: mem.size() });
        }
        let mut data = vec![0; total];
        let mut at = 0;
        for b in readable() {
            let end = at + b.len as usize;
            mem.read(b.addr, &mut data[at..end])?;
            at = end;
        }
        Ok(data)
    }

    /// Copies as much of `data` as fits into the device-writable buffers; returns the count.
    pub fn write_all(&self, mem: &mut GuestMemory, mut data: &[u8]) -> Result<usize, MemoryError> {
        let mut written = 0;
        for b in self.buffers.iter().filter(|b| b.writable) {
            let n = data.len().min(b.len as usize);
            mem.write(b.addr, &data[..n])?;
            written += n;
            data = &data[n..];
            if data.is_empty() {
                break;
            }
        }
        Ok(written)
    }
}

/// The device's view of one queue: where the driver put it and how far each side has got.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Queue {
    /// Entries; the driver may lower it from `MAX_SIZE` before enabling the queue.
    pub size: u16,
    pub ready: bool,
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
    /// The MSI-X vector the driver assigned, or `NO_VECTOR`.
    pub vector: u16,
    next_avail: u16,
    next_used: u16,
}

impl Default for Queue {
    fn default() -> Self {
        Self {
            size: MAX_SIZE,
            ready: false,
            desc: 0,
            avail: 0,
            used: 0,
            vector: super::NO_VECTOR,
            next_avail: 0,
            next_used: 0,
        }
    }
}

impl Queue {
    /// Takes the next chain the driver made available, if any.
    pub fn pop(&mut self, mem: &GuestMemory) -> Result<Option<Chain>, QueueError> {
        if !self.ready {
            return Ok(None);
        }
        let avail_idx = mem.atomic_u16(self.avail + 2)?.load(Ordering::Acquire);
        let pending = avail_idx.wrapping_sub(self.next_avail);
        if pending == 0 {
            return Ok(None);
        }
        if pending > self.size {
            return Err(QueueError::Overrun(pending));
        }
        let slot = u64::from(self.next_avail % self.size);
        let head = read_u16(mem, self.avail + 4 + 2 * slot)?;
        let mut buffers = Vec::new();
        let mut index = head;
        loop {
            if index >= self.size {
                return Err(QueueError::BadIndex(index));
            }
            if buffers.len() == usize::from(self.size) {
                return Err(QueueError::Loop);
            }
            let mut desc = [0u8; DESC_SIZE as usize];
            mem.read(self.desc + DESC_SIZE * u64::from(index), &mut desc)?;
            let flags = u16::from_le_bytes([desc[12], desc[13]]);
            buffers.push(Buffer {
                addr: u64::from_le_bytes(desc[0..8].try_into().expect("8 bytes")),
                len: u32::from_le_bytes(desc[8..12].try_into().expect("4 bytes")),
                writable: flags & DESC_F_WRITE != 0,
            });
            if flags & DESC_F_NEXT == 0 {
                break;
            }
            index = u16::from_le_bytes([desc[14], desc[15]]);
        }
        self.next_avail = self.next_avail.wrapping_add(1);
        Ok(Some(Chain { head, buffers }))
    }

    /// Returns a chain to the driver, saying `len` bytes were written into it.
    pub fn push(&mut self, mem: &mut GuestMemory, head: u16, len: u32) -> Result<(), QueueError> {
        let slot = u64::from(self.next_used % self.size);
        let mut elem = [0u8; USED_ELEM_SIZE as usize];
        elem[..4].copy_from_slice(&u32::from(head).to_le_bytes());
        elem[4..].copy_from_slice(&len.to_le_bytes());
        mem.write(self.used + 4 + USED_ELEM_SIZE * slot, &elem)?;
        self.next_used = self.next_used.wrapping_add(1);
        mem.atomic_u16(self.used + 2)?.store(self.next_used, Ordering::Release);
        Ok(())
    }

    /// Whether the driver wants an interrupt for buffers just used.
    pub fn wants_interrupt(&self, mem: &GuestMemory) -> Result<bool, QueueError> {
        // The used index must be visible before we read the flag the driver sets after
        // checking it, or both sides can miss the other's update.
        fence(Ordering::SeqCst);
        Ok(read_u16(mem, self.avail)? & AVAIL_F_NO_INTERRUPT == 0)
    }
}

fn read_u16(mem: &GuestMemory, gpa: u64) -> Result<u16, MemoryError> {
    let mut b = [0u8; 2];
    mem.read(gpa, &mut b)?;
    Ok(u16::from_le_bytes(b))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub const DESC: u64 = 0x1000;
    pub const AVAIL: u64 = 0x2000;
    pub const USED: u64 = 0x3000;

    /// The driver's side of a queue, for tests.
    pub struct Driver {
        pub size: u16,
        /// Added to `DESC`, `AVAIL` and `USED`.
        base: u64,
        next_desc: u16,
        avail_idx: u16,
    }

    impl Driver {
        pub fn new(size: u16) -> Self {
            Self::at(size, 0)
        }

        pub fn at(size: u16, base: u64) -> Self {
            Self { size, base, next_desc: 0, avail_idx: 0 }
        }

        pub fn queue(&self) -> Queue {
            Queue {
                size: self.size,
                ready: true,
                desc: self.base + DESC,
                avail: self.base + AVAIL,
                used: self.base + USED,
                ..Default::default()
            }
        }

        /// Makes a chain of `(addr, len, writable)` buffers available; returns its head.
        pub fn offer(&mut self, mem: &mut GuestMemory, buffers: &[(u64, u32, bool)]) -> u16 {
            let head = self.next_desc;
            for (i, &(addr, len, writable)) in buffers.iter().enumerate() {
                let index = self.next_desc;
                self.next_desc = (self.next_desc + 1) % self.size;
                let last = i + 1 == buffers.len();
                let flags =
                    if last { 0 } else { DESC_F_NEXT } | if writable { DESC_F_WRITE } else { 0 };
                let mut desc = [0u8; 16];
                desc[0..8].copy_from_slice(&addr.to_le_bytes());
                desc[8..12].copy_from_slice(&len.to_le_bytes());
                desc[12..14].copy_from_slice(&flags.to_le_bytes());
                desc[14..16].copy_from_slice(&self.next_desc.to_le_bytes());
                mem.write(self.base + DESC + 16 * u64::from(index), &desc).unwrap();
            }
            let slot = u64::from(self.avail_idx % self.size);
            mem.write(self.base + AVAIL + 4 + 2 * slot, &head.to_le_bytes()).unwrap();
            self.avail_idx = self.avail_idx.wrapping_add(1);
            mem.write(self.base + AVAIL + 2, &self.avail_idx.to_le_bytes()).unwrap();
            head
        }

        /// The used ring's index and entries so far.
        pub fn used(&self, mem: &GuestMemory) -> (u16, Vec<(u32, u32)>) {
            let used = self.base + USED;
            let idx = read_u16(mem, used + 2).unwrap();
            let entries = (0..idx)
                .map(|i| {
                    let at = used + 4 + 8 * u64::from(i % self.size);
                    let mut e = [0u8; 8];
                    mem.read(at, &mut e).unwrap();
                    (
                        u32::from_le_bytes(e[..4].try_into().unwrap()),
                        u32::from_le_bytes(e[4..].try_into().unwrap()),
                    )
                })
                .collect();
            (idx, entries)
        }
    }

    fn mem() -> GuestMemory {
        GuestMemory::new(0x10000).unwrap()
    }

    #[test]
    fn pops_chains_in_order_and_pushes_them_back() {
        let mut mem = mem();
        let mut driver = Driver::new(4);
        let mut q = driver.queue();
        assert_eq!(q.pop(&mem).unwrap(), None);
        mem.write(0x8000, b"hello ").unwrap();
        mem.write(0x9000, b"world").unwrap();
        let a = driver.offer(&mut mem, &[(0x8000, 6, false), (0x9000, 5, false)]);
        let b = driver.offer(&mut mem, &[(0xa000, 16, true)]);
        let chain = q.pop(&mem).unwrap().unwrap();
        assert_eq!(chain.head, a);
        assert_eq!(chain.read_all(&mem).unwrap(), b"hello world");
        let chain2 = q.pop(&mem).unwrap().unwrap();
        assert_eq!(chain2.head, b);
        assert_eq!(chain2.write_all(&mut mem, b"0123456789abcdefXYZ").unwrap(), 16);
        assert_eq!(q.pop(&mem).unwrap(), None);
        q.push(&mut mem, a, 0).unwrap();
        q.push(&mut mem, b, 16).unwrap();
        assert_eq!(driver.used(&mem), (2, vec![(u32::from(a), 0), (u32::from(b), 16)]));
        let mut out = [0u8; 16];
        mem.read(0xa000, &mut out).unwrap();
        assert_eq!(&out, b"0123456789abcdef");
    }

    #[test]
    fn indexes_wrap_around_the_ring() {
        let mut mem = mem();
        let mut driver = Driver::new(2);
        let mut q = driver.queue();
        for i in 0..5u32 {
            let head = driver.offer(&mut mem, &[(0x8000, 1, true)]);
            let chain = q.pop(&mem).unwrap().unwrap();
            assert_eq!(chain.head, head);
            q.push(&mut mem, head, i).unwrap();
        }
        assert_eq!(driver.used(&mem).0, 5);
    }

    #[test]
    fn rejects_bad_chains() {
        let mut mem = mem();
        let mut driver = Driver::new(4);
        let mut q = driver.queue();
        driver.offer(&mut mem, &[(0x8000, 1, false)]);
        // Point descriptor 0 at itself.
        mem.write(DESC + 12, &[DESC_F_NEXT as u8, 0, 0, 0]).unwrap();
        assert!(matches!(q.pop(&mem), Err(QueueError::Loop)));

        let mut q = driver.queue();
        mem.write(DESC + 12, &[DESC_F_NEXT as u8, 0, 9, 0]).unwrap();
        assert!(matches!(q.pop(&mem), Err(QueueError::BadIndex(9))));

        let q2 = driver.queue();
        mem.write(AVAIL + 2, &7u16.to_le_bytes()).unwrap();
        assert!(matches!(q2.clone().pop(&mem), Err(QueueError::Overrun(7))));
    }

    #[test]
    fn refuses_to_read_more_than_guest_memory() {
        let mem = mem();
        let chain = |buffers: &[(u64, u32)]| Chain {
            head: 0,
            buffers: buffers
                .iter()
                .map(|&(addr, len)| Buffer { addr, len, writable: false })
                .collect(),
        };
        // Lengths the guest picked, far past its memory: refused before any allocation.
        assert!(chain(&[(0x1000, u32::MAX)]).read_all(&mem).is_err());
        assert!(chain(&[(u64::MAX, 2)]).read_all(&mem).is_err());
        // Each buffer is in memory, but together they'd be more than all of it.
        assert!(chain(&[(0, 0x10000), (0, 0x10000)]).read_all(&mem).is_err());
        assert_eq!(chain(&[(0, 0x8000), (0, 0x8000)]).read_all(&mem).unwrap().len(), 0x10000);
    }

    #[test]
    fn honours_the_no_interrupt_flag() {
        let mut mem = mem();
        let q = Driver::new(4).queue();
        assert!(q.wants_interrupt(&mem).unwrap());
        mem.write(AVAIL, &AVAIL_F_NO_INTERRUPT.to_le_bytes()).unwrap();
        assert!(!q.wants_interrupt(&mem).unwrap());
    }
}
