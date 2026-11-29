//! KVM's coalesced I/O ring: writes to registered ports that KVM queues in a page shared with
//! us instead of exiting to userspace for each one (`KVM_REGISTER_COALESCED_MMIO` with
//! `KVM_CAP_COALESCED_PIO`).
//!
//! KVM still traps each write, but handles it in the kernel, which is several times cheaper
//! than the round trip to userspace. The writes wait in the ring until the next exit of any
//! kind, so whoever handles exits must drain it first: the device then sees every access in the
//! order the guest made it. If the ring fills up, KVM exits for the write as usual.

use std::io;
use std::os::fd::AsRawFd;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicU32, Ordering};

use kvm_bindings::{KVM_COALESCED_MMIO_PAGE_OFFSET, kvm_coalesced_mmio, kvm_coalesced_mmio_ring};

/// One queued write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueuedWrite {
    /// The port (or physical address, for MMIO zones) written.
    pub addr: u64,
    len: usize,
    data: [u8; 8],
}

impl QueuedWrite {
    pub fn data(&self) -> &[u8] {
        &self.data[..self.len]
    }
}

/// The ring page, mapped from the vCPU's file descriptor.
pub struct CoalescedRing {
    page: NonNull<u8>,
    page_size: usize,
    /// Entries that fit in the page; KVM computes the same from its page size.
    capacity: u32,
}

// SAFETY: the page belongs to the VM, not to a thread, and is only touched through `&mut self`.
unsafe impl Send for CoalescedRing {}

impl CoalescedRing {
    /// Maps the ring of the VM `vcpu` belongs to. Fails if KVM has no coalesced I/O.
    pub fn map(vcpu: &impl AsRawFd) -> io::Result<Self> {
        // SAFETY: sysconf has no preconditions.
        let page_size = match unsafe { libc::sysconf(libc::_SC_PAGESIZE) } {
            -1 => return Err(io::Error::last_os_error()),
            size => size as usize,
        };
        let offset = KVM_COALESCED_MMIO_PAGE_OFFSET as libc::off_t * page_size as libc::off_t;
        // SAFETY: a fresh shared mapping of one page of the vCPU file at the offset KVM documents
        // for the ring; it aliases no Rust object.
        let addr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                page_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                vcpu.as_raw_fd(),
                offset,
            )
        };
        if addr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let page = NonNull::new(addr.cast()).expect("mmap succeeded");
        let capacity =
            (page_size - size_of::<kvm_coalesced_mmio_ring>()) / size_of::<kvm_coalesced_mmio>();
        Ok(Self { page, page_size, capacity: capacity as u32 })
    }

    /// The ring's `first` (ours to advance) and `last` (KVM's) indices.
    fn indices(&self) -> (&AtomicU32, &AtomicU32) {
        let ring = self.page.as_ptr().cast::<kvm_coalesced_mmio_ring>();
        // SAFETY: the page outlives `self`, both fields are aligned u32s, and KVM only ever
        // accesses them as whole words.
        unsafe {
            (
                AtomicU32::from_ptr(&raw mut (*ring).first),
                AtomicU32::from_ptr(&raw mut (*ring).last),
            )
        }
    }

    /// Takes the oldest queued write off the ring.
    pub fn pop(&mut self) -> Option<QueuedWrite> {
        let (first, last) = self.indices();
        let index = first.load(Ordering::Relaxed);
        // Acquire pairs with KVM's smp_wmb between filling an entry and advancing `last`.
        if index == last.load(Ordering::Acquire) || index >= self.capacity {
            return None;
        }
        // SAFETY: `index` is within the page's entries, which follow the ring header.
        let entry = unsafe {
            let entries = self.page.as_ptr().add(size_of::<kvm_coalesced_mmio_ring>());
            ptr::read_volatile(entries.cast::<kvm_coalesced_mmio>().add(index as usize))
        };
        // Release: the entry is read before KVM may reuse its slot.
        first.store((index + 1) % self.capacity, Ordering::Release);
        let len = (entry.len as usize).min(entry.data.len());
        Some(QueuedWrite { addr: entry.phys_addr, len, data: entry.data })
    }
}

impl Drop for CoalescedRing {
    fn drop(&mut self) {
        // SAFETY: we mapped exactly this page, and nothing borrows it past `self`.
        unsafe { libc::munmap(self.page.as_ptr().cast(), self.page_size) };
    }
}
