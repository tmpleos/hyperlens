//! Debugging support on the VM: breakpoints, single-stepping, guest-virtual memory access and
//! stopping a running vCPU from another thread.
//!
//! Software breakpoints are `int3` bytes written into guest RAM, with every guest `#BP` routed to
//! us (`KVM_GUESTDBG_USE_SW_BP`) and passed back in when it isn't one of ours. Hardware
//! breakpoints and watchpoints use the four debug registers, which KVM virtualizes so the guest
//! never sees our values.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::io::Write;
use std::ptr;
use std::sync::{Arc, Mutex, Once};

use super::crew::Gate;
use super::watch::{self, MAX_WATCH_LEN, Piece};
use super::{Debugging, Error, Result, Vm, locked};
use crate::gdb::regs::{CpuState, Dirty};
use crate::memory::{GuestMemory, MemoryError, PAGE_SIZE};
use crate::vmi::{Cpu, paging::Paging};
use kvm_bindings::{
    KVM_GUESTDBG_BLOCKIRQ, KVM_GUESTDBG_ENABLE, KVM_GUESTDBG_INJECT_BP, KVM_GUESTDBG_INJECT_DB,
    KVM_GUESTDBG_SINGLESTEP, KVM_GUESTDBG_USE_HW_BP, KVM_GUESTDBG_USE_SW_BP, kvm_guest_debug,
    kvm_msr_entry, kvm_run, kvm_sregs,
};

pub const INT3: u8 = 0xcc;
pub const BP_VECTOR: u32 = 3;
pub const DB_VECTOR: u32 = 1;
/// DR6 bit set when a #DB came from single-stepping.
pub const DR6_SINGLE_STEP: u64 = 1 << 14;
pub const HW_SLOTS: usize = 4;
/// DR7 bits 9 (GE, which recent CPUs ignore) and 10 (reserved, reads as one), as QEMU sets them.
const DR7_BASE: u64 = 0x600;
const KVM_CAP_SET_GUEST_DEBUG2: u64 = 195;
const MSR_LSTAR: u32 = 0xc000_0082;
const MSR_KERNEL_GS_BASE: u32 = 0xc000_0102;
const CR0_PG: u64 = 1 << 31;
const EFER_LMA: u64 = 1 << 10;
/// Under KPTI a process's user page tables sit 4 KiB above its kernel ones, and CR3 has this bit
/// set while in user mode.
const KPTI_USER_BIT: u64 = 1 << 12;

/// How guest-virtual addresses translate at the moment.
#[derive(Debug, Clone, Copy)]
struct AddressSpace {
    /// `None` outside long mode, where KVM translates for us.
    current: Option<Paging>,
    /// The kernel's tables, when the current ones may hide the kernel (KPTI in user mode).
    kernel: Option<Paging>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HwKind {
    Exec,
    Write,
    /// Read or write: x86 can't watch reads alone.
    Access,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HwBreakpoint {
    pub addr: u64,
    pub len: u8,
    pub kind: HwKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Breakpoint {
    Software(u64),
    /// A hardware breakpoint, or an access watch (`Z4`), in a debug register.
    Hardware(HwBreakpoint),
    /// A write watch (`Z2`) on any range: in a debug register if one can hold it, otherwise by
    /// write-protecting the pages under it.
    Write {
        addr: u64,
        len: u64,
    },
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BreakpointError {
    #[error("all {HW_SLOTS} debug registers are in use")]
    NoSlot,
    #[error(
        "a {0}-byte hardware breakpoint isn't possible on x86 (1, 2, 4 or 8, and 1 to execute)"
    )]
    BadLength(u8),
    #[error("watched address {addr:#x} isn't aligned to its length {len}")]
    Misaligned { addr: u64, len: u8 },
    #[error("a write watch covers 1 to {MAX_WATCH_LEN:#x} bytes, not {0:#x}")]
    WatchLength(u64),
    #[error("this KVM can't map memory read-only, so only the debug registers can watch")]
    NoReadOnlyMemory,
    #[error("watching that range needs {0} memory slots, more than KVM allows")]
    TooManySlots(usize),
}

#[derive(Debug, Clone, Copy)]
struct SwBreakpoint {
    gpa: u64,
    original: u8,
}

/// Who set a software breakpoint. gdb's and hyperlens's own (for system call breakpoints) are
/// kept apart, so gdb removing its breakpoint can't take out one of ours at the same place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    Gdb,
    Hyperlens,
}

/// The breakpoints a debugger has set, independent of KVM so the bookkeeping can be tested.
#[derive(Debug, Default)]
pub struct Breakpoints {
    /// gdb's, by guest-virtual address. Two virtual addresses can share a physical byte.
    sw: BTreeMap<u64, SwBreakpoint>,
    /// Hyperlens's own, the same way.
    own: BTreeMap<u64, SwBreakpoint>,
    hw: [Option<HwBreakpoint>; HW_SLOTS],
    /// Which debug registers hold hyperlens's tripwires: write watches on the page-table
    /// entries that followed watches go through (see `watch`). gdb never sees them hit.
    wires: [bool; HW_SLOTS],
}

impl Breakpoints {
    fn all_sw(&self) -> impl Iterator<Item = &SwBreakpoint> {
        self.sw.values().chain(self.own.values())
    }

    fn original_at(&self, gpa: u64) -> Option<u8> {
        self.all_sw().find(|b| b.gpa == gpa).map(|b| b.original)
    }

    fn map(&mut self, owner: Owner) -> &mut BTreeMap<u64, SwBreakpoint> {
        match owner {
            Owner::Gdb => &mut self.sw,
            Owner::Hyperlens => &mut self.own,
        }
    }

    /// Plants a gdb `int3` at `gpa` for virtual address `gva`. Setting the same one twice is fine.
    pub fn insert_sw(
        &mut self,
        gva: u64,
        gpa: u64,
        mem: &mut GuestMemory,
    ) -> std::result::Result<(), MemoryError> {
        self.insert(Owner::Gdb, gva, gpa, mem)
    }

    pub fn insert(
        &mut self,
        owner: Owner,
        gva: u64,
        gpa: u64,
        mem: &mut GuestMemory,
    ) -> std::result::Result<(), MemoryError> {
        if self.map(owner).contains_key(&gva) {
            return Ok(());
        }
        let original = match self.original_at(gpa) {
            Some(byte) => byte,
            None => {
                let mut byte = [0];
                mem.read(gpa, &mut byte)?;
                mem.write(gpa, &[INT3])?;
                byte[0]
            }
        };
        self.map(owner).insert(gva, SwBreakpoint { gpa, original });
        Ok(())
    }

    /// Removes gdb's breakpoint at `gva` and restores the byte, unless another breakpoint still
    /// covers it. Returns whether there was one.
    pub fn remove_sw(
        &mut self,
        gva: u64,
        mem: &mut GuestMemory,
    ) -> std::result::Result<bool, MemoryError> {
        self.remove(Owner::Gdb, gva, mem)
    }

    pub fn remove(
        &mut self,
        owner: Owner,
        gva: u64,
        mem: &mut GuestMemory,
    ) -> std::result::Result<bool, MemoryError> {
        let Some(bp) = self.map(owner).remove(&gva) else { return Ok(false) };
        if self.original_at(bp.gpa).is_none() {
            mem.write(bp.gpa, &[bp.original])?;
        }
        Ok(true)
    }

    /// Whether gdb has a breakpoint at `gva`.
    pub fn is_sw(&self, gva: u64) -> bool {
        self.sw.contains_key(&gva)
    }

    /// Whether hyperlens has one of its own at `gva`.
    pub fn is_own(&self, gva: u64) -> bool {
        self.own.contains_key(&gva)
    }

    pub fn has_own(&self) -> bool {
        !self.own.is_empty()
    }

    /// Makes hyperlens's breakpoints exactly `wanted`, as (virtual, physical) addresses.
    pub fn set_own(
        &mut self,
        wanted: &[(u64, u64)],
        mem: &mut GuestMemory,
    ) -> std::result::Result<(), MemoryError> {
        let stale: Vec<u64> =
            self.own.keys().copied().filter(|gva| !wanted.iter().any(|w| w.0 == *gva)).collect();
        for gva in stale {
            self.remove(Owner::Hyperlens, gva, mem)?;
        }
        for &(gva, gpa) in wanted {
            self.insert(Owner::Hyperlens, gva, gpa, mem)?;
        }
        Ok(())
    }

    /// Puts the original byte back under hyperlens's breakpoint at `gva`, so the instruction
    /// there can run once; `replant` undoes it. Returns the physical address, if there is one.
    pub fn lift(
        &self,
        gva: u64,
        mem: &mut GuestMemory,
    ) -> std::result::Result<Option<u64>, MemoryError> {
        let Some(bp) = self.own.get(&gva) else { return Ok(None) };
        mem.write(bp.gpa, &[bp.original])?;
        Ok(Some(bp.gpa))
    }

    /// Plants the `int3` at `gpa` again after `lift`, if a breakpoint still wants it there.
    pub fn replant(&self, gpa: u64, mem: &mut GuestMemory) -> std::result::Result<(), MemoryError> {
        if self.original_at(gpa).is_some() {
            mem.write(gpa, &[INT3])?;
        }
        Ok(())
    }

    /// Replaces planted `int3`s in `buf` (read from `gpa`) with the bytes they cover, so the
    /// debugger sees the guest's real code.
    pub fn hide(&self, gpa: u64, buf: &mut [u8]) {
        for bp in self.all_sw() {
            if let Some(i) = bp.gpa.checked_sub(gpa).filter(|&i| i < buf.len() as u64) {
                buf[i as usize] = bp.original;
            }
        }
    }

    /// Writes `data` at `gpa` without overwriting planted `int3`s; the new bytes become the
    /// originals they will restore.
    pub fn write_around(
        &mut self,
        gpa: u64,
        data: &[u8],
        mem: &mut GuestMemory,
    ) -> std::result::Result<(), MemoryError> {
        let mut data = data.to_vec();
        for bp in self.sw.values_mut().chain(self.own.values_mut()) {
            if let Some(i) = bp.gpa.checked_sub(gpa).filter(|&i| i < data.len() as u64) {
                bp.original = data[i as usize];
                data[i as usize] = INT3;
            }
        }
        mem.write(gpa, &data)
    }

    pub fn insert_hw(&mut self, bp: HwBreakpoint) -> std::result::Result<(), BreakpointError> {
        let len_ok = match bp.kind {
            HwKind::Exec => bp.len == 1,
            HwKind::Write | HwKind::Access => matches!(bp.len, 1 | 2 | 4 | 8),
        };
        if !len_ok {
            return Err(BreakpointError::BadLength(bp.len));
        }
        if !bp.addr.is_multiple_of(u64::from(bp.len)) {
            return Err(BreakpointError::Misaligned { addr: bp.addr, len: bp.len });
        }
        if (0..HW_SLOTS).any(|i| !self.wires[i] && self.hw[i] == Some(bp)) {
            return Ok(());
        }
        let slot = self.hw.iter_mut().find(|s| s.is_none()).ok_or(BreakpointError::NoSlot)?;
        *slot = Some(bp);
        Ok(())
    }

    pub fn remove_hw(&mut self, bp: HwBreakpoint) -> bool {
        match (0..HW_SLOTS).find(|&i| !self.wires[i] && self.hw[i] == Some(bp)) {
            Some(i) => {
                self.hw[i] = None;
                true
            }
            None => false,
        }
    }

    /// Makes the tripwires exactly 8-byte write watches at `addrs`. Fails, changing nothing,
    /// if the debug registers that aren't someone else's can't hold them all.
    pub fn set_wires(&mut self, addrs: &[u64]) -> std::result::Result<(), BreakpointError> {
        let free: Vec<usize> =
            (0..HW_SLOTS).filter(|&i| self.wires[i] || self.hw[i].is_none()).collect();
        if addrs.len() > free.len() {
            return Err(BreakpointError::NoSlot);
        }
        for i in 0..HW_SLOTS {
            if self.wires[i] {
                (self.hw[i], self.wires[i]) = (None, false);
            }
        }
        for (&addr, &i) in addrs.iter().zip(&free) {
            self.hw[i] = Some(HwBreakpoint { addr, len: 8, kind: HwKind::Write });
            self.wires[i] = true;
        }
        Ok(())
    }

    /// Whether a tripwire's DR6 status bit is set.
    pub fn wire_hit(&self, dr6: u64) -> bool {
        (0..HW_SLOTS).any(|i| dr6 & (1 << i) != 0 && self.wires[i])
    }

    pub fn has_hw(&self) -> bool {
        self.hw.iter().any(Option::is_some)
    }

    /// The hardware breakpoint whose DR6 status bit is set, not counting tripwires.
    pub fn hw_hit(&self, dr6: u64) -> Option<HwBreakpoint> {
        (0..HW_SLOTS).filter(|&i| dr6 & (1 << i) != 0 && !self.wires[i]).find_map(|i| self.hw[i])
    }

    /// DR0 to DR3 and DR7 in `kvm_guest_debug_arch` order (DR4 to DR6 unused).
    pub fn debug_registers(&self) -> [u64; 8] {
        let mut regs = [0; 8];
        let mut dr7 = DR7_BASE;
        for (i, bp) in self.hw.iter().enumerate() {
            let Some(bp) = bp else { continue };
            regs[i] = bp.addr;
            let rw = match bp.kind {
                HwKind::Exec => 0b00,
                HwKind::Write => 0b01,
                HwKind::Access => 0b11,
            };
            let len = match bp.len {
                1 => 0b00,
                2 => 0b01,
                8 => 0b10,
                _ => 0b11,
            };
            dr7 |= 1 << (2 * i); // Local enable.
            dr7 |= (rw | len << 2) << (16 + 4 * i);
        }
        regs[7] = dr7;
        regs
    }

    /// Removes every software breakpoint from memory and forgets all breakpoints.
    pub fn clear(&mut self, mem: &mut GuestMemory) -> std::result::Result<(), MemoryError> {
        for gva in self.sw.keys().copied().collect::<Vec<_>>() {
            self.remove(Owner::Gdb, gva, mem)?;
        }
        for gva in self.own.keys().copied().collect::<Vec<_>>() {
            self.remove(Owner::Hyperlens, gva, mem)?;
        }
        self.hw = [None; HW_SLOTS];
        self.wires = [false; HW_SLOTS];
        Ok(())
    }
}

// Stopping a running vCPU: another thread sends the vCPU thread a signal, and the handler sets
// `immediate_exit` in the shared `kvm_run` page. That makes the current KVM_RUN return EINTR, and
// if the signal lands just before KVM_RUN starts, the next one returns at once, so no stop
// request can slip between a check and the ioctl.

const KICK_SIGNAL: libc::c_int = libc::SIGUSR1;

thread_local! {
    /// The `kvm_run` of the vCPU this thread runs, for the signal handler. Constant-initialized
    /// and without a destructor, so reading it in a signal handler is plain TLS access.
    static KVM_RUN: Cell<*mut kvm_run> = const { Cell::new(ptr::null_mut()) };
}

extern "C" fn on_kick(_signal: libc::c_int) {
    let run = KVM_RUN.with(Cell::get);
    if !run.is_null() {
        // SAFETY: the pointer is this thread's live vCPU mapping (cleared when the Vm drops).
        // A volatile byte store is what KVM's documented immediate_exit protocol expects.
        unsafe { ptr::write_volatile(&raw mut (*run).immediate_exit, 1) };
    }
}

pub(super) fn install_kick_handler() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        // SAFETY: a zeroed sigaction with a valid handler and no SA_RESTART is well-formed, and
        // the handler only does async-signal-safe work.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = on_kick as extern "C" fn(libc::c_int) as libc::sighandler_t;
            libc::sigemptyset(&mut action.sa_mask);
            let rc = libc::sigaction(KICK_SIGNAL, &action, ptr::null_mut());
            assert_eq!(rc, 0, "installing the vCPU kick handler failed");
        }
    });
}

/// Makes this thread's kicks stop the vCPU whose `kvm_run` is `run`, or none if it's null.
pub(super) fn set_kick_target(run: *mut kvm_run) {
    KVM_RUN.with(|c| c.set(run));
}

/// Kicks the vCPU `thread` runs, if any.
///
/// # Safety
///
/// `thread` must not have exited.
pub(super) unsafe fn kick_thread(thread: libc::pthread_t) {
    // SAFETY: the caller promises the thread is alive.
    unsafe { libc::pthread_kill(thread, KICK_SIGNAL) };
}

/// Stops the vCPUs' KVM_RUN from any thread. `Vm::resume` then returns `Event::Interrupted`.
#[derive(Clone)]
pub struct Kicker {
    /// The thread running vCPU 0.
    thread: libc::pthread_t,
    /// False once that thread no longer runs this VM. Held during `pthread_kill`, so the
    /// thread can't go away mid-signal: signalling a thread that has exited is undefined.
    live: Arc<Mutex<bool>>,
    /// The threads running the other vCPUs, if there are any.
    crew: Option<Arc<Gate>>,
}

impl Kicker {
    pub fn kick(&self) {
        let live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        if *live {
            // The crew first, vCPU 0 last. The crew's kick stops the shift running when it asks
            // (between shifts, the next one), which may have ended by the time this thread gets
            // there. vCPU 0's kick always ends the shift it lands in (or, between shifts, the
            // next one it runs in), and `resume` stops the crew whenever vCPU 0 stops. The other
            // way round, a shift could start between the two, and its crew stop while vCPU 0,
            // never kicked, runs on alone.
            if let Some(crew) = &self.crew {
                crew.kick_crew();
            }
            // SAFETY: `live` says the thread still runs the vCPU loop, and it can't leave it
            // while we hold the lock (see `retire`).
            unsafe { kick_thread(self.thread) };
        }
    }

    /// Makes every clone a no-op. The vCPU thread calls this before it stops running the VM.
    pub fn retire(&self) {
        *self.live.lock().unwrap_or_else(|e| e.into_inner()) = false;
    }
}

impl<W: Write> Vm<W> {
    /// Lets other threads stop the vCPUs. Call it on the thread that will call `resume`.
    pub fn kicker(&mut self) -> Kicker {
        install_kick_handler();
        set_kick_target(locked(&self.vcpus[0]).fd.get_kvm_run());
        // SAFETY: pthread_self has no preconditions.
        let thread = unsafe { libc::pthread_self() };
        let crew = self.crew.as_ref().map(|c| c.gate());
        Kicker { thread, live: Arc::new(Mutex::new(true)), crew }
    }

    pub(super) fn forget_kicker(&mut self) {
        let run: *mut kvm_run = locked(&self.vcpus[0]).fd.get_kvm_run();
        KVM_RUN.with(|c| {
            if c.get() == run {
                c.set(ptr::null_mut());
            }
        });
    }

    pub fn cpu_state(&self) -> Result<CpuState> {
        // One guard: each `self.vcpu()` here would hold its lock to the end of the statement.
        let vcpu = self.vcpu();
        Ok(CpuState {
            regs: vcpu.fd.get_regs()?,
            sregs: vcpu.fd.get_sregs()?,
            fpu: vcpu.fd.get_fpu()?,
        })
    }

    pub fn set_cpu_state(&mut self, state: &CpuState, dirty: Dirty) -> Result<()> {
        if dirty.regs {
            let mut vcpu = self.vcpu();
            vcpu.fd.set_regs(&state.regs)?;
            vcpu.after_write = None;
        }
        if dirty.sregs {
            self.vcpu().fd.set_sregs(&state.sregs)?;
        }
        if dirty.fpu {
            self.vcpu().fd.set_fpu(&state.fpu)?;
        }
        Ok(())
    }

    fn read_msrs<const N: usize>(&self, indices: [u32; N]) -> Result<[u64; N]> {
        let entries = indices.map(|index| kvm_msr_entry { index, ..Default::default() });
        let mut msrs = kvm_bindings::Msrs::from_entries(&entries).expect("few MSRs fit");
        let read = self.vcpu().fd.get_msrs(&mut msrs)?;
        let mut out = [0; N];
        for (o, e) in out.iter_mut().zip(&msrs.as_slice()[..read]) {
            *o = e.data;
        }
        Ok(out)
    }

    /// What introspection needs to know about the vCPU.
    pub fn introspection_cpu(&self) -> Result<Cpu> {
        let sregs = self.vcpu().fd.get_sregs()?;
        let [lstar, kernel_gs_base] = self.read_msrs([MSR_LSTAR, MSR_KERNEL_GS_BASE])?;
        Ok(Cpu {
            cr3: sregs.cr3,
            cr4: sregs.cr4,
            cpl: (sregs.cs.selector & 3) as u8,
            gs_base: sregs.gs.base,
            kernel_gs_base,
            lstar,
        })
    }

    fn address_space(&self) -> Result<AddressSpace> {
        let sregs: kvm_sregs = self.vcpu().fd.get_sregs()?;
        if sregs.cr0 & CR0_PG == 0 || sregs.efer & EFER_LMA == 0 {
            return Ok(AddressSpace { current: None, kernel: None });
        }
        let current = Paging::from_registers(sregs.cr3, sregs.cr4);
        let mut kernel = None;
        if sregs.cr3 & KPTI_USER_BIT != 0 {
            // Trust the bit only if both tables map the system call entry, which KPTI keeps
            // in user page tables, to the same place.
            let candidate = current.with_root(current.root() & !KPTI_USER_BIT);
            let [lstar] = self.read_msrs([MSR_LSTAR])?;
            let entry = |p: Paging| p.translate(&self.mem, lstar).map(|t| t.gpa);
            if entry(current).is_some() && entry(current) == entry(candidate) {
                kernel = Some(candidate);
            }
        }
        Ok(AddressSpace { current: Some(current), kernel })
    }

    fn translate_in(&self, space: &AddressSpace, gva: u64) -> Result<Option<u64>> {
        let Some(current) = space.current else {
            let t = self.vcpu().fd.translate_gva(gva)?;
            return Ok((t.valid != 0).then_some(t.physical_address));
        };
        let in_kernel_half = gva >> 63 != 0;
        Ok(current
            .translate(&self.mem, gva)
            .or_else(|| space.kernel.filter(|_| in_kernel_half)?.translate(&self.mem, gva))
            .map(|t| t.gpa))
    }

    /// Translates a guest-virtual address through the vCPU's page tables. Kernel addresses
    /// also resolve while a process runs with KPTI's user page tables, which hide the kernel.
    pub fn translate(&self, gva: u64) -> Result<Option<u64>> {
        let space = self.address_space()?;
        self.translate_in(&space, gva)
    }

    /// Calls `f(gpa, offset, len)` for each page-sized piece of `len` bytes at `gva`. Stops at the
    /// first unmapped page and returns the number of bytes covered before it.
    fn for_each_page(
        &mut self,
        gva: u64,
        len: usize,
        mut f: impl FnMut(&mut Self, u64, usize, usize) -> Result<()>,
    ) -> Result<usize> {
        let space = self.address_space()?;
        let mut done = 0;
        while done < len {
            let addr = gva.wrapping_add(done as u64);
            let in_page = PAGE_SIZE - (addr as usize % PAGE_SIZE);
            let n = in_page.min(len - done);
            let Some(gpa) = self.translate_in(&space, addr)? else { break };
            if !self.mem.contains(gpa, n as u64) {
                break; // Mapped, but not to RAM (an MMIO page, say).
            }
            f(self, gpa, done, n)?;
            done += n;
        }
        if done == 0 && len > 0 {
            return Err(Error::Unmapped(gva));
        }
        Ok(done)
    }

    /// Reads guest-virtual memory as the guest sees it, with planted breakpoints hidden. Returns
    /// how many bytes were readable before an unmapped page.
    pub fn read_virtual(&mut self, gva: u64, buf: &mut [u8]) -> Result<usize> {
        self.for_each_page(gva, buf.len(), |vm, gpa, off, n| {
            let chunk = &mut buf[off..off + n];
            vm.mem.read(gpa, chunk)?;
            locked(&vm.bus.debug).breakpoints.hide(gpa, chunk);
            Ok(())
        })
    }

    /// Reads guest RAM at `gpa` as the guest sees it, with planted breakpoints hidden.
    pub fn read_physical(&self, gpa: u64, buf: &mut [u8]) -> Result<()> {
        self.mem.read(gpa, buf)?;
        locked(&self.bus.debug).breakpoints.hide(gpa, buf);
        Ok(())
    }

    /// Writes guest RAM at `gpa`, keeping planted breakpoints in place.
    pub fn write_physical(&mut self, gpa: u64, data: &[u8]) -> Result<()> {
        locked(&self.bus.debug).breakpoints.write_around(gpa, data, &mut self.mem)?;
        Ok(())
    }

    /// Writes guest-virtual memory, keeping planted breakpoints in place. Fails unless all of it
    /// is mapped; then nothing is written.
    pub fn write_virtual(&mut self, gva: u64, data: &[u8]) -> Result<()> {
        // Translate everything first, so a fault halfway doesn't leave a partial write.
        if self.for_each_page(gva, data.len(), |_, _, _, _| Ok(()))? < data.len() {
            return Err(Error::Unmapped(gva));
        }
        self.for_each_page(gva, data.len(), |vm, gpa, off, n| {
            locked(&vm.bus.debug).breakpoints.write_around(
                gpa,
                &data[off..off + n],
                &mut vm.mem,
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn insert_breakpoint(&mut self, bp: Breakpoint) -> Result<()> {
        match bp {
            Breakpoint::Software(gva) => {
                let gpa = self.translate(gva)?.ok_or(Error::Unmapped(gva))?;
                locked(&self.bus.debug).breakpoints.insert_sw(gva, gpa, &mut self.mem)?;
            }
            Breakpoint::Hardware(hw) => locked(&self.bus.debug).breakpoints.insert_hw(hw)?,
            Breakpoint::Write { addr, len } => {
                let mut debug = locked(&self.bus.debug);
                // gdb takes its watches out at every stop and puts them back before the guest
                // runs: a followed one gets its own address space back.
                if debug.watches.contains(addr, len) || debug.watches.unpark(addr, len) {
                    return Ok(());
                }
                drop(debug);
                // A debug register costs nothing while the guest runs; use one if it fits.
                let hw =
                    u8::try_from(len).map(|len| HwBreakpoint { addr, len, kind: HwKind::Write });
                if hw.is_ok_and(|hw| locked(&self.bus.debug).breakpoints.insert_hw(hw).is_ok()) {
                    return Ok(());
                }
                self.insert_page_watch(addr, len)?;
            }
        }
        Ok(())
    }

    /// Watches `len` bytes at `gva` by write-protecting the physical pages under them, and the
    /// ones just before and after if memory slots are left (see `watch`). The protection takes
    /// effect at the next `arm_debugging`.
    ///
    /// Process memory (the lower half) is followed through the address space the vCPU is in,
    /// with tripwires on its page-table entries, if there are debug registers free for them.
    fn insert_page_watch(&mut self, gva: u64, len: u64) -> Result<()> {
        if len == 0 || len > MAX_WATCH_LEN {
            return Err(BreakpointError::WatchLength(len).into());
        }
        if !self.read_only_memory {
            return Err(BreakpointError::NoReadOnlyMemory.into());
        }
        let space = self.address_space()?;
        if let Some(paging) = space.current.filter(|_| gva >> 63 == 0) {
            return self.insert_followed_watch(gva, len, paging, space.kernel.unwrap_or(paging));
        }
        let mut pieces = Vec::new();
        let covered = self.for_each_page(gva, len as usize, |_, gpa, off, n| {
            pieces.push(Piece { gva: gva + off as u64, gpa, len: n as u64 });
            Ok(())
        })?;
        if covered < len as usize {
            return Err(Error::Unmapped(gva + covered as u64));
        }
        let mut pages = locked(&self.bus.debug).kept_pages();
        pages.extend(pieces.iter().map(|p| p.gpa & !(PAGE_SIZE as u64 - 1)));
        let slots = watch::layout(&self.mem.ranges(), &pages).len();
        if slots > self.max_slots {
            return Err(BreakpointError::TooManySlots(slots).into());
        }
        let page = |gva| {
            self.translate_in(&space, gva).ok().flatten().map(|gpa| gpa & !(PAGE_SIZE as u64 - 1))
        };
        let (first, last) = (pieces[0].gva, pieces[pieces.len() - 1].gva);
        let in_ram = |gpa| self.mem.contains(gpa, PAGE_SIZE as u64);
        let neighbours = watch::neighbours(gva, len, first, last, page, in_ram);
        locked(&self.bus.debug).watches.insert(gva, len, pieces, neighbours);
        Ok(())
    }

    /// Watches `len` bytes of process memory at `gva`, following them through `paging`; the
    /// kernel's own tables are `kernel`. Without debug registers for the tripwires, or without
    /// the kernel's direct map to put them on, the watch stays on the pages it's on now, as
    /// one on kernel memory does.
    fn insert_followed_watch(
        &mut self,
        gva: u64,
        len: u64,
        paging: Paging,
        kernel: Paging,
    ) -> Result<()> {
        let resolved = watch::Resolved::walk(&paging, &self.mem, gva, len);
        let mapped = resolved.mapped_up_to(gva);
        if mapped < gva + len {
            return Err(Error::Unmapped(mapped));
        }
        let mut pages = locked(&self.bus.debug).kept_pages();
        pages.extend(resolved.pieces.iter().map(|p| p.gpa & !(PAGE_SIZE as u64 - 1)));
        let slots = watch::layout(&self.mem.ranges(), &pages).len();
        if slots > self.max_slots {
            return Err(BreakpointError::TooManySlots(slots).into());
        }
        let direct_map = kernel.find_direct_map(&self.mem, paging.root());
        let mut debug = locked(&self.bus.debug);
        let Debugging { breakpoints, watches, .. } = &mut *debug;
        let why = match direct_map {
            Some(direct_map) => {
                watches.insert_followed(gva, len, paging, direct_map, resolved.clone());
                if breakpoints.set_wires(&watches.wires()).is_ok() {
                    return Ok(());
                }
                watches.discard(gva, len);
                "no debug registers are free for it"
            }
            None => "hyperlens can't find the kernel's map of RAM",
        };
        watches.insert(gva, len, resolved.pieces, resolved.neighbours);
        eprint!(
            "hyperlens: the watch at {gva:#x} can't follow the memory if the guest moves it \
             ({why}); it stays on the pages it's on now\r\n"
        );
        Ok(())
    }

    /// Whether a `#DB` with this DR6 was one of the tripwires on followed watches' page tables,
    /// which `follow_watches` handles.
    pub fn is_tripwire(&self, dr6: u64) -> bool {
        locked(&self.bus.debug).breakpoints.wire_hit(dr6)
    }

    /// After a tripwire: resolves the followed watches again, moves their protection and
    /// tripwires to where the memory is now, and arms the vCPUs with them. A watch whose
    /// process is gone ends; with no debug registers or memory slots left for where the memory
    /// went, the watches stop following, or end.
    pub fn follow_watches(&mut self) -> Result<()> {
        let mut debug = locked(&self.bus.debug);
        let Debugging { breakpoints, watches, seals, .. } = &mut *debug;
        let gone = watches.refresh(&self.mem);
        let mut stuck = Vec::new();
        if breakpoints.set_wires(&watches.wires()).is_err() {
            stuck = watches.stop_following();
            breakpoints.set_wires(&[]).expect("no tripwires always fit");
        }
        let mut pages = watches.pages();
        pages.extend(seals.pages());
        let slots = watch::layout(&self.mem.ranges(), &pages).len();
        let lost = if slots > self.max_slots { watches.end_following() } else { Vec::new() };
        drop(debug);
        for gva in gone {
            eprint!("hyperlens: the process watched at {gva:#x} is gone; that watch ends\r\n");
        }
        for gva in stuck {
            eprint!(
                "hyperlens: the memory watched at {gva:#x} moved, and no debug registers are \
                 free to follow it further; the watch stays where it is now\r\n"
            );
        }
        for gva in lost {
            eprint!(
                "hyperlens: the memory watched at {gva:#x} moved where it would need more \
                 memory slots than KVM has; that watch ends\r\n"
            );
        }
        self.arm_debugging(self.stepping)
    }

    /// Seals kernel memory: from the next `resume` on, every guest write to `seals` is done and
    /// recorded for `take_tampers`, and the vCPU stops with `Event::Tampered` for it. Its page
    /// tables don't change, so the guest can't lift the seal even from its own kernel, as it
    /// could a page's write protection. Replaces any seals set before: fewer lift the others.
    pub fn seal(&mut self, seals: Vec<watch::Seal>) -> Result<()> {
        if !self.read_only_memory {
            return Err(BreakpointError::NoReadOnlyMemory.into());
        }
        let mut wanted = watch::Seals::default();
        wanted.set(seals);
        let mut pages = locked(&self.bus.debug).watches.pages();
        pages.extend(wanted.pages());
        let slots = watch::layout(&self.mem.ranges(), &pages).len();
        if slots > self.max_slots {
            return Err(BreakpointError::TooManySlots(slots).into());
        }
        locked(&self.bus.debug).seals = wanted;
        self.sync_memory_slots()
    }

    /// The guest's writes to sealed memory since the last call, oldest first for each vCPU,
    /// with the vCPU that made each.
    pub fn take_tampers(&mut self) -> Vec<(usize, super::Tamper)> {
        let mut all = Vec::new();
        for (cpu, vcpu) in self.vcpus.iter().enumerate() {
            all.extend(locked(vcpu).tampered.drain(..).map(|t| (cpu, t)));
        }
        all
    }

    /// Removes a breakpoint; removing one that isn't set is not an error.
    pub fn remove_breakpoint(&mut self, bp: Breakpoint) -> Result<()> {
        match bp {
            Breakpoint::Software(gva) => {
                locked(&self.bus.debug).breakpoints.remove_sw(gva, &mut self.mem)?;
            }
            Breakpoint::Hardware(hw) => {
                locked(&self.bus.debug).breakpoints.remove_hw(hw);
            }
            Breakpoint::Write { addr, len } => {
                let hw =
                    u8::try_from(len).map(|len| HwBreakpoint { addr, len, kind: HwKind::Write });
                if !hw.is_ok_and(|hw| locked(&self.bus.debug).breakpoints.remove_hw(hw)) {
                    locked(&self.bus.debug).watches.remove(addr, len);
                }
            }
        }
        Ok(())
    }

    pub fn is_sw_breakpoint(&self, gva: u64) -> bool {
        locked(&self.bus.debug).breakpoints.is_sw(gva)
    }

    /// Sets hyperlens's own breakpoints to exactly `wanted`, as (virtual, physical) addresses.
    pub fn set_own_breakpoints(&mut self, wanted: &[(u64, u64)]) -> Result<()> {
        locked(&self.bus.debug).breakpoints.set_own(wanted, &mut self.mem)?;
        Ok(())
    }

    pub fn is_own_breakpoint(&self, gva: u64) -> bool {
        locked(&self.bus.debug).breakpoints.is_own(gva)
    }

    pub fn has_own_breakpoints(&self) -> bool {
        locked(&self.bus.debug).breakpoints.has_own()
    }

    /// Takes hyperlens's `int3` at `gva` out for one instruction. Returns the physical address
    /// to give `replant_breakpoint` afterwards.
    pub fn lift_own_breakpoint(&mut self, gva: u64) -> Result<Option<u64>> {
        Ok(locked(&self.bus.debug).breakpoints.lift(gva, &mut self.mem)?)
    }

    /// Puts an `int3` taken out by `lift_own_breakpoint` back, unless it was removed meanwhile.
    pub fn replant_breakpoint(&mut self, gpa: u64) -> Result<()> {
        locked(&self.bus.debug).breakpoints.replant(gpa, &mut self.mem)?;
        Ok(())
    }

    pub fn regs(&self) -> Result<kvm_bindings::kvm_regs> {
        Ok(self.vcpu().fd.get_regs()?)
    }

    /// Sets the selected vCPU's general registers.
    pub fn set_regs(&mut self, regs: &kvm_bindings::kvm_regs) -> Result<()> {
        let mut vcpu = self.vcpu();
        vcpu.fd.set_regs(regs)?;
        vcpu.after_write = None;
        Ok(())
    }

    pub fn hw_breakpoint_hit(&self, dr6: u64) -> Option<HwBreakpoint> {
        locked(&self.bus.debug).breakpoints.hw_hit(dr6)
    }

    /// Removes every breakpoint and watch and turns guest debugging off, as when the debugger
    /// leaves.
    pub fn stop_debugging(&mut self) -> Result<()> {
        let mut debug = locked(&self.bus.debug);
        debug.breakpoints.clear(&mut self.mem)?;
        debug.watches.clear();
        drop(debug);
        self.sync_memory_slots()?;
        self.stepping = false;
        for vcpu in &self.vcpus {
            let mut vcpu = locked(vcpu);
            vcpu.single_step = false;
            vcpu.fd.set_guest_debug(&kvm_guest_debug::default())?;
            vcpu.debug = None;
        }
        Ok(())
    }

    fn guest_debug(&self, single_step: bool) -> kvm_guest_debug {
        let debug = locked(&self.bus.debug);
        let breakpoints = &debug.breakpoints;
        let mut control = KVM_GUESTDBG_ENABLE | KVM_GUESTDBG_USE_SW_BP;
        if breakpoints.has_hw() {
            control |= KVM_GUESTDBG_USE_HW_BP;
        }
        if single_step {
            control |= KVM_GUESTDBG_SINGLESTEP;
            // Without this a step usually lands in the timer interrupt handler.
            if self.debug_flags_supported & KVM_GUESTDBG_BLOCKIRQ != 0 {
                control |= KVM_GUESTDBG_BLOCKIRQ;
            }
        }
        let mut dbg = kvm_guest_debug { control, ..Default::default() };
        dbg.arch.debugreg = breakpoints.debug_registers();
        dbg
    }

    /// Arms the breakpoints and watches on every vCPU for the next `resume`, optionally
    /// single-stepping one instruction on the current vCPU while the others stay stopped.
    pub fn arm_debugging(&mut self, single_step: bool) -> Result<()> {
        // Watches gdb took out at the stop and didn't put back were deleted.
        let mut debug = locked(&self.bus.debug);
        let Debugging { breakpoints, watches, .. } = &mut *debug;
        watches.forget_parked();
        // Fewer tripwires than before always fit in the registers they had.
        if breakpoints.set_wires(&watches.wires()).is_err() {
            watches.stop_following();
            breakpoints.set_wires(&[]).expect("no tripwires always fit");
        }
        drop(debug);
        self.sync_memory_slots()?;
        for (cpu, vcpu) in self.vcpus.iter().enumerate() {
            let step = single_step && cpu == self.current;
            let wanted = self.guest_debug(step);
            let mut vcpu = locked(vcpu);
            // Tracing arms around every traced call; most vCPUs have what they need already.
            if vcpu.debug != Some(wanted) {
                vcpu.fd.set_guest_debug(&wanted)?;
                vcpu.debug = Some(wanted);
            }
            vcpu.single_step = step;
        }
        self.stepping = single_step;
        Ok(())
    }

    /// Hands a `#BP` or `#DB` that wasn't ours back to the guest, as if we had never seen it.
    /// `armed` is the current arming, which stays as it is: `Some(single_step)`, or `None` when
    /// debugging is off.
    pub fn reinject(&mut self, exception: u32, armed: Option<bool>) -> Result<()> {
        let flag =
            if exception == BP_VECTOR { KVM_GUESTDBG_INJECT_BP } else { KVM_GUESTDBG_INJECT_DB };
        let mut dbg = armed.map_or_else(kvm_guest_debug::default, |step| self.guest_debug(step));
        let mut vcpu = self.vcpu();
        vcpu.debug = Some(dbg);
        dbg.control |= flag;
        // KVM queues the exception during this call; the flag doesn't persist past it.
        vcpu.fd.set_guest_debug(&dbg)?;
        Ok(())
    }

    pub(super) fn probe_debug_flags(kvm: &kvm_ioctls::Kvm) -> u32 {
        // KVM_CAP_SET_GUEST_DEBUG2 returns the supported KVM_GUESTDBG_* flags, or 0 if unknown.
        kvm.check_extension_raw(KVM_CAP_SET_GUEST_DEBUG2).max(0) as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem_with(bytes: &[u8]) -> GuestMemory {
        let mut mem = GuestMemory::new(2 * PAGE_SIZE).unwrap();
        mem.write(0x100, bytes).unwrap();
        mem
    }

    fn byte(mem: &GuestMemory, gpa: u64) -> u8 {
        let mut b = [0];
        mem.read(gpa, &mut b).unwrap();
        b[0]
    }

    #[test]
    fn plants_hides_and_restores_int3() {
        let mut mem = mem_with(&[0x90, 0x55, 0xc3]);
        let mut bps = Breakpoints::default();
        bps.insert_sw(0xffff_0101, 0x101, &mut mem).unwrap();
        bps.insert_sw(0xffff_0101, 0x101, &mut mem).unwrap();
        assert_eq!(byte(&mem, 0x101), INT3);
        assert!(bps.is_sw(0xffff_0101));

        let mut buf = [0u8; 3];
        mem.read(0x100, &mut buf).unwrap();
        bps.hide(0x100, &mut buf);
        assert_eq!(buf, [0x90, 0x55, 0xc3]);

        assert!(bps.remove_sw(0xffff_0101, &mut mem).unwrap());
        assert!(!bps.remove_sw(0xffff_0101, &mut mem).unwrap());
        assert_eq!(byte(&mem, 0x101), 0x55);
    }

    #[test]
    fn aliased_breakpoints_share_the_original_byte() {
        let mut mem = mem_with(&[0x55]);
        let mut bps = Breakpoints::default();
        bps.insert_sw(0x1000, 0x100, &mut mem).unwrap();
        bps.insert_sw(0x2000, 0x100, &mut mem).unwrap(); // Same physical byte, second mapping.
        bps.remove_sw(0x1000, &mut mem).unwrap();
        assert_eq!(byte(&mem, 0x100), INT3, "the other breakpoint still needs it");
        bps.remove_sw(0x2000, &mut mem).unwrap();
        assert_eq!(byte(&mem, 0x100), 0x55);
    }

    #[test]
    fn writes_keep_breakpoints_planted() {
        let mut mem = mem_with(&[1, 2, 3]);
        let mut bps = Breakpoints::default();
        bps.insert_sw(0x101, 0x101, &mut mem).unwrap();
        bps.write_around(0x100, &[7, 8, 9], &mut mem).unwrap();
        assert_eq!((byte(&mem, 0x100), byte(&mem, 0x101), byte(&mem, 0x102)), (7, INT3, 9));
        bps.clear(&mut mem).unwrap();
        assert_eq!(byte(&mem, 0x101), 8);
    }

    #[test]
    fn own_breakpoints_are_apart_from_gdbs() {
        let mut mem = mem_with(&[0x55, 0x66]);
        let mut bps = Breakpoints::default();
        bps.set_own(&[(0xffff_0100, 0x100)], &mut mem).unwrap();
        bps.insert_sw(0xffff_0100, 0x100, &mut mem).unwrap();
        assert!(bps.is_own(0xffff_0100) && bps.is_sw(0xffff_0100) && bps.has_own());
        bps.remove_sw(0xffff_0100, &mut mem).unwrap();
        assert_eq!(byte(&mem, 0x100), INT3, "gdb's removal leaves ours");
        assert!(!bps.is_sw(0xffff_0100));

        // Stepping over ours: the instruction runs with its real first byte.
        assert_eq!(bps.lift(0xffff_0100, &mut mem).unwrap(), Some(0x100));
        assert_eq!(bps.lift(0xffff_0101, &mut mem).unwrap(), None);
        assert_eq!(byte(&mem, 0x100), 0x55);
        bps.replant(0x100, &mut mem).unwrap();
        assert_eq!(byte(&mem, 0x100), INT3);

        // Moving it restores the old place; replanting a removed one does nothing.
        bps.set_own(&[(0xffff_0101, 0x101)], &mut mem).unwrap();
        assert_eq!((byte(&mem, 0x100), byte(&mem, 0x101)), (0x55, INT3));
        bps.lift(0xffff_0101, &mut mem).unwrap();
        bps.set_own(&[], &mut mem).unwrap();
        bps.replant(0x101, &mut mem).unwrap();
        assert_eq!(byte(&mem, 0x101), 0x66);
        assert!(!bps.has_own());

        bps.set_own(&[(0xffff_0100, 0x100)], &mut mem).unwrap();
        bps.clear(&mut mem).unwrap();
        assert_eq!(byte(&mem, 0x100), 0x55);
        assert!(!bps.has_own());
    }

    #[test]
    fn encodes_dr7() {
        let mut bps = Breakpoints::default();
        bps.insert_hw(HwBreakpoint { addr: 0x1000, len: 1, kind: HwKind::Exec }).unwrap();
        bps.insert_hw(HwBreakpoint { addr: 0x2000, len: 8, kind: HwKind::Write }).unwrap();
        bps.insert_hw(HwBreakpoint { addr: 0x3004, len: 4, kind: HwKind::Access }).unwrap();
        let regs = bps.debug_registers();
        assert_eq!(&regs[..3], &[0x1000, 0x2000, 0x3004]);
        // Slot 0: exec, len 1 (0000). Slot 1: write, len 8 (1001). Slot 2: access, len 4 (1111).
        assert_eq!(regs[7], 0x600 | 0b01_0101 | 0b1001 << 20 | 0b1111 << 24);
        assert_eq!(
            bps.hw_hit(0b100),
            Some(HwBreakpoint { addr: 0x3004, len: 4, kind: HwKind::Access })
        );
        assert_eq!(bps.hw_hit(DR6_SINGLE_STEP), None);
    }

    #[test]
    fn validates_hardware_breakpoints() {
        let mut bps = Breakpoints::default();
        let exec = |addr| HwBreakpoint { addr, len: 1, kind: HwKind::Exec };
        assert_eq!(
            bps.insert_hw(HwBreakpoint { addr: 0, len: 4, kind: HwKind::Exec }),
            Err(BreakpointError::BadLength(4))
        );
        assert_eq!(
            bps.insert_hw(HwBreakpoint { addr: 2, len: 4, kind: HwKind::Write }),
            Err(BreakpointError::Misaligned { addr: 2, len: 4 })
        );
        for i in 0..4 {
            bps.insert_hw(exec(i)).unwrap();
        }
        bps.insert_hw(exec(0)).unwrap(); // Already set: no new slot needed.
        assert_eq!(bps.insert_hw(exec(9)), Err(BreakpointError::NoSlot));
        assert!(bps.remove_hw(exec(2)));
        assert!(!bps.remove_hw(exec(2)));
        bps.insert_hw(exec(9)).unwrap();
        assert_eq!(bps.debug_registers()[2], 9, "reuses the freed slot");
    }

    #[test]
    fn tripwires_take_the_free_debug_registers() {
        let mut bps = Breakpoints::default();
        let write = |addr| HwBreakpoint { addr, len: 8, kind: HwKind::Write };
        bps.insert_hw(write(0x100)).unwrap();
        bps.set_wires(&[0x200, 0x300]).unwrap();
        assert_eq!(bps.debug_registers()[..3], [0x100, 0x200, 0x300]);
        assert_eq!(bps.set_wires(&[1, 2, 3, 4]), Err(BreakpointError::NoSlot));
        assert_eq!(bps.debug_registers()[1], 0x200, "a failed change leaves them");

        // gdb doesn't see tripwires, even one on the address it watches.
        assert!(bps.wire_hit(0b100) && !bps.wire_hit(0b001));
        assert_eq!(bps.hw_hit(0b100), None);
        assert_eq!(bps.hw_hit(0b101), Some(write(0x100)));
        bps.set_wires(&[0x100]).unwrap();
        assert!(!bps.remove_hw(write(0x200)));
        assert!(bps.remove_hw(write(0x100)));
        assert_eq!(bps.debug_registers()[1], 0x100, "the tripwire stays");
        bps.insert_hw(write(0x100)).unwrap();
        assert_eq!(bps.debug_registers()[0], 0x100, "gdb's own again");
        assert_eq!(bps.insert_hw(write(0x400)), Ok(()));
        assert_eq!(bps.insert_hw(write(0x500)), Ok(()));
        assert_eq!(bps.insert_hw(write(0x600)), Err(BreakpointError::NoSlot));
        bps.set_wires(&[]).unwrap();
        assert!(!bps.wire_hit(0b1111));
    }
}
