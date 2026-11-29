//! One VM with one or more vCPUs, a serial port, a PCI bus and optionally a keyboard, driven by
//! userspace exit loops.
//!
//! vCPU 0 runs on the thread calling `Vm::resume`, and each other vCPU on a thread of its own
//! (see `crew`). Every vCPU handles its own exits, against devices they all share. When one of
//! them stops for a reason the caller has to see, the others are stopped too, so the caller
//! always finds the whole guest stopped between `resume`s, the way gdb's all-stop mode needs.

mod coalesced;
mod crew;
mod debug;
mod locked;
mod watch;

use std::collections::{BTreeSet, VecDeque};
use std::fs::File;
use std::io::{self, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, Weak};
use std::thread::{JoinHandle, ThreadId};
use std::time::{Duration, Instant};

use kvm_bindings::kvm_debug_exit_arch;
use kvm_bindings::{
    CpuId, KVM_CAP_EXIT_ON_EMULATION_FAILURE, KVM_CPUID_FLAG_SIGNIFCANT_INDEX,
    KVM_INTERNAL_ERROR_EMULATION, KVM_MAX_CPUID_ENTRIES, KVM_MEM_READONLY, KVM_PIT_SPEAKER_DUMMY,
    Msrs, kvm_cpuid_entry2, kvm_enable_cap, kvm_fpu, kvm_guest_debug, kvm_msi, kvm_msr_entry,
    kvm_pit_config, kvm_regs, kvm_sregs, kvm_userspace_memory_region,
};
use kvm_ioctls::{Cap, IoEventAddress, Kvm, NoDatamatch, VcpuExit, VcpuFd, VmFd};
use thiserror::Error;

use crate::framebuffer::{FRAMEBUFFER_ADDR, Framebuffer, FramebufferError, Mode};
use crate::i8042::{self, I8042};
use crate::linux::{self, LinuxError, Loaded};
use crate::memory::{GuestMemory, MemoryError, PAGE_SIZE};
use crate::mptable;
use crate::pci::PciBus;
use crate::rtc::Rtc;
use crate::serial::{COM1, COM1_IRQ, Serial};
use crate::virtio::blk::Blk;
use crate::virtio::console::Console;
use crate::virtio::fs::{CallWorker, Fs};
use crate::virtio::gpu::Gpu;
use crate::virtio::gpu3d::{RendererThread, SlotSetter, WINDOW_SLOTS, Window};
use crate::virtio::net::{self, Net};
use crate::virtio::{IoEventSetter, MsiSender, NotifyWorker, VirtioPci};
use crate::vmi::paging::Paging;
use crate::x86;

use coalesced::CoalescedRing;
use crew::Crew;
use debug::set_kick_target;
pub use debug::{
    BP_VECTOR, Breakpoint, BreakpointError, Breakpoints, DB_VECTOR, DR6_SINGLE_STEP, HwBreakpoint,
    HwKind, Kicker,
};
use locked::{Redo, WriteLog};
use watch::{Guards, PageWatches, Region, Seals};
pub use watch::{MAX_WATCH_LEN, Refuse, Seal};

/// Where KVM puts the pages Intel VT-x needs for real-mode emulation: just below the 4 GiB
/// boundary, above any guest RAM we map. Unused on AMD.
const IDENTITY_MAP_ADDR: u64 = 0xfffb_c000;
const TSS_ADDR: usize = 0xfffb_d000;
const RFLAGS_RESERVED: u64 = 1 << 1;
/// The most guest RAM: 3 GiB below 4 GiB and the rest above (see `memory`), well inside the
/// physical address width of any x86-64 host.
pub const MAX_MEM_SIZE: usize = 256 << 30;
const _: () = assert!(
    crate::memory::HIGH_RAM_BASE + MAX_MEM_SIZE as u64 <= crate::pci::HIGH_MMIO_BASE,
    "64-bit BARs go above all RAM"
);

/// What a virtio GPU draws with (`Vm::add_virtio_gpu`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Acceleration {
    /// Nothing: a 2D GPU, whose pictures the guest draws on its vCPUs.
    None,
    /// The host's GPU runs the guest's OpenGL (virglrenderer).
    OpenGl,
    /// And its Vulkan (virglrenderer's Venus).
    Vulkan,
}

/// Writing 0xfe to the keyboard controller's command port pulses the CPU reset line, with or
/// without a keyboard.
const I8042_COMMAND: u16 = i8042::COMMAND_PORT;
const I8042_PULSE_RESET: u8 = i8042::CMD_PULSE_RESET;
/// The PCI reset control register; bit 2 starts a reset.
const RESET_CONTROL: u16 = 0xcf9;
const RESET_CONTROL_RESET: u8 = 0x04;

const FPU_DEFAULT_FCW: u16 = 0x37f;
const MXCSR_DEFAULT: u32 = 0x1f80;
const CPUID_HYPERVISOR: u32 = 1 << 31;
/// KVM's paravirtual features leaf; EDX holds hints.
const CPUID_KVM_FEATURES: u32 = 0x4000_0001;
/// The hint that the vCPUs are never preempted (`KVM_HINTS_REALTIME`).
const KVM_HINTS_REALTIME: u32 = 1 << 0;
/// CPUID 7 EDX: SSBD control through IA32_SPEC_CTRL, which only exists with SPEC_CTRL.
const CPUID_7_EDX_SPEC_CTRL: u32 = 1 << 26;
const CPUID_7_EDX_SPEC_CTRL_SSBD: u32 = 1 << 31;
/// "AuthenticAMD" spelled across CPUID 0's EBX, EDX and ECX.
const AMD_VENDOR: [u32; 3] = [0x6874_7541, 0x6974_6e65, 0x444d_4163];
/// AMD's hardware configuration MSR. Firmware sets TscFreqSel, meaning the TSC runs at the P0
/// frequency; Linux warns about buggy firmware if it's clear.
const MSR_K7_HWCR: u32 = 0xc001_0015;
const HWCR_TSC_FREQ_SEL: u64 = 1 << 24;
/// CPUID 0xb and 0x1f level types, in ECX bits 8 to 15.
const TOPOLOGY_SMT: u32 = 1;
const TOPOLOGY_CORE: u32 = 2;

#[derive(Debug, Error)]
pub enum Error {
    #[error(
        "cannot open /dev/kvm: {0}. Check that virtualization (AMD SVM or Intel VT-x) is enabled \
         in the BIOS and that the kvm_amd or kvm_intel module is loaded"
    )]
    KvmUnavailable(kvm_ioctls::Error),
    #[error("KVM: {0}")]
    Kvm(#[from] kvm_ioctls::Error),
    #[error(transparent)]
    Memory(#[from] MemoryError),
    #[error(transparent)]
    Linux(#[from] LinuxError),
    #[error("guest memory size {0:#x} is above the {MAX_MEM_SIZE:#x} limit")]
    MemoryTooLarge(usize),
    #[error("serial output: {0}")]
    Io(#[from] io::Error),
    #[error("virtio notification thread: {0}")]
    NotifyWorker(io::Error),
    #[error("network cable: {0}")]
    NetCable(io::Error),
    #[error("the VM already has a network card")]
    NetExists,
    #[error("disk: {0}")]
    Disk(io::Error),
    #[error("virtio-fs: {0}")]
    Fs(io::Error),
    #[error("unhandled vCPU exit: {0}")]
    UnhandledExit(String),
    #[error("guest address {0:#x} is not mapped")]
    Unmapped(u64),
    #[error(transparent)]
    Breakpoint(#[from] BreakpointError),
    #[error("the device needs interrupt controllers, which only the PC machine has")]
    NeedsPc,
    #[error("the VM already has a keyboard")]
    KeyboardExists,
    #[error("starting the keyboard controller's pacer: {0}")]
    KeyboardPacer(io::Error),
    #[error(transparent)]
    Framebuffer(#[from] FramebufferError),
    #[error("the VM already has a framebuffer")]
    FramebufferExists,
    #[error("--virgl: {0}")]
    Virgl(String),
    #[error("--vulkan: {0}")]
    Venus(String),
    #[error("a VM has 1 to {max} vCPUs here, not {asked}")]
    Cpus { asked: usize, max: usize },
    #[error("KVM's CPUID list has no room for the topology")]
    CpuidFull,
    #[error("starting a vCPU thread: {0}")]
    VcpuThread(io::Error),
    #[error(
        "KVM's CPUID has no paravirtual features leaf to tell the guest its vCPUs are dedicated"
    )]
    NoDedicatedCpus,
}

pub type Result<T> = std::result::Result<T, Error>;

/// A VM's vCPUs: how many, and whether each has a host core to itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cpus {
    pub count: usize,
    /// Tells the guest that its vCPUs are never preempted (KVM_HINTS_REALTIME), so Linux idles
    /// with cpuidle-haltpoll, if built in or loaded: an idle vCPU polls a moment before it
    /// halts, and another wakes it without an interrupt, twice as fast. It also takes plain
    /// spinlocks instead of paravirtual ones, which stall if the host preempts a vCPU holding
    /// one: only for a host with a core to spare for each vCPU.
    pub dedicated: bool,
}

impl From<usize> for Cpus {
    fn from(count: usize) -> Self {
        Self { count, dedicated: false }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Machine {
    /// A CPU, RAM and a serial port with no interrupts. `hlt` ends the run.
    Bare,
    /// A minimal PC: KVM's in-kernel PIC, IOAPIC, local APIC and PIT, with the serial port on
    /// IRQ 4. KVM handles `hlt` itself, so the run ends only on a reset or shutdown.
    Pc,
}

/// Why `Vm::resume` returned.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Event {
    /// The guest stopped for good.
    Exit(ExitReason),
    /// A `#BP` or `#DB` while guest debugging is armed.
    Debug(kvm_debug_exit_arch),
    /// Another thread kicked the vCPU (see `Kicker`), or a signal arrived, or the vCPUs
    /// stopped for more pages to be protected (guards, see `watch`).
    Interrupted,
    /// The guest wrote to sealed memory (see `Vm::seal`): `Vm::take_tampers` has what. The
    /// write is done, as for `Watch`.
    Tampered,
    /// The guest wrote to a watched range of a write-protected page, at this guest-virtual
    /// address. The write is done and the vCPU is past the instruction (or, inside a `rep`
    /// string instruction, past one iteration).
    Watch(u64),
    /// A single step ended in a write to a write-protected page outside any watch. KVM reports
    /// no step for an instruction it had to emulate, so this stands in for that `#DB`.
    Stepped,
}

/// Why `run_vcpu` stopped.
#[derive(Debug)]
enum Stop {
    Event(Event),
    /// It added guard pages, which the memory slots must protect before the guest runs on.
    Guard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitReason {
    /// The guest executed `hlt` (bare machine only).
    Halted,
    /// The guest asked for a reset through the keyboard controller or port 0xcf9.
    Reset,
    /// The guest triple-faulted.
    Shutdown,
}

/// The console output, shared by COM1 and the virtio console.
struct SharedOut<W>(Arc<Mutex<W>>);

impl<W> SharedOut<W> {
    fn lock(&self) -> MutexGuard<'_, W> {
        // A panic mid-write can't leave the output worse than a torn line.
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl<W> Clone for SharedOut<W> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<W: Write> Write for SharedOut<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.lock().write(buf)
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.lock().write_all(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.lock().flush()
    }
}

type VirtioConsole<W> = Mutex<VirtioPci<Console<SharedOut<W>>>>;

/// COM1 plus the state of its interrupt line, shared with the thread feeding it input.
struct Com1<W: Write> {
    uart: Serial<SharedOut<W>>,
    wired: bool,
    line: bool,
}

impl<W: Write> Com1<W> {
    /// Forwards a change in the UART's interrupt output to IRQ 4.
    fn sync_irq(&mut self, vm: &VmFd) -> Result<()> {
        let level = self.uart.irq_level();
        if self.wired && level != self.line {
            vm.set_irq_line(COM1_IRQ, level)?;
            self.line = level;
        }
        Ok(())
    }
}

fn lock<W: Write>(com1: &Mutex<Com1<W>>) -> MutexGuard<'_, Com1<W>> {
    // A panic while holding the lock can't leave the UART in a state worse than a lost byte.
    com1.lock().unwrap_or_else(|e| e.into_inner())
}

/// How long after the guest reads a byte from the keyboard controller the next one's interrupt
/// waits. A real keyboard or mouse takes about a millisecond to clock a byte in once the
/// controller's buffer is free; without a gap, a guest that wasn't running while keys piled up
/// takes them all in one interrupt after another, and its readers, which get no turn in
/// between, overflow (Linux's evdev holds 64 events, about 21 keyboard bytes, and drops all it
/// holds when it overflows).
const KBC_BYTE_GAP: Duration = Duration::from_micros(100);

/// The keyboard controller plus the state of IRQ 1 and IRQ 12, shared with the thread feeding
/// it keys and mouse movements and the one ending the gap after each byte.
struct Kbc {
    controller: I8042,
    lines: (bool, bool),
    /// While set, neither line rises: the gap after a data read, before the next byte.
    quiet_until: Option<Instant>,
    /// Tells the pacer to stop.
    stopped: bool,
}

impl Kbc {
    fn new() -> Self {
        Self { controller: I8042::new(), lines: (false, false), quiet_until: None, stopped: false }
    }

    /// Forwards the controller's interrupt outputs to IRQ 1 and IRQ 12. Both are
    /// edge-triggered, and each byte needs an interrupt of its own: after `read_data` the lines
    /// drop, and one rises again, `KBC_BYTE_GAP` later, if another byte is waiting.
    fn sync_irq(&mut self, vm: &VmFd, read_data: bool) -> Result<()> {
        let changes = self.line_changes(read_data, Instant::now());
        for (irq, level) in [i8042::IRQ, i8042::AUX_IRQ].into_iter().zip(changes) {
            if let Some(level) = level {
                vm.set_irq_line(irq, level)?;
            }
        }
        Ok(())
    }

    /// What `sync_irq` does to IRQ 1 and IRQ 12 at `now`: each line's new level, if it changes.
    fn line_changes(&mut self, read_data: bool, now: Instant) -> [Option<bool>; 2] {
        let levels = self.controller.irq_levels();
        if self.quiet_until.is_some_and(|end| end <= now) {
            self.quiet_until = None;
        }
        if read_data && (levels.0 || levels.1) {
            self.quiet_until = Some(now + KBC_BYTE_GAP);
        }
        let quiet = self.quiet_until.is_some();
        let change = |line: &mut bool, level: bool| {
            let level = level && !quiet;
            (level != *line).then(|| {
                *line = level;
                level
            })
        };
        [change(&mut self.lines.0, levels.0), change(&mut self.lines.1, levels.1)]
    }
}

/// The controller and the condition its pacer waits on for a gap to begin.
struct SharedKbc {
    kbc: Mutex<Kbc>,
    gap: Condvar,
}

fn lock_kbc(kbc: &SharedKbc) -> MutexGuard<'_, Kbc> {
    // A panic while holding the lock can't leave the controller worse than a lost key.
    kbc.kbc.lock().unwrap_or_else(|e| e.into_inner())
}

/// The thread that ends each gap after a data read, raising the line for the next byte.
struct KbcPacer {
    kbc: Arc<SharedKbc>,
    thread: Option<JoinHandle<()>>,
}

impl KbcPacer {
    fn start(kbc: Arc<SharedKbc>, vm: Arc<VmFd>) -> io::Result<Self> {
        let shared = kbc.clone();
        let thread = std::thread::Builder::new().name("i8042-pacer".into()).spawn(move || {
            let mut kbc = lock_kbc(&shared);
            while !kbc.stopped {
                let Some(end) = kbc.quiet_until else {
                    kbc = shared.gap.wait(kbc).unwrap_or_else(|e| e.into_inner());
                    continue;
                };
                let now = Instant::now();
                if now < end {
                    kbc = shared
                        .gap
                        .wait_timeout(kbc, end - now)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                } else if let Err(e) = kbc.sync_irq(&vm, false) {
                    eprint!("hyperlens: keyboard interrupt: {e}\r\n");
                    kbc.quiet_until = None;
                }
            }
        })?;
        Ok(Self { kbc, thread: Some(thread) })
    }
}

impl Drop for KbcPacer {
    fn drop(&mut self) {
        lock_kbc(&self.kbc).stopped = true;
        self.kbc.gap.notify_one();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Presses and releases keys on the guest's keyboard, and moves its mouse, from another thread.
#[derive(Clone)]
pub struct KeyboardInput {
    kbc: Arc<SharedKbc>,
    // Weak, like `ConsoleInput`'s.
    vm: Weak<VmFd>,
}

impl KeyboardInput {
    /// Presses or releases the key with Linux input code `code` (`KEY_A` is 30). Returns
    /// `Ok(false)` for a key the keyboard doesn't have, one dropped because the guest isn't
    /// reading keys, or when the VM is gone.
    pub fn key(&self, code: u16, pressed: bool) -> Result<bool> {
        let Some(vm) = self.vm.upgrade() else { return Ok(false) };
        let mut kbc = lock_kbc(&self.kbc);
        let sent = kbc.controller.key(code, pressed);
        kbc.sync_irq(&vm, false)?;
        Ok(sent)
    }

    /// Moves the mouse, turns its wheel or changes its buttons. Returns `Ok(false)` if the guest
    /// has no mouse driver, isn't reading the mouse, or the VM is gone.
    pub fn mouse(&self, motion: i8042::Motion) -> Result<bool> {
        let Some(vm) = self.vm.upgrade() else { return Ok(false) };
        let mut kbc = lock_kbc(&self.kbc);
        let sent = kbc.controller.mouse(motion);
        kbc.sync_irq(&vm, false)?;
        Ok(sent)
    }
}

/// Feeds bytes into the guest's console from another thread: the virtio console if the VM has
/// one, COM1 otherwise.
pub struct ConsoleInput<W: Write> {
    com1: Arc<Mutex<Com1<W>>>,
    virtio: Option<Arc<VirtioConsole<W>>>,
    // Weak, so the VM is still torn down before its memory when the `Vm` drops.
    vm: Weak<VmFd>,
}

impl<W: Write> ConsoleInput<W> {
    /// Queues as many bytes as the console has room for and returns that count. Returns `Ok(0)`
    /// for non-empty input when its buffer is full or the VM is gone.
    pub fn send(&self, data: &[u8]) -> Result<usize> {
        let Some(vm) = self.vm.upgrade() else { return Ok(0) };
        if let Some(virtio) = &self.virtio {
            let mut virtio = virtio.lock().unwrap_or_else(|e| e.into_inner());
            return Ok(virtio
                .with_queues(|console, queues, ready| console.receive(data, queues, ready))?);
        }
        let mut com1 = lock(&self.com1);
        let accepted = com1.uart.receive(data);
        com1.sync_irq(&vm)?;
        Ok(accepted)
    }

    /// Tells the guest the terminal is `cols` by `rows`. Only the virtio console can; with COM1
    /// alone this does nothing.
    pub fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        let Some(virtio) = &self.virtio else { return Ok(()) };
        let mut virtio = virtio.lock().unwrap_or_else(|e| e.into_inner());
        Ok(virtio.change_config(|console| console.set_size(cols, rows))?)
    }
}

/// Delivers MSIs for a device, through KVM's in-kernel local APIC. Holds the VM weakly, like
/// `ConsoleInput`, and drops messages once it's gone.
fn msi_sender(vm: &Arc<VmFd>) -> MsiSender {
    let vm = Arc::downgrade(vm);
    Box::new(move |addr, data| {
        let Some(vm) = vm.upgrade() else { return Ok(()) };
        let msi = kvm_msi {
            address_lo: addr as u32,
            address_hi: (addr >> 32) as u32,
            data,
            ..Default::default()
        };
        vm.signal_msi(msi).map(drop).map_err(|e| io::Error::from_raw_os_error(e.errno()))
    })
}

/// Sets KVM memory slots for a Venus GPU's window onto host memory. Holds the VM weakly, like
/// `msi_sender`.
fn slot_setter(vm: &Arc<VmFd>) -> SlotSetter {
    let vm = Arc::downgrade(vm);
    Box::new(move |slot, gpa, size, host| {
        let Some(vm) = vm.upgrade() else { return Ok(()) };
        let mapping = kvm_userspace_memory_region {
            slot,
            flags: 0,
            guest_phys_addr: gpa,
            memory_size: size,
            userspace_addr: host,
        };
        // SAFETY: the GPU keeps the host memory mapped for as long as the slot has it, and
        // takes the slot away (size 0) first (see `SlotSetter`).
        unsafe { vm.set_user_memory_region(mapping) }
            .map_err(|e| io::Error::from_raw_os_error(e.errno()))
    })
}

/// Registers and unregisters ioeventfds for a device. Holds the VM weakly, like `msi_sender`.
fn ioevent_setter(vm: &Arc<VmFd>) -> IoEventSetter {
    let vm = Arc::downgrade(vm);
    Box::new(move |fd, gpa, on| {
        let Some(vm) = vm.upgrade() else { return Ok(()) };
        let addr = IoEventAddress::Mmio(gpa);
        let done = if on {
            vm.register_ioevent(fd, &addr, NoDatamatch)
        } else {
            vm.unregister_ioevent(fd, &addr, NoDatamatch)
        };
        done.map_err(|e| io::Error::from_raw_os_error(e.errno()))
    })
}

type VirtioNet = Mutex<VirtioPci<Net<UnixStream>>>;

/// How much of the network cable's stream the reader takes in at a time: a few dozen frames.
const NET_READ_BUFFER: usize = 64 << 10;

/// The thread passing frames from the network cable to the card. Dropping it shuts the cable
/// down, which ends the thread.
struct NetReader {
    cable: UnixStream,
    thread: Option<JoinHandle<()>>,
}

impl NetReader {
    fn start(device: Arc<VirtioNet>, cable: UnixStream) -> io::Result<Self> {
        // passt writes many frames at a time; reading them through a buffer, the thread takes
        // all those that have arrived whole and hands them over together, with one interrupt,
        // instead of a lock and an interrupt for each.
        let mut input = BufReader::with_capacity(NET_READ_BUFFER, cable.try_clone()?);
        let thread = std::thread::Builder::new().name("virtio-net-rx".into()).spawn(move || {
            let mut batch = Vec::new();
            let mut open = true;
            while open {
                loop {
                    let mut frame = Vec::new();
                    match net::read_frame(&mut input, &mut frame, net::MAX_FRAME) {
                        Ok(true) if frame.is_empty() => {} // Too long, or empty: dropped.
                        Ok(true) => batch.push(frame),
                        Ok(false) => open = false,
                        Err(e) => {
                            // A shutdown from `drop` ends the read as a clean end, not here.
                            eprint!("hyperlens: network cable: {e}\r\n");
                            open = false;
                        }
                    }
                    if !open || !net::has_frame(input.buffer()) {
                        break;
                    }
                }
                if batch.is_empty() {
                    continue;
                }
                let mut dev = device.lock().unwrap_or_else(|e| e.into_inner());
                if let Err(e) = dev
                    .with_queues(|net, queues, ready| net.receive(batch.drain(..), queues, ready))
                {
                    eprint!("hyperlens: network card: {e}\r\n");
                }
            }
        })?;
        Ok(Self { cable, thread: Some(thread) })
    }
}

impl Drop for NetReader {
    fn drop(&mut self) {
        let _ = self.cable.shutdown(std::net::Shutdown::Both);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Locks `m`, carrying on past a poisoned lock: a thread that panicked holding it was ending the
/// VM anyway.
fn locked<T: ?Sized>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// One vCPU, with what its exit loop keeps for itself.
struct Vcpu {
    fd: VcpuFd,
    /// Whether this vCPU single-steps when it next runs.
    single_step: bool,
    /// The guest debugging last set on it, so arming can skip vCPUs that have it already.
    debug: Option<kvm_guest_debug>,
    /// Its own handle on guest RAM, for finishing writes to protected pages.
    mem: GuestMemory,
    /// `Bus::writes` when it last entered KVM_RUN: KVM may have read anything written since
    /// stale.
    entered: u64,
    /// The registers after its last write to a protected page, while nothing else has set them:
    /// the CF a `lock adc` or `lock sbb` right after it read (see `carry_before`).
    after_write: Option<kvm_regs>,
    /// Its writes to sealed memory since `Vm::take_tampers`.
    tampered: Vec<Tamper>,
}

/// A guest write to sealed memory (see `Vm::seal`), as it came to hyperlens: KVM splits a
/// write at page boundaries and into pieces of at most 8 bytes (16 for `cmpxchg16b`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tamper {
    /// Where the write starts, by the sealed range's own mapping, and in RAM.
    pub gva: u64,
    pub gpa: u64,
    pub len: usize,
    /// The bytes before and after it, the first `len` of each.
    pub old: [u8; Tamper::MAX_LEN],
    pub new: [u8; Tamper::MAX_LEN],
    /// The vCPU's RIP right after it: past the writing instruction, or on it for one
    /// iteration of a `rep` string instruction.
    pub rip: u64,
    /// Whether the seal refused it (see `Refuse`): then the memory still holds `old`.
    pub refused: bool,
}

impl Tamper {
    pub const MAX_LEN: usize = 16;

    pub fn before(&self) -> &[u8] {
        &self.old[..self.len]
    }

    pub fn after(&self) -> &[u8] {
        &self.new[..self.len]
    }
}

/// The breakpoints and watches, which a vCPU finishing a write to a protected page must keep in
/// place.
#[derive(Default)]
struct Debugging {
    breakpoints: Breakpoints,
    /// Write watches kept by write-protecting guest pages.
    watches: PageWatches,
    /// Pages protected for locked instructions that cross onto them from protected pages.
    guards: Guards,
    /// The pages the memory slots protect: the watched ones and the guards.
    protected: BTreeSet<u64>,
    /// The last guest writes to protected pages, for `protected_write`.
    writes: WriteLog,
    /// Kernel memory sealed against the guest's writes.
    seals: Seals,
    /// Writes to sealed memory that the vCPU making them hasn't taken yet, by the thread the
    /// vCPU runs on: each vCPU runs on one thread of its own, and every write to a protected
    /// page is done on the thread of the vCPU making it.
    tampers: Vec<(ThreadId, Tamper)>,
}

impl Debugging {
    /// Does a guest write to a protected page, keeping breakpoints in place, and logs it as the
    /// next of `count`; or, if a seal refuses it, records it and leaves the memory as it is.
    /// `cr3` gives the writing vCPU's CR3, which some seals decide by.
    fn write(
        &mut self,
        count: &AtomicU64,
        gpa: u64,
        data: &[u8],
        mem: &mut GuestMemory,
        cr3: &dyn Fn() -> Option<u64>,
    ) -> std::result::Result<(), MemoryError> {
        let mut old = vec![0; data.len()];
        mem.read(gpa, &mut old)?;
        let refused = self.seals.refuses(gpa, data.len() as u64, cr3);
        if !refused {
            self.breakpoints.write_around(gpa, data, mem)?;
            // Counted once it's in memory, so a vCPU that saw the count enter KVM_RUN after it
            // (`Vcpu::entered`) reads it. Only changed under the lock on `self`.
            let seq = count.load(Ordering::Relaxed) + 1;
            count.store(seq, Ordering::Release);
            self.writes.record(seq, gpa, &old);
        }
        if let Some(gva) = self.seals.hit(gpa, data.len() as u64) {
            let thread = std::thread::current().id();
            for (i, (old, new)) in
                old.chunks(Tamper::MAX_LEN).zip(data.chunks(Tamper::MAX_LEN)).enumerate()
            {
                let at = (i * Tamper::MAX_LEN) as u64;
                let mut tamper = Tamper {
                    gva: gva + at,
                    gpa: gpa + at,
                    len: old.len(),
                    old: [0; Tamper::MAX_LEN],
                    new: [0; Tamper::MAX_LEN],
                    rip: 0,
                    refused,
                };
                tamper.old[..old.len()].copy_from_slice(old);
                tamper.new[..new.len()].copy_from_slice(new);
                self.tampers.push((thread, tamper));
            }
        }
        Ok(())
    }

    /// The pages watches and seals keep protected, without neighbours or guards.
    fn kept_pages(&self) -> BTreeSet<u64> {
        let mut pages = self.watches.pages();
        pages.extend(self.seals.pages());
        pages
    }

    /// Moves the writes to sealed memory made on this thread into `into`, with `rip` as the
    /// vCPU's RIP after them. Returns whether there were any.
    fn take_tampers(&mut self, rip: u64, into: &mut Vec<Tamper>) -> bool {
        if self.tampers.is_empty() {
            return false;
        }
        let thread = std::thread::current().id();
        let before = into.len();
        self.tampers.retain(|&(t, tamper)| {
            if t != thread {
                return true;
            }
            into.push(Tamper { rip, ..tamper });
            false
        });
        into.len() > before
    }

    /// Does a write from the host while the guest runs, such as the lens's, keeping breakpoints
    /// in place, and logs its parts on protected pages as the next of `count`. A vCPU whose
    /// locked instruction KVM had read those bytes for would otherwise write back over it
    /// unseen, as over another vCPU's write (see `locked`).
    fn host_write(
        &mut self,
        count: &AtomicU64,
        gpa: u64,
        data: &[u8],
        mem: &mut GuestMemory,
    ) -> std::result::Result<(), MemoryError> {
        let page_size = PAGE_SIZE as u64;
        let end = gpa.saturating_add(data.len() as u64);
        let protected: Vec<(u64, u64)> = (gpa & !(page_size - 1)..end)
            .step_by(PAGE_SIZE)
            .filter(|page| self.protected.contains(page))
            .map(|page| (gpa.max(page), end.min(page + page_size)))
            .collect();
        if protected.is_empty() {
            return self.breakpoints.write_around(gpa, data, mem);
        }
        let mut old = vec![0; data.len()];
        mem.read(gpa, &mut old)?;
        self.breakpoints.write_around(gpa, data, mem)?;
        // As in `write`: counted once it's in memory, one number for all of it.
        let seq = count.load(Ordering::Relaxed) + 1;
        count.store(seq, Ordering::Release);
        for (from, to) in protected {
            self.writes.record(seq, from, &old[(from - gpa) as usize..(to - gpa) as usize]);
        }
        Ok(())
    }
}

/// Guest RAM as the debugger shows it, for threads that read and write it while the guest runs,
/// such as the lens's: planted `int3`s hidden from reads and kept through writes, as
/// `Vm::read_physical` and `Vm::write_physical` have them. Writes to protected pages are logged
/// as the guest's are, so they don't race a vCPU's locked instructions.
#[derive(Clone)]
pub struct DebugRam {
    mem: GuestMemory,
    debug: Arc<Mutex<Debugging>>,
    /// `Bus::writes`.
    writes: Arc<AtomicU64>,
}

impl DebugRam {
    /// RAM with nothing planted in it, as before any breakpoint.
    pub fn plain(mem: GuestMemory) -> Self {
        Self { mem, debug: Arc::default(), writes: Arc::default() }
    }

    pub fn memory(&self) -> &GuestMemory {
        &self.mem
    }

    pub fn read(&self, gpa: u64, buf: &mut [u8]) -> std::result::Result<(), MemoryError> {
        // Under the lock, so no breakpoint comes or goes between the read and the hiding.
        let debug = locked(&self.debug);
        self.mem.read(gpa, buf)?;
        debug.breakpoints.hide(gpa, buf);
        Ok(())
    }

    pub fn write(&mut self, gpa: u64, data: &[u8]) -> std::result::Result<(), MemoryError> {
        locked(&self.debug).host_write(&self.writes, gpa, data, &mut self.mem)
    }
}

/// What every vCPU's exit loop shares.
struct Bus<W: Write> {
    vm: Arc<VmFd>,
    com1: Arc<Mutex<Com1<W>>>,
    pci: Mutex<PciBus>,
    rtc: Mutex<Rtc>,
    keyboard: OnceLock<Arc<SharedKbc>>,
    /// Writes to COM1's transmit register that KVM queued instead of exiting, if it can. There's
    /// one ring for the whole VM, emptied by whichever vCPU exits next.
    coalesced: Option<Mutex<CoalescedRing>>,
    /// Shared with `DebugRam`s, which read and write RAM while the guest runs.
    debug: Arc<Mutex<Debugging>>,
    /// How many writes to protected pages there have been, the guest's and `DebugRam`'s.
    writes: Arc<AtomicU64>,
}

pub struct Vm<W: Write> {
    // Field order is drop order: the notification, network, keyboard and vCPU threads stop
    // first, and the vCPUs and VM must be closed before the memory they map.
    notify_workers: Vec<NotifyWorker>,
    /// The threads passing virtio-fs back ends' interrupts on.
    fs_calls: Vec<CallWorker>,
    net_reader: Option<NetReader>,
    kbc_pacer: Option<KbcPacer>,
    /// A 3D GPU's thread, which runs virglrenderer.
    renderer: Option<RendererThread>,
    /// The threads running vCPUs 1 and up, if there are any.
    crew: Option<Crew>,
    /// vCPU 0 boots the guest and runs on the thread calling `resume`.
    vcpus: Vec<Arc<Mutex<Vcpu>>>,
    /// The vCPU that stopped last, which register access and introspection are about.
    current: usize,
    /// Stops other vCPUs came to while `resume` stopped them for the one it returned, kept for
    /// the next `resume`s.
    pending: VecDeque<(usize, Event)>,
    bus: Arc<Bus<W>>,
    vm: Arc<VmFd>,
    kvm: Kvm,
    mem: GuestMemory,
    framebuffer: Option<Framebuffer>,
    machine: Machine,
    out: SharedOut<W>,
    virtio_console: Option<Arc<VirtioConsole<W>>>,
    /// Disks added so far, for their serial numbers.
    disks: usize,
    /// The KVM memory slots mapping guest RAM, by slot number. One unless pages are protected.
    slots: Vec<(u32, Region)>,
    /// Whether KVM can map memory read-only to the guest (`KVM_CAP_READONLY_MEM`).
    read_only_memory: bool,
    /// How many slots guest RAM may use. A framebuffer takes the last slot KVM has.
    max_slots: usize,
    /// Whether the next `resume` single-steps the current vCPU, with the others stopped.
    stepping: bool,
    /// The `KVM_GUESTDBG_*` flags this KVM supports.
    debug_flags_supported: u32,
}

impl<W: Write> Drop for Vm<W> {
    fn drop(&mut self) {
        // The kick handler must not touch the vCPU mapping once it's gone.
        self.forget_kicker();
    }
}

impl<W: Write + Send + 'static> Vm<W> {
    /// A VM with `cpus` vCPUs. More than one needs the PC machine, which tells the guest about
    /// them (see `mptable`).
    pub fn with_cpus(
        machine: Machine,
        mem_size: usize,
        cpus: impl Into<Cpus>,
        serial_out: W,
    ) -> Result<Self> {
        Self::with_ram(machine, mem_size, false, cpus, serial_out)
    }

    /// `with_cpus`, with the guest's RAM in a memfd if `shared`, which a vhost-user device
    /// needs (`add_virtio_fs`): its backend maps all of RAM.
    pub fn with_ram(
        machine: Machine,
        mem_size: usize,
        shared: bool,
        cpus: impl Into<Cpus>,
        serial_out: W,
    ) -> Result<Self> {
        let cpus = cpus.into();
        if cpus.count > 1 && machine != Machine::Pc {
            return Err(Error::NeedsPc);
        }
        let count = cpus.count;
        let mut vm = Self::build(machine, mem_size, shared, cpus, serial_out)?;
        if count > 1 {
            vm.crew = Some(Crew::start(&vm.vcpus[1..], &vm.bus).map_err(Error::VcpuThread)?);
        }
        Ok(vm)
    }
}

impl<W: Write> Vm<W> {
    /// A VM with one vCPU.
    pub fn new(machine: Machine, mem_size: usize, serial_out: W) -> Result<Self> {
        Self::build(machine, mem_size, false, 1.into(), serial_out)
    }

    fn build(
        machine: Machine,
        mem_size: usize,
        shared: bool,
        cpus: Cpus,
        serial_out: W,
    ) -> Result<Self> {
        let Cpus { count: cpus, dedicated } = cpus;
        if mem_size > MAX_MEM_SIZE {
            return Err(Error::MemoryTooLarge(mem_size));
        }
        let kvm = Kvm::new().map_err(Error::KvmUnavailable)?;
        let max = mptable::MAX_CPUS.min(kvm.get_max_vcpus());
        if cpus == 0 || cpus > max {
            return Err(Error::Cpus { asked: cpus, max });
        }
        let vm = kvm.create_vm()?;
        // An instruction KVM can't emulate in user code then exits to us, as it does in the
        // kernel, instead of raising #UD: `cmpxchg16b` on a protected page (see `emulation_failed`).
        if vm.check_extension_raw(KVM_CAP_EXIT_ON_EMULATION_FAILURE.into()) > 0 {
            let mut cap =
                kvm_enable_cap { cap: KVM_CAP_EXIT_ON_EMULATION_FAILURE, ..Default::default() };
            cap.args[0] = 1;
            vm.enable_cap(&cap)?;
        }
        vm.set_identity_map_address(IDENTITY_MAP_ADDR)?;
        vm.set_tss_address(TSS_ADDR)?;
        if machine == Machine::Pc {
            // Both must exist before the vCPUs, which get their local APICs from the irqchip.
            vm.create_irq_chip()?;
            vm.create_pit2(kvm_pit_config { flags: KVM_PIT_SPEAKER_DUMMY, ..Default::default() })?;
        }

        let mut mem = if shared {
            GuestMemory::shared_ram(mem_size, c"hyperlens-ram")?
        } else {
            GuestMemory::new(mem_size)?
        };
        // A slot for each piece of RAM, below and above the hole under 4 GiB.
        let ram = watch::layout(&mem.ranges(), &BTreeSet::new());
        let mut ram_slots = Vec::new();
        for (slot, &region) in ram.iter().enumerate() {
            map_region(&vm, &mem, slot as u32, region)?;
            ram_slots.push((slot as u32, region));
        }

        let cpuid = kvm.get_supported_cpuid(KVM_MAX_CPUID_ENTRIES)?;
        let mut vcpus = Vec::with_capacity(cpus);
        for id in 0..cpus {
            // With the in-kernel irqchip, every vCPU but 0 waits for the guest to start it.
            let fd = vm.create_vcpu(id as u64)?;
            let mut own = cpuid.clone();
            patch_cpuid(&mut own, id, cpus, dedicated)?;
            fd.set_cpuid2(&own)?;
            if is_amd(&cpuid) {
                let hwcr = kvm_msr_entry {
                    index: MSR_K7_HWCR,
                    data: HWCR_TSC_FREQ_SEL,
                    ..Default::default()
                };
                // Older KVM refuses this bit and the write simply doesn't happen. Linux then
                // warns, but runs fine.
                let msrs = Msrs::from_entries(&[hwcr]).expect("one MSR fits");
                fd.set_msrs(&msrs)?;
            }
            let fpu = kvm_fpu { fcw: FPU_DEFAULT_FCW, mxcsr: MXCSR_DEFAULT, ..Default::default() };
            fd.set_fpu(&fpu)?;
            let vcpu = Vcpu {
                fd,
                single_step: false,
                debug: None,
                mem: mem.clone(),
                entered: 0,
                after_write: None,
                tampered: Vec::new(),
            };
            vcpus.push(Arc::new(Mutex::new(vcpu)));
        }
        if machine == Machine::Pc {
            let leaf1 = cpuid.as_slice().iter().find(|e| e.function == 1);
            let (signature, features) = leaf1.map_or((0, 0), |e| (e.eax, e.edx));
            mptable::write(&mut mem, cpus, signature, features)?;
        }

        let coalesced = Self::coalesce_serial_output(&kvm, &vm, &locked(&vcpus[0]).fd)?;
        let out = SharedOut(Arc::new(Mutex::new(serial_out)));
        let com1 =
            Com1 { uart: Serial::new(out.clone()), wired: machine == Machine::Pc, line: false };
        let vm = Arc::new(vm);
        let bus = Bus {
            vm: vm.clone(),
            com1: Arc::new(Mutex::new(com1)),
            pci: Mutex::new(PciBus::default()),
            rtc: Mutex::new(Rtc::default()),
            keyboard: OnceLock::new(),
            coalesced: coalesced.map(Mutex::new),
            debug: Arc::default(),
            writes: Arc::default(),
        };
        let debug_flags_supported = Self::probe_debug_flags(&kvm);
        let read_only_memory = kvm.check_extension(Cap::ReadonlyMem);
        let max_slots = kvm.get_nr_memslots();
        Ok(Self {
            notify_workers: Vec::new(),
            fs_calls: Vec::new(),
            net_reader: None,
            kbc_pacer: None,
            renderer: None,
            crew: None,
            vcpus,
            current: 0,
            pending: VecDeque::new(),
            bus: Arc::new(bus),
            vm,
            kvm,
            mem,
            framebuffer: None,
            machine,
            out,
            virtio_console: None,
            disks: 0,
            slots: ram_slots,
            read_only_memory,
            max_slots,
            stepping: false,
            debug_flags_supported,
        })
    }

    /// Has KVM queue the guest's writes to COM1's transmit register instead of exiting for each
    /// byte, if it supports coalesced port I/O. Output then costs a VM exit per FIFO's worth (the
    /// driver's next status read) or per ring's worth, whichever is less, rather than per byte.
    /// Only the data port is queued: its writes have no effect the guest can see before its next
    /// read of another register, which exits.
    fn coalesce_serial_output(
        kvm: &Kvm,
        vm: &VmFd,
        vcpu: &VcpuFd,
    ) -> Result<Option<CoalescedRing>> {
        if !kvm.check_extension(Cap::CoalescedPio) {
            return Ok(None);
        }
        // Map the ring before registering the port, so no write can land where we can't see it.
        let ring = CoalescedRing::map(vcpu)?;
        vm.register_coalesced_mmio(IoEventAddress::Pio(COM1.into()), 1)?;
        Ok(Some(ring))
    }

    pub fn memory(&self) -> &GuestMemory {
        &self.mem
    }

    pub fn memory_mut(&mut self) -> &mut GuestMemory {
        &mut self.mem
    }

    /// Guest RAM with the debugger's breakpoints out of the way, for another thread.
    pub fn debug_ram(&self) -> DebugRam {
        DebugRam {
            mem: self.mem.clone(),
            debug: self.bus.debug.clone(),
            writes: self.bus.writes.clone(),
        }
    }

    /// How many vCPUs the VM has.
    pub fn cpus(&self) -> usize {
        self.vcpus.len()
    }

    /// The vCPU that stopped last, or that `select_cpu` chose: the one register access,
    /// translation and single-stepping are about.
    pub fn current_cpu(&self) -> usize {
        self.current
    }

    /// Makes vCPU `cpu` the current one. Returns false, changing nothing, if there's no such vCPU.
    pub fn select_cpu(&mut self, cpu: usize) -> bool {
        let exists = cpu < self.vcpus.len();
        if exists {
            self.current = cpu;
        }
        exists
    }

    fn vcpu(&self) -> MutexGuard<'_, Vcpu> {
        locked(&self.vcpus[self.current])
    }

    /// Runs `f` on the console output (COM1's and the virtio console's), such as the `Vec` a
    /// test collects it in.
    pub fn with_console_output<R>(&self, f: impl FnOnce(&W) -> R) -> R {
        f(&self.out.lock())
    }

    pub fn console_input(&self) -> ConsoleInput<W> {
        ConsoleInput {
            com1: Arc::clone(&self.bus.com1),
            virtio: self.virtio_console.clone(),
            vm: Arc::downgrade(&self.vm),
        }
    }

    /// Adds a virtio console on the PCI bus, writing to the same output as COM1, and makes it
    /// the one `console_input` feeds. Linux makes it `hvc0`; see `virtio::console::LINUX_CONSOLE`.
    ///
    /// Its output is written by a thread of its own, which KVM wakes in place of a VM exit when
    /// the driver has a buffer for it, if KVM can (`KVM_CAP_IOEVENTFD_NO_LENGTH`).
    pub fn add_virtio_console(&mut self) -> Result<()>
    where
        W: Send + 'static,
    {
        if self.machine != Machine::Pc {
            return Err(Error::NeedsPc);
        }
        let console = Console::new(self.out.clone());
        let device = VirtioPci::new(console, self.mem.clone(), msi_sender(&self.vm));
        let device = Arc::new(Mutex::new(device));
        locked(&self.bus.pci).add(device.clone());
        if self.kvm.check_extension(Cap::IoeventfdNoLength) {
            let worker = NotifyWorker::start(device.clone(), ioevent_setter(&self.vm))
                .map_err(Error::NotifyWorker)?;
            self.notify_workers.push(worker);
        }
        self.virtio_console = Some(device);
        Ok(())
    }

    /// Adds a virtio network card whose cable is `cable`, a stream socket carrying
    /// length-prefixed Ethernet frames (see `virtio::net`), such as one end of a socket pair
    /// passt has the other end of. Linux makes it `eth0`.
    ///
    /// A thread reads the frames coming in, until the stream ends or the VM drops. Frames going
    /// out are written by the thread handling notifications, or a vCPU's.
    pub fn add_virtio_net(&mut self, cable: UnixStream, mac: [u8; 6]) -> Result<()> {
        if self.machine != Machine::Pc {
            return Err(Error::NeedsPc);
        }
        if self.net_reader.is_some() {
            return Err(Error::NetExists);
        }
        let input = cable.try_clone().map_err(Error::NetCable)?;
        let device = VirtioPci::new(Net::new(cable, mac), self.mem.clone(), msi_sender(&self.vm));
        let device = Arc::new(Mutex::new(device));
        locked(&self.bus.pci).add(device.clone());
        if self.kvm.check_extension(Cap::IoeventfdNoLength) {
            let worker = NotifyWorker::start(device.clone(), ioevent_setter(&self.vm))
                .map_err(Error::NotifyWorker)?;
            self.notify_workers.push(worker);
        }
        self.net_reader = Some(NetReader::start(device, input).map_err(Error::NetCable)?);
        Ok(())
    }

    /// Adds a virtio disk with `file`'s contents, read-only to the guest if `read_only`. Linux
    /// names the disks `vda`, `vdb`, ... in the order they're added. The file is read and
    /// written as the guest asks, by a thread per queue (or a vCPU's, without ioeventfds); see
    /// `virtio::blk`.
    pub fn add_virtio_blk(&mut self, file: File, read_only: bool) -> Result<()> {
        if self.machine != Machine::Pc {
            return Err(Error::NeedsPc);
        }
        self.disks += 1;
        let blk =
            Blk::new(file, read_only, &format!("hyperlens{}", self.disks)).map_err(Error::Disk)?;
        let device = VirtioPci::new(blk, self.mem.clone(), msi_sender(&self.vm));
        let device = Arc::new(Mutex::new(device));
        locked(&self.bus.pci).add(device.clone());
        if self.kvm.check_extension(Cap::IoeventfdNoLength) {
            let worker = NotifyWorker::start(device, ioevent_setter(&self.vm))
                .map_err(Error::NotifyWorker)?;
            self.notify_workers.push(worker);
        }
        Ok(())
    }

    /// Adds a virtio file system called `tag`, served by the vhost-user back end on `socket`,
    /// such as virtiofsd (see `crate::virtiofsd`); the guest mounts it by its tag. The VM's RAM
    /// has to be shared (`with_ram`), since the back end maps it. KVM signals the back end
    /// itself when the driver notifies a queue, if it can, and a thread passes its interrupts
    /// on.
    pub fn add_virtio_fs(&mut self, socket: UnixStream, tag: &str) -> Result<()> {
        if self.machine != Machine::Pc {
            return Err(Error::NeedsPc);
        }
        let fs = Fs::new(socket, tag, self.mem.clone()).map_err(Error::Fs)?;
        let kicks = fs.kicks().map_err(Error::Fs)?;
        let device = VirtioPci::new(fs, self.mem.clone(), msi_sender(&self.vm));
        let device = Arc::new(Mutex::new(device));
        locked(&self.bus.pci).add(device.clone());
        if self.kvm.check_extension(Cap::IoeventfdNoLength) {
            let set = ioevent_setter(&self.vm);
            locked(&device).kick_through(set, kicks).map_err(Error::Fs)?;
        }
        self.fs_calls.push(CallWorker::start(device).map_err(Error::Fs)?);
        Ok(())
    }

    /// Adds a virtio GPU whose one screen is `mode`-sized; returns that screen, for a window or
    /// `hyperlens view` to show, as with `add_framebuffer`. Linux's virtio_gpu driver makes it
    /// a DRM device (`/dev/dri/card0`, and `/dev/fb0` through DRM's fbdev emulation). Its
    /// commands are handled by a thread of its own, which KVM wakes in place of a VM exit, if
    /// KVM can.
    ///
    /// With acceleration it's a 3D GPU: virglrenderer runs the guest's OpenGL (Mesa's virgl
    /// driver) on the host's GPU, on a thread of its own, which the commands go on to (see
    /// `virtio::gpu3d`). That fails if the host has no virglrenderer, or it can't start. With
    /// `Acceleration::Vulkan` it runs the guest's Vulkan too (Mesa's venus driver), and maps
    /// the host's GPU memory into the guest, far above RAM, in KVM memory slots of its own.
    pub fn add_virtio_gpu(
        &mut self,
        mode: Mode,
        acceleration: Acceleration,
    ) -> Result<Framebuffer> {
        if self.machine != Machine::Pc {
            return Err(Error::NeedsPc);
        }
        if acceleration != Acceleration::None && self.renderer.is_some() {
            return Err(Error::Virgl("the VM already has a 3D GPU".into()));
        }
        let screen = Framebuffer::new(mode)?;
        let (gpu, renderer) = match acceleration {
            Acceleration::None => (Gpu::new(screen.clone()), None),
            Acceleration::OpenGl => {
                let (gpu, renderer) = RendererThread::start(screen.clone(), self.mem.clone(), None)
                    .map_err(Error::Virgl)?;
                (gpu, Some(renderer))
            }
            Acceleration::Vulkan => {
                // Slots from the top, below the framebuffer's if there's one; RAM keeps the
                // rest, which is thousands.
                let wanted = WINDOW_SLOTS as usize;
                if self.max_slots < 2 * wanted {
                    return Err(Error::Venus(format!(
                        "KVM has {} memory slots; mapping the GPU's memory takes {wanted}",
                        self.max_slots
                    )));
                }
                let start = (self.max_slots - wanted) as u32;
                let window =
                    Window { set: slot_setter(&self.vm), slots: start..start + WINDOW_SLOTS };
                let (gpu, renderer) =
                    RendererThread::start(screen.clone(), self.mem.clone(), Some(window))
                        .map_err(Error::Venus)?;
                self.max_slots -= wanted;
                (gpu, Some(renderer))
            }
        };
        let device = VirtioPci::new(gpu, self.mem.clone(), msi_sender(&self.vm));
        let device = Arc::new(Mutex::new(device));
        if let Some(mut renderer) = renderer {
            renderer.attach(Arc::downgrade(&device));
            self.renderer = Some(renderer);
        }
        locked(&self.bus.pci).add(device.clone());
        if self.kvm.check_extension(Cap::IoeventfdNoLength) {
            let worker = NotifyWorker::start(device, ioevent_setter(&self.vm))
                .map_err(Error::NotifyWorker)?;
            self.notify_workers.push(worker);
        }
        Ok(screen)
    }

    /// Adds a keyboard controller (an i8042) with a keyboard on IRQ 1 and a mouse on IRQ 12.
    pub fn add_keyboard(&mut self) -> Result<KeyboardInput> {
        if self.machine != Machine::Pc {
            return Err(Error::NeedsPc);
        }
        let kbc = Arc::new(SharedKbc { kbc: Mutex::new(Kbc::new()), gap: Condvar::new() });
        self.bus.keyboard.set(kbc.clone()).map_err(|_| Error::KeyboardExists)?;
        self.kbc_pacer =
            Some(KbcPacer::start(kbc.clone(), self.vm.clone()).map_err(Error::KeyboardPacer)?);
        Ok(KeyboardInput { kbc, vm: Arc::downgrade(&self.vm) })
    }

    /// Adds a `mode`-sized framebuffer at `FRAMEBUFFER_ADDR`, which `load_linux` then tells the
    /// kernel about. Call it before `load_linux`.
    pub fn add_framebuffer(&mut self, mode: Mode) -> Result<Framebuffer> {
        if self.framebuffer.is_some() {
            return Err(Error::FramebufferExists);
        }
        let framebuffer = Framebuffer::new(mode)?;
        // Guest RAM takes slots from 0 up, so the last one stays free for this.
        self.max_slots -= 1;
        let mapping = kvm_userspace_memory_region {
            slot: self.max_slots as u32,
            flags: 0,
            guest_phys_addr: FRAMEBUFFER_ADDR,
            memory_size: mode.size() as u64,
            userspace_addr: framebuffer.host_addr(),
        };
        // SAFETY: the mapping is `mode.size()` bytes, and `self.framebuffer` keeps it alive as
        // long as the VM (the VM drops first; see the field order of `Vm`).
        unsafe { self.vm.set_user_memory_region(mapping)? };
        self.framebuffer = Some(framebuffer.clone());
        Ok(framebuffer)
    }

    /// The framebuffer, if the VM has one.
    pub fn framebuffer(&self) -> Option<&Framebuffer> {
        self.framebuffer.as_ref()
    }

    /// Puts vCPU 0 in 64-bit mode with paging on, about to execute at `entry` with `rsi` set.
    pub fn enter_long_mode(&mut self, entry: u64, stack_top: u64, rsi: u64) -> Result<()> {
        let vcpu = locked(&self.vcpus[0]);
        let mut sregs = vcpu.fd.get_sregs()?;
        x86::setup_long_mode(&mut self.mem, &mut sregs)?;
        vcpu.fd.set_sregs(&sregs)?;
        let regs = kvm_regs {
            rip: entry,
            rsp: stack_top,
            rsi,
            rflags: RFLAGS_RESERVED,
            ..Default::default()
        };
        vcpu.fd.set_regs(&regs)?;
        Ok(())
    }

    /// Loads a Linux bzImage and points vCPU 0 at its 64-bit entry point.
    pub fn load_linux(
        &mut self,
        image: &[u8],
        initrd: Option<&[u8]>,
        cmdline: &str,
    ) -> Result<Loaded> {
        let mode = self.framebuffer.as_ref().map(Framebuffer::mode);
        let loaded = linux::load(&mut self.mem, image, initrd, cmdline, mode)?;
        // The kernel switches to its own stack at once; this one only has to be harmless. It
        // grows down from the zero page, away from it.
        self.enter_long_mode(loaded.entry, loaded.zero_page, loaded.zero_page)?;
        Ok(loaded)
    }

    /// Runs the guest until it halts (bare machine), resets or shuts down.
    pub fn run(&mut self) -> Result<ExitReason> {
        loop {
            match self.resume()? {
                Event::Exit(reason) => return Ok(reason),
                // Not debugging: nobody is waiting for a stop.
                Event::Debug(_)
                | Event::Interrupted
                | Event::Tampered
                | Event::Watch(_)
                | Event::Stepped => {}
            }
        }
    }

    /// Runs the guest until something needs the caller: it exits, hits a debug event, or was
    /// kicked. Device I/O is handled inside. The vCPU the event is about becomes the current
    /// one; after `Interrupted`, that's vCPU 0, unless only the current one ran (single-stepping).
    ///
    /// Every vCPU is stopped when this returns, on an instruction boundary with no I/O half-done,
    /// so its registers can be read and changed. If others had stopped for reasons of their own
    /// meanwhile, the next calls return those first, without running the guest. A breakpoint
    /// one of them hit isn't kept: it's still on the `int3`, and hits it again when it runs on.
    ///
    /// While single-stepping, only the current vCPU runs.
    pub fn resume(&mut self) -> Result<Event> {
        if !self.stepping {
            while let Some((cpu, event)) = self.pending.pop_front() {
                if self.still_matters(&event) {
                    self.current = cpu;
                    return Ok(event);
                }
            }
        }
        if locked(&self.bus.debug).guards.fresh() {
            self.sync_memory_slots()?;
        }
        let Some(crew) = &self.crew else {
            let stop = run_vcpu(&mut locked(&self.vcpus[0]), &self.bus)?;
            return match stop {
                Stop::Event(event) => Ok(event),
                Stop::Guard => {
                    self.sync_memory_slots()?;
                    Ok(Event::Interrupted)
                }
            };
        };
        let running: Vec<bool> =
            (0..self.vcpus.len()).map(|cpu| !self.stepping || cpu == self.current).collect();
        let mut reports = Vec::with_capacity(self.vcpus.len());
        if running[0] {
            let mut bsp = locked(&self.vcpus[0]);
            // Before the others run, so the first of them to stop can stop this one too.
            set_kick_target(bsp.fd.get_kvm_run());
            crew.release(&running);
            let result = run_vcpu(&mut bsp, &self.bus);
            drop(bsp);
            crew.kick(&running, 0);
            reports.push((0, result));
        } else {
            crew.release(&running);
        }
        for _ in running.iter().skip(1).filter(|&&r| r) {
            reports.push(crew.report());
        }
        crew.end();
        let mut first = None;
        let mut guarded = false;
        for (cpu, result) in reports {
            match result? {
                Stop::Guard => guarded = true,
                Stop::Event(Event::Interrupted) => {}
                Stop::Event(Event::Debug(d)) if d.exception == BP_VECTOR && first.is_some() => {}
                Stop::Event(event) if first.is_none() => first = Some((cpu, event)),
                Stop::Event(event) => self.pending.push_back((cpu, event)),
            }
        }
        if guarded {
            self.sync_memory_slots()?;
        }
        Ok(match first {
            Some((cpu, event)) => {
                self.current = cpu;
                event
            }
            None => {
                if !self.stepping {
                    self.current = 0;
                }
                Event::Interrupted
            }
        })
    }

    /// Whether a stop kept for later is still worth reporting: not a hardware breakpoint or
    /// watchpoint removed since.
    fn still_matters(&self, event: &Event) -> bool {
        match event {
            Event::Debug(d) if d.exception == DB_VECTOR => {
                locked(&self.bus.debug).breakpoints.hw_hit(d.dr6).is_some()
            }
            _ => true,
        }
    }

    /// Makes KVM's memory slots match the watched pages, their neighbours and the guards, as many
    /// as fit:
    /// read-only over them, writable elsewhere. Only slots that change are touched, so this is
    /// cheap when nothing did. The log of writes forgets pages no longer protected; no vCPU
    /// runs while this does.
    pub(crate) fn sync_memory_slots(&mut self) -> Result<()> {
        let ram = self.mem.ranges();
        let max_slots = self.max_slots;
        let mut debug = locked(&self.bus.debug);
        let fits = |pages: &BTreeSet<u64>| watch::layout(&ram, pages).len() <= max_slots;
        let mut pages = debug.kept_pages();
        watch::add_fitting(&mut pages, debug.watches.neighbours(), fits);
        debug.guards.settle(&mut pages, fits);
        debug.writes.retain_pages(&pages, PAGE_SIZE as u64);
        debug.protected = pages.clone();
        drop(debug);
        let wanted = watch::layout(&ram, &pages);
        let (keep, stale): (Vec<_>, Vec<_>) =
            self.slots.iter().partition(|(_, region)| wanted.contains(region));
        if stale.is_empty() && keep.len() == wanted.len() {
            return Ok(());
        }
        // Slots may not overlap, so the old ones go first.
        for &(slot, region) in &stale {
            let gone = kvm_userspace_memory_region {
                slot,
                memory_size: 0,
                guest_phys_addr: region.gpa,
                ..Default::default()
            };
            // SAFETY: deleting a slot only unmaps guest memory.
            unsafe { self.vm.set_user_memory_region(gone)? };
        }
        let mut slots = keep;
        for region in wanted {
            if slots.iter().any(|(_, r)| *r == region) {
                continue;
            }
            let slot = (0..).find(|n| slots.iter().all(|(s, _)| s != n)).expect("u32 has room");
            map_region(&self.vm, &self.mem, slot, region)?;
            slots.push((slot, region));
        }
        slots.sort_by_key(|(_, region)| region.gpa);
        self.slots = slots;
        Ok(())
    }
}

/// Runs `vcpu` until something needs the caller of `Vm::resume`, handling device I/O inside.
fn run_vcpu<W: Write>(vcpu: &mut Vcpu, bus: &Bus<W>) -> Result<Stop> {
    let Vcpu { fd, single_step, mem, entered, after_write, tampered, .. } = vcpu;
    let vcpu_cr3 = cr3(fd);
    // The first fragment of a locked instruction's write that KVM split at a page boundary,
    // and where the rest goes, until that exits.
    let mut held: Option<(Fragment, (u64, usize))> = None;
    let event = loop {
        // The rest exits from the next KVM_RUN, before the guest runs on: what KVM read, it
        // read before the first, so `entered` stays.
        if held.is_none() {
            *entered = bus.writes.load(Ordering::Acquire);
        }
        let result = fd.run();
        // KVM exits for the rest of a split write before running the guest any further, so
        // that comes now; should anything else, the first fragment goes in as KVM wrote it.
        let rest = match &result {
            Ok(VcpuExit::MmioWrite(gpa, data)) => Some((*gpa, data.len())),
            _ => None,
        };
        if let Some((first, _)) = held.take_if(|(_, expected)| rest != Some(*expected)) {
            locked(&bus.debug).write(&bus.writes, first.gpa, first.data(), mem, &vcpu_cr3)?;
        }
        let exit = match result {
            Ok(exit) => exit,
            Err(e) if e.errno() == libc::EINTR => {
                fd.set_kvm_immediate_exit(0);
                bus.drain_serial_output(true)?;
                break Stop::Event(Event::Interrupted);
            }
            // A vCPU waiting for the guest to start it returns this once it's started.
            Err(e) if e.errno() == libc::EAGAIN => continue,
            Err(e) => return Err(e.into()),
        };
        // A COM1 access updates the interrupt line itself, after the access: the driver's
        // status read right after a burst then clears the "transmitter empty" condition the
        // burst set, and the line needn't rise and fall in between.
        let com1_access = matches!(exit,
            VcpuExit::IoOut(port, _) | VcpuExit::IoIn(port, _) if Serial::<W>::covers(port));
        bus.drain_serial_output(!com1_access)?;
        match exit {
            VcpuExit::IoOut(port, data) if PciBus::covers(port, data.len()) => {
                locked(&bus.pci).io_write(port, data)?;
            }
            VcpuExit::IoIn(port, data) if PciBus::covers(port, data.len()) => {
                locked(&bus.pci).io_read(port, data);
            }
            VcpuExit::IoOut(port, data) => {
                if let Some(reason) = bus.port_out(port, data)? {
                    break Stop::Event(Event::Exit(reason));
                }
            }
            VcpuExit::IoIn(port, data) => bus.port_in(port, data)?,
            // RAM only exits on a write to a page we protected: do the write for the guest.
            VcpuExit::MmioWrite(gpa, data) if mem.contains(gpa, 1) => {
                let fragment = Fragment::new(gpa, data);
                let mut guard = None;
                let write = match held.take() {
                    Some((first, _)) => vec![first, fragment],
                    None => match split(fd, mem, bus, &fragment)? {
                        Split::Rest(rest) => {
                            held = Some((fragment, rest));
                            continue;
                        }
                        Split::Unprotected(page) => {
                            guard = Some(page);
                            vec![fragment]
                        }
                        Split::None => vec![fragment],
                    },
                };
                if let Some(gva) = protected_write(fd, mem, bus, *entered, after_write, &write)? {
                    break Stop::Event(Event::Watch(gva));
                }
                if *single_step {
                    break Stop::Event(Event::Stepped);
                }
                // Done plainly this once: what KVM wrote on that page itself, another vCPU may
                // have written in between, unseen.
                let from = fragment.gpa & !(PAGE_SIZE as u64 - 1);
                if guard.is_some_and(|page| locked(&bus.debug).guards.add(page, from)) {
                    break Stop::Guard;
                }
                if claim_tampers(fd, bus, tampered)? {
                    break Stop::Event(Event::Tampered);
                }
            }
            // Outside RAM and the BARs, reads float high and writes vanish.
            VcpuExit::MmioRead(gpa, data) => {
                if !locked(&bus.pci).mmio_read(gpa, data) {
                    data.fill(0xff);
                }
            }
            VcpuExit::MmioWrite(gpa, data) => {
                locked(&bus.pci).mmio_write(gpa, data)?;
            }
            VcpuExit::InternalError => {
                *after_write = None;
                if let Some(gva) = emulation_failed(fd, mem, bus)? {
                    break Stop::Event(Event::Watch(gva));
                }
                if *single_step {
                    break Stop::Event(Event::Stepped);
                }
                if claim_tampers(fd, bus, tampered)? {
                    break Stop::Event(Event::Tampered);
                }
            }
            VcpuExit::Intr => {}
            VcpuExit::Debug(debug) => break Stop::Event(Event::Debug(debug)),
            VcpuExit::Hlt => break Stop::Event(Event::Exit(ExitReason::Halted)),
            VcpuExit::Shutdown => break Stop::Event(Event::Exit(ExitReason::Shutdown)),
            other => return Err(Error::UnhandledExit(format!("{other:?}"))),
        }
    };
    if matches!(
        event,
        Stop::Event(Event::Watch(_) | Event::Tampered | Event::Stepped) | Stop::Guard
    ) {
        complete_mmio(fd, mem, &bus.debug, &bus.writes)?;
    }
    // What it wrote to sealed memory finishing a write, or before a stop for something else.
    claim_tampers(fd, bus, tampered)?;
    lock(&bus.com1).uart.flush()?;
    Ok(event)
}

vmm_sys_util::ioctl_ior_nr!(KVM_GET_SREGS, kvm_bindings::KVMIO, 0x83, kvm_sregs);

/// The CR3 of the vCPU `fd`, read when asked for: whether a seal refuses a write may depend on
/// the address space it's made in. By the file descriptor, as KVM_RUN's exit, which borrows
/// the `VcpuFd`, still holds the data of the write being decided on.
fn cr3(fd: &VcpuFd) -> impl Fn() -> Option<u64> + use<> {
    let fd = fd.as_raw_fd();
    move || {
        let mut sregs = kvm_sregs::default();
        // SAFETY: KVM_GET_SREGS fills a `kvm_sregs`; `fd` is the vCPU's, open while it runs.
        let r = unsafe { libc::ioctl(fd, KVM_GET_SREGS(), &mut sregs) };
        (r == 0).then_some(sregs.cr3)
    }
}

/// Takes the writes to sealed memory that the vCPU running on this thread made, into `into`.
/// Returns whether there were any.
fn claim_tampers<W: Write>(fd: &VcpuFd, bus: &Bus<W>, into: &mut Vec<Tamper>) -> Result<bool> {
    let mut debug = locked(&bus.debug);
    if debug.tampers.is_empty() {
        return Ok(false);
    }
    let rip = fd.get_regs()?.rip;
    Ok(debug.take_tampers(rip, into))
}

/// A piece of a guest write to RAM that KVM exits for: at most 8 bytes, on one page.
#[derive(Debug, Clone, Copy)]
struct Fragment {
    gpa: u64,
    bytes: [u8; 8],
    len: usize,
}

impl Fragment {
    fn new(gpa: u64, data: &[u8]) -> Self {
        let mut bytes = [0; 8];
        let len = data.len().min(8);
        bytes[..len].copy_from_slice(&data[..len]);
        Fragment { gpa, bytes, len }
    }

    fn data(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Does a guest write to protected pages of RAM, which KVM emulated, and returns the watch it
/// hit, if any. The write is one fragment, or two when a locked instruction's operand crosses
/// into another protected page. It's what KVM asks for, unless another vCPU wrote the same
/// bytes after this one entered KVM_RUN at write count `entered` and it comes from a locked
/// instruction: then it's that instruction again, on what the bytes hold now (see `locked`).
/// `after_write` has the registers after the vCPU's last such write, and gets the ones after
/// this.
fn protected_write<W: Write>(
    fd: &mut VcpuFd,
    mem: &mut GuestMemory,
    bus: &Bus<W>,
    entered: u64,
    after_write: &mut Option<kvm_regs>,
    write: &[Fragment],
) -> Result<Option<u64>> {
    let regs = fd.get_regs()?;
    let before = after_write.replace(regs);
    let mut debug = locked(&bus.debug);
    let hit = write.iter().find_map(|f| debug.watches.hit(f.gpa, f.len as u64));
    let redo = if write.iter().any(|f| debug.writes.touched(entered, f.gpa, f.len)) {
        redo_locked(fd, mem, &debug.writes, entered, &regs, before.as_ref(), write)?
    } else {
        None
    };
    let Some(redo) = redo else {
        for f in write {
            debug.write(&bus.writes, f.gpa, f.data(), mem, &cr3(fd))?;
        }
        return Ok(hit);
    };
    *after_write = Some(redo.regs);
    if let Some(value) = redo.store {
        let bytes = value.to_le_bytes();
        let mut at = 0;
        for f in write {
            debug.write(&bus.writes, f.gpa, &bytes[at..at + f.len], mem, &cr3(fd))?;
            at += f.len;
        }
    }
    // Before KVM_RUN completes the exit, which for a write in one piece only counts it done and
    // leaves the registers alone. Completing it first would take an `immediate_exit`, and with
    // it a kick that came meanwhile.
    fd.set_regs(&redo.regs)?;
    Ok(hit)
}

/// What decoding the instruction before a vCPU's RIP takes.
struct Before {
    mode: locked::Mode,
    paging: Paging,
    bases: locked::Bases,
    /// Up to `locked::MAX_LEN` bytes ending at RIP.
    code: Vec<u8>,
}

impl Before {
    /// For a vCPU with registers `regs`, if it runs code this module decodes.
    fn read(fd: &VcpuFd, mem: &GuestMemory, regs: &kvm_regs) -> Result<Option<Before>> {
        const EFER_LMA: u64 = 1 << 10;
        let s = fd.get_sregs()?;
        let mode = match (s.efer & EFER_LMA != 0, s.cs.l, s.cs.db) {
            (true, 1, _) => locked::Mode::Long,
            (true, 0, 1) => locked::Mode::Compat,
            (true, 0, 0) => locked::Mode::Compat16,
            _ => return Ok(None),
        };
        let paging = Paging::from_registers(s.cr3, s.cr4);
        let rip = match mode {
            locked::Mode::Long => regs.rip,
            locked::Mode::Compat | locked::Mode::Compat16 => {
                s.cs.base.wrapping_add(regs.rip) & 0xffff_ffff
            }
        };
        let code = read_before(&paging, mem, rip, locked::MAX_LEN);
        let bases = [s.es.base, s.cs.base, s.ss.base, s.ds.base, s.fs.base, s.gs.base];
        Ok(Some(Before { mode, paging, bases, code }))
    }

    /// The instructions ending at RIP, by `locked::ending_at`, with the address each writes.
    fn candidates(&self, regs: &kvm_regs) -> impl Iterator<Item = (locked::Insn, u64)> + '_ {
        let regs = *regs;
        locked::ending_at(&self.code, self.mode)
            .into_iter()
            .map(move |insn| (insn, insn.address(&regs, &self.bases, self.mode)))
    }
}

/// What a fragment of a guest write to a protected page is part of, as far as `split` tells.
enum Split {
    /// No locked instruction's operand across pages, as far as can be told.
    None,
    /// The first fragment of a locked instruction's operand that KVM split at a page boundary,
    /// whose rest, at `(gpa, len)`, is on a protected page as well, so that KVM exits for it
    /// next.
    Rest((u64, usize)),
    /// A locked instruction's operand whose other part is on this page of RAM, which isn't
    /// protected: KVM wrote that part itself, as part of a plain write.
    Unprotected(u64),
}

/// What `fragment` is part of: a locked instruction's operand across a page boundary or not,
/// and where its other part is. The fragments alone don't show that.
fn split<W: Write>(
    fd: &VcpuFd,
    mem: &GuestMemory,
    bus: &Bus<W>,
    fragment: &Fragment,
) -> Result<Split> {
    const PAGE: u64 = PAGE_SIZE as u64;
    let ends_page = (fragment.gpa + fragment.len as u64).is_multiple_of(PAGE);
    // The part on the page before goes first; KVM exits for it first if that's protected too,
    // and then this one is the rest (see `run_vcpu`).
    let starts_page = fragment.gpa.is_multiple_of(PAGE);
    if fragment.len >= 8 || !(ends_page || starts_page) {
        return Ok(Split::None);
    }
    let regs = fd.get_regs()?;
    let Some(before) = Before::read(fd, mem, &regs)? else { return Ok(Split::None) };
    let in_ram = |gpa: u64, len: usize| mem.contains(gpa, len as u64);
    for (insn, gva) in before.candidates(&regs) {
        if insn.size <= fragment.len {
            continue;
        }
        let at = |gva: u64| before.paging.translate(mem, gva).map(|t| t.gpa);
        let other = insn.size - fragment.len;
        let (here, there) = if ends_page {
            (at(gva), at(gva.wrapping_add(fragment.len as u64)))
        } else {
            (at(gva.wrapping_add(other as u64)), at(gva))
        };
        let (Some(there), true) = (there, here == Some(fragment.gpa)) else { continue };
        if !in_ram(there, other) {
            continue;
        }
        let page = there & !(PAGE - 1);
        if !locked(&bus.debug).protected.contains(&page) {
            return Ok(Split::Unprotected(page));
        }
        if ends_page {
            return Ok(Split::Rest((there, other)));
        }
    }
    Ok(Split::None)
}

/// The locked instruction behind a `write` that KVM did plainly, done again on what memory
/// holds now, if a locked instruction is what it was. `log` has the writes since write count
/// `entered`; `regs` are the vCPU's after the write, `before` the ones after its write to a
/// protected page before that, if nothing has set them since.
#[allow(clippy::too_many_arguments)]
fn redo_locked(
    fd: &VcpuFd,
    mem: &GuestMemory,
    log: &WriteLog,
    entered: u64,
    regs: &kvm_regs,
    before: Option<&kvm_regs>,
    write: &[Fragment],
) -> Result<Option<Redo>> {
    let regs = *regs;
    let Some(code) = Before::read(fd, mem, &regs)? else { return Ok(None) };
    let le = |bytes: &[u8]| {
        let mut v = [0; 8];
        v[..bytes.len()].copy_from_slice(bytes);
        u64::from_le_bytes(v)
    };
    let mut wrote = Vec::new();
    let mut now = Vec::new();
    for f in write {
        wrote.extend_from_slice(f.data());
        let mut bytes = vec![0; f.len];
        mem.read(f.gpa, &mut bytes)?;
        now.extend(bytes);
    }
    let size = wrote.len();
    let (wrote, now) = (le(&wrote), le(&now));
    let pieces: Vec<(u64, usize)> = write.iter().map(|f| (f.gpa, f.len)).collect();
    let history = log.history(entered, &pieces, now);
    for (insn, gva) in code.candidates(&regs) {
        // Each fragment where the operand is, a page at a time.
        let mut at = gva;
        let lands = write.iter().all(|f| {
            let hit = code.paging.translate(mem, at).is_some_and(|t| t.gpa == f.gpa);
            at = at.wrapping_add(f.len as u64);
            hit
        });
        if insn.size != size || !lands {
            continue;
        }
        // Only `adc` and `sbb` care which.
        let carries = match (insn.uses_carry(), carry_before(before, &regs, insn.len)) {
            (false, _) | (true, Some(false)) => &[false][..],
            (true, Some(true)) => &[true],
            (true, None) => &[false, true],
        };
        let mut fits = carries
            .iter()
            .filter(|&&carry| history.iter().any(|&then| insn.explains(&regs, wrote, then, carry)));
        let Some(&carry) = fits.next() else { continue };
        // Both, when the bytes held t and t + 1: `adc` read t with CF set or t + 1 without, and
        // which tells whether the other vCPU's write came first. Left plain, as before.
        if fits.next().is_some() {
            return Ok(None);
        }
        return Ok(Some(insn.redo(&regs, wrote, now, carry)));
    }
    Ok(None)
}

/// CF before an instruction `len` bytes long that left registers `post`, if the instruction
/// before it was the write to a protected page that left `before`: it starts where that one
/// ended, and every register but RIP and RFLAGS is the same, as an `adc` or `sbb` to memory
/// leaves them. An interrupt in between returns with the flags it found.
fn carry_before(before: Option<&kvm_regs>, post: &kvm_regs, len: usize) -> Option<bool> {
    const CF: u64 = 1;
    let before = before?;
    let start = post.rip.wrapping_sub(len as u64);
    let same = kvm_regs { rip: start, rflags: before.rflags, ..*post } == *before;
    same.then_some(before.rflags & CF != 0)
}

/// Handles a `KVM_EXIT_INTERNAL_ERROR`. An instruction KVM couldn't emulate is a `cmpxchg16b` on
/// a protected page, done here (returning the watch it hit, if any), or else the #UD it would
/// have raised itself in user code. Any other internal error, or one in the kernel, is an error.
fn emulation_failed<W: Write>(
    fd: &mut VcpuFd,
    mem: &mut GuestMemory,
    bus: &Bus<W>,
) -> Result<Option<u64>> {
    const UD: u8 = 6;
    const GP: u8 = 13;
    // SAFETY: KVM fills `internal` for this exit.
    let internal = unsafe { fd.get_kvm_run().__bindgen_anon_1.internal };
    let data = &internal.data[..(internal.ndata as usize).min(internal.data.len())];
    let unhandled =
        || Error::UnhandledExit(format!("internal error {}: {data:x?}", internal.suberror));
    if internal.suberror != KVM_INTERNAL_ERROR_EMULATION {
        return Err(unhandled());
    }
    let (vector, error_code) = match cmpxchg16b(fd, mem, bus)? {
        Wide::Done(hit) => return Ok(hit),
        Wide::Misaligned => (GP, Some(0)),
        Wide::Other => (UD, None),
    };
    if fd.get_sregs()?.cs.selector & 3 == 0 {
        return Err(unhandled());
    }
    let mut events = fd.get_vcpu_events()?;
    events.exception.injected = 1;
    events.exception.nr = vector;
    events.exception.has_error_code = error_code.is_some().into();
    events.exception.error_code = error_code.unwrap_or(0);
    fd.set_vcpu_events(&events)?;
    Ok(None)
}

/// What `cmpxchg16b` made of an instruction KVM couldn't emulate.
enum Wide {
    /// It was one, on RAM, and is done: here's the watch it hit, if any.
    Done(Option<u64>),
    /// It was one, on an address that isn't 16-byte aligned: a #GP.
    Misaligned,
    /// It wasn't, or not on RAM.
    Other,
}

/// Does the `cmpxchg16b` at the vCPU's RIP, if that's what's there, on RAM. Atomically: every
/// write to a protected page goes through us under the lock on `bus.debug`, which this holds
/// from reading the old value to writing the new one. A watch on those bytes stops after it
/// whether the compare succeeded or not, as a CPU writes them back unchanged on a mismatch.
fn cmpxchg16b<W: Write>(fd: &mut VcpuFd, mem: &mut GuestMemory, bus: &Bus<W>) -> Result<Wide> {
    const EFER_LMA: u64 = 1 << 10;
    let regs = fd.get_regs()?;
    let s = fd.get_sregs()?;
    // It takes REX.W: 64-bit code only.
    if s.efer & EFER_LMA == 0 || s.cs.l == 0 {
        return Ok(Wide::Other);
    }
    let paging = Paging::from_registers(s.cr3, s.cr4);
    let code = read_after(&paging, mem, regs.rip, locked::MAX_LEN);
    let Some(insn) = locked::decode(&code, locked::Mode::Long).filter(|i| i.is_cmpxchg16b()) else {
        return Ok(Wide::Other);
    };
    let mut pre = regs;
    pre.rip = regs.rip.wrapping_add(insn.len as u64);
    let bases = [s.es.base, s.cs.base, s.ss.base, s.ds.base, s.fs.base, s.gs.base];
    let gva = insn.address(&pre, &bases, locked::Mode::Long);
    if gva % 16 != 0 {
        return Ok(Wide::Misaligned);
    }
    // Aligned, so all on one page.
    let Some(gpa) = paging.translate(mem, gva).map(|t| t.gpa) else { return Ok(Wide::Other) };
    if !mem.contains(gpa, 16) {
        return Ok(Wide::Other);
    }
    let mut debug = locked(&bus.debug);
    let mut now = [0; 16];
    mem.read(gpa, &mut now)?;
    let (store, post) = insn.cmpxchg16b(&pre, u128::from_le_bytes(now));
    if let Some(value) = store {
        debug.write(&bus.writes, gpa, &value.to_le_bytes(), mem, &cr3(fd))?;
    }
    let hit = debug.watches.hit(gpa, 16);
    drop(debug);
    fd.set_regs(&post)?;
    Ok(Wide::Done(hit))
}

/// Up to `n` bytes of guest memory from virtual address `start` on: as many as are mapped to
/// RAM there.
fn read_after(paging: &Paging, mem: &GuestMemory, start: u64, n: usize) -> Vec<u8> {
    let mut code = Vec::new();
    let mut at = start;
    let end = start.saturating_add(n as u64);
    // A page at a time: the bytes may span two.
    while at < end {
        let to = (at | 0xfff).saturating_add(1).min(end);
        let mut chunk = vec![0; (to - at) as usize];
        let Some(t) = paging.translate(mem, at) else { break };
        if mem.read(t.gpa, &mut chunk).is_err() {
            break;
        }
        code.extend(chunk);
        at = to;
    }
    code
}

/// Up to `n` bytes of guest memory right before virtual address `end`: as many as are mapped
/// to RAM there.
fn read_before(paging: &Paging, mem: &GuestMemory, end: u64, n: usize) -> Vec<u8> {
    let start = end.saturating_sub(n as u64);
    let mut code = Vec::new();
    let mut at = end;
    // A page at a time: the bytes may span two.
    while at > start {
        let from = ((at - 1) & !0xfff).max(start);
        let mut chunk = vec![0; (at - from) as usize];
        let Some(t) = paging.translate(mem, from) else { break };
        if mem.read(t.gpa, &mut chunk).is_err() {
            break;
        }
        chunk.extend(code);
        code = chunk;
        at = from;
    }
    code
}

/// Maps `region` of guest RAM into the guest as KVM memory slot `slot`.
fn map_region(vm: &VmFd, mem: &GuestMemory, slot: u32, region: Region) -> Result<()> {
    let host = mem.host_ptr(region.gpa, region.size as usize, false);
    let host = host.unwrap_or_else(|_| panic!("{region:?} isn't in one piece of RAM"));
    let mapping = kvm_userspace_memory_region {
        slot,
        flags: if region.read_only { KVM_MEM_READONLY } else { 0 },
        guest_phys_addr: region.gpa,
        memory_size: region.size,
        userspace_addr: host as u64,
    };
    // SAFETY: the region lies inside the RAM mapping (checked above), which outlives the VM
    // (see the field order of `Vm`).
    unsafe { vm.set_user_memory_region(mapping)? };
    Ok(())
}

/// Finishes the instruction behind an MMIO exit without running the guest any further, so its
/// state is final before a debugger reads or changes it. This is KVM's documented use of
/// `immediate_exit`: KVM_RUN completes pending work, then returns EINTR.
///
/// Completing a string instruction (`rep stos`, `rep movs`) can run its remaining iterations,
/// and each write to a protected page exits again; those are done here too.
fn complete_mmio(
    vcpu: &mut VcpuFd,
    mem: &mut GuestMemory,
    debug: &Mutex<Debugging>,
    writes: &AtomicU64,
) -> Result<()> {
    vcpu.set_kvm_immediate_exit(1);
    let vcpu_cr3 = cr3(vcpu);
    let result = loop {
        match vcpu.run() {
            Err(e) if e.errno() == libc::EINTR => break Ok(()),
            Err(e) => break Err(e.into()),
            Ok(VcpuExit::MmioWrite(gpa, data)) if mem.contains(gpa, 1) => {
                if let Err(e) = locked(debug).write(writes, gpa, data, mem, &vcpu_cr3) {
                    break Err(e.into());
                }
            }
            Ok(VcpuExit::MmioRead(_, data)) => data.fill(0xff),
            Ok(VcpuExit::MmioWrite(..)) => {}
            Ok(exit) => {
                break Err(Error::UnhandledExit(format!("{exit:?} while completing a write")));
            }
        }
    };
    vcpu.set_kvm_immediate_exit(0);
    result
}

impl<W: Write> Bus<W> {
    /// Handles an `out`; returns an exit reason if the write asked to reset the machine.
    fn port_out(&self, port: u16, data: &[u8]) -> Result<Option<ExitReason>> {
        for (port, &byte) in ports_from(port).zip(data) {
            if Serial::<W>::covers(port) {
                let mut com1 = lock(&self.com1);
                com1.uart.write(port, byte)?;
                com1.sync_irq(&self.vm)?;
            } else if Rtc::covers(port) {
                locked(&self.rtc).write(port, byte);
            } else if (port == I8042_COMMAND && byte == I8042_PULSE_RESET)
                || (port == RESET_CONTROL && byte & RESET_CONTROL_RESET != 0)
            {
                return Ok(Some(ExitReason::Reset));
            } else if let Some(kbc) = self.keyboard.get().filter(|_| I8042::covers(port)) {
                let mut kbc = lock_kbc(kbc);
                kbc.controller.write(port, byte);
                kbc.sync_irq(&self.vm, false)?;
            }
        }
        Ok(None)
    }

    fn port_in(&self, port: u16, data: &mut [u8]) -> Result<()> {
        for (port, byte) in ports_from(port).zip(data.iter_mut()) {
            *byte = if Serial::<W>::covers(port) {
                let mut com1 = lock(&self.com1);
                let value = com1.uart.read(port);
                com1.sync_irq(&self.vm)?;
                value
            } else if Rtc::covers(port) {
                locked(&self.rtc).read(port)
            } else if let Some(kbc) = self.keyboard.get().filter(|_| I8042::covers(port)) {
                let mut kbc_state = lock_kbc(kbc);
                let value = kbc_state.controller.read(port);
                let was_quiet = kbc_state.quiet_until.is_some();
                kbc_state.sync_irq(&self.vm, port == i8042::DATA_PORT)?;
                if !was_quiet && kbc_state.quiet_until.is_some() {
                    kbc.gap.notify_one();
                }
                value
            } else {
                0xff // Unclaimed ports float high, like on a real ISA bus.
            };
        }
        Ok(())
    }

    /// Hands the UART the transmit writes KVM queued, oldest first. This must happen before the
    /// exit that ended `KVM_RUN` is handled, so that exit sees their effect, as the guest
    /// expects: otherwise the driver's status read after a burst would find the transmitter not
    /// yet empty and stop sending. `sync` updates the interrupt line afterwards.
    ///
    /// The ring stays locked until the UART has them all, so another vCPU's exit can't see the
    /// UART before the writes queued ahead of it.
    fn drain_serial_output(&self, sync: bool) -> Result<()> {
        let Some(ring) = &self.coalesced else { return Ok(()) };
        let mut ring = locked(ring);
        let Some(first) = ring.pop() else { return Ok(()) };
        let mut com1 = lock(&self.com1);
        for write in std::iter::once(first).chain(std::iter::from_fn(|| ring.pop())) {
            // Only COM1's data port is registered, as single bytes.
            for (port, &byte) in ports_from(write.addr as u16).zip(write.data()) {
                if Serial::<W>::covers(port) {
                    com1.uart.write(port, byte)?;
                }
            }
        }
        if sync {
            com1.sync_irq(&self.vm)?;
        }
        Ok(())
    }
}

/// Ports touched by a multi-byte access starting at `port`; wraps at 0xffff instead of panicking.
fn ports_from(port: u16) -> impl Iterator<Item = u16> {
    (0..).map(move |i| port.wrapping_add(i))
}

/// Adjusts the host's CPUID for vCPU `id` of `cpus`: its APIC ID, the "running under a
/// hypervisor" bit Linux checks before looking for KVM's paravirtual features, a feature KVM
/// reports without the feature it depends on (on AMD hosts), and a topology of one package with
/// a core per vCPU and a thread per core, in place of the host's.
fn patch_cpuid(cpuid: &mut CpuId, id: usize, cpus: usize, dedicated: bool) -> Result<()> {
    if dedicated {
        let features = cpuid.as_mut_slice().iter_mut().find(|e| e.function == CPUID_KVM_FEATURES);
        features.ok_or(Error::NoDedicatedCpus)?.edx |= KVM_HINTS_REALTIME;
    }
    let (id, cpus) = (id as u32, cpus as u32);
    // The bits of the APIC ID that number cores within the package.
    let core_bits = cpus.next_power_of_two().trailing_zeros();
    // Extended topology, a level per subleaf: EAX is how far to shift the APIC ID to get past
    // the level, EBX how many logical processors it has, ECX the level type and subleaf, EDX
    // the x2APIC ID. The level after the last is all zeros. KVM lists only an empty subleaf 0,
    // for the VMM to fill in.
    let leaves: Vec<u32> = [0xb, 0x1f]
        .into_iter()
        .filter(|&f| cpuid.as_slice().iter().any(|e| e.function == f))
        .collect();
    cpuid.retain(|e| !leaves.contains(&e.function));
    for &function in &leaves {
        let levels =
            [(0, 1, TOPOLOGY_SMT << 8), (core_bits, cpus, TOPOLOGY_CORE << 8 | 1), (0, 0, 2)];
        for (index, (eax, ebx, ecx)) in (0..).zip(levels) {
            let flags = KVM_CPUID_FLAG_SIGNIFCANT_INDEX;
            let entry = kvm_cpuid_entry2 {
                function,
                index,
                flags,
                eax,
                ebx,
                ecx,
                edx: id,
                ..Default::default()
            };
            cpuid.push(entry).map_err(|_| Error::CpuidFull)?;
        }
    }
    for entry in cpuid.as_mut_slice() {
        match entry.function {
            0x1 => {
                // Bits 16 to 23: logical processors in the package. 24 to 31: the APIC ID.
                entry.ebx = (entry.ebx & 0xffff) | (cpus << 16) | (id << 24);
                entry.ecx |= CPUID_HYPERVISOR;
            }
            0x7 if entry.index == 0 && entry.edx & CPUID_7_EDX_SPEC_CTRL == 0 => {
                entry.edx &= !CPUID_7_EDX_SPEC_CTRL_SSBD;
            }
            // AMD: ECX bits 0 to 7 are the cores in the package less one, 12 to 15 the core bits.
            0x8000_0008 => entry.ecx = (entry.ecx & !0xf0ff) | (core_bits << 12) | (cpus - 1),
            // AMD: the APIC ID, the core ID with one thread per core, and one node, node 0.
            0x8000_001e => (entry.eax, entry.ebx, entry.ecx) = (id, id & 0xff, 0),
            _ => {}
        }
    }
    Ok(())
}

fn is_amd(cpuid: &CpuId) -> bool {
    cpuid.as_slice().iter().any(|e| e.function == 0 && [e.ebx, e.edx, e.ecx] == AMD_VENDOR)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_ram_keeps_breakpoints_out_of_the_way() {
        let mut mem = GuestMemory::new(PAGE_SIZE).unwrap();
        mem.write(0x100, &[0x55, 0x48, 0x89]).unwrap();
        let mut ram = DebugRam::plain(mem.clone());
        locked(&ram.debug).breakpoints.insert_sw(0x40_0101, 0x101, &mut mem).unwrap();
        // The guest runs into the int3, but a read sees the code it covers.
        let mut buf = [0; 3];
        mem.read(0x100, &mut buf).unwrap();
        assert_eq!(buf, [0x55, 0xcc, 0x89]);
        ram.read(0x100, &mut buf).unwrap();
        assert_eq!(buf, [0x55, 0x48, 0x89]);
        // A write goes under it, and is what comes back when it's removed.
        ram.write(0x100, &[1, 2, 3]).unwrap();
        mem.read(0x100, &mut buf).unwrap();
        assert_eq!(buf, [1, 0xcc, 3]);
        locked(&ram.debug).breakpoints.remove_sw(0x40_0101, &mut mem).unwrap();
        mem.read(0x100, &mut buf).unwrap();
        assert_eq!(buf, [1, 2, 3]);
    }

    #[test]
    fn debug_ram_logs_its_writes_to_protected_pages() {
        let page = PAGE_SIZE as u64;
        let mut mem = GuestMemory::new(2 * PAGE_SIZE).unwrap();
        mem.write(page - 4, &[1; 8]).unwrap();
        let mut ram = DebugRam::plain(mem.clone());
        // Off the protected pages: not a write a vCPU's locked instruction can race.
        ram.write(0x100, &[2; 4]).unwrap();
        assert_eq!(ram.writes.load(Ordering::Acquire), 0);

        locked(&ram.debug).protected.insert(page);
        // Across onto the protected page: one write, of which only that part is logged.
        ram.write(page - 4, &[3; 8]).unwrap();
        assert_eq!(ram.writes.load(Ordering::Acquire), 1);
        let debug = locked(&ram.debug);
        assert!(debug.writes.touched(0, page, 4));
        assert!(!debug.writes.touched(0, page - 4, 4));
        assert!(!debug.writes.touched(1, page, 4));
        assert_eq!(debug.writes.history(0, &[(page, 4)], 0x0303_0303), [0x0303_0303, 0x0101_0101]);
        drop(debug);
        let mut buf = [0; 8];
        mem.read(page - 4, &mut buf).unwrap();
        assert_eq!(buf, [3; 8]);
    }

    fn kvm_features(cpuid: &CpuId) -> u32 {
        let leaf = cpuid.as_slice().iter().find(|e| e.function == CPUID_KVM_FEATURES);
        leaf.expect("the leaf is still there").edx
    }

    #[test]
    fn hints_dedicated_vcpus_only_when_asked() {
        let leaf =
            kvm_cpuid_entry2 { function: CPUID_KVM_FEATURES, eax: 0x1fff, ..Default::default() };
        let base = CpuId::from_entries(&[leaf]).unwrap();
        let mut plain = base.clone();
        patch_cpuid(&mut plain, 0, 2, false).unwrap();
        assert_eq!(kvm_features(&plain), 0);
        let mut dedicated = base;
        patch_cpuid(&mut dedicated, 1, 2, true).unwrap();
        assert_eq!(kvm_features(&dedicated), KVM_HINTS_REALTIME);
        let mut none = CpuId::from_entries(&[]).unwrap();
        assert!(matches!(patch_cpuid(&mut none, 0, 1, true), Err(Error::NoDedicatedCpus)));
    }

    /// Reads a byte from the controller as the guest's interrupt handler does.
    fn read_data(kbc: &mut Kbc, now: Instant) -> [Option<bool>; 2] {
        kbc.controller.read(i8042::COMMAND_PORT);
        kbc.controller.read(i8042::DATA_PORT);
        kbc.line_changes(true, now)
    }

    #[test]
    fn waits_a_gap_after_each_byte_before_the_next_interrupt() {
        let mut kbc = Kbc::new();
        let t = Instant::now();
        for code in [30, 31, 32] {
            assert!(kbc.controller.key(code, true));
        }
        assert_eq!(kbc.line_changes(false, t), [Some(true), None]);
        // The first byte read: the line drops, and stays down through the gap, even as keys
        // come in.
        assert_eq!(read_data(&mut kbc, t), [Some(false), None]);
        assert!(kbc.controller.key(33, true));
        assert_eq!(kbc.line_changes(false, t + KBC_BYTE_GAP / 2), [None, None]);
        assert_eq!(kbc.line_changes(false, t + KBC_BYTE_GAP), [Some(true), None]);
        assert_eq!(kbc.quiet_until, None);
        // A guest that polls reads through the gap; each read starts it again.
        let t = t + KBC_BYTE_GAP;
        assert_eq!(read_data(&mut kbc, t), [Some(false), None]);
        assert_eq!(read_data(&mut kbc, t + KBC_BYTE_GAP / 2), [None, None]);
        assert_eq!(kbc.line_changes(false, t + KBC_BYTE_GAP), [None, None]);
        assert_eq!(kbc.line_changes(false, t + KBC_BYTE_GAP * 3 / 2), [Some(true), None]);
        // The last byte read: no gap, as nothing waits, and the next key interrupts at once.
        assert_eq!(read_data(&mut kbc, t + KBC_BYTE_GAP * 2), [Some(false), None]);
        assert_eq!(kbc.quiet_until, None);
        assert!(kbc.controller.key(30, false));
        assert_eq!(kbc.line_changes(false, t + KBC_BYTE_GAP * 2), [Some(true), None]);
    }
}
