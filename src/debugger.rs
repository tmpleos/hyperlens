//! Runs a VM with a gdb server attached: gdb can connect at any time, which stops the guest, and
//! the guest runs freely again when gdb detaches or goes away. System call traces, given up
//! front or from gdb, print calls as the guest makes them, with or without gdb.
//!
//! vCPU 0 runs on the calling thread, which also handles every gdb packet; the other vCPUs run
//! on threads of their own, but only between `Vm::resume`s, so all VM state is touched from one
//! thread while the guest is stopped. gdb sees each vCPU as a thread. An acceptor thread and one
//! reader thread per connection turn socket input into `Event`s and kick the vCPUs out of
//! KVM_RUN when the guest has to stop.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, LineWriter, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::gdb::packet::{Decoder, Incoming, encode, to_hex};
use crate::gdb::regs::{CpuState, Dirty};
use crate::gdb::stub::{Action, Resume, StopReason, Stub, Target, TargetError};
use crate::memory::GuestMemory;
use crate::vm::{
    self, BP_VECTOR, Breakpoint, DB_VECTOR, DR6_SINGLE_STEP, ExitReason, HwBreakpoint, HwKind,
    Kicker, Vm,
};
use crate::vmi::monitor::{Poke, Ram};
use crate::vmi::seal::{self, Reporter};
use crate::vmi::{Cpu, Monitor};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The guest stopped by itself.
    Exited(ExitReason),
    /// gdb killed it.
    Killed,
}

/// When the guest first runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// Right away; gdb can attach later.
    Running,
    /// Stopped at the first instruction until gdb connects, like `qemu -s -S`.
    WaitForGdb,
}

/// System calls to trace, and to inject into, from the moment the guest runs its first program.
pub struct Trace {
    /// What `monitor trace-syscall` takes: `[-32|-64] CALLS [COMM|PID]`, if any.
    pub spec: Option<String>,
    /// What `monitor inject-syscall` takes, one each: `CALLS:error=ENOENT [COMM|PID]`.
    pub inject: Vec<String>,
    pub out: TraceOut,
    /// Count the calls instead of printing them, and print the counts when the guest ends.
    pub summary: bool,
    /// What `monitor trace-time` takes, like `-tt -T`, or nothing for lines without times.
    pub time: String,
}

/// Sealing the guest's kernel from the moment it runs its first program (see `vmi::seal`).
pub struct Sealing {
    /// Where the writes to sealed memory are reported.
    pub out: TraceOut,
    /// Whether the seal refuses writes instead of only reporting them: every write to the
    /// kernel's read-only data and IDT, and those to its code from outside `text_poke`.
    pub enforce: bool,
}

/// Where traced calls go.
pub enum TraceOut {
    /// hyperlens's standard error, between the guest's console output.
    Terminal,
    File(LineWriter<File>),
}

impl TraceOut {
    fn line(&mut self, line: &str) {
        match self {
            TraceOut::Terminal => eprint!("{line}\r\n"),
            TraceOut::File(f) => {
                if let Err(e) = writeln!(f, "{line}") {
                    note(&format!("writing the trace failed: {e}"));
                }
            }
        }
    }
}

/// Traces and injections waiting for the guest to start its first program.
struct PendingTrace {
    spec: Option<String>,
    inject: Vec<String>,
    time: String,
}

/// The seal on the guest's kernel.
struct SealState {
    out: TraceOut,
    enforce: bool,
    /// The writes not reported yet, once the seal is on.
    reporter: Option<Reporter>,
    /// Whether a `Flush` is on its way.
    flush_due: bool,
}

/// How often to look whether the guest has booted far enough to trace.
const BOOT_POLL: Duration = Duration::from_millis(20);

type ConnId = u64;

enum Event {
    Connected(ConnId, TcpStream),
    Packet(ConnId, Vec<u8>),
    Corrupt(ConnId),
    Interrupt(ConnId),
    Disconnected(ConnId),
    /// Time to look at the guest's boot again.
    Tick,
    /// Someone on another thread wants the vCPU's state, to find the guest's kernel.
    Cpu(Sender<Cpu>),
    /// Time to report the writes to sealed memory that have come to an end.
    Flush,
    /// Someone on another thread wants writes to this memory, for a watch (see `CpuProbe::tap`).
    Tap(Vec<vm::Seal>, Hits, Sender<Result<u64, String>>),
    /// That watch is over.
    Untap(u64),
}

/// A guest write to memory under a tap (see `CpuProbe::tap`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// The tap's number.
    pub tap: u64,
    /// Where the write starts, and the bytes it changed, from before and after: only those
    /// under the tap.
    pub gva: u64,
    pub old: Vec<u8>,
    pub new: Vec<u8>,
    /// The task that made it (`[bash 70]`), and the code it came from.
    pub who: String,
    pub from: String,
}

/// The most hits kept for a taker who hasn't taken them; the oldest go first.
pub const MAX_HITS: usize = 4096;

/// The hits on someone's taps: the vCPU loop adds them, and they take them.
#[derive(Clone, Default)]
pub struct Hits(Arc<Mutex<HitLog>>);

#[derive(Default)]
struct HitLog {
    hits: VecDeque<Hit>,
    dropped: u64,
}

impl Hits {
    fn push(&self, hit: Hit) {
        let mut log = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if log.hits.len() >= MAX_HITS {
            log.hits.pop_front();
            log.dropped += 1;
        }
        log.hits.push_back(hit);
    }

    /// The hits since the last call, oldest first, and how many went to make room meanwhile.
    pub fn take(&self) -> (Vec<Hit>, u64) {
        let mut log = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let dropped = std::mem::take(&mut log.dropped);
        (log.hits.drain(..).collect(), dropped)
    }
}

/// Memory under a tap, and whose hits they are.
struct Tap {
    id: u64,
    seals: Vec<vm::Seal>,
    hits: Hits,
}

/// Asks the vCPU loop for the state introspection needs, from another thread: the loop
/// answers between two runs of the guest, which goes on at once.
#[derive(Clone)]
pub struct CpuProbe {
    events: Sender<Event>,
    kicker: Kicker,
}

impl CpuProbe {
    /// The current vCPU's state, or `None` once the guest has ended.
    pub fn cpu(&self) -> Option<Cpu> {
        let (tx, rx) = mpsc::channel();
        self.events.send(Event::Cpu(tx)).ok()?;
        self.kicker.kick();
        // The loop drops the request unanswered if it ends first, or can't read the vCPU.
        rx.recv().ok()
    }

    /// Puts a tap on `seals`: from the next run of the guest on, every guest write to them is
    /// done, and added to `hits` with the number this returns, without stopping the guest for
    /// long, until `untap`. They're sealed as `--seal` seals the kernel (see `Vm::seal`).
    pub fn tap(&self, seals: Vec<vm::Seal>, hits: Hits) -> Result<u64, String> {
        let gone = |_| "the guest has ended".to_owned();
        let (tx, rx) = mpsc::channel();
        self.events.send(Event::Tap(seals, hits, tx)).map_err(|_| "the guest has ended")?;
        self.kicker.kick();
        rx.recv().map_err(gone)?
    }

    /// Takes a tap off.
    pub fn untap(&self, tap: u64) {
        if self.events.send(Event::Untap(tap)).is_ok() {
            self.kicker.kick();
        }
    }
}

/// Prints a status line; `\r\n` because the terminal may be in raw mode.
fn note(msg: &str) {
    eprint!("hyperlens: {msg}\r\n");
}

struct Session {
    id: ConnId,
    stream: TcpStream,
    stub: Stub,
    /// Whether the guest is stopped for gdb. When false it runs until a stop event.
    stopped: bool,
    /// Whether the current resume is a single step, so a step #DB is ours.
    stepping: bool,
}

impl Session {
    fn send(&mut self, payload: &str) -> io::Result<()> {
        self.stream.write_all(&encode(payload.as_bytes()))
    }

    /// Tells gdb the guest stopped, because vCPU `cpu` came to `reason`.
    fn stop(&mut self, reason: StopReason, cpu: usize) -> io::Result<()> {
        self.stopped = true;
        let reply = self.stub.stopped(reason, cpu + 1);
        self.send(&reply)
    }
}

/// The VM as the stub sees it.
struct VmTarget<'a, W: Write>(&'a mut Vm<W>, &'a mut Monitor);

fn target_error(e: vm::Error) -> TargetError {
    match e {
        vm::Error::Unmapped(_) => TargetError::Unmapped,
        vm::Error::Breakpoint(_) => TargetError::Refused,
        other => {
            note(&format!("gdb request failed: {other}"));
            TargetError::Failed
        }
    }
}

impl<W: Write> Ram for Vm<W> {
    fn memory(&self) -> &GuestMemory {
        Vm::memory(self)
    }

    fn read(&self, gpa: u64, buf: &mut [u8]) -> Result<(), String> {
        self.read_physical(gpa, buf).map_err(|e| e.to_string())
    }

    fn write(&mut self, gpa: u64, data: &[u8]) -> Result<(), String> {
        self.write_physical(gpa, data).map_err(|e| e.to_string())
    }
}

impl<W: Write> Target for VmTarget<'_, W> {
    fn cpu_state(&mut self) -> Result<CpuState, TargetError> {
        self.0.cpu_state().map_err(target_error)
    }

    fn set_cpu_state(&mut self, state: &CpuState, dirty: Dirty) -> Result<(), TargetError> {
        self.0.set_cpu_state(state, dirty).map_err(target_error)
    }

    fn read_memory(&mut self, addr: u64, buf: &mut [u8]) -> Result<usize, TargetError> {
        self.0.read_virtual(addr, buf).map_err(target_error)
    }

    fn write_memory(&mut self, addr: u64, data: &[u8]) -> Result<(), TargetError> {
        self.0.write_virtual(addr, data).map_err(target_error)
    }

    fn insert_breakpoint(&mut self, bp: Breakpoint) -> Result<(), TargetError> {
        self.0.insert_breakpoint(bp).map_err(target_error)
    }

    fn remove_breakpoint(&mut self, bp: Breakpoint) -> Result<(), TargetError> {
        self.0.remove_breakpoint(bp).map_err(target_error)
    }

    fn monitor(&mut self, command: &str) -> String {
        let mut out = match self.0.introspection_cpu() {
            Ok(cpu) => self.1.run(&mut *self.0, &cpu, command),
            Err(e) => return format!("error: reading the vCPU failed: {e}\n"),
        };
        // The command may have added or removed system call breakpoints.
        if let Err(e) = self.0.set_own_breakpoints(&self.1.breakpoints()) {
            out.push_str(&format!("error: placing the system call breakpoint failed: {e}\n"));
        }
        out
    }

    fn threads(&self) -> usize {
        self.0.cpus()
    }

    fn thread(&self) -> usize {
        self.0.current_cpu() + 1
    }

    fn select_thread(&mut self, thread: usize) -> bool {
        thread > 0 && self.0.select_cpu(thread - 1)
    }
}

fn spawn_acceptor(listener: TcpListener, events: Sender<Event>, kicker: Kicker) {
    std::thread::spawn(move || {
        for (id, stream) in (1..).zip(listener.incoming()) {
            let Ok(stream) = stream else { continue };
            let _ = stream.set_nodelay(true);
            let Ok(reader) = stream.try_clone() else { continue };
            if events.send(Event::Connected(id, stream)).is_err() {
                return; // The VM is gone.
            }
            kicker.kick();
            let (events, kicker) = (events.clone(), kicker.clone());
            std::thread::spawn(move || read_connection(id, reader, &events, &kicker));
        }
    });
}

fn read_connection(id: ConnId, mut stream: TcpStream, events: &Sender<Event>, kicker: &Kicker) {
    let mut decoder = Decoder::default();
    let mut buf = [0u8; 4096];
    let mut incoming = Vec::new();
    loop {
        let n = match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        decoder.feed(&buf[..n], &mut incoming);
        for item in incoming.drain(..) {
            let (event, kick) = match item {
                Incoming::Packet(p) => (Event::Packet(id, p), false),
                Incoming::Corrupt => (Event::Corrupt(id), false),
                Incoming::Interrupt => (Event::Interrupt(id), true),
            };
            if events.send(event).is_err() {
                return;
            }
            if kick {
                kicker.kick();
            }
        }
    }
    if events.send(Event::Disconnected(id)).is_ok() {
        kicker.kick();
    }
}

/// Sends `Tick`s until `done`, so the vCPU loop can watch the guest boot.
fn spawn_ticker(events: Sender<Event>, kicker: Kicker, done: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        while !done.load(Ordering::Relaxed) {
            std::thread::sleep(BOOT_POLL);
            if events.send(Event::Tick).is_err() {
                return;
            }
            kicker.kick();
        }
    });
}

/// Runs `vm` until the guest exits or gdb kills it, with a gdb server on `listener`, the
/// system calls in `trace` traced and the kernel sealed with `sealing`, each of them optional.
/// `Start::WaitForGdb` needs a listener. `probe` gets something other threads can ask for the
/// vCPU's state with, while this runs.
pub fn run<W: Write>(
    vm: &mut Vm<W>,
    listener: Option<TcpListener>,
    start: Start,
    trace: Option<Trace>,
    sealing: Option<Sealing>,
    probe: impl FnOnce(CpuProbe),
) -> vm::Result<Outcome> {
    assert!(listener.is_some() || start == Start::Running, "waiting for gdb needs a gdb server");
    let (tx, rx) = mpsc::channel();
    let kicker = vm.kicker();
    probe(CpuProbe { events: tx.clone(), kicker: kicker.clone() });
    let booted = Arc::new(AtomicBool::new(false));
    if trace.is_some() || sealing.is_some() {
        spawn_ticker(tx.clone(), kicker.clone(), booted.clone());
    }
    if let Some(listener) = listener {
        spawn_acceptor(listener, tx.clone(), kicker.clone());
    }
    let (pending_trace, trace_out, summary) = match trace {
        Some(t) => {
            let pending = PendingTrace { spec: t.spec, inject: t.inject, time: t.time };
            (Some(pending), t.out, t.summary)
        }
        None => (None, TraceOut::Terminal, false),
    };
    let seal = sealing.map(|s| SealState {
        out: s.out,
        enforce: s.enforce,
        reporter: None,
        flush_due: false,
    });
    let mut debugger = Debugger {
        vm,
        rx,
        events: tx,
        kicker: kicker.clone(),
        session: None,
        monitor: Monitor::default(),
        own_stop: None,
        stepping_over: None,
        pending_trace,
        boot_hook: None,
        trace_out,
        summary,
        seal,
        kernel_seals: Vec::new(),
        taps: Vec::new(),
        next_tap: 1,
        booted: booted.clone(),
    };
    let result = debugger.run(start);
    // What the guest wrote to sealed memory last, the ending cut short.
    if let Err(e) = debugger.take_tampers() {
        note(&format!("reading the vCPUs for the seal failed: {e}"));
    }
    debugger.flush_tampers(true);
    if summary {
        for line in debugger.monitor.summary().lines() {
            debugger.trace_out.line(line);
        }
    }
    booted.store(true, Ordering::Relaxed);
    // The acceptor, reader and ticker threads outlive this call; their kicks must stop here.
    kicker.retire();
    result
}

struct Debugger<'a, W: Write> {
    vm: &'a mut Vm<W>,
    rx: Receiver<Event>,
    /// For events to itself, later: `Flush`.
    events: Sender<Event>,
    kicker: Kicker,
    session: Option<Session>,
    /// Kept across gdb sessions: finding the kernel takes a moment, and it doesn't move.
    monitor: Monitor,
    /// The vCPU that last stopped on one of hyperlens's own `int3`s, which it must step over
    /// before it runs on, whichever vCPU gdb has selected meanwhile.
    own_stop: Option<usize>,
    /// While a vCPU runs the instruction under one of hyperlens's own `int3`s: the `int3`'s
    /// physical address, and the vCPU gdb had selected, to select again afterwards.
    stepping_over: Option<(u64, usize)>,
    /// Traces to start once the guest runs its first program.
    pending_trace: Option<PendingTrace>,
    /// The hardware breakpoint on the function that starts the guest's first program, once
    /// the kernel is found, while traces or the seal wait for it.
    boot_hook: Option<HwBreakpoint>,
    trace_out: TraceOut,
    /// Whether traced calls are only counted, not printed.
    summary: bool,
    seal: Option<SealState>,
    /// The kernel's areas under the seal, once it's on.
    kernel_seals: Vec<vm::Seal>,
    /// Other threads' taps (see `CpuProbe::tap`), and the next one's number.
    taps: Vec<Tap>,
    next_tap: u64,
    /// Set once the guest has booted far enough, which stops the ticker.
    booted: Arc<AtomicBool>,
}

impl<W: Write> Debugger<'_, W> {
    fn run(&mut self, start: Start) -> vm::Result<Outcome> {
        if start == Start::WaitForGdb {
            while self.session.is_none() {
                let event = self.rx.recv().expect("the acceptor thread never exits");
                self.on_event_running(event)?;
            }
        }
        loop {
            if self.session.as_ref().is_some_and(|s| s.stopped) {
                let event = self.rx.recv().expect("the acceptor thread never exits");
                if let Some(outcome) = self.on_event_stopped(event)? {
                    return Ok(outcome);
                }
                continue;
            }
            // A kick that ended a resume returning something else, such as one of our own
            // `int3`s, left its event queued: handle it now, or the guest runs on without it.
            if let Some(outcome) = self.drain_events()? {
                return Ok(outcome);
            }
            if self.session.as_ref().is_some_and(|s| s.stopped) {
                continue;
            }
            self.step_over_own_breakpoint()?;
            // The vCPU gdb has selected; while one steps over our `int3`, the one it had before.
            let selected = self.stepping_over.map_or(self.vm.current_cpu(), |(_, cpu)| cpu);
            let event = self.vm.resume()?;
            self.take_tampers()?;
            // A tripwire on a followed watch's page tables: the kernel changed one, so the
            // watch catches up with the memory before anything else.
            if let vm::Event::Debug(d) = event
                && d.exception == DB_VECTOR
                && self.vm.is_tripwire(d.dr6)
            {
                self.vm.follow_watches()?;
            }
            if self.finish_step_over(&event)? {
                // Finishing an emulated write may have absorbed a kick: look for its event.
                if let Some(outcome) = self.drain_events()? {
                    return Ok(outcome);
                }
                continue;
            }
            match event {
                vm::Event::Exit(reason) => {
                    if let Some(s) = &mut self.session {
                        let code = if reason == ExitReason::Shutdown { 1 } else { 0 };
                        let _ = s.send(&format!("W{code:02x}"));
                    }
                    return Ok(Outcome::Exited(reason));
                }
                // Kicked: whoever kicked queued an event first. None means a stray signal.
                vm::Event::Interrupted => {
                    if let Some(outcome) = self.drain_events()? {
                        return Ok(outcome);
                    }
                }
                vm::Event::Debug(debug) => {
                    self.on_debug_exit(debug.exception, debug.pc, debug.dr6)?
                }
                vm::Event::Watch(addr) => {
                    self.stop(StopReason::Watchpoint { kind: vm::HwKind::Write, addr })?
                }
                // Taken above.
                vm::Event::Tampered => {}
                vm::Event::Stepped => {
                    if self.session.as_ref().is_some_and(|s| s.stepping) {
                        self.stop(StopReason::Step)?;
                    }
                }
            }
            // A stop gdb doesn't hear about, such as one of our own `int3`s for a system call no
            // breakpoint wants, made its vCPU the current one; gdb's goes back, so the next stop
            // gdb does hear about, a Ctrl-C say, names the thread gdb expects.
            if !self.session.as_ref().is_some_and(|s| s.stopped) {
                self.vm.select_cpu(selected);
            }
        }
    }

    /// Before the guest runs on: if the vCPU that stopped on one of hyperlens's own `int3`s
    /// would start on it again, which gdb doesn't step over for us, run that one instruction
    /// with its real first byte back, the other vCPUs stopped so none of them misses it.
    fn step_over_own_breakpoint(&mut self) -> vm::Result<()> {
        let Some(cpu) = self.own_stop.take() else { return Ok(()) };
        if !self.vm.has_own_breakpoints() {
            return Ok(());
        }
        let selected = self.vm.current_cpu();
        self.vm.select_cpu(cpu);
        let rip = self.vm.regs()?.rip;
        match self.vm.lift_own_breakpoint(rip)? {
            Some(gpa) => {
                self.vm.arm_debugging(true)?;
                self.stepping_over = Some((gpa, selected));
            }
            None => {
                self.vm.select_cpu(selected);
            }
        }
        Ok(())
    }

    /// After a step over our `int3`: plants it again and restores gdb's selection and arming.
    /// Returns true if the exit was only that step, and the guest should go on as gdb asked.
    fn finish_step_over(&mut self, event: &vm::Event) -> vm::Result<bool> {
        let Some((gpa, selected)) = self.stepping_over.take() else { return Ok(false) };
        self.vm.replant_breakpoint(gpa)?;
        let cpu = self.vm.current_cpu();
        let stepping = self.session.as_ref().is_some_and(|s| s.stepping);
        // If gdb was stepping that same vCPU, the instruction stepped over was gdb's step.
        let gdbs_step = stepping && cpu == selected;
        let done = match event {
            vm::Event::Debug(d) => {
                d.exception == DB_VECTOR
                    && d.dr6 & DR6_SINGLE_STEP != 0
                    && self.vm.hw_breakpoint_hit(d.dr6).is_none()
            }
            vm::Event::Stepped => true,
            _ => false,
        };
        if !done {
            // Stopped before the instruction ran, by a kick say: the next resume tries again.
            self.own_stop = Some(cpu);
        }
        self.vm.select_cpu(selected);
        self.vm.arm_debugging(stepping)?;
        Ok(done && !gdbs_step)
    }

    /// One of hyperlens's own `int3`s: at a system call entry function, stops if a breakpoint
    /// wants this call and notes it if a trace does; where the entry functions return, prints
    /// a traced call with its result. Otherwise the guest runs on.
    fn on_syscall_breakpoint(&mut self, pc: u64) -> vm::Result<()> {
        // `do_exit(code)` and `wake_up_new_task(child)` take what matters first.
        if self.monitor.is_exit_hook(pc) || self.monitor.is_fork_hook(pc) {
            let rdi = self.vm.regs()?.rdi;
            let cpu = self.vm.introspection_cpu()?;
            if self.monitor.is_fork_hook(pc) {
                self.monitor.task_fork(self.vm.memory(), &cpu, rdi);
                return Ok(());
            }
            for line in self.monitor.task_exit(self.vm.memory(), &cpu, rdi) {
                if !self.summary {
                    self.trace_out.line(&line);
                }
            }
            return Ok(());
        }
        if self.monitor.is_return_site(pc) {
            if self.monitor.has_pending() {
                let cpu = self.vm.introspection_cpu()?;
                let ret = self.monitor.syscall_return(self.vm.memory(), &cpu);
                self.poke(&ret.pokes)?;
                if let Some(line) = ret.line
                    && !self.summary
                {
                    self.trace_out.line(&line);
                }
            }
            return Ok(());
        }
        let regs = self.vm.regs()?;
        // Every entry function takes `struct pt_regs *regs` first, and `do_syscall_64` the
        // number second.
        if !self.monitor.may_stop(pc, regs.rsi) {
            return Ok(());
        }
        let cpu = self.vm.introspection_cpu()?;
        let hit =
            self.monitor.syscall_hit(self.vm.memory(), &cpu, pc, regs.rdi, regs.rsi, regs.rsp);
        self.poke(&hit.skip)?;
        if hit.new_site {
            self.vm.set_own_breakpoints(&self.monitor.breakpoints())?;
        }
        if let Some(line) = &hit.trace
            && !self.summary
        {
            self.trace_out.line(line);
        }
        let (Some(text), Some(session)) = (hit.stop, &mut self.session) else { return Ok(()) };
        let sent = session
            .send(&format!("O{}", to_hex(text.as_bytes())))
            .and_then(|()| session.stop(StopReason::Syscall, self.vm.current_cpu()));
        if sent.is_err() {
            self.end_session()?;
        }
        Ok(())
    }

    /// Makes the changes an injection asks for, to the vCPU stopped at a system call's entry or
    /// return, or to the kernel's memory.
    fn poke(&mut self, pokes: &[Poke]) -> vm::Result<()> {
        for &poke in pokes {
            match poke {
                Poke::Arg1(value) => {
                    let mut regs = self.vm.regs()?;
                    regs.rsi = value;
                    self.vm.set_regs(&regs)?;
                }
                Poke::Kernel { addr, value } => {
                    if let Err(e) = self.vm.write_virtual(addr, &value.to_le_bytes()) {
                        note(&format!("injecting into a system call failed: {e}"));
                    }
                }
            }
        }
        Ok(())
    }

    fn on_debug_exit(&mut self, exception: u32, pc: u64, dr6: u64) -> vm::Result<()> {
        let hook = self.boot_hook;
        if exception == DB_VECTOR && hook.is_some() && self.vm.hw_breakpoint_hit(dr6) == hook {
            let cpu = self.vm.introspection_cpu()?;
            return self.on_userspace(&cpu);
        }
        let reason = match exception {
            BP_VECTOR if self.vm.is_sw_breakpoint(pc) => Some(StopReason::SoftwareBreakpoint),
            BP_VECTOR if self.vm.is_own_breakpoint(pc) => {
                self.own_stop = Some(self.vm.current_cpu());
                return self.on_syscall_breakpoint(pc);
            }
            DB_VECTOR => {
                let stepping = self.session.as_ref().is_some_and(|s| s.stepping);
                match self.vm.hw_breakpoint_hit(dr6) {
                    Some(bp) if bp.kind == vm::HwKind::Exec => Some(StopReason::HardwareBreakpoint),
                    Some(bp) => Some(StopReason::Watchpoint { kind: bp.kind, addr: bp.addr }),
                    None if stepping && dr6 & DR6_SINGLE_STEP != 0 => Some(StopReason::Step),
                    // Only a tripwire, which the loop has handled.
                    None if self.vm.is_tripwire(dr6) => return Ok(()),
                    None => None,
                }
            }
            _ => None,
        };
        match (reason, &mut self.session) {
            (Some(reason), Some(_)) => self.stop(reason)?,
            // Not ours: the guest's own int3 (Linux patches code with them) or debug trap.
            (_, session) => {
                let armed = match session {
                    Some(s) => Some(s.stepping),
                    // Traces, and waiting to start them or the seal, keep debugging on without
                    // gdb.
                    None => (self.vm.has_own_breakpoints() || hook.is_some()).then_some(false),
                };
                self.vm.reinject(exception, armed)?;
            }
        }
        Ok(())
    }

    /// Handles an event that arrived while the guest was running.
    /// Handles the events queued so far. Each goes by the state the guest is in when its turn
    /// comes: a gdb that connects and sends its first packet at once queues both, and once the
    /// connection has stopped the guest, the packet must be answered, not dropped as a packet
    /// to a running guest would be. Returns an outcome if gdb killed the guest.
    fn drain_events(&mut self) -> vm::Result<Option<Outcome>> {
        while let Ok(event) = self.rx.try_recv() {
            if self.session.as_ref().is_some_and(|s| s.stopped) {
                if let Some(outcome) = self.on_event_stopped(event)? {
                    return Ok(Some(outcome));
                }
            } else {
                self.on_event_running(event)?;
            }
        }
        Ok(None)
    }

    fn on_event_running(&mut self, event: Event) -> vm::Result<()> {
        match event {
            Event::Tick => self.watch_boot()?,
            Event::Flush => self.on_flush(),
            Event::Cpu(reply) => self.answer_cpu(&reply),
            Event::Tap(seals, hits, reply) => self.on_tap(seals, hits, &reply)?,
            Event::Untap(tap) => self.on_untap(tap)?,
            Event::Connected(id, stream) => self.on_connect(id, stream)?,
            Event::Interrupt(id) if self.is_current(id) => {
                let session = self.session.as_mut().expect("checked by is_current");
                if session.stop(StopReason::Interrupted, self.vm.current_cpu()).is_err() {
                    self.end_session()?;
                }
            }
            Event::Disconnected(id) if self.is_current(id) => {
                note("gdb disconnected; the guest runs on");
                self.end_session()?;
            }
            // In all-stop mode gdb only sends Ctrl-C while the target runs.
            _ => {}
        }
        Ok(())
    }

    /// Handles an event while the guest is stopped for gdb. Returns an outcome if gdb killed it.
    fn on_event_stopped(&mut self, event: Event) -> vm::Result<Option<Outcome>> {
        match event {
            Event::Tick => self.watch_boot()?,
            Event::Flush => self.on_flush(),
            Event::Cpu(reply) => self.answer_cpu(&reply),
            Event::Tap(seals, hits, reply) => self.on_tap(seals, hits, &reply)?,
            Event::Untap(tap) => self.on_untap(tap)?,
            Event::Connected(id, stream) => self.on_connect(id, stream)?,
            Event::Disconnected(id) if self.is_current(id) => {
                note("gdb disconnected; the guest runs on");
                self.end_session()?;
            }
            Event::Corrupt(id) if self.is_current(id) => {
                let session = self.session.as_mut().expect("checked by is_current");
                if session.stream.write_all(b"-").is_err() {
                    self.end_session()?;
                }
            }
            Event::Packet(id, packet) if self.is_current(id) => return self.on_packet(&packet),
            _ => {}
        }
        Ok(None)
    }

    fn on_packet(&mut self, packet: &[u8]) -> vm::Result<Option<Outcome>> {
        let session = self.session.as_mut().expect("only called with a session");
        if !session.stub.no_ack() && session.stream.write_all(b"+").is_err() {
            self.end_session()?;
            return Ok(None);
        }
        let action = session.stub.handle(packet, &mut VmTarget(self.vm, &mut self.monitor));
        let sent = match action {
            Action::Reply(reply) => session.send(&reply),
            Action::Replies(replies) => replies.iter().try_for_each(|r| session.send(r)),
            Action::Resume(resume) => {
                session.stepping = resume == Resume::Step;
                session.stopped = false;
                self.vm.arm_debugging(session.stepping)?;
                Ok(())
            }
            Action::Detach => {
                let _ = session.send("OK");
                note("gdb detached; the guest runs on");
                self.end_session()?;
                return Ok(None);
            }
            Action::Kill => {
                note("gdb killed the guest");
                self.end_session()?;
                return Ok(Some(Outcome::Killed));
            }
        };
        if sent.is_err() {
            self.end_session()?;
        }
        Ok(None)
    }

    /// Stops the guest for gdb, if one is attached, and tells it why the current vCPU stopped.
    fn stop(&mut self, reason: StopReason) -> vm::Result<()> {
        let Some(session) = &mut self.session else { return Ok(()) };
        if session.stop(reason, self.vm.current_cpu()).is_err() {
            self.end_session()?;
        }
        Ok(())
    }

    fn answer_cpu(&self, reply: &Sender<Cpu>) {
        match self.vm.introspection_cpu() {
            Ok(cpu) => {
                let _ = reply.send(cpu);
            }
            Err(e) => note(&format!("reading the vCPU failed: {e}")),
        }
    }

    fn is_current(&self, id: ConnId) -> bool {
        self.session.as_ref().is_some_and(|s| s.id == id)
    }

    fn on_connect(&mut self, id: ConnId, stream: TcpStream) -> vm::Result<()> {
        if self.session.is_some() {
            note("refused a second gdb connection");
            let _ = stream.shutdown(Shutdown::Both);
            return Ok(());
        }
        let peer = stream.peer_addr().map_or_else(|_| "?".into(), |a| a.to_string());
        note(&format!("gdb connected from {peer}; guest stopped"));
        // gdb's first questions (qSupported, then `?`) expect a stopped target.
        self.vm.arm_debugging(false)?;
        self.session =
            Some(Session { id, stream, stub: Stub::default(), stopped: true, stepping: false });
        Ok(())
    }

    /// Forgets the gdb connection and lets the guest run without gdb's breakpoints. System
    /// call traces stay.
    fn end_session(&mut self) -> vm::Result<()> {
        if let Some(session) = self.session.take() {
            let _ = session.stream.shutdown(Shutdown::Both);
            self.monitor.forget_breakpoints();
            self.vm.stop_debugging()?;
            // That took the boot hook out too; the next tick puts it back.
            self.boot_hook = None;
            if self.monitor.has_traces() {
                self.vm.set_own_breakpoints(&self.monitor.breakpoints())?;
                self.vm.arm_debugging(false)?;
            }
        }
        Ok(())
    }

    /// Whether traces or the seal still wait for the guest to boot.
    fn waiting_for_boot(&self) -> bool {
        self.pending_trace.is_some() || self.seal.as_ref().is_some_and(|s| s.reporter.is_none())
    }

    /// On a tick while traces or the seal wait for the guest to boot: once the kernel can be
    /// found, hooks the start of its first program, and starts them if that has already
    /// happened.
    fn watch_boot(&mut self) -> vm::Result<()> {
        if !self.waiting_for_boot() {
            return Ok(());
        }
        let cpu = self.vm.introspection_cpu()?;
        if self.monitor.userspace_started(self.vm.memory(), &cpu) {
            return self.on_userspace(&cpu);
        }
        if self.boot_hook.is_none()
            && let Some(addr) = self.monitor.boot_hook(self.vm.memory(), &cpu)
        {
            let hw = HwBreakpoint { addr, len: 1, kind: HwKind::Exec };
            // With every debug register taken by gdb, the ticks still catch the start.
            if self.vm.insert_breakpoint(Breakpoint::Hardware(hw)).is_ok() {
                self.boot_hook = Some(hw);
                self.rearm()?;
            }
        }
        Ok(())
    }

    /// As the guest starts its first program: before that the kernel can't be found, or still
    /// rewrites its own code. Starts the traces asked for up front, and seals the kernel once
    /// it has finished booting, which the ticks wait for if it hasn't yet.
    fn on_userspace(&mut self, cpu: &Cpu) -> vm::Result<()> {
        if let Some(hw) = self.boot_hook.take() {
            self.vm.remove_breakpoint(Breakpoint::Hardware(hw))?;
        }
        if let Some(pending) = self.pending_trace.take() {
            self.start_tracing(cpu, pending)?;
        }
        if self.seal.as_ref().is_some_and(|s| s.reporter.is_none()) {
            self.start_seal(cpu)?;
        }
        if !self.waiting_for_boot() {
            self.booted.store(true, Ordering::Relaxed);
        }
        self.rearm()
    }

    fn start_tracing(&mut self, cpu: &Cpu, pending: PendingTrace) -> vm::Result<()> {
        if !pending.time.is_empty() {
            let command = format!("trace-time {}", pending.time);
            let answer = self.monitor.run(&mut *self.vm, cpu, &command);
            if answer.starts_with("wrong") {
                note(answer.trim_end());
            }
        }
        let traces = pending.spec.iter().map(|spec| format!("trace-syscall {spec}"));
        let injections = pending.inject.iter().map(|spec| format!("inject-syscall {spec}"));
        for command in traces.chain(injections) {
            for line in self.monitor.run(&mut *self.vm, cpu, &command).lines() {
                note(line);
            }
        }
        self.vm.set_own_breakpoints(&self.monitor.breakpoints())
    }

    /// Seals the kernel's code, read-only data and IDT, if it has finished booting.
    fn start_seal(&mut self, cpu: &Cpu) -> vm::Result<()> {
        let mem = self.vm.memory();
        let Some(kernel) = self.monitor.kernel(mem, cpu) else { return Ok(()) };
        if !seal::system_running(kernel, mem) {
            return Ok(());
        }
        let areas = match seal::areas(kernel, mem) {
            Ok(areas) => areas,
            Err(e) => {
                note(&format!("can't seal the kernel: {e}"));
                self.seal = None;
                return Ok(());
            }
        };
        let enforce = self.seal.as_ref().is_some_and(|s| s.enforce);
        // Linux patches its own code through text_poke, in an address space of its own; it
        // leaves its read-only data and IDT alone once it runs.
        let text = match seal::text_poke_tables(kernel, mem) {
            Some(table) => vm::Refuse::OutsideAddressSpace(table),
            None => {
                if enforce {
                    note("can't find text_poke's address space: the kernel's code is only watched");
                }
                vm::Refuse::Never
            }
        };
        let refuse = |a: &seal::Area| match (enforce, a.name) {
            (false, _) => vm::Refuse::Never,
            (true, seal::TEXT) => text,
            (true, _) => vm::Refuse::Always,
        };
        self.kernel_seals = areas
            .iter()
            .map(|a| vm::Seal { gva: a.gva, gpa: a.gpa, len: a.len, refuse: refuse(a) })
            .collect();
        match self.vm.seal(self.all_seals()) {
            Ok(()) => {
                let mut sizes: Vec<(&str, u64)> = Vec::new();
                for a in &areas {
                    match sizes.iter_mut().find(|(name, _)| *name == a.name) {
                        Some((_, len)) => *len += a.len,
                        None => sizes.push((a.name, a.len)),
                    }
                }
                let what: Vec<String> = sizes
                    .iter()
                    .map(|(name, len)| format!("{name} ({} KiB)", len.div_ceil(1024)))
                    .collect();
                let how = if enforce { ", refusing writes" } else { "" };
                note(&format!("sealed {}{how}", what.join(", ")));
                let seal = self.seal.as_mut().expect("checked by the caller");
                seal.reporter = Some(Reporter::new(areas));
            }
            Err(e) => {
                note(&format!("can't seal the kernel: {e}"));
                self.seal = None;
                self.kernel_seals.clear();
            }
        }
        Ok(())
    }

    /// The kernel's sealed areas and every tap's memory.
    fn all_seals(&self) -> Vec<vm::Seal> {
        let taps = self.taps.iter().flat_map(|t| t.seals.iter().copied());
        self.kernel_seals.iter().copied().chain(taps).collect()
    }

    fn on_tap(
        &mut self,
        seals: Vec<vm::Seal>,
        hits: Hits,
        reply: &Sender<Result<u64, String>>,
    ) -> vm::Result<()> {
        let id = self.next_tap;
        self.next_tap += 1;
        self.taps.push(Tap { id, seals, hits });
        let answer = match self.vm.seal(self.all_seals()) {
            Ok(()) => Ok(id),
            Err(e @ vm::Error::Breakpoint(_)) => {
                self.taps.pop();
                Err(e.to_string())
            }
            Err(e) => return Err(e),
        };
        let _ = reply.send(answer);
        Ok(())
    }

    fn on_untap(&mut self, tap: u64) -> vm::Result<()> {
        let before = self.taps.len();
        self.taps.retain(|t| t.id != tap);
        if self.taps.len() < before {
            self.vm.seal(self.all_seals())?;
        }
        Ok(())
    }

    /// Takes the guest's writes to sealed memory from the vCPUs, each with the task that made
    /// it: those to taps go to their hits, and those to the kernel's seal have a `Flush` come
    /// once they may have ended.
    fn take_tampers(&mut self) -> vm::Result<()> {
        let tampers = self.vm.take_tampers();
        if tampers.is_empty() {
            return Ok(());
        }
        let selected = self.vm.current_cpu();
        let now = Instant::now();
        for (n, tamper) in tampers {
            self.vm.select_cpu(n);
            let cpu = self.vm.introspection_cpu()?;
            let mem = self.vm.memory();
            let Some(kernel) = self.monitor.kernel(mem, &cpu) else { continue };
            let (start, end) = (tamper.gpa, tamper.gpa + tamper.len as u64);
            let mut writer = None;
            // A tap sees what changed, and a refused write changed nothing.
            let taps = if tamper.refused { &[][..] } else { &self.taps[..] };
            for tap in taps {
                for s in &tap.seals {
                    let (lo, hi) = (start.max(s.gpa), end.min(s.gpa + s.len));
                    if lo >= hi {
                        continue;
                    }
                    let (who, from) = writer
                        .get_or_insert_with(|| seal::writer(kernel, mem, &cpu, tamper.rip))
                        .clone();
                    let bytes = (lo - start) as usize..(hi - start) as usize;
                    tap.hits.push(Hit {
                        tap: tap.id,
                        gva: s.gva + (lo - s.gpa),
                        old: tamper.before()[bytes.clone()].to_vec(),
                        new: tamper.after()[bytes].to_vec(),
                        who,
                        from,
                    });
                }
            }
            let sealed = self.kernel_seals.iter().any(|s| s.gpa < end && start < s.gpa + s.len);
            if let (true, Some(SealState { reporter: Some(reporter), .. })) =
                (sealed, &mut self.seal)
            {
                let write = seal::Write {
                    gva: tamper.gva,
                    old: tamper.before(),
                    new: tamper.after(),
                    rip: tamper.rip,
                    refused: tamper.refused,
                };
                reporter.record(kernel, mem, &cpu, write, now);
            }
        }
        self.vm.select_cpu(selected);
        self.schedule_flush();
        Ok(())
    }

    /// Has a `Flush` come once the writes so far may have ended, unless one is coming.
    fn schedule_flush(&mut self) {
        let Some(seal) = &mut self.seal else { return };
        if seal.flush_due || seal.reporter.as_ref().is_none_or(|r| r.is_empty()) {
            return;
        }
        seal.flush_due = true;
        let (events, kicker) = (self.events.clone(), self.kicker.clone());
        std::thread::spawn(move || {
            std::thread::sleep(seal::QUIET + seal::QUIET / 2);
            if events.send(Event::Flush).is_ok() {
                kicker.kick();
            }
        });
    }

    fn on_flush(&mut self) {
        if let Some(seal) = &mut self.seal {
            seal.flush_due = false;
        }
        self.flush_tampers(false);
        self.schedule_flush();
    }

    /// Reports the writes to sealed memory whose bursts have ended, or all of them.
    fn flush_tampers(&mut self, all: bool) {
        let Some(SealState { out, reporter: Some(reporter), .. }) = &mut self.seal else { return };
        if reporter.is_empty() {
            return;
        }
        // The kernel was found before anything was sealed.
        let Some(kernel) = self.monitor.found_kernel() else { return };
        for line in reporter.flush(kernel, self.vm.memory(), Instant::now(), all) {
            out.line(&line);
        }
    }

    /// Applies breakpoint changes made while the guest runs, keeping gdb's single-stepping.
    fn rearm(&mut self) -> vm::Result<()> {
        let stepping = self.session.as_ref().is_some_and(|s| s.stepping);
        self.vm.arm_debugging(stepping)
    }
}
