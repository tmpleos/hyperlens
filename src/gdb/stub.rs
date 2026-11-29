//! The command side of the GDB remote protocol, for one all-stop target with one or more
//! threads: a VM's vCPUs, numbered from 1 as gdb numbers threads.
//!
//! `Stub::handle` turns one packet into a reply or an action (resume, detach, kill). It works on
//! any `Target`, which keeps the protocol logic testable without KVM; `crate::debugger` drives it
//! against a real VM.

use std::fmt;

use super::packet::{from_hex, parse_hex, to_hex};
use super::regs::{self, CpuState, Dirty, RegError};
use crate::vm::{Breakpoint, HwBreakpoint, HwKind, MAX_WATCH_LEN};

/// gdb may send packets up to this size, and we keep replies within it.
pub const PACKET_SIZE: usize = 0x4000;
/// The most memory one `m` reply carries: two hex digits per byte, inside `PACKET_SIZE`.
const MAX_READ: usize = PACKET_SIZE / 2 - 16;
const SIGINT: u8 = 2;
const SIGTRAP: u8 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetError {
    /// The address isn't mapped in the guest (EFAULT to gdb).
    Unmapped,
    /// The request is valid but can't be done here, such as a fifth hardware breakpoint.
    Refused,
    /// Something failed underneath; it's logged, and gdb gets a generic error.
    Failed,
}

/// What the stub needs from the thing being debugged.
pub trait Target {
    fn cpu_state(&mut self) -> Result<CpuState, TargetError>;
    fn set_cpu_state(&mut self, state: &CpuState, dirty: Dirty) -> Result<(), TargetError>;
    /// Reads guest-virtual memory; returns how many bytes were readable before a fault.
    fn read_memory(&mut self, addr: u64, buf: &mut [u8]) -> Result<usize, TargetError>;
    fn write_memory(&mut self, addr: u64, data: &[u8]) -> Result<(), TargetError>;
    fn insert_breakpoint(&mut self, bp: Breakpoint) -> Result<(), TargetError>;
    fn remove_breakpoint(&mut self, bp: Breakpoint) -> Result<(), TargetError>;
    /// Runs a `monitor` command and returns the text to show.
    fn monitor(&mut self, command: &str) -> String;
    /// How many threads there are, numbered from 1.
    fn threads(&self) -> usize;
    /// The thread register access, memory translation and stepping are about.
    fn thread(&self) -> usize;
    /// Makes `thread` the current one. Returns false, changing nothing, if there's no such thread.
    fn select_thread(&mut self, thread: usize) -> bool;
}

/// Why the target last stopped, for stop replies and `?`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// The debugger just attached and stopped the target.
    Attached,
    /// gdb sent Ctrl-C.
    Interrupted,
    SoftwareBreakpoint,
    HardwareBreakpoint,
    /// A watched write (`HwKind::Write`) or access, at this address.
    Watchpoint {
        kind: HwKind,
        addr: u64,
    },
    Step,
    /// One of hyperlens's own breakpoints, which gdb doesn't know about: a plain SIGTRAP.
    Syscall,
}

/// A stop reply packet: `T` signal, the thread that stopped, and what it hit.
struct StopReply(StopReason, usize);

impl fmt::Display for StopReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let StopReply(reason, thread) = self;
        let signal = if *reason == StopReason::Interrupted { SIGINT } else { SIGTRAP };
        write!(f, "T{signal:02x}thread:{thread:x};")?;
        match reason {
            StopReason::SoftwareBreakpoint => write!(f, "swbreak:;"),
            StopReason::HardwareBreakpoint => write!(f, "hwbreak:;"),
            StopReason::Watchpoint { kind, addr } => {
                let kind = if *kind == HwKind::Write { "watch" } else { "awatch" };
                write!(f, "{kind}:{addr:x};")
            }
            StopReason::Attached
            | StopReason::Interrupted
            | StopReason::Step
            | StopReason::Syscall => Ok(()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resume {
    Continue,
    Step,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Reply(String),
    /// Several packets in a row, such as `O` console output followed by the final reply.
    Replies(Vec<String>),
    /// Run the target; the next reply is a stop reply when it stops.
    Resume(Resume),
    /// Reply `OK`, take every breakpoint out and let the target run on its own.
    Detach,
    /// Stop the target for good. gdb expects no reply.
    Kill,
}

fn reply(s: impl Into<String>) -> Action {
    Action::Reply(s.into())
}

fn ok() -> Action {
    reply("OK")
}

/// `E` error replies use errno values.
fn error(e: TargetError) -> Action {
    reply(match e {
        TargetError::Unmapped => "E0e", // EFAULT
        TargetError::Refused => "E16",  // EINVAL
        TargetError::Failed => "E05",   // EIO
    })
}

fn reg_error(e: RegError) -> Action {
    reply(match e {
        RegError::Unknown | RegError::BadValue => "E16",
        RegError::ReadOnly => "E01", // EPERM
    })
}

const BAD_PACKET: &str = "E16";

#[derive(Debug)]
pub struct Stub {
    no_ack: bool,
    last_stop: StopReason,
    /// The thread that stopped last.
    last_thread: usize,
    /// The thread `Hc` chose for the next `c` or `s`, if one.
    resume_thread: Option<usize>,
    target_xml: String,
}

impl Default for Stub {
    fn default() -> Self {
        Self {
            no_ack: false,
            last_stop: StopReason::Attached,
            last_thread: 1,
            resume_thread: None,
            target_xml: regs::target_xml(),
        }
    }
}

/// A thread ID in `H`, `T` and `vCont` packets: hex, `p<pid>.<tid>` with the multiprocess
/// extension, `0` for any thread or `-1` for all of them, both returned as `None`.
fn parse_thread(id: &str) -> Result<Option<usize>, ()> {
    let id = id.strip_prefix('p').map_or(Some(id), |rest| rest.split_once('.').map(|(_, t)| t));
    match id.ok_or(())? {
        "-1" | "0" => Ok(None),
        id => parse_hex(id).and_then(|t| usize::try_from(t).ok()).map(Some).ok_or(()),
    }
}

/// `E` reply for a thread that doesn't exist (ESRCH).
const NO_THREAD: &str = "E03";

impl Stub {
    /// Whether gdb turned acknowledgements off (`QStartNoAckMode`).
    pub fn no_ack(&self) -> bool {
        self.no_ack
    }

    /// Records that `thread` stopped and returns the stop reply to send.
    pub fn stopped(&mut self, reason: StopReason, thread: usize) -> String {
        self.last_stop = reason;
        self.last_thread = thread;
        StopReply(reason, thread).to_string()
    }

    pub fn handle(&mut self, packet: &[u8], target: &mut impl Target) -> Action {
        // Every packet we accept is ASCII; `X` (binary writes) is unsupported, so gdb uses `M`.
        let Ok(packet) = std::str::from_utf8(packet) else { return reply("") };
        let (cmd, args) = packet.split_at(packet.chars().next().map_or(0, char::len_utf8));
        match cmd {
            "?" => reply(StopReply(self.last_stop, self.last_thread).to_string()),
            "g" => match target.cpu_state() {
                Ok(state) => reply(to_hex(&state.read_all())),
                Err(e) => error(e),
            },
            "G" => self.write_registers(args, target),
            "p" => self.read_register(args, target),
            "P" => self.write_register(args, target),
            "m" => read_memory(args, target),
            "M" => write_memory(args, target),
            "Z" | "z" => breakpoint(cmd == "Z", args, target),
            "c" | "s" | "C" | "S" => {
                let step = matches!(cmd, "s" | "S");
                // `C sig;addr` and `c addr`: the signal is meaningless for a VM, the address isn't.
                let addr = if cmd == "C" || cmd == "S" {
                    args.split_once(';').map(|(_, a)| a)
                } else {
                    Some(args)
                };
                if let Some(thread) = self.resume_thread {
                    target.select_thread(thread);
                }
                match addr.filter(|a| !a.is_empty()).map(parse_hex) {
                    Some(None) => reply(BAD_PACKET),
                    Some(Some(addr)) => match set_pc(target, addr) {
                        Ok(()) => {
                            Action::Resume(if step { Resume::Step } else { Resume::Continue })
                        }
                        Err(e) => error(e),
                    },
                    None => Action::Resume(if step { Resume::Step } else { Resume::Continue }),
                }
            }
            "D" => Action::Detach,
            "k" => Action::Kill,
            "H" => self.select(args, target),
            // Liveness: every vCPU lives as long as the VM.
            "T" => match parse_thread(args) {
                Ok(Some(t)) if (1..=target.threads()).contains(&t) => ok(),
                Ok(_) | Err(()) => reply(NO_THREAD),
            },
            "q" if packet.starts_with("qRcmd,") => monitor(&packet["qRcmd,".len()..], target),
            "q" | "Q" => self.query(packet, target),
            "v" => v_packet(packet, target),
            _ => reply(""),
        }
    }

    /// `Hg` picks the thread for register access, `Hc` the one `c` and `s` resume.
    fn select(&mut self, args: &str, target: &mut impl Target) -> Action {
        let Some((op, id)) = args.split_at_checked(1) else { return reply(BAD_PACKET) };
        let thread = match parse_thread(id) {
            Ok(thread) => thread,
            Err(()) => return reply(BAD_PACKET),
        };
        if thread.is_some_and(|t| !(1..=target.threads()).contains(&t)) {
            return reply(NO_THREAD);
        }
        match (op, thread) {
            ("g", Some(t)) => {
                target.select_thread(t);
            }
            ("c", t) => self.resume_thread = t,
            _ => {}
        }
        ok()
    }

    fn query(&mut self, packet: &str, target: &impl Target) -> Action {
        if let Some(id) = packet.strip_prefix("qThreadExtraInfo,") {
            return match parse_thread(id) {
                Ok(Some(t)) if (1..=target.threads()).contains(&t) => {
                    reply(to_hex(format!("vCPU {}", t - 1).as_bytes()))
                }
                _ => reply(NO_THREAD),
            };
        }
        if packet.starts_with("qSupported") {
            return reply(format!(
                "PacketSize={PACKET_SIZE:x};qXfer:features:read+;swbreak+;hwbreak+;\
                 QStartNoAckMode+;vContSupported+"
            ));
        }
        if let Some(rest) = packet.strip_prefix("qXfer:features:read:") {
            return self.read_feature(rest);
        }
        match packet {
            "QStartNoAckMode" => {
                self.no_ack = true;
                ok()
            }
            "qAttached" => reply("1"), // We attached to something running: detaching keeps it.
            "qC" => reply(format!("QC{:x}", target.thread())),
            "qfThreadInfo" => {
                let ids: Vec<String> = (1..=target.threads()).map(|t| format!("{t:x}")).collect();
                reply(format!("m{}", ids.join(",")))
            }
            "qsThreadInfo" => reply("l"),
            _ => reply(""),
        }
    }

    /// `qXfer:features:read:annex:offset,length`, answered with `m` (more) or `l` (last).
    fn read_feature(&self, rest: &str) -> Action {
        let Some((annex, range)) = rest.split_once(':') else { return reply(BAD_PACKET) };
        if annex != "target.xml" {
            return reply("E00");
        }
        let Some((off, len)) = parse_range(range) else { return reply(BAD_PACKET) };
        let doc = self.target_xml.as_bytes();
        let start = (off as usize).min(doc.len());
        let end = start.saturating_add(len.min(MAX_READ)).min(doc.len());
        let marker = if end == doc.len() { 'l' } else { 'm' };
        reply(format!("{marker}{}", String::from_utf8_lossy(&doc[start..end])))
    }

    fn read_register(&self, args: &str, target: &mut impl Target) -> Action {
        let Some(regno) = parse_hex(args) else { return reply(BAD_PACKET) };
        let state = match target.cpu_state() {
            Ok(s) => s,
            Err(e) => return error(e),
        };
        match state.read_one(regno as usize) {
            Ok(bytes) => reply(to_hex(&bytes)),
            Err(e) => reg_error(e),
        }
    }

    fn write_register(&self, args: &str, target: &mut impl Target) -> Action {
        let Some((regno, value)) = args.split_once('=') else { return reply(BAD_PACKET) };
        let (Some(regno), Some(value)) = (parse_hex(regno), from_hex(value)) else {
            return reply(BAD_PACKET);
        };
        update_state(target, |s| s.write_one(regno as usize, &value))
    }

    fn write_registers(&self, args: &str, target: &mut impl Target) -> Action {
        let Some(data) = from_hex(args) else { return reply(BAD_PACKET) };
        update_state(target, |s| s.write_all(&data))
    }
}

fn update_state(
    target: &mut impl Target,
    change: impl FnOnce(&mut CpuState) -> Result<Dirty, RegError>,
) -> Action {
    let mut state = match target.cpu_state() {
        Ok(s) => s,
        Err(e) => return error(e),
    };
    match change(&mut state) {
        Ok(dirty) if !dirty.any() => ok(),
        Ok(dirty) => match target.set_cpu_state(&state, dirty) {
            Ok(()) => ok(),
            Err(e) => error(e),
        },
        Err(e) => reg_error(e),
    }
}

fn set_pc(target: &mut impl Target, addr: u64) -> Result<(), TargetError> {
    let mut state = target.cpu_state()?;
    state.regs.rip = addr;
    target.set_cpu_state(&state, Dirty { regs: true, ..Dirty::default() })
}

/// Parses `addr,length`.
fn parse_range(s: &str) -> Option<(u64, usize)> {
    let (addr, len) = s.split_once(',')?;
    Some((parse_hex(addr)?, usize::try_from(parse_hex(len)?).ok()?))
}

fn read_memory(args: &str, target: &mut impl Target) -> Action {
    let Some((addr, len)) = parse_range(args) else { return reply(BAD_PACKET) };
    let mut buf = vec![0; len.min(MAX_READ)];
    match target.read_memory(addr, &mut buf) {
        // A short read is fine: gdb takes what it gets.
        Ok(n) => reply(to_hex(&buf[..n])),
        Err(e) => error(e),
    }
}

fn write_memory(args: &str, target: &mut impl Target) -> Action {
    let Some((range, data)) = args.split_once(':') else { return reply(BAD_PACKET) };
    let (Some((addr, len)), Some(data)) = (parse_range(range), from_hex(data)) else {
        return reply(BAD_PACKET);
    };
    if data.len() != len {
        return reply(BAD_PACKET);
    }
    match target.write_memory(addr, &data) {
        Ok(()) => ok(),
        Err(e) => error(e),
    }
}

/// `Z type,addr,kind` and `z type,addr,kind`. Types: 0 software, 1 hardware, 2 write watch,
/// 3 read watch (unsupported on x86), 4 access watch. For watchpoints `kind` is the length.
fn breakpoint(insert: bool, args: &str, target: &mut impl Target) -> Action {
    let mut fields = args.split(',');
    let (Some(ty), Some(addr), Some(kind)) = (fields.next(), fields.next(), fields.next()) else {
        return reply(BAD_PACKET);
    };
    // A `;cond` list after `kind` asks for target-side conditions, which we don't advertise.
    let kind = kind.split(';').next().unwrap_or(kind);
    let (Some(addr), Some(len)) = (parse_hex(addr), parse_hex(kind)) else {
        return reply(BAD_PACKET);
    };
    // Write watches can be any length; the rest must fit a debug register.
    let max = if ty == "2" { MAX_WATCH_LEN } else { 8 };
    if len > max {
        return reply(BAD_PACKET);
    }
    let hw = |kind| Breakpoint::Hardware(HwBreakpoint { addr, len: len as u8, kind });
    let bp = match ty {
        "0" => Breakpoint::Software(addr),
        "1" => hw(HwKind::Exec),
        "2" => Breakpoint::Write { addr, len },
        "4" => hw(HwKind::Access),
        _ => return reply(""), // An empty reply tells gdb this type isn't supported.
    };
    let result = if insert { target.insert_breakpoint(bp) } else { target.remove_breakpoint(bp) };
    match result {
        Ok(()) => ok(),
        Err(e) => error(e),
    }
}

/// `qRcmd,hex`: gdb's `monitor` command. The output goes back as `O` packets, then `OK`.
fn monitor(hex: &str, target: &mut impl Target) -> Action {
    let Some(command) = from_hex(hex).and_then(|b| String::from_utf8(b).ok()) else {
        return reply(BAD_PACKET);
    };
    let output = target.monitor(&command);
    let mut packets: Vec<String> =
        output.as_bytes().chunks(MAX_READ).map(|chunk| format!("O{}", to_hex(chunk))).collect();
    packets.push("OK".into());
    Action::Replies(packets)
}

fn v_packet(packet: &str, target: &mut impl Target) -> Action {
    if packet == "vCont?" {
        return reply("vCont;c;C;s;S");
    }
    if let Some(actions) = packet.strip_prefix("vCont;") {
        // A step action steps its thread (the current one if it names none) with the others
        // stopped; without one, everything continues.
        let step = actions.split(';').find(|a| a.starts_with(['s', 'S']));
        let Some(step) = step else { return Action::Resume(Resume::Continue) };
        match step.split_once(':').map(|(_, id)| parse_thread(id)) {
            Some(Err(())) => return reply(BAD_PACKET),
            Some(Ok(Some(thread))) if !target.select_thread(thread) => return reply(NO_THREAD),
            _ => {}
        }
        return Action::Resume(Resume::Step);
    }
    if packet.starts_with("vKill") {
        return Action::Kill;
    }
    reply("") // Includes vMustReplyEmpty, which must get exactly this.
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    /// A target with a few bytes of memory at 0x1000, registers, and a breakpoint list.
    #[derive(Default)]
    struct Fake {
        state: CpuState,
        mem: BTreeMap<u64, u8>,
        bps: Vec<Breakpoint>,
        writes: Vec<Dirty>,
        threads: usize,
        thread: usize,
    }

    impl Fake {
        fn new() -> Self {
            let mut f = Self { threads: 1, thread: 1, ..Self::default() };
            for (i, b) in b"\x90\x90\xc3".iter().enumerate() {
                f.mem.insert(0x1000 + i as u64, *b);
            }
            f.state.regs.rip = 0x1000;
            f.state.regs.rax = 0x2a;
            f
        }
    }

    impl Target for Fake {
        fn cpu_state(&mut self) -> Result<CpuState, TargetError> {
            Ok(self.state)
        }
        fn set_cpu_state(&mut self, state: &CpuState, dirty: Dirty) -> Result<(), TargetError> {
            self.state = *state;
            self.writes.push(dirty);
            Ok(())
        }
        fn read_memory(&mut self, addr: u64, buf: &mut [u8]) -> Result<usize, TargetError> {
            let n =
                (0..buf.len()).take_while(|&i| self.mem.contains_key(&(addr + i as u64))).count();
            if n == 0 && !buf.is_empty() {
                return Err(TargetError::Unmapped);
            }
            for (i, b) in buf[..n].iter_mut().enumerate() {
                *b = self.mem[&(addr + i as u64)];
            }
            Ok(n)
        }
        fn write_memory(&mut self, addr: u64, data: &[u8]) -> Result<(), TargetError> {
            for (i, b) in data.iter().enumerate() {
                *self.mem.get_mut(&(addr + i as u64)).ok_or(TargetError::Unmapped)? = *b;
            }
            Ok(())
        }
        fn insert_breakpoint(&mut self, bp: Breakpoint) -> Result<(), TargetError> {
            if matches!(bp, Breakpoint::Hardware(_)) && self.bps.len() >= 4 {
                return Err(TargetError::Refused);
            }
            self.bps.push(bp);
            Ok(())
        }
        fn remove_breakpoint(&mut self, bp: Breakpoint) -> Result<(), TargetError> {
            self.bps.retain(|b| *b != bp);
            Ok(())
        }
        fn monitor(&mut self, command: &str) -> String {
            if command == "big" { "x".repeat(MAX_READ + 1) } else { format!("ran {command}\n") }
        }
        fn threads(&self) -> usize {
            self.threads
        }
        fn thread(&self) -> usize {
            self.thread
        }
        fn select_thread(&mut self, thread: usize) -> bool {
            let exists = (1..=self.threads).contains(&thread);
            if exists {
                self.thread = thread;
            }
            exists
        }
    }

    fn send(stub: &mut Stub, target: &mut Fake, packet: &str) -> Action {
        stub.handle(packet.as_bytes(), target)
    }

    fn text(action: Action) -> String {
        match action {
            Action::Reply(s) => s,
            other => panic!("expected a reply, got {other:?}"),
        }
    }

    #[test]
    fn negotiates_features() {
        let (mut stub, mut t) = (Stub::default(), Fake::new());
        let supported =
            text(send(&mut stub, &mut t, "qSupported:multiprocess+;swbreak+;xmlRegisters=i386"));
        assert!(supported.contains("PacketSize=4000"));
        assert!(supported.contains("qXfer:features:read+") && supported.contains("swbreak+"));
        assert!(!stub.no_ack());
        assert_eq!(text(send(&mut stub, &mut t, "QStartNoAckMode")), "OK");
        assert!(stub.no_ack());
        assert_eq!(text(send(&mut stub, &mut t, "vMustReplyEmpty")), "");
        assert_eq!(text(send(&mut stub, &mut t, "qfThreadInfo")), "m1");
        assert_eq!(text(send(&mut stub, &mut t, "qsThreadInfo")), "l");
        assert_eq!(text(send(&mut stub, &mut t, "Hg0")), "OK");
        assert_eq!(text(send(&mut stub, &mut t, "?")), "T05thread:1;");
    }

    #[test]
    fn serves_target_xml_in_chunks() {
        let (mut stub, mut t) = (Stub::default(), Fake::new());
        let xml = regs::target_xml();
        let first = text(send(&mut stub, &mut t, "qXfer:features:read:target.xml:0,10"));
        assert_eq!(first, format!("m{}", &xml[..0x10]), "lengths are hex");
        let all = text(send(&mut stub, &mut t, "qXfer:features:read:target.xml:0,ffff"));
        assert_eq!(all, format!("l{xml}"));
        let past_end = text(send(
            &mut stub,
            &mut t,
            &format!("qXfer:features:read:target.xml:{:x},10", xml.len()),
        ));
        assert_eq!(past_end, "l");
        assert_eq!(text(send(&mut stub, &mut t, "qXfer:features:read:other.xml:0,10")), "E00");
    }

    #[test]
    fn reads_and_writes_registers() {
        let (mut stub, mut t) = (Stub::default(), Fake::new());
        let g = text(send(&mut stub, &mut t, "g"));
        assert_eq!(&g[..16], "2a00000000000000");
        assert_eq!(text(send(&mut stub, &mut t, "p10")), "0010000000000000"); // rip
        assert_eq!(text(send(&mut stub, &mut t, "P0=0100000000000000")), "OK");
        assert_eq!(t.state.regs.rax, 1);
        assert_eq!(text(send(&mut stub, &mut t, "P12=33000000")), "E01"); // cs is read-only.
        assert_eq!(text(send(&mut stub, &mut t, "P999=00")), "E16");
        assert_eq!(text(send(&mut stub, &mut t, "Pzz")), "E16");

        let mut all = from_hex(&text(send(&mut stub, &mut t, "g"))).unwrap();
        all[8] = 7; // rbx
        let writes_before = t.writes.len();
        assert_eq!(text(send(&mut stub, &mut t, &format!("G{}", to_hex(&all)))), "OK");
        assert_eq!(t.state.regs.rbx, 7);
        assert_eq!(t.writes[writes_before], Dirty { regs: true, ..Dirty::default() });
    }

    #[test]
    fn reads_and_writes_memory() {
        let (mut stub, mut t) = (Stub::default(), Fake::new());
        assert_eq!(text(send(&mut stub, &mut t, "m1000,3")), "9090c3");
        assert_eq!(text(send(&mut stub, &mut t, "m1001,10")), "90c3", "short read at the end");
        assert_eq!(text(send(&mut stub, &mut t, "m2000,4")), "E0e");
        assert_eq!(text(send(&mut stub, &mut t, "M1000,2:cccc")), "OK");
        assert_eq!(t.mem[&0x1001], 0xcc);
        assert_eq!(text(send(&mut stub, &mut t, "M1000,2:cc")), "E16", "length mismatch");
        assert_eq!(text(send(&mut stub, &mut t, "M2000,1:00")), "E0e");
    }

    #[test]
    fn manages_breakpoints() {
        let (mut stub, mut t) = (Stub::default(), Fake::new());
        assert_eq!(text(send(&mut stub, &mut t, "Z0,ffffffff81000000,1")), "OK");
        assert_eq!(text(send(&mut stub, &mut t, "Z1,1000,1")), "OK");
        assert_eq!(text(send(&mut stub, &mut t, "Z2,2000,8")), "OK");
        assert_eq!(text(send(&mut stub, &mut t, "Z4,3000,4")), "OK");
        assert_eq!(text(send(&mut stub, &mut t, "Z3,3000,4")), "", "read watchpoints: unsupported");
        assert_eq!(
            t.bps,
            [
                Breakpoint::Software(0xffff_ffff_8100_0000),
                Breakpoint::Hardware(HwBreakpoint { addr: 0x1000, len: 1, kind: HwKind::Exec }),
                Breakpoint::Write { addr: 0x2000, len: 8 },
                Breakpoint::Hardware(HwBreakpoint { addr: 0x3000, len: 4, kind: HwKind::Access }),
            ]
        );
        assert_eq!(text(send(&mut stub, &mut t, "Z2,5003,41")), "OK", "any write watch length");
        assert_eq!(t.bps.pop(), Some(Breakpoint::Write { addr: 0x5003, len: 0x41 }));
        assert_eq!(text(send(&mut stub, &mut t, "Z4,5000,10")), "E16", "access watches: 8 bytes");
        assert_eq!(text(send(&mut stub, &mut t, "Z2,5000,100001")), "E16");
        assert_eq!(text(send(&mut stub, &mut t, "Z1,4000,1")), "E16", "target refused");
        assert_eq!(text(send(&mut stub, &mut t, "z0,ffffffff81000000,1")), "OK");
        assert_eq!(t.bps.len(), 3);
        assert_eq!(text(send(&mut stub, &mut t, "Z0,zz,1")), "E16");
    }

    #[test]
    fn resumes_steps_detaches_and_kills() {
        let (mut stub, mut t) = (Stub::default(), Fake::new());
        assert_eq!(send(&mut stub, &mut t, "c"), Action::Resume(Resume::Continue));
        assert_eq!(send(&mut stub, &mut t, "s"), Action::Resume(Resume::Step));
        assert_eq!(send(&mut stub, &mut t, "vCont;s:1;c"), Action::Resume(Resume::Step));
        assert_eq!(send(&mut stub, &mut t, "vCont;c"), Action::Resume(Resume::Continue));
        assert_eq!(send(&mut stub, &mut t, "C05"), Action::Resume(Resume::Continue));
        assert_eq!(text(send(&mut stub, &mut t, "vCont?")), "vCont;c;C;s;S");
        assert_eq!(send(&mut stub, &mut t, "c2000"), Action::Resume(Resume::Continue));
        assert_eq!(t.state.regs.rip, 0x2000, "c addr resumes there");
        assert_eq!(send(&mut stub, &mut t, "S05;3000"), Action::Resume(Resume::Step));
        assert_eq!(t.state.regs.rip, 0x3000);
        assert_eq!(send(&mut stub, &mut t, "D"), Action::Detach);
        assert_eq!(send(&mut stub, &mut t, "D;1"), Action::Detach);
        assert_eq!(send(&mut stub, &mut t, "k"), Action::Kill);
        assert_eq!(send(&mut stub, &mut t, "vKill;1"), Action::Kill);
    }

    #[test]
    fn formats_stop_replies() {
        let mut stub = Stub::default();
        assert_eq!(stub.stopped(StopReason::Interrupted, 1), "T02thread:1;");
        assert_eq!(stub.stopped(StopReason::SoftwareBreakpoint, 1), "T05thread:1;swbreak:;");
        assert_eq!(stub.stopped(StopReason::HardwareBreakpoint, 1), "T05thread:1;hwbreak:;");
        let addr = 0xffff_8880_0000_1000;
        assert_eq!(
            stub.stopped(StopReason::Watchpoint { kind: HwKind::Write, addr }, 1),
            "T05thread:1;watch:ffff888000001000;"
        );
        assert_eq!(
            stub.stopped(StopReason::Watchpoint { kind: HwKind::Access, addr }, 1),
            "T05thread:1;awatch:ffff888000001000;"
        );
        assert_eq!(stub.stopped(StopReason::Step, 1), "T05thread:1;");
        let mut t = Fake::new();
        assert_eq!(text(send(&mut stub, &mut t, "?")), "T05thread:1;", "? repeats the last stop");
    }

    #[test]
    fn lists_and_selects_threads() {
        let mut stub = Stub::default();
        let mut t = Fake { threads: 12, ..Fake::new() };
        assert_eq!(text(send(&mut stub, &mut t, "qfThreadInfo")), "m1,2,3,4,5,6,7,8,9,a,b,c");
        assert_eq!(text(send(&mut stub, &mut t, "qsThreadInfo")), "l");
        assert_eq!(text(send(&mut stub, &mut t, "Hga")), "OK");
        assert_eq!((t.thread, text(send(&mut stub, &mut t, "qC"))), (10, "QCa".into()));
        assert_eq!(text(send(&mut stub, &mut t, "Hgp1.3")), "OK", "multiprocess form");
        assert_eq!(text(send(&mut stub, &mut t, "Hg0")), "OK");
        assert_eq!(text(send(&mut stub, &mut t, "Hg-1")), "OK");
        assert_eq!(t.thread, 3, "any thread or all threads keeps the current one");
        assert_eq!(text(send(&mut stub, &mut t, "Hgd")), NO_THREAD);
        assert_eq!(text(send(&mut stub, &mut t, "Hgzz")), BAD_PACKET);
        assert_eq!(text(send(&mut stub, &mut t, "Tc")), "OK");
        assert_eq!(text(send(&mut stub, &mut t, "Td")), NO_THREAD);
        let extra = text(send(&mut stub, &mut t, "qThreadExtraInfo,2"));
        assert_eq!(from_hex(&extra).unwrap(), b"vCPU 1");
        assert_eq!(stub.stopped(StopReason::SoftwareBreakpoint, 11), "T05thread:b;swbreak:;");
        assert_eq!(text(send(&mut stub, &mut t, "?")), "T05thread:b;swbreak:;");
    }

    #[test]
    fn steps_the_thread_asked_for() {
        let mut stub = Stub::default();
        let mut t = Fake { threads: 4, ..Fake::new() };
        assert_eq!(send(&mut stub, &mut t, "vCont;s:3;c"), Action::Resume(Resume::Step));
        assert_eq!(t.thread, 3);
        assert_eq!(send(&mut stub, &mut t, "vCont;s"), Action::Resume(Resume::Step));
        assert_eq!(t.thread, 3, "a step naming no thread steps the current one");
        assert_eq!(text(send(&mut stub, &mut t, "vCont;s:9")), NO_THREAD);
        assert_eq!(send(&mut stub, &mut t, "vCont;c:2"), Action::Resume(Resume::Continue));
        assert_eq!(text(send(&mut stub, &mut t, "Hc2")), "OK");
        assert_eq!(send(&mut stub, &mut t, "s"), Action::Resume(Resume::Step));
        assert_eq!(t.thread, 2, "Hc chose the thread to step");
        assert_eq!(text(send(&mut stub, &mut t, "Hc-1")), "OK");
        assert_eq!(text(send(&mut stub, &mut t, "Hg1")), "OK");
        assert_eq!(send(&mut stub, &mut t, "s"), Action::Resume(Resume::Step));
        assert_eq!(t.thread, 1);
    }

    #[test]
    fn runs_monitor_commands() {
        let (mut stub, mut t) = (Stub::default(), Fake::new());
        let ps = to_hex(b"ps");
        assert_eq!(
            send(&mut stub, &mut t, &format!("qRcmd,{ps}")),
            Action::Replies(vec![format!("O{}", to_hex(b"ran ps\n")), "OK".into()])
        );
        let Action::Replies(big) = send(&mut stub, &mut t, &format!("qRcmd,{}", to_hex(b"big")))
        else {
            panic!("expected replies");
        };
        assert_eq!(big.len(), 3, "long output is split to fit packets");
        assert!(big.iter().all(|p| p.len() <= PACKET_SIZE));
        assert_eq!(text(send(&mut stub, &mut t, "qRcmd,zz")), "E16");
    }

    #[test]
    fn ignores_unknown_packets() {
        let (mut stub, mut t) = (Stub::default(), Fake::new());
        assert_eq!(text(send(&mut stub, &mut t, "qTStatus")), "");
        assert_eq!(text(send(&mut stub, &mut t, "X1000,0:")), "");
        assert_eq!(text(stub.handle(&[0xff, 0xfe], &mut t)), "");
    }
}
