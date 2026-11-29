//! The `monitor` commands gdb can send (`qRcmd`): introspection of the stopped guest.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::browse;
use super::decode;
use super::linux::{Cpu, Entry, EntryPoint, Kernel, Reader, Result, Task};
use super::paging::Paging;
use super::sysargs::{self, Abi, Param};
use super::syscalls32;
use crate::memory::GuestMemory;

const HELP: &str = "\
hyperlens monitor commands:
  ps                 list processes and kernel threads (> marks the one running)
  maps PID           show a process's memory mappings, like /proc/PID/maps
  sym NAME|ADDR      look up a kernel symbol's address, or the symbol at an address
  v2p ADDR [PID]     walk the page tables for ADDR, in the current or PID's address space
  read COMM|PID ADDR LEN
                     read LEN bytes at ADDR in a process's memory, whichever process
                     runs, and print them in hex
  write COMM|PID ADDR HEX
                     write the bytes HEX spells out at ADDR in a process's memory; only
                     pages the process can write itself, and all of them or nothing
  kernel             show what hyperlens found out about the guest kernel
  print EXPR         evaluate a C expression over the kernel's own types, such as
                     task(\"bash\")->mm->map_count or per_cpu(runqueues, 0).nr_running
  browse [EXPR]      show EXPR member by member, with a `>` on the ones that lead on;
                     without EXPR, the processes. See `hyperlens browse` for the rest
  break-syscall [-32|-64] [-f] CALLS [COMM|PID]
                     stop when a process makes a system call: any process, the ones named
                     COMM, or PID's threads, or a list of those like `cat,ls,42`, and with
                     -f the processes and threads they start; `continue` runs on to the
                     next one. CALLS is NAME[,NAME...], NR or `all`. A NAME is a 64-bit or
                     32-bit (i386) call, or both; NR is 64-bit unless -32 is given
  trace-syscall [-32|-64] [-f] CALLS [COMM|PID]
                     print the calls and their results on hyperlens's terminal, like
                     strace, without stopping, and when the processes exit; traces stay
                     when gdb detaches
  inject-syscall [-32|-64] [-f] CALLS:error=ERRNO|retval=N[:when=W] [COMM|PID]
                     make the calls fail with ERRNO (a name like ENOENT, or a number) or
                     return N, like strace's inject: the kernel doesn't run them. W picks
                     which of them, counting from 1: N, N+ (N and those after it) or N+S
                     (N and every Sth after it); every one without it. A trace shows an
                     injected call's line with (INJECTED)
  syscall-breaks     list the system call breakpoints and traces
  delete-syscall N|all
                     remove system call breakpoint or trace N, or all of them
  trace-summary      count the traced calls so far, their errors and time, like strace -c
  trace-time [-t|-tt|-ttt] [-T] | off
                     time trace lines like strace: -t starts them with the time of day,
                     -tt to the microsecond, -ttt as seconds since 1970, and -T ends a
                     call's line with the seconds it took, hyperlens's own look included;
                     without arguments, show the setting
  help               show this
";

/// The most `read` prints at once.
const MAX_READ: u64 = 64 << 10;

/// Guest RAM as the debugger shows it, for the commands that read and write it: its planted
/// `int3`s hidden from reads and kept through writes.
pub trait Ram {
    fn memory(&self) -> &GuestMemory;
    fn read(&self, gpa: u64, buf: &mut [u8]) -> std::result::Result<(), String>;
    fn write(&mut self, gpa: u64, data: &[u8]) -> std::result::Result<(), String>;
}

/// Plain RAM, with nothing planted in it.
impl Ram for GuestMemory {
    fn memory(&self) -> &GuestMemory {
        self
    }

    fn read(&self, gpa: u64, buf: &mut [u8]) -> std::result::Result<(), String> {
        GuestMemory::read(self, gpa, buf).map_err(|e| e.to_string())
    }

    fn write(&mut self, gpa: u64, data: &[u8]) -> std::result::Result<(), String> {
        GuestMemory::write(self, gpa, data).map_err(|e| e.to_string())
    }
}

/// As much of the name `a` as the kernel keeps: the first `comm_len - 1` bytes.
fn comm_prefix(a: &str, comm_len: usize) -> &str {
    let mut end = a.len().min(comm_len.saturating_sub(1));
    while !a.is_char_boundary(end) {
        end -= 1;
    }
    &a[..end]
}

/// Which tasks a system call breakpoint stops for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Filter {
    Any,
    /// The task's name, cut to what `task_struct.comm` holds.
    Comm(String),
    /// A thread group: a process and its threads.
    Pid(i32),
    /// Any of several, from `cat,ls,42`.
    OneOf(Vec<Filter>),
}

impl Filter {
    fn parse(arg: Option<&str>, comm_len: usize) -> Self {
        if let Some(list) = arg.filter(|a| a.contains(',')) {
            let each = list.split(',').filter(|a| !a.is_empty());
            return Filter::OneOf(each.map(|a| Filter::parse(Some(a), comm_len)).collect());
        }
        match arg {
            None => Filter::Any,
            Some(a) if a.bytes().all(|b| b.is_ascii_digit()) => {
                a.parse().map_or_else(|_| Filter::Comm(a.into()), Filter::Pid)
            }
            Some(a) => Filter::Comm(comm_prefix(a, comm_len).into()),
        }
    }

    fn matches(&self, task: Option<&Task>) -> bool {
        match (self, task) {
            (Filter::Any, _) => true,
            (Filter::Comm(name), Some(t)) => t.comm == *name,
            (Filter::Pid(pid), Some(t)) => t.tgid == *pid || t.pid == *pid,
            (Filter::OneOf(all), task) => all.iter().any(|f| f.matches(task)),
            (_, None) => false,
        }
    }
}

impl std::fmt::Display for Filter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Filter::Any => write!(f, "any process"),
            Filter::Comm(name) => write!(f, "`{name}`"),
            Filter::Pid(pid) => write!(f, "PID {pid}"),
            Filter::OneOf(all) => {
                let each: Vec<String> = all.iter().map(ToString::to_string).collect();
                write!(f, "{}", each.join(" or "))
            }
        }
    }
}

/// Which system calls of one ABI a breakpoint is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Nr {
    None,
    One(u32),
    All,
}

impl From<Option<u32>> for Nr {
    fn from(nr: Option<u32>) -> Self {
        nr.map_or(Nr::None, Nr::One)
    }
}

/// What a system call breakpoint does when a call it's on is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    /// Stop the guest for gdb.
    Stop,
    /// Print the call and what it returned, and let the guest run on.
    Trace,
    /// Have the kernel skip the call, and make it return something else.
    Inject(Injection),
}

/// What a call injected into returns instead of running: an error, or a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    Error(u16),
    Retval(i64),
}

impl Fault {
    /// What it leaves in `regs->ax`.
    fn value(self) -> u64 {
        match self {
            Fault::Error(errno) => (-i64::from(errno)) as u64,
            Fault::Retval(value) => value as u64,
        }
    }
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Fault::Error(errno) => match sysargs::errno_name(errno) {
                Some(name) => write!(f, "fail with {name}"),
                None => write!(f, "fail with errno {errno}"),
            },
            Fault::Retval(value) => write!(f, "return {value}"),
        }
    }
}

/// Which of the calls an injection is on it acts on, counting from 1, as strace's `when=`
/// picks them: the `first`, and if there's a `step`, every `step`th after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct When {
    first: u64,
    step: Option<u64>,
}

impl When {
    const EVERY: When = When { first: 1, step: Some(1) };

    /// `N`, `N+` or `N+S`.
    fn parse(s: &str) -> Option<Self> {
        let number = |s: &str| s.parse().ok().filter(|&n| n > 0);
        Some(match s.split_once('+') {
            None => When { first: number(s)?, step: None },
            Some((first, "")) => When { first: number(first)?, step: Some(1) },
            Some((first, step)) => When { first: number(first)?, step: Some(number(step)?) },
        })
    }

    /// Whether it picks the `n`th call.
    fn picks(self, n: u64) -> bool {
        match self.step {
            None => n == self.first,
            Some(step) => n >= self.first && (n - self.first).is_multiple_of(step),
        }
    }
}

impl std::fmt::Display for When {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.first, self.step) {
            (1, Some(1)) => write!(f, "every call"),
            (n, None) => write!(f, "call {n}"),
            (n, Some(1)) => write!(f, "calls {n} on"),
            (n, Some(s)) => write!(f, "calls {n}, {}, {}, ...", n + s, n + 2 * s),
        }
    }
}

/// An injection: what the calls it picks return, and how many calls it was on so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Injection {
    fault: Fault,
    when: When,
    seen: u64,
}

impl Injection {
    /// `error=ERRNO|retval=N[:when=W]`, in either order, or why it isn't one.
    fn parse(spec: &str) -> std::result::Result<Self, String> {
        let (mut fault, mut when) = (None, When::EVERY);
        for item in spec.split(':') {
            let bad = || format!("bad injection `{item}`: error=ERRNO, retval=N or when=W\n");
            let (key, value) = item.split_once('=').ok_or_else(bad)?;
            match key {
                "error" if fault.is_none() => {
                    let errno = sysargs::errno_number(value)
                        .or_else(|| value.parse().ok().filter(|n| (1..4096).contains(n)));
                    let errno = errno.ok_or(format!("no error `{value}`\n"))?;
                    fault = Some(Fault::Error(errno));
                }
                "retval" if fault.is_none() => {
                    let number =
                        value.parse().ok().or_else(|| parse_number(value).map(|n| n as i64));
                    fault = Some(Fault::Retval(number.ok_or_else(bad)?));
                }
                "error" | "retval" => return Err("one of error= and retval= only\n".into()),
                "when" => when = When::parse(value).ok_or_else(bad)?,
                _ => return Err(bad()),
            }
        }
        let fault = fault.ok_or("an injection needs error=ERRNO or retval=N\n")?;
        Ok(Injection { fault, when, seen: 0 })
    }
}

/// What `break_syscall` adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Stop,
    Trace,
    Inject,
}

/// A system call breakpoint, on a call's number in one or both ABIs: `openat` is 257 in
/// 64-bit code and 295 in 32-bit code. A trace prints the call and what it returned and lets
/// the guest run on; an injection makes the call fail; a plain breakpoint stops it for gdb.
#[derive(Debug, Clone)]
struct SyscallBreak {
    id: u32,
    nr64: Nr,
    nr32: Nr,
    filter: Filter,
    action: Action,
    /// Whether it also covers the processes and threads the ones it's for start (`-f`).
    follow: bool,
    /// Those, by PID or thread ID, while they live.
    children: BTreeSet<i32>,
}

impl SyscallBreak {
    fn matches(&self, task: Option<&Task>) -> bool {
        self.filter.matches(task)
            || (self.follow
                && task.is_some_and(|t| {
                    self.children.contains(&t.pid) || self.children.contains(&t.tgid)
                }))
    }

    /// `` `make` and its children ``.
    fn who(&self) -> String {
        match (&self.filter, self.follow) {
            (Filter::Any, _) | (_, false) => self.filter.to_string(),
            (filter, true) => format!("{filter} and its children"),
        }
    }

    fn nr(&self, abi: Abi) -> Nr {
        match abi {
            Abi::X64 => self.nr64,
            Abi::Ia32 => self.nr32,
        }
    }

    /// Whether it is on any call of `abi`.
    fn covers(&self, abi: Abi) -> bool {
        self.nr(abi) != Nr::None
    }

    fn wants(&self, abi: Abi, nr: u32) -> bool {
        match self.nr(abi) {
            Nr::All => true,
            Nr::One(n) => n == nr,
            Nr::None => false,
        }
    }

    fn kind(&self) -> &'static str {
        match self.action {
            Action::Stop => "syscall breakpoint",
            Action::Trace => "syscall trace",
            Action::Inject(_) => "syscall injection",
        }
    }

    fn is_trace(&self) -> bool {
        self.action == Action::Trace
    }

    /// `: fail with ENOENT, every call` for an injection.
    fn what(&self) -> String {
        match self.action {
            Action::Inject(i) => format!(": {}, {}", i.fault, i.when),
            Action::Stop | Action::Trace => String::new(),
        }
    }
}

/// A change the debugger makes to the vCPU stopped at a system call entry or return site, or
/// to the kernel's memory, for an injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Poke {
    /// Set the register of the second C argument, rsi: `do_syscall_64`'s call number.
    Arg1(u64),
    /// Write 8 bytes of the kernel's memory.
    Kernel { addr: u64, value: u64 },
}

/// A call injected into on its way back out of the kernel, which didn't run it.
#[derive(Debug, Clone, Copy)]
struct Injected {
    /// Its `pt_regs`, where its result goes.
    regs: u64,
    /// What it returns.
    value: u64,
    /// For a 32-bit call, its number, for `regs->orig_ax`, where it was -1 to have it skipped.
    orig_ax: Option<u64>,
}

/// What a system call entry hit asks the debugger to do.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Hit {
    /// Stop the guest, telling gdb this.
    pub stop: Option<String>,
    /// Print this traced call, which won't come back to report its result.
    pub trace: Option<String>,
    /// A new return site was learned, so `breakpoints` changed.
    pub new_site: bool,
    /// What to change for an injection: the kernel then skips the call.
    pub skip: Vec<Poke>,
}

/// What a return site asks the debugger to do.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Return {
    /// Print the call that returned.
    pub line: Option<String>,
    /// Make an injected call return what it should.
    pub pokes: Vec<Poke>,
}

/// A traced call that hasn't returned yet.
#[derive(Debug, Clone)]
struct Pending {
    /// Its `pt_regs`, where the result will be.
    regs: u64,
    abi: Abi,
    names: Vec<String>,
    /// `[cat 65] openat`, or `[cat 65] 12:04:05.123456 openat` with a clock.
    call: String,
    /// The arguments as read on the way in.
    args: sysargs::Args,
    /// ` [32-bit int $0x80]` for a 32-bit call.
    suffix: String,
    /// Its line in the summary.
    key: String,
    /// When it went into the kernel.
    start: Instant,
}

/// What the summary knows about one system call.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct CallStats {
    calls: u64,
    errors: u64,
    /// From going into the kernel to coming back, summed over the calls that came back.
    time: Duration,
}

/// What starts a trace line, after the task: `-t`, `-tt` and `-ttt` in strace.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Clock {
    #[default]
    Off,
    /// `12:04:05`, local time.
    Seconds,
    /// `12:04:05.123456`.
    Micros,
    /// `1795694645.123456`, since 1970.
    Epoch,
}

/// The times on trace lines.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Timing {
    clock: Clock,
    /// Whether a call's line ends with how long it took, as ` <0.000123>` (`-T`).
    durations: bool,
}

impl Timing {
    fn parse(args: &[&str]) -> Option<Self> {
        if args == ["off"] {
            return Some(Self::default());
        }
        let mut timing = Self::default();
        for &arg in args {
            match arg {
                "-t" | "-tt" | "-ttt" if timing.clock != Clock::Off => return None,
                "-t" => timing.clock = Clock::Seconds,
                "-tt" => timing.clock = Clock::Micros,
                "-ttt" => timing.clock = Clock::Epoch,
                "-T" => timing.durations = true,
                _ => return None,
            }
        }
        Some(timing)
    }

    fn describe(&self) -> String {
        let clock = match self.clock {
            Clock::Off => None,
            Clock::Seconds => Some("start with the time of day"),
            Clock::Micros => Some("start with the time of day, to the microsecond"),
            Clock::Epoch => Some("start with the seconds since 1970, to the microsecond"),
        };
        let duration = self.durations.then_some("end with the seconds each call took");
        match (clock, duration) {
            (None, None) => "trace lines have no times\n".into(),
            (Some(c), Some(d)) => format!("trace lines {c}, and {d}\n"),
            (Some(one), None) | (None, Some(one)) => format!("trace lines {one}\n"),
        }
    }

    /// What goes before the call or the exit on a line, at `at`: `12:04:05.123456 `.
    fn stamp(&self, at: SystemTime) -> String {
        let since = at.duration_since(UNIX_EPOCH).unwrap_or_default();
        let (secs, micros) = (since.as_secs(), since.subsec_micros());
        match self.clock {
            Clock::Off => String::new(),
            Clock::Epoch => format!("{secs}.{micros:06} "),
            Clock::Seconds | Clock::Micros => {
                let (h, m, s) = local_time_of_day(secs);
                match self.clock {
                    Clock::Seconds => format!("{h:02}:{m:02}:{s:02} "),
                    _ => format!("{h:02}:{m:02}:{s:02}.{micros:06} "),
                }
            }
        }
    }

    /// What ends a call's line, after taking `took`: ` <0.000123>`.
    fn duration(&self, took: Duration) -> String {
        if self.durations { format!(" <{:.6}>", took.as_secs_f64()) } else { String::new() }
    }
}

/// The hour, minute and second in hyperlens's time zone at `secs` since 1970.
fn local_time_of_day(secs: u64) -> (i32, i32, i32) {
    let t = secs as libc::time_t;
    let mut tm = std::mem::MaybeUninit::<libc::tm>::zeroed();
    // SAFETY: both pointers are valid; localtime_r only writes `tm`.
    if unsafe { libc::localtime_r(&t, tm.as_mut_ptr()) }.is_null() {
        let day = (secs % 86400) as i32;
        return (day / 3600, day / 60 % 60, day % 60);
    }
    // SAFETY: zeroed is a valid `tm`, and localtime_r filled it in.
    let tm = unsafe { tm.assume_init() };
    (tm.tm_hour, tm.tm_min, tm.tm_sec)
}

/// Calls that never return to their caller.
const NO_RETURN: &[&str] = &["exit", "exit_group"];

/// Introspection state that outlives one command: the kernel, once found, and the system call
/// breakpoints.
#[derive(Default)]
pub struct Monitor {
    kernel: Option<Kernel>,
    /// The kernel's system call entry functions.
    entries: Vec<EntryPoint>,
    /// 64-bit system call names by number, read when first needed.
    syscalls: Option<Vec<Vec<String>>>,
    breaks: Vec<SyscallBreak>,
    last_break: u32,
    /// Where the entry functions return to in the entry code: a breakpoint there sees every
    /// traced call's result. Learned from the stack on a traced call's way in.
    return_sites: BTreeSet<u64>,
    /// Traced calls on their way through the kernel, by `task_struct`.
    pending: HashMap<u64, Pending>,
    /// Calls injected into, on their way back, by `task_struct`.
    injected: HashMap<u64, Injected>,
    /// System call parameters by name, from the kernel's metadata, read when first traced.
    params: HashMap<String, Option<Vec<Param>>>,
    /// The traced calls so far, by name (`getpid (32-bit)` for an i386 call).
    stats: HashMap<String, CallStats>,
    /// `do_exit(code)`, where a task ends: a trace prints how.
    exit_hook: Option<u64>,
    /// `wake_up_new_task(p)`, where a new task is about to run for the first time, still in
    /// its parent: `-f` follows it from there.
    fork_hook: Option<u64>,
    timing: Timing,
}

/// `[cat 65]`, or `[make 70/72]` for a thread, as trace lines start.
pub(crate) fn tag(task: Option<&Task>) -> String {
    match task {
        Some(t) if t.tgid != t.pid => format!("[{} {}/{}]", t.comm, t.tgid, t.pid),
        Some(t) => format!("[{} {}]", t.comm, t.pid),
        None => "[?]".to_owned(),
    }
}

/// How a task ended, from `do_exit`'s code: `+++ exited with 0 +++`, or
/// `+++ killed by SIGSEGV (core dumped) +++`.
fn exit_status(code: u64) -> String {
    match code & 0x7f {
        0 => format!("+++ exited with {} +++", (code >> 8) & 0xff),
        sig => {
            let core = if code & 0x80 != 0 { " (core dumped)" } else { "" };
            let name = decode::signal(sig).unwrap_or_else(|| sig.to_string());
            format!("+++ killed by {name}{core} +++")
        }
    }
}

fn parse_number(s: &str) -> Option<u64> {
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => s.parse().ok(),
    }
}

/// A system call name or number resolved for both ABIs, or why it can't be.
enum Resolved {
    Calls(Nr, Nr),
    Refused(String),
}

impl Monitor {
    /// Runs one command line and returns what to print.
    pub fn run(&mut self, ram: &mut impl Ram, cpu: &Cpu, line: &str) -> String {
        let words: Vec<&str> = line.split_whitespace().collect();
        let Some((&command, args)) = words.split_first() else { return HELP.into() };
        match (command, args) {
            ("help", _) => return HELP.into(),
            ("trace-summary", []) => return self.summary(),
            ("trace-summary", _) => return wrong_arguments(command),
            ("trace-time", []) => return self.timing.describe(),
            ("trace-time", args) => match Timing::parse(args) {
                Some(timing) => {
                    self.timing = timing;
                    return timing.describe();
                }
                None => return wrong_arguments(command),
            },
            _ => {}
        }
        if !matches!(
            command,
            "ps" | "maps"
                | "sym"
                | "v2p"
                | "read"
                | "write"
                | "kernel"
                | "print"
                | "browse"
                | "break-syscall"
                | "trace-syscall"
                | "inject-syscall"
                | "syscall-breaks"
                | "delete-syscall"
        ) {
            return format!("unknown command `{command}`; try `monitor help`\n");
        }
        if let Err(e) = self.discover(ram.memory(), cpu) {
            return format!("error: {e}\n");
        }
        let kernel = self.kernel.as_ref().expect("just set");
        match (command, args) {
            ("read", [process, addr, len]) => return read(kernel, ram, process, addr, len),
            ("write", [process, addr, hex]) => return write(kernel, ram, process, addr, hex),
            _ => {}
        }
        let mem = ram.memory();
        // An expression keeps its spaces, as in `(struct file *)0x...`.
        let rest = line.trim_start()[command.len()..].trim();
        let env = browse::KernelEnv { kernel, mem };
        match command {
            "print" if rest.is_empty() => return wrong_arguments(command),
            "print" => {
                return browse::print(&env, rest)
                    .map_or_else(|e| format!("error: {e}\n"), |v| v + "\n");
            }
            "browse" => {
                return browse::page(&env, rest)
                    .map_or_else(|e| format!("error: {e}\n"), |p| p.text());
            }
            _ => {}
        }
        let result = match (command, args) {
            ("ps", []) => ps(kernel, mem, cpu),
            ("maps", [pid]) => match parse_number(pid) {
                Some(pid) => maps(kernel, mem, pid as i32),
                None => Ok(format!("bad PID `{pid}`\n")),
            },
            ("sym", [what]) => Ok(sym(kernel, what)),
            ("v2p", [addr, rest @ ..]) if rest.len() <= 1 => match parse_number(addr) {
                Some(addr) => v2p(kernel, mem, cpu, addr, rest.first().copied()),
                None => Ok(format!("bad address `{addr}`\n")),
            },
            ("kernel", []) => Ok(describe(kernel)),
            ("break-syscall", args) => self.break_syscall(mem, command, args, Kind::Stop),
            ("trace-syscall", args) => self.break_syscall(mem, command, args, Kind::Trace),
            ("inject-syscall", args) => self.break_syscall(mem, command, args, Kind::Inject),
            ("syscall-breaks", []) => Ok(self.list_breaks()),
            ("delete-syscall", [which]) => Ok(self.delete_break(which)),
            _ => Ok(wrong_arguments(command)),
        };
        result.unwrap_or_else(|e| format!("error: {e}\n"))
    }

    /// Finds the kernel, unless that's done.
    fn discover(&mut self, mem: &GuestMemory, cpu: &Cpu) -> Result<()> {
        if self.kernel.is_none() {
            let k = Kernel::discover(mem, cpu)?;
            self.entries = k.syscall_entries();
            self.exit_hook = k.symbol("do_exit");
            self.fork_hook = k.symbol("wake_up_new_task");
            self.kernel = Some(k);
        }
        Ok(())
    }

    /// The guest's kernel, found now unless it was before.
    pub fn kernel(&mut self, mem: &GuestMemory, cpu: &Cpu) -> Option<&Kernel> {
        self.discover(mem, cpu).ok()?;
        self.kernel.as_ref()
    }

    /// The guest's kernel, if it was found.
    pub fn found_kernel(&self) -> Option<&Kernel> {
        self.kernel.as_ref()
    }

    /// Whether the guest has booted far enough for system call breakpoints: the kernel can be
    /// found and runs its first program. Tried again and again during boot.
    pub fn userspace_started(&mut self, mem: &GuestMemory, cpu: &Cpu) -> bool {
        // Until the kernel sets up the `syscall` instruction it isn't worth looking for.
        cpu.lstar != 0
            && self.discover(mem, cpu).is_ok()
            && self.kernel.as_ref().is_some_and(|k| k.userspace_started(mem))
    }

    /// Where to wait for the kernel to start its first program, once the kernel can be found:
    /// `kernel_execve`, which runs `/init`. A hardware breakpoint there leaves the kernel's
    /// code alone, which it may still patch until then.
    pub fn boot_hook(&mut self, mem: &GuestMemory, cpu: &Cpu) -> Option<u64> {
        if cpu.lstar == 0 || self.discover(mem, cpu).is_err() {
            return None;
        }
        self.kernel.as_ref()?.symbol("kernel_execve")
    }

    /// The `int3`s the system call breakpoints need, as (virtual, physical) addresses: on the
    /// entry functions every system call of an ABI with a breakpoint goes through, and with
    /// a trace, on the places they return to.
    pub fn breakpoints(&self) -> Vec<(u64, u64)> {
        let Some(k) = &self.kernel else { return Vec::new() };
        let wanted = |abi| self.breaks.iter().any(|b| b.covers(abi));
        let entries = self.entries.iter().filter(|e| wanted(e.kind.abi())).map(|e| e.addr);
        let returns = self.return_sites.iter().copied().filter(|_| self.watches_returns());
        let exit = self.exit_hook.filter(|_| self.has_traces());
        let fork = self.fork_hook.filter(|_| self.breaks.iter().any(|b| b.follow));
        let hooks = exit.into_iter().chain(fork);
        entries.chain(returns).chain(hooks).map(|a| (a, a.wrapping_sub(k.image_offset))).collect()
    }

    /// Whether `pc` is `do_exit`, where a task ends.
    pub fn is_exit_hook(&self, pc: u64) -> bool {
        self.exit_hook == Some(pc)
    }

    /// Whether `pc` is `wake_up_new_task`, where a new task first runs.
    pub fn is_fork_hook(&self, pc: u64) -> bool {
        self.fork_hook == Some(pc)
    }

    /// At `do_exit(code)`: the lines to print for the running task ending, if a trace covers
    /// it. A call it was in the middle of ends there too.
    pub fn task_exit(&mut self, mem: &GuestMemory, cpu: &Cpu, code: u64) -> Vec<String> {
        let mut lines = Vec::new();
        let Some(kernel) = self.kernel.as_ref() else { return lines };
        let Some(task) = kernel.current(mem, cpu).and_then(|a| kernel.task_at(mem, a).ok()) else {
            return lines;
        };
        let traced = !task.kernel_thread
            && self.breaks.iter().any(|b| b.is_trace() && b.matches(Some(&task)));
        self.injected.remove(&task.addr);
        // Its ID may go to an unrelated task next.
        for b in &mut self.breaks {
            b.children.remove(&task.pid);
        }
        if let Some(p) = self.pending.remove(&task.addr) {
            lines.push(format!("{}({}) = ?{}", p.call, p.args.entry(), p.suffix));
        }
        if traced {
            let stamp = self.timing.stamp(SystemTime::now());
            lines.push(format!("{} {stamp}{}", tag(Some(&task)), exit_status(code)));
        }
        lines
    }

    /// At `wake_up_new_task(child)`, in the parent: a breakpoint with `-f` for the parent now
    /// covers `child` too, before it has run.
    pub fn task_fork(&mut self, mem: &GuestMemory, cpu: &Cpu, child: u64) {
        let Some(kernel) = self.kernel.as_ref() else { return };
        let parent = kernel.current(mem, cpu).and_then(|a| kernel.task_at(mem, a).ok());
        if !self.breaks.iter().any(|b| b.follow && b.matches(parent.as_ref())) {
            return;
        }
        let Ok(child) = kernel.task_at(mem, child) else { return };
        for b in &mut self.breaks {
            if b.follow && b.matches(parent.as_ref()) {
                b.children.insert(child.pid);
            }
        }
    }

    /// Whether a traced call is waiting for its result, or an injected one to be given its.
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty() || !self.injected.is_empty()
    }

    pub fn has_traces(&self) -> bool {
        self.breaks.iter().any(SyscallBreak::is_trace)
    }

    /// Whether the return sites need breakpoints: for traces, and injections.
    fn watches_returns(&self) -> bool {
        !self.injected.is_empty()
            || self.breaks.iter().any(|b| matches!(b.action, Action::Trace | Action::Inject(_)))
    }

    fn entry_at(&self, pc: u64) -> Option<Entry> {
        self.entries.iter().find(|e| e.addr == pc).map(|e| e.kind)
    }

    /// Whether `pc` is where an entry function returns to.
    pub fn is_return_site(&self, pc: u64) -> bool {
        self.return_sites.contains(&pc)
    }

    /// Whether a hit on the entry function at `pc`, whose second C argument is `arg1`, needs a
    /// closer look. Only 64-bit calls can be told apart this cheaply, by number.
    pub fn may_stop(&self, pc: u64, arg1: u64) -> bool {
        match self.entry_at(pc) {
            // `do_syscall_64(regs, int nr)`: only the low half is set.
            Some(Entry::Syscall64) => self.breaks.iter().any(|b| b.wants(Abi::X64, arg1 as u32)),
            Some(entry) => self.breaks.iter().any(|b| b.covers(entry.abi())),
            None => false,
        }
    }

    /// Decides about a hit on the entry function at `pc`, whose first two C arguments are
    /// `arg0` (the saved registers) and `arg1`, with the stack pointer `sp` on the return
    /// address. Says whether a breakpoint wants this task stopped and whether a trace wants
    /// the call printed; a traced call that will return is kept until it does.
    pub fn syscall_hit(
        &mut self,
        mem: &GuestMemory,
        cpu: &Cpu,
        pc: u64,
        arg0: u64,
        arg1: u64,
        sp: u64,
    ) -> Hit {
        let mut hit = Hit::default();
        let (Some(kernel), Some(entry)) = (self.kernel.as_ref(), self.entry_at(pc)) else {
            return hit;
        };
        if !self.may_stop(pc, arg1) {
            return hit;
        }
        let abi = entry.abi();
        let Ok(nr) = kernel.syscall_nr(mem, entry, arg0, arg1) else { return hit };
        let task = kernel.current(mem, cpu).and_then(|a| kernel.task_at(mem, a).ok());
        let on = |b: &SyscallBreak| b.wants(abi, nr) && b.matches(task.as_ref());
        let stops: Vec<String> = self
            .breaks
            .iter()
            .filter(|b| b.action == Action::Stop && on(b))
            .map(|b| b.id.to_string())
            .collect();
        let traced = self.breaks.iter().any(|b| b.is_trace() && on(b));
        // Each injection on the call counts it; the first to pick it has its way.
        let mut fault = None;
        for b in &mut self.breaks {
            let wanted = b.wants(abi, nr) && b.matches(task.as_ref());
            if let Action::Inject(i) = &mut b.action
                && wanted
            {
                i.seen += 1;
                if fault.is_none() && i.when.picks(i.seen) {
                    fault = Some(i.fault);
                }
            }
        }
        if stops.is_empty() && !traced && fault.is_none() {
            return hit;
        }
        // The kernel's code the entry function returns to, which a trace's result, and an
        // injection's, come from.
        let site = kernel.reader(mem).u64(sp).ok().filter(|&a| kernel.in_text(a));
        // Without the site, the call couldn't be given its result: it's left alone.
        let injecting = fault.is_some() && task.is_some() && site.is_some();
        if let (Some(fault), Some(t), Some(site)) = (fault, &task, site) {
            hit.new_site |= self.return_sites.insert(site);
            // A call number of -1 has the entry function skip the call, leaving -ENOSYS.
            let (skip, orig_ax) = match entry {
                Entry::Syscall64 => (Poke::Arg1(u64::MAX), None),
                // It puts the low half of ax in orig_ax, and reads the number from there.
                Entry::Int80 => {
                    (Poke::Kernel { addr: kernel.regs_ax(arg0), value: 0xffff_ffff }, Some(nr))
                }
                Entry::Int80Legacy | Entry::Fast32 => {
                    (Poke::Kernel { addr: kernel.regs_orig_ax(arg0), value: u64::MAX }, Some(nr))
                }
            };
            hit.skip.push(skip);
            let value = fault.value();
            let orig_ax = orig_ax.map(u64::from);
            self.injected.insert(t.addr, Injected { regs: arg0, value, orig_ax });
        }
        // Pointer arguments are in the caller's memory, mapped in its page tables (with KPTI
        // too: the kernel's half of them maps user memory).
        let paging = task
            .as_ref()
            .and_then(|t| kernel.process_paging(mem, t).ok())
            .unwrap_or_else(|| Paging::from_registers(cpu.cr3, cpu.cr4));
        let user = Reader { mem, paging };
        let names = self.syscall_names(abi, nr);
        let params = names.iter().find_map(|n| {
            self.params.entry(n.clone()).or_insert_with(|| kernel.syscall_params(mem, n)).clone()
        });
        let raw = kernel.syscall_args(mem, entry, arg0, &user);
        let args = sysargs::format_with(&names, &raw, params.as_deref(), abi, &user);
        let name = self.syscall_name(abi, nr);
        let suffix = match abi {
            Abi::X64 => String::new(),
            Abi::Ia32 => format!(" [32-bit {}]", entry.how()),
        };
        if !stops.is_empty() {
            let who = match &task {
                Some(t) if t.tgid != t.pid => {
                    format!("{} (PID {}, thread {})", t.comm, t.tgid, t.pid)
                }
                Some(t) => format!("{} (PID {})", t.comm, t.pid),
                None => "an unknown task".to_owned(),
            };
            let plural = if stops.len() > 1 { "s" } else { "" };
            hit.stop = Some(format!(
                "syscall breakpoint{plural} {}: {who} calls {name}({}){suffix}\n",
                stops.join(", "),
                args.entry()
            ));
        }
        if traced {
            let stamp = self.timing.stamp(SystemTime::now());
            let call = format!("{} {stamp}{name}", tag(task.as_ref()));
            let key = match abi {
                Abi::X64 => name.clone(),
                Abi::Ia32 => format!("{name} (32-bit)"),
            };
            self.stats.entry(key.clone()).or_default().calls += 1;
            match (&task, site) {
                // An injected `exit` returns: the kernel doesn't run it.
                (Some(t), Some(site))
                    if injecting || !names.iter().any(|n| NO_RETURN.contains(&n.as_str())) =>
                {
                    hit.new_site |= self.return_sites.insert(site);
                    let start = Instant::now();
                    let pending =
                        Pending { regs: arg0, abi, names, call, args, suffix, key, start };
                    // A call left pending never came back the usual way, as when a signal
                    // handler longjmps: the task is in a new call now.
                    if let Some(old) = self.pending.insert(t.addr, pending) {
                        hit.trace =
                            Some(format!("{}({}) = ?{}", old.call, old.args.entry(), old.suffix));
                    }
                }
                _ => hit.trace = Some(format!("{call}({}) = ?{suffix}", args.entry())),
            }
        }
        hit
    }

    /// At a return site: the line for the call the running task is returning from, with its
    /// result, if it was traced, and what gives it its result, if it was injected into.
    pub fn syscall_return(&mut self, mem: &GuestMemory, cpu: &Cpu) -> Return {
        let mut ret = Return::default();
        if !self.has_pending() {
            return ret;
        }
        let Some(kernel) = self.kernel.as_ref() else { return ret };
        let Some(task) = kernel.current(mem, cpu) else { return ret };
        let injected = self.injected.remove(&task);
        if let Some(i) = injected {
            ret.pokes.push(Poke::Kernel { addr: kernel.regs_ax(i.regs), value: i.value });
            if let Some(nr) = i.orig_ax {
                ret.pokes.push(Poke::Kernel { addr: kernel.regs_orig_ax(i.regs), value: nr });
            }
        }
        let Some(p) = self.pending.remove(&task) else { return ret };
        let raw = match injected {
            Some(i) => Some(i.value),
            None => kernel.syscall_result(mem, p.regs).ok(),
        };
        let took = p.start.elapsed();
        let stats = self.stats.entry(p.key.clone()).or_default();
        stats.time += took;
        if raw.is_some_and(|r| (-4095..0).contains(&sysargs::result_value(r, p.abi))) {
            stats.errors += 1;
        }
        let result =
            raw.map_or_else(|| "?".to_owned(), |raw| sysargs::format_return(&p.names, raw, p.abi));
        // What the call wrote is in its process's memory, in that process's address space now,
        // which an `execve` has replaced.
        let paging = kernel
            .task_at(mem, task)
            .ok()
            .and_then(|t| kernel.process_paging(mem, &t).ok())
            .unwrap_or_else(|| Paging::from_registers(cpu.cr3, cpu.cr4));
        let user = Reader { mem, paging };
        let value = raw.map(|r| sysargs::result_value(r, p.abi));
        let (args, note) = (p.args.returned(value, &user), p.args.note(value, &user));
        let duration = self.timing.duration(took);
        let how = if injected.is_some() { " (INJECTED)" } else { "" };
        ret.line = Some(format!("{}({args}) = {result}{note}{how}{}{duration}", p.call, p.suffix));
        ret
    }

    /// A table of the traced calls so far, like `strace -c`: how often each was made, how
    /// often it failed, and the time between going into the kernel and coming back, which
    /// includes hyperlens's own time to look at it. The calls that took longest come first.
    pub fn summary(&self) -> String {
        if self.stats.is_empty() {
            return "no traced system calls\n".into();
        }
        let mut rows: Vec<(&String, &CallStats)> = self.stats.iter().collect();
        rows.sort_by(|a, b| {
            b.1.time.cmp(&a.1.time).then(b.1.calls.cmp(&a.1.calls)).then(a.0.cmp(b.0))
        });
        let rule = "------- ------- ------------ ----------------\n";
        let mut out =
            format!("{:>7} {:>7} {:>12} system call\n{rule}", "calls", "errors", "seconds");
        let row = |out: &mut String, name: &str, s: &CallStats| {
            let errors = if s.errors == 0 { String::new() } else { s.errors.to_string() };
            let _ =
                writeln!(out, "{:>7} {errors:>7} {:>12.6} {name}", s.calls, s.time.as_secs_f64());
        };
        let mut total = CallStats::default();
        for (name, s) in rows {
            row(&mut out, name, s);
            total.calls += s.calls;
            total.errors += s.errors;
            total.time += s.time;
        }
        out.push_str(rule);
        row(&mut out, "total", &total);
        out
    }

    /// Drops the system call breakpoints that stop for gdb, as when gdb goes away. Traces and
    /// injections stay.
    pub fn forget_breakpoints(&mut self) {
        self.breaks.retain(|b| b.action != Action::Stop);
    }

    /// The names of system call `nr`: several for a 64-bit call the compiler merged with
    /// another, none for a number without a call.
    fn syscall_names(&self, abi: Abi, nr: u32) -> Vec<String> {
        match abi {
            Abi::X64 => self.syscalls.as_ref().and_then(|s| s.get(nr as usize)).cloned(),
            Abi::Ia32 => syscalls32::NAMES.get(nr as usize).filter(|n| !n.is_empty()).map(|&n| {
                // The kernel's name for the call, which its metadata goes by, when it differs.
                let alias = match n {
                    "mmap2" => Some("mmap_pgoff"),
                    "_llseek" => Some("llseek"),
                    "ugetrlimit" => Some("getrlimit"),
                    _ => None,
                };
                std::iter::once(n).chain(alias).map(str::to_owned).collect()
            }),
        }
        .unwrap_or_default()
    }

    fn syscall_name(&self, abi: Abi, nr: u32) -> String {
        self.syscall_names(abi, nr).into_iter().next().unwrap_or_else(|| format!("syscall {nr}"))
    }

    /// A breakpoint's system call and numbers: `openat (257, 32-bit 295)`.
    fn describe_break(&self, b: &SyscallBreak) -> String {
        let name = match (b.nr64, b.nr32) {
            (Nr::All, Nr::All) => return "every system call".into(),
            (Nr::All, _) => return "every 64-bit system call".into(),
            (_, Nr::All) => return "every 32-bit system call".into(),
            (Nr::One(nr), _) => self.syscall_name(Abi::X64, nr),
            (Nr::None, Nr::One(nr)) => self.syscall_name(Abi::Ia32, nr),
            (Nr::None, Nr::None) => unreachable!("a breakpoint has a number"),
        };
        let number = |nr, prefix| match nr {
            Nr::One(n) => Some(format!("{prefix}{n}")),
            _ => None,
        };
        let numbers: Vec<String> =
            [number(b.nr64, ""), number(b.nr32, "32-bit ")].into_iter().flatten().collect();
        format!("{name} ({})", numbers.join(", "))
    }

    /// `break-syscall|trace-syscall [-32|-64] NAME[,NAME...]|NR|all [COMM|PID]`: one
    /// breakpoint per call named. `inject-syscall` takes the injection after the calls, as
    /// `openat:error=ENOENT`.
    fn break_syscall(
        &mut self,
        mem: &GuestMemory,
        command: &str,
        args: &[&str],
        kind: Kind,
    ) -> Result<String> {
        let (mut only, mut follow, mut args) = (None, false, args);
        while let Some((&flag, rest)) = args.split_first() {
            match flag {
                "-32" => only = Some(Abi::Ia32),
                "-64" => only = Some(Abi::X64),
                "-f" => follow = true,
                _ => break,
            }
            args = rest;
        }
        let (mut names, who) = match *args {
            [names] => (names, None),
            [names, who] => (names, Some(who)),
            _ => return Ok(wrong_arguments(command)),
        };
        let action = match kind {
            Kind::Stop => Action::Stop,
            Kind::Trace => Action::Trace,
            Kind::Inject => {
                let Some((calls, spec)) = names.split_once(':') else {
                    return Ok(wrong_arguments(command));
                };
                match Injection::parse(spec) {
                    Ok(injection) => {
                        names = calls;
                        Action::Inject(injection)
                    }
                    Err(why) => return Ok(why),
                }
            }
        };
        let mut calls = Vec::new();
        for name in names.split(',').filter(|n| !n.is_empty()) {
            match self.resolve(mem, only, name)? {
                Resolved::Calls(nr64, nr32) => calls.push((nr64, nr32)),
                Resolved::Refused(why) => return Ok(why),
            }
        }
        if calls.is_empty() {
            return Ok(wrong_arguments(command));
        }
        let kernel = self.kernel.as_ref().expect("discovered before commands run");
        let filter = Filter::parse(who, kernel.comm_len());
        let mut text = String::new();
        for (nr64, nr32) in calls {
            self.last_break += 1;
            let b = SyscallBreak {
                id: self.last_break,
                nr64,
                nr32,
                filter: filter.clone(),
                action,
                follow,
                children: BTreeSet::new(),
            };
            let _ = writeln!(
                text,
                "{} {}: {} for {}{}",
                b.kind(),
                b.id,
                self.describe_break(&b),
                b.who(),
                b.what()
            );
            self.breaks.push(b);
        }
        Ok(text)
    }

    /// The numbers of the system call `name` (a name, a number or `all`) in each ABI it has
    /// entry functions for, limited to `only`.
    fn resolve(&mut self, mem: &GuestMemory, only: Option<Abi>, name: &str) -> Result<Resolved> {
        let kernel = self.kernel.as_ref().expect("discovered before commands run");
        let has = |abi| self.entries.iter().any(|e| e.kind.abi() == abi);
        let use64 = only != Some(Abi::Ia32) && has(Abi::X64);
        let use32 = only != Some(Abi::X64) && has(Abi::Ia32);
        if use64 && self.syscalls.is_none() {
            self.syscalls = Some(kernel.syscall_names(mem)?);
        }
        if name == "all" {
            if !use64 && !use32 {
                return Ok(Resolved::Refused(no_entry(only.unwrap_or(Abi::X64))));
            }
            let all = |used| if used { Nr::All } else { Nr::None };
            return Ok(Resolved::Calls(all(use64), all(use32)));
        }
        // A number means a 64-bit call, unless -32 says otherwise.
        let number = parse_number(name);
        let abi = if only == Some(Abi::Ia32) || (number.is_none() && !use64) {
            Abi::Ia32
        } else {
            Abi::X64
        };
        let usable = match abi {
            Abi::X64 => use64,
            Abi::Ia32 => use32,
        };
        if !usable {
            return Ok(Resolved::Refused(no_entry(abi)));
        }
        Ok(match number {
            Some(nr) => {
                let count = match abi {
                    Abi::X64 => self.syscalls.as_ref().map_or(0, Vec::len),
                    Abi::Ia32 => syscalls32::NAMES.len(),
                };
                if nr as usize >= count {
                    let bits = if abi == Abi::Ia32 { "32-bit " } else { "" };
                    return Ok(Resolved::Refused(format!(
                        "no {bits}system call number {nr} (there are {count})\n"
                    )));
                }
                match abi {
                    Abi::X64 => Resolved::Calls(Nr::One(nr as u32), Nr::None),
                    Abi::Ia32 => Resolved::Calls(Nr::None, Nr::One(nr as u32)),
                }
            }
            None => {
                let name =
                    ["__x64_sys_", "__ia32_compat_sys_", "__ia32_sys_", "compat_sys_", "sys_"]
                        .iter()
                        .find_map(|p| name.strip_prefix(p))
                        .unwrap_or(name);
                let names = self.syscalls.as_deref().unwrap_or_default();
                let nr64 = names
                    .iter()
                    .position(|n| n.iter().any(|n| n == name))
                    .filter(|_| use64 && name != "ni_syscall");
                let nr32 = syscalls32::NAMES.iter().position(|&n| n == name).filter(|_| use32);
                if nr64.is_none() && nr32.is_none() {
                    let bits = match only {
                        Some(Abi::X64) => "64-bit ",
                        Some(Abi::Ia32) => "32-bit ",
                        None => "",
                    };
                    return Ok(Resolved::Refused(format!("no {bits}system call `{name}`\n")));
                }
                Resolved::Calls(nr64.map(|n| n as u32).into(), nr32.map(|n| n as u32).into())
            }
        })
    }

    fn list_breaks(&self) -> String {
        if self.breaks.is_empty() {
            return "no system call breakpoints\n".into();
        }
        let mut out = String::new();
        for b in &self.breaks {
            let kind = match b.action {
                Action::Stop => "",
                Action::Trace => "trace ",
                Action::Inject(_) => "inject ",
            };
            let (what, who) = (self.describe_break(b), b.who());
            let _ = writeln!(out, "{:>3}  {kind}{what} for {who}{}", b.id, b.what());
        }
        out
    }

    fn delete_break(&mut self, which: &str) -> String {
        let text = if which == "all" {
            let n = self.breaks.len();
            self.breaks.clear();
            format!("deleted {n} system call breakpoint{}\n", if n == 1 { "" } else { "s" })
        } else {
            let Some(id) = parse_number(which) else {
                return format!("bad breakpoint number `{which}`\n");
            };
            let before = self.breaks.len();
            self.breaks.retain(|b| u64::from(b.id) != id);
            if self.breaks.len() == before {
                return format!("no system call breakpoint {id}\n");
            }
            format!("deleted system call breakpoint {id}\n")
        };
        if !self.has_traces() {
            self.pending.clear();
        }
        text
    }
}

/// Whether a command's output says it failed, as its first words do.
pub fn is_failure(output: &str) -> bool {
    ["error: ", "unknown command ", "wrong arguments "].iter().any(|s| output.starts_with(s))
}

fn wrong_arguments(command: &str) -> String {
    format!("wrong arguments for `{command}`; try `monitor help`\n")
}

/// The answer to a breakpoint on an ABI whose entry functions the kernel lacks.
fn no_entry(abi: Abi) -> String {
    let (bits, symbols) = match abi {
        Abi::X64 => ("64", "do_syscall_64"),
        Abi::Ia32 => ("32", "do_int80_emulation, do_int80_syscall_32 or do_fast_syscall_32"),
    };
    format!("this kernel has no {bits}-bit system calls: no {symbols} in kallsyms\n")
}

fn ps(kernel: &Kernel, mem: &GuestMemory, cpu: &Cpu) -> Result<String> {
    let current = kernel.current(mem, cpu);
    let mut out = String::from("  PID  PPID   UID S COMMAND\n");
    for task in kernel.tasks(mem)? {
        let command = if task.kernel_thread || task.mm == 0 {
            format!("[{}]", task.comm)
        } else {
            kernel.cmdline(mem, &task).unwrap_or_else(|| task.comm.clone())
        };
        let mark = if current == Some(task.addr) { '>' } else { ' ' };
        let _ = writeln!(
            out,
            "{mark}{:>4} {:>5} {:>5} {} {command}",
            task.pid, task.ppid, task.uid, task.state
        );
    }
    Ok(out)
}

fn maps(kernel: &Kernel, mem: &GuestMemory, pid: i32) -> Result<String> {
    let task = kernel.find_task(mem, pid)?;
    let mut out = String::new();
    for m in kernel.maps(mem, &task)? {
        let _ = write!(out, "{:08x}-{:08x} {} {:08x}", m.start, m.end, m.perms(), m.offset);
        if !m.name.is_empty() {
            let _ = write!(out, " {}", m.name);
        }
        out.push('\n');
    }
    Ok(out)
}

fn sym(kernel: &Kernel, what: &str) -> String {
    if let Some(addr) = kernel.symbols.lookup(what) {
        return format!("{addr:#x} {what}\n");
    }
    match parse_number(what).and_then(|a| kernel.symbols.symbolize(a)) {
        Some((s, 0)) => format!("{} ({})\n", s.name, s.kind),
        Some((s, off)) => format!("{}+{off:#x} ({})\n", s.name, s.kind),
        None => format!("no symbol `{what}`\n"),
    }
}

fn level_name(level: u8) -> &'static str {
    match level {
        5 => "PML5",
        4 => "PML4",
        3 => "PDPT",
        2 => "PD",
        _ => "PT",
    }
}

fn v2p(
    kernel: &Kernel,
    mem: &GuestMemory,
    cpu: &Cpu,
    addr: u64,
    pid: Option<&str>,
) -> Result<String> {
    let (paging, space) = match pid {
        Some(pid) => {
            let Some(pid) = parse_number(pid) else { return Ok(format!("bad PID `{pid}`\n")) };
            let task: Task = kernel.find_task(mem, pid as i32)?;
            (kernel.process_paging(mem, &task)?, format!("PID {pid}"))
        }
        None => (Paging::from_registers(cpu.cr3, cpu.cr4), "the vCPU's CR3".to_owned()),
    };
    let mut out = format!(
        "{addr:#x} in {space} (top table at {:#x}, {} levels)\n",
        paging.root(),
        paging.levels()
    );
    let walk = paging.walk(mem, addr);
    for step in &walk.steps {
        let index = (step.entry_gpa & 0xfff) / 8;
        let _ = writeln!(
            out,
            "  {:<4} [{index:3}] at {:#x} = {:#018x}",
            level_name(step.level),
            step.entry_gpa,
            step.entry
        );
    }
    match walk.translation {
        Some(t) => {
            let size = match t.page_size {
                0x1000 => "4K",
                0x20_0000 => "2M",
                _ => "1G",
            };
            let _ = writeln!(
                out,
                "  -> {:#x} ({size} page, {}{}{})",
                t.gpa,
                if t.writable { "writable" } else { "read-only" },
                if t.user { ", user" } else { ", kernel" },
                if t.executable { ", executable" } else { "" },
            );
        }
        None if !paging.is_canonical(addr) => out.push_str("  not a canonical address\n"),
        None => out.push_str("  not mapped\n"),
    }
    Ok(out)
}

/// The process `which` names: its PID, or a name exactly one process has.
pub(crate) fn process(
    kernel: &Kernel,
    mem: &GuestMemory,
    which: &str,
) -> std::result::Result<Task, String> {
    let tasks = kernel.tasks(mem).map_err(|e| format!("error: {e}\n"))?;
    let mut found: Vec<Task> = match which.parse::<i32>() {
        Ok(pid) if which.bytes().all(|b| b.is_ascii_digit()) => {
            tasks.into_iter().filter(|t| t.pid == pid).collect()
        }
        _ => {
            let comm = comm_prefix(which, kernel.comm_len());
            tasks.into_iter().filter(|t| !t.kernel_thread && t.comm == comm).collect()
        }
    };
    match (found.len(), found.pop()) {
        (1, Some(task)) if task.mm == 0 => {
            Err(format!("error: PID {} is a kernel thread, with no memory of its own\n", task.pid))
        }
        (1, Some(task)) => Ok(task),
        (0, _) => Err(format!("error: no process `{which}`\n")),
        (n, _) => Err(format!("error: {n} processes are called `{which}`; give a PID\n")),
    }
}

/// Where `len` bytes at `addr` in `task`'s memory are in guest RAM, page by page, as
/// (physical address, length). Every page must be mapped to RAM and the process's own, and for
/// a write, writable by it: a read-only page may be shared (copy-on-write after a fork, say),
/// and writing it would change the other processes' memory too.
fn user_pieces(
    kernel: &Kernel,
    mem: &GuestMemory,
    task: &Task,
    addr: u64,
    len: u64,
    write: bool,
) -> std::result::Result<Vec<(u64, usize)>, String> {
    let paging = kernel.process_paging(mem, task).map_err(|e| format!("error: {e}\n"))?;
    let (pid, mut pieces, mut done) = (task.pid, Vec::new(), 0);
    while done < len {
        let at = addr.wrapping_add(done);
        let t = paging.translate(mem, at);
        let Some(t) = t.filter(|t| t.user) else {
            return Err(format!("error: {at:#x} isn't mapped in PID {pid}'s memory\n"));
        };
        if write && !t.writable {
            return Err(format!(
                "error: {at:#x} is read-only in PID {pid}; it may be shared with other \
                 processes, so it isn't written\n"
            ));
        }
        let n = (t.page_size - at % t.page_size).min(len - done);
        if !mem.contains(t.gpa, n) {
            return Err(format!("error: {at:#x} in PID {pid} isn't RAM\n"));
        }
        pieces.push((t.gpa, n as usize));
        done += n;
    }
    Ok(pieces)
}

/// `read COMM|PID ADDR LEN`: the bytes, in hex.
fn read(kernel: &Kernel, ram: &impl Ram, which: &str, addr: &str, len: &str) -> String {
    let (Some(addr), Some(len)) = (parse_number(addr), parse_number(len)) else {
        return wrong_arguments("read");
    };
    if len > MAX_READ {
        return format!("error: read at most {MAX_READ} bytes at a time\n");
    }
    let mem = ram.memory();
    let pieces = process(kernel, mem, which)
        .and_then(|task| user_pieces(kernel, mem, &task, addr, len, false));
    let pieces = match pieces {
        Ok(pieces) => pieces,
        Err(e) => return e,
    };
    let mut out = String::with_capacity(2 * len as usize + 1);
    for (gpa, n) in pieces {
        let mut buf = vec![0; n];
        if let Err(e) = ram.read(gpa, &mut buf) {
            return format!("error: {e}\n");
        }
        out.push_str(&crate::gdb::packet::to_hex(&buf));
    }
    out.push('\n');
    out
}

/// `write COMM|PID ADDR HEX`: all of it, or nothing if any page can't be written.
fn write(kernel: &Kernel, ram: &mut impl Ram, which: &str, addr: &str, hex: &str) -> String {
    let (Some(addr), Some(data)) = (parse_number(addr), crate::gdb::packet::from_hex(hex)) else {
        return wrong_arguments("write");
    };
    let mem = ram.memory();
    let task = match process(kernel, mem, which) {
        Ok(task) => task,
        Err(e) => return e,
    };
    let pieces = match user_pieces(kernel, mem, &task, addr, data.len() as u64, true) {
        Ok(pieces) => pieces,
        Err(e) => return e,
    };
    let mut rest = &data[..];
    for (gpa, n) in pieces {
        let (now, later) = rest.split_at(n);
        if let Err(e) = ram.write(gpa, now) {
            return format!("error: {e}\n");
        }
        rest = later;
    }
    format!("wrote {} bytes at {addr:#x} in PID {} ({})\n", data.len(), task.pid, task.comm)
}

fn describe(kernel: &Kernel) -> String {
    let loc = &kernel.symbols.location;
    let format = match loc.format {
        super::kallsyms::Format::BaseRelative { base } => format!("base-relative to {base:#x}"),
        super::kallsyms::Format::PcRelative => "PC-relative".to_owned(),
    };
    let entries: Vec<String> =
        kernel.syscall_entries().iter().map(|e| format!("{} ({:#x})", e.symbol, e.addr)).collect();
    let entries = if entries.is_empty() { "none".to_owned() } else { entries.join(", ") };
    format!(
        "{}\n\
         kallsyms: {} symbols, token table at physical {:#x}, offsets {format}\n\
         BTF: {} types\n\
         kernel image: virtual = physical + {:#x}\n\
         kernel page tables: {:#x} ({} levels)\n\
         system call entries: {entries}\n",
        kernel.banner,
        kernel.symbols.len(),
        loc.token_table_gpa,
        kernel.btf.len(),
        kernel.image_offset,
        kernel.paging.root(),
        kernel.paging.levels(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explains_itself_without_a_kernel() {
        let mut mem = GuestMemory::new(0x10000).unwrap();
        let cpu = Cpu::default();
        let mut m = Monitor::default();
        assert_eq!(m.run(&mut mem, &cpu, "help"), HELP);
        assert_eq!(m.run(&mut mem, &cpu, "  "), HELP);
        assert!(m.run(&mut mem, &cpu, "frobnicate").starts_with("unknown command `frobnicate`"));
        let err = m.run(&mut mem, &cpu, "ps");
        assert!(err.starts_with("error: no kallsyms tables"), "{err}");
    }

    #[test]
    fn summarizes_traced_calls() {
        let mut mem = GuestMemory::new(0x10000).unwrap();
        let cpu = Cpu::default();
        let mut m = Monitor::default();
        // It needs no kernel.
        assert_eq!(m.run(&mut mem, &cpu, "trace-summary"), "no traced system calls\n");
        assert!(m.run(&mut mem, &cpu, "trace-summary x").starts_with("wrong arguments"));
        let ms = Duration::from_millis;
        m.stats.insert("read".into(), CallStats { calls: 3, errors: 0, time: ms(2) });
        m.stats.insert("openat".into(), CallStats { calls: 5, errors: 2, time: ms(1) });
        m.stats.insert("exit (32-bit)".into(), CallStats { calls: 1, errors: 0, time: ms(0) });
        assert_eq!(
            m.run(&mut mem, &cpu, "trace-summary"),
            "  calls  errors      seconds system call
------- ------- ------------ ----------------
      3             0.002000 read
      5       2     0.001000 openat
      1             0.000000 exit (32-bit)
------- ------- ------------ ----------------
      9       2     0.003000 total
"
        );
    }

    fn task(pid: i32, tgid: i32, comm: &str) -> Task {
        Task {
            addr: 0,
            pid,
            tgid,
            ppid: 1,
            uid: 0,
            state: 'R',
            comm: comm.into(),
            kernel_thread: false,
            mm: 1,
        }
    }

    #[test]
    fn filters_tasks() {
        let bash = task(63, 63, "bash");
        let thread = task(70, 63, "worker");
        assert_eq!(Filter::parse(None, 16), Filter::Any);
        assert_eq!(Filter::parse(Some("63"), 16), Filter::Pid(63));
        assert_eq!(Filter::parse(Some("bash"), 16), Filter::Comm("bash".into()));
        // Names longer than the kernel keeps are compared by what it keeps.
        assert_eq!(
            Filter::parse(Some("systemd-journald-x"), 16),
            Filter::Comm("systemd-journal".into())
        );
        assert_eq!(Filter::parse(Some("åååååååå"), 16), Filter::Comm("ååååååå".into()));

        assert!(Filter::Any.matches(None));
        assert!(Filter::Comm("bash".into()).matches(Some(&bash)));
        assert!(!Filter::Comm("bash".into()).matches(Some(&thread)));
        assert!(!Filter::Comm("bash".into()).matches(None));
        assert!(Filter::Pid(63).matches(Some(&thread)), "a thread of the process");
        assert!(Filter::Pid(70).matches(Some(&thread)), "the thread itself");
        assert!(!Filter::Pid(64).matches(Some(&bash)));

        let either = Filter::parse(Some("bash,70"), 16);
        assert_eq!(either, Filter::OneOf(vec![Filter::Comm("bash".into()), Filter::Pid(70)]));
        assert_eq!(either.to_string(), "`bash` or PID 70");
        assert!(either.matches(Some(&bash)) && either.matches(Some(&thread)));
        assert!(!either.matches(Some(&task(80, 80, "ls"))));
    }

    #[test]
    fn syscall_breakpoints_need_a_kernel() {
        let mut mem = GuestMemory::new(0x10000).unwrap();
        let cpu = Cpu::default();
        let mut m = Monitor::default();
        assert!(m.run(&mut mem, &cpu, "break-syscall openat").starts_with("error: "));
        assert!(m.run(&mut mem, &cpu, "break-syscall").starts_with("error: "));
        assert!(m.breakpoints().is_empty());
        assert!(!m.may_stop(0, 257));
        assert_eq!(m.syscall_hit(&mem, &cpu, 0, 0, 257, 0), Hit::default());
        assert_eq!(m.syscall_return(&mem, &cpu), Return::default());
        assert!(!m.userspace_started(&mem, &cpu));
        assert!(m.run(&mut mem, &cpu, "trace-syscall openat").starts_with("error: "));
    }

    #[test]
    fn names_32_bit_calls() {
        let m = Monitor::default();
        let name = |nr| m.syscall_name(Abi::Ia32, nr);
        assert_eq!([name(1), name(5), name(11), name(192)], ["exit", "open", "execve", "mmap2"]);
        assert_eq!([name(295), name(383)], ["openat", "statx"]);
        assert_eq!(name(222), "syscall 222", "a number without a call");
        assert_eq!(name(100_000), "syscall 100000");
        // Without the kernel's table, 64-bit calls are only numbers.
        assert_eq!(m.syscall_name(Abi::X64, 257), "syscall 257");
    }

    #[test]
    fn describes_breakpoints() {
        let m = Monitor::default();
        let b = |nr64, nr32| SyscallBreak {
            id: 1,
            nr64,
            nr32,
            filter: Filter::Any,
            action: Action::Stop,
            follow: false,
            children: BTreeSet::new(),
        };
        assert_eq!(m.describe_break(&b(Nr::None, Nr::One(5))), "open (32-bit 5)");
        assert_eq!(m.describe_break(&b(Nr::One(2), Nr::One(5))), "syscall 2 (2, 32-bit 5)");
        assert_eq!(m.describe_break(&b(Nr::One(257), Nr::None)), "syscall 257 (257)");
        assert_eq!(m.describe_break(&b(Nr::All, Nr::All)), "every system call");
        assert_eq!(m.describe_break(&b(Nr::None, Nr::All)), "every 32-bit system call");
        let fault = Injection { fault: Fault::Error(13), when: When::EVERY, seen: 0 };
        let inject = SyscallBreak { action: Action::Inject(fault), ..b(Nr::One(257), Nr::None) };
        assert_eq!(inject.kind(), "syscall injection");
        assert_eq!(inject.what(), ": fail with EACCES, every call");
        assert_eq!(b(Nr::All, Nr::All).what(), "");
    }

    #[test]
    fn parses_injections() {
        let parse = Injection::parse;
        let injection = |fault, when| Ok(Injection { fault, when, seen: 0 });
        assert_eq!(parse("error=ENOENT"), injection(Fault::Error(2), When::EVERY));
        assert_eq!(parse("error=EWOULDBLOCK"), injection(Fault::Error(11), When::EVERY));
        assert_eq!(parse("error=600"), injection(Fault::Error(600), When::EVERY));
        let from3 = When { first: 3, step: Some(1) };
        assert_eq!(parse("retval=-5:when=3+"), injection(Fault::Retval(-5), from3));
        let every3rd = When { first: 2, step: Some(3) };
        assert_eq!(parse("when=2+3:retval=0x10"), injection(Fault::Retval(16), every3rd));
        assert_eq!(parse("error=13:when=4").map(|i| i.when), Ok(When { first: 4, step: None }));
        for bad in ["", "error", "error=ENOPE", "error=0", "error=4096", "retval=x", "when=0"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        for bad in ["when=1+0", "when=+2", "error=EIO:retval=1", "frob=1", "when=2"] {
            assert!(parse(bad).is_err(), "{bad}");
        }

        assert_eq!(Fault::Error(2).to_string(), "fail with ENOENT");
        assert_eq!(Fault::Error(600).to_string(), "fail with errno 600");
        assert_eq!(Fault::Retval(-1).to_string(), "return -1");
        assert_eq!(Fault::Error(2).value(), -2i64 as u64);
        assert_eq!(When::EVERY.to_string(), "every call");
        assert_eq!(When { first: 3, step: None }.to_string(), "call 3");
        assert_eq!(from3.to_string(), "calls 3 on");
        assert_eq!(every3rd.to_string(), "calls 2, 5, 8, ...");
    }

    #[test]
    fn picks_calls_like_strace() {
        let picked = |when: When| (1..=9).filter(|&n| when.picks(n)).collect::<Vec<_>>();
        assert_eq!(picked(When::EVERY), [1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(picked(When { first: 3, step: None }), [3]);
        assert_eq!(picked(When { first: 3, step: Some(1) }), [3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(picked(When { first: 2, step: Some(3) }), [2, 5, 8]);
    }

    #[test]
    fn matches_calls() {
        let b = SyscallBreak {
            id: 1,
            nr64: Nr::One(257),
            nr32: Nr::All,
            filter: Filter::Any,
            action: Action::Trace,
            follow: false,
            children: BTreeSet::new(),
        };
        assert!(b.wants(Abi::X64, 257) && !b.wants(Abi::X64, 2));
        assert!(b.wants(Abi::Ia32, 5) && b.covers(Abi::Ia32));
        let none = SyscallBreak { nr32: Nr::None, ..b };
        assert!(!none.covers(Abi::Ia32) && !none.wants(Abi::Ia32, 295));
    }

    #[test]
    fn follows_children() {
        let mut b = SyscallBreak {
            id: 1,
            nr64: Nr::All,
            nr32: Nr::None,
            filter: Filter::Comm("make".into()),
            action: Action::Trace,
            follow: true,
            children: BTreeSet::from([70]),
        };
        assert_eq!(b.who(), "`make` and its children");
        assert!(b.matches(Some(&task(64, 64, "make"))));
        // The child, after it ran cc, and its threads.
        assert!(b.matches(Some(&task(70, 70, "cc"))));
        assert!(b.matches(Some(&task(71, 70, "cc"))));
        assert!(!b.matches(Some(&task(80, 80, "cc"))));
        assert!(!b.matches(None));
        b.follow = false;
        assert!(!b.matches(Some(&task(70, 70, "cc"))));
        assert_eq!(b.who(), "`make`");
    }

    #[test]
    fn describes_exits() {
        assert_eq!(exit_status(0), "+++ exited with 0 +++");
        assert_eq!(exit_status(3 << 8), "+++ exited with 3 +++");
        assert_eq!(exit_status(9), "+++ killed by SIGKILL +++");
        assert_eq!(exit_status(0x80 | 11), "+++ killed by SIGSEGV (core dumped) +++");
        assert_eq!(tag(Some(&task(71, 70, "cc"))), "[cc 70/71]");
    }

    #[test]
    fn times_trace_lines() {
        let mut mem = GuestMemory::new(0x10000).unwrap();
        let cpu = Cpu::default();
        let mut m = Monitor::default();
        // It needs no kernel either.
        assert_eq!(m.run(&mut mem, &cpu, "trace-time"), "trace lines have no times\n");
        assert_eq!(
            m.run(&mut mem, &cpu, "trace-time -tt -T"),
            "trace lines start with the time of day, to the microsecond, and end with the \
             seconds each call took\n"
        );
        assert_eq!(m.timing, Timing { clock: Clock::Micros, durations: true });
        for wrong in ["-t -tt", "-x", "off -T", "-T off"] {
            let answer = m.run(&mut mem, &cpu, &format!("trace-time {wrong}"));
            assert!(answer.starts_with("wrong arguments"), "{wrong}: {answer}");
        }
        assert_eq!(
            m.run(&mut mem, &cpu, "trace-time -T"),
            "trace lines end with the seconds each call took\n"
        );
        assert_eq!(m.run(&mut mem, &cpu, "trace-time off"), "trace lines have no times\n");
        assert_eq!(m.timing, Timing::default());

        let at = UNIX_EPOCH + Duration::from_micros(1_795_694_645_000_042);
        let timing = |clock, durations| Timing { clock, durations };
        assert_eq!(timing(Clock::Off, true).stamp(at), "");
        assert_eq!(timing(Clock::Epoch, false).stamp(at), "1795694645.000042 ");
        // The hour and minute depend on the time zone; zones are whole minutes off UTC.
        let tt = timing(Clock::Micros, false).stamp(at);
        assert_eq!((tt.len(), &tt[2..3], &tt[5..]), (16, ":", ":05.000042 "), "{tt}");
        let t = timing(Clock::Seconds, false).stamp(at);
        assert_eq!((t.len(), &t[5..]), (9, ":05 "), "{t}");
        assert_eq!(
            timing(Clock::Off, true).duration(Duration::from_nanos(1_234_567)),
            " <0.001235>"
        );
        assert_eq!(timing(Clock::Epoch, false).duration(Duration::from_secs(1)), "");
    }

    #[test]
    fn parses_numbers() {
        assert_eq!(parse_number("0xffffffff81000000"), Some(0xffff_ffff_8100_0000));
        assert_eq!(parse_number("42"), Some(42));
        assert_eq!(parse_number("x"), None);
    }
}
