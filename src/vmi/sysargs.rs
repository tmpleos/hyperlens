//! System call arguments as `strace` shows them: paths, argument vectors, buffers and a few
//! structs read from the calling process's memory, flags and constants by name, the rest as
//! numbers. What the call writes is read once it returns.

use super::decode::{self, Names};

/// The longest string shown; longer ones end in `...`.
const MAX_STRING: usize = 64;
/// The most bytes of a `read` or `write` buffer shown, as `strace` does by default.
const MAX_BUFFER: usize = 32;
/// The most `argv` entries shown, and directory entries and `poll` fds.
const MAX_ARGV: usize = 8;
/// The most of a `getdents64` buffer read to count its entries.
const MAX_DIRENTS: usize = 64 << 10;
/// Larger than any `struct sockaddr` but a `sockaddr_storage`.
const MAX_SOCKADDR: u64 = 128;
/// The most file descriptors of an `fd_set` shown, and of `select`'s `nfds` read.
const MAX_FDS: usize = 32;
const MAX_NFDS: u64 = 1 << 16;
/// The most of a `msghdr`'s control buffer read.
const MAX_CONTROL: u64 = 4096;

/// Which set of system calls a call is in. They have their own numbers, and 32-bit ones take
/// 32-bit arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Abi {
    X64,
    /// i386, which 64-bit kernels run with `CONFIG_IA32_EMULATION`.
    Ia32,
}

impl Abi {
    /// How many bytes a pointer takes.
    fn pointer_size(self) -> u64 {
        match self {
            Abi::X64 => 8,
            Abi::Ia32 => 4,
        }
    }
}

/// The calling process's memory, as far as formatting needs it.
pub trait UserMemory {
    /// The bytes of a NUL-terminated string at `va`, without the NUL, up to `max` bytes or the
    /// first unmapped page; `None` if nothing at `va` is mapped.
    fn string(&self, va: u64, max: usize) -> Option<Vec<u8>>;
    /// The `len` bytes at `va`; `None` unless all of them are mapped.
    fn bytes(&self, va: u64, len: usize) -> Option<Vec<u8>>;
    fn u32(&self, va: u64) -> Option<u32>;
    fn u64(&self, va: u64) -> Option<u64>;
}

/// How an argument is shown, when it's more than a number of its C type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A `const char *`.
    Str,
    /// A NULL-terminated `const char *const *`, like `execve`'s `argv`.
    StrArray,
    /// The directory a relative path is resolved in: a file descriptor or `AT_FDCWD`.
    DirFd,
    /// A buffer the call reads, as long as the argument at this index says.
    InBuf(usize),
    /// A buffer the call fills, as long as its result says.
    OutBuf,
    /// A string the call writes, like `getcwd`'s.
    OutStr,
    /// A `sigset_t` the call reads.
    SigSet,
    /// A `sigset_t` the call fills.
    OutSigSet,
    /// A `struct timespec` the call reads.
    Timespec,
    /// A `struct timespec` the call fills.
    OutTimespec,
    /// The `struct stat` the 64-bit `stat` calls fill.
    Stat,
    /// A `struct statx`.
    Statx,
    /// The `int` status `wait4` fills.
    OutWaitStatus,
    /// The two file descriptors `pipe` fills.
    OutFdPair,
    /// The `struct linux_dirent64`s `getdents64` fills, as many bytes as its result says.
    OutDirents,
    /// A `struct sockaddr` the call reads, as long as the argument at this index says.
    Sockaddr(usize),
    /// A `struct sockaddr` the call fills, as long as the `socklen_t` the argument at this
    /// index points to says once it returns.
    OutSockaddr(usize),
    /// A `socklen_t *`: the address buffer's size on the way in, the address's on the way out.
    SockLen,
    /// The `struct pollfd`s of `poll`, as many as the argument at this index says: their
    /// events on the way in, and what happened once the call returns.
    Poll(usize),
    /// An `fd_set` of `select`, as many bits as the argument at this index says. What the
    /// call leaves in it shows after the result.
    FdSet(usize),
    /// A `struct timeval` the call reads.
    Timeval,
    /// `pselect6`'s signal mask: a pointer to a `sigset_t`, and its size.
    PselectSigmask,
    /// The `struct msghdr` `sendmsg` reads.
    Msghdr,
    /// The `struct msghdr` `recvmsg` fills, with as many bytes in its buffers as its result
    /// says.
    OutMsghdr,
    SockType,
    /// A number with a name in the table.
    Value(Names),
    /// Bits with names in the table.
    Flags(Names),
    OpenFlags,
    AccessMode,
    Prot,
    MmapFlags,
    CloneFlags,
    Signal,
    Futex,
}
use Kind::*;

impl Kind {
    /// Whether the kernel writes the memory this argument points to, so it's only worth
    /// reading once the call has succeeded.
    fn output(self) -> bool {
        matches!(
            self,
            OutBuf
                | OutStr
                | OutSigSet
                | OutTimespec
                | Stat
                | Statx
                | OutWaitStatus
                | OutFdPair
                | OutDirents
                | OutSockaddr(_)
                | OutMsghdr
        )
    }

    /// Whether the call reads this argument's memory and writes it back, so it's shown on
    /// the way in and again once the call has succeeded.
    fn updated(self) -> bool {
        matches!(self, SockLen | Poll(_))
    }
}

/// `AT_FDCWD`, the current directory's stand-in for a directory file descriptor.
const AT_FDCWD: i32 = -100;

/// The arguments of a system call that point to memory, or are directory file descriptors.
/// The names are the 64-bit system call functions' and the 32-bit system calls' (`stat64`,
/// `chown32`, ...).
fn memory_args(name: &str, abi: Abi) -> &'static [(usize, Kind)] {
    match name {
        // The 32-bit `select` is the old one, which takes a struct; `_newselect` is this one.
        "select" if abi == Abi::Ia32 => &[],
        "select" | "_newselect" => &[(1, FdSet(0)), (2, FdSet(0)), (3, FdSet(0)), (4, Timeval)],
        "pselect6" | "pselect6_time64" => {
            &[(1, FdSet(0)), (2, FdSet(0)), (3, FdSet(0)), (4, Timespec), (5, PselectSigmask)]
        }
        "sendmsg" => &[(1, Msghdr)],
        "recvmsg" => &[(1, OutMsghdr)],
        "open" | "creat" | "stat" | "lstat" | "access" | "chdir" | "chroot" | "mkdir" | "rmdir"
        | "unlink" | "chmod" | "chown" | "lchown" | "truncate" | "mknod" | "statfs" | "utime"
        | "utimes" | "swapon" | "swapoff" | "acct" | "umount" | "uselib" | "fsopen"
        | "listxattr" | "llistxattr" | "oldstat" | "oldlstat" | "stat64" | "lstat64"
        | "chown32" | "lchown32" | "truncate64" | "statfs64" | "umount2" => &[(0, Str)],
        "openat" | "openat2" | "faccessat" | "faccessat2" | "mkdirat" | "mknodat" | "unlinkat"
        | "fchmodat" | "fchmodat2" | "fchownat" | "futimesat" | "utimensat"
        | "name_to_handle_at" | "open_tree" | "fspick" | "mount_setattr" | "fstatat64"
        | "utimensat_time64" => &[(0, DirFd), (1, Str)],
        "newstat" | "newlstat" => &[(0, Str), (1, Stat)],
        "newfstat" => &[(1, Stat)],
        "newfstatat" => &[(0, DirFd), (1, Str), (2, Stat)],
        "statx" => &[(0, DirFd), (1, Str), (4, Statx)],
        "readlink" => &[(0, Str), (1, OutBuf)],
        "readlinkat" => &[(0, DirFd), (1, Str), (2, OutBuf)],
        "inotify_add_watch" => &[(1, Str)],
        "rename" | "link" | "symlink" | "pivot_root" | "setxattr" | "lsetxattr" | "getxattr"
        | "lgetxattr" | "removexattr" | "lremovexattr" => &[(0, Str), (1, Str)],
        "fsetxattr" | "fgetxattr" | "fremovexattr" => &[(1, Str)],
        "renameat" | "renameat2" | "linkat" | "move_mount" => {
            &[(0, DirFd), (1, Str), (2, DirFd), (3, Str)]
        }
        "symlinkat" => &[(0, Str), (1, DirFd), (2, Str)],
        "mount" => &[(0, Str), (1, Str), (2, Str)],
        "execve" => &[(0, Str), (1, StrArray)],
        "execveat" => &[(0, DirFd), (1, Str), (2, StrArray)],
        "read" | "pread64" => &[(1, OutBuf)],
        "write" | "pwrite64" => &[(1, InBuf(2))],
        "recvfrom" => &[(1, OutBuf), (4, OutSockaddr(5)), (5, SockLen)],
        "sendto" => &[(1, InBuf(2)), (4, Sockaddr(5))],
        "connect" | "bind" => &[(1, Sockaddr(2))],
        "accept" | "accept4" | "getsockname" | "getpeername" => {
            &[(1, OutSockaddr(2)), (2, SockLen)]
        }
        "socketpair" => &[(3, OutFdPair)],
        "getdents64" => &[(1, OutDirents)],
        "poll" => &[(0, Poll(1))],
        "ppoll" | "ppoll_time64" => &[(0, Poll(1)), (2, Timespec), (3, SigSet)],
        "getcwd" => &[(0, OutStr)],
        "wait4" | "waitpid" => &[(1, OutWaitStatus)],
        "pipe" | "pipe2" => &[(0, OutFdPair)],
        "rt_sigprocmask" => &[(1, SigSet), (2, OutSigSet)],
        "nanosleep" => &[(0, Timespec)],
        "clock_nanosleep" | "clock_nanosleep_time64" => &[(2, Timespec)],
        "clock_gettime" | "clock_getres" | "clock_gettime64" | "clock_getres_time64" => {
            &[(1, OutTimespec)]
        }
        _ => &[],
    }
}

/// The arguments of a system call that are numbers or flags with names.
fn value_args(name: &str, abi: Abi) -> &'static [(usize, Kind)] {
    use decode::*;
    match (name, abi) {
        ("open", _) => &[(1, OpenFlags)],
        ("openat", _) => &[(2, OpenFlags)],
        ("access", _) => &[(1, AccessMode)],
        ("faccessat", _) => &[(2, AccessMode)],
        ("faccessat2", _) => &[(2, AccessMode), (3, Flags(FACCESSAT))],
        // The 32-bit `mmap` takes a struct.
        ("mmap", Abi::X64) | ("mmap2" | "mmap_pgoff", _) => &[(2, Prot), (3, MmapFlags)],
        ("mprotect" | "pkey_mprotect", _) => &[(2, Prot)],
        ("mremap", _) => &[(3, Flags(MREMAP))],
        ("madvise", _) => &[(2, Value(MADV))],
        // 32-bit calls take 64-bit offsets and lengths in two registers each.
        ("fadvise64", Abi::X64) => &[(3, Value(FADV))],
        ("fadvise64", Abi::Ia32) => &[(4, Value(FADV))],
        ("fadvise64_64", Abi::Ia32) => &[(5, Value(FADV))],
        ("newfstatat" | "fstatat64" | "utimensat" | "utimensat_time64" | "fchmodat2", _) => {
            &[(3, Flags(AT))]
        }
        ("statx", _) => &[(2, Flags(AT)), (3, Flags(STATX))],
        ("unlinkat", _) => &[(2, Flags(UNLINKAT))],
        ("fchownat" | "linkat" | "execveat" | "name_to_handle_at", _) => &[(4, Flags(AT))],
        ("lseek", _) => &[(2, Value(WHENCE))],
        ("_llseek" | "llseek", _) => &[(4, Value(WHENCE))],
        ("arch_prctl", _) => &[(0, Value(ARCH_PRCTL))],
        ("prctl", _) => &[(0, Value(PRCTL))],
        (
            "clock_gettime"
            | "clock_getres"
            | "clock_settime"
            | "clock_gettime64"
            | "clock_getres_time64"
            | "clock_settime64"
            | "clock_adjtime"
            | "clock_adjtime64"
            | "timer_create",
            _,
        ) => &[(0, Value(CLOCKS))],
        ("clock_nanosleep" | "clock_nanosleep_time64", _) => {
            &[(0, Value(CLOCKS)), (1, Flags(TIMER))]
        }
        ("kill" | "tkill" | "rt_sigqueueinfo" | "pidfd_send_signal", _) => &[(1, Signal)],
        ("tgkill" | "rt_tgsigqueueinfo", _) => &[(2, Signal)],
        ("rt_sigaction" | "sigaction" | "signal", _) => &[(0, Signal)],
        ("rt_sigprocmask" | "sigprocmask", _) => &[(0, Value(SIG_HOW))],
        ("ioctl", _) => &[(1, Value(IOCTLS))],
        ("getrandom", _) => &[(2, Flags(GRND))],
        ("prlimit64", _) => &[(1, Value(RLIMITS))],
        ("getrlimit" | "setrlimit" | "ugetrlimit", _) => &[(0, Value(RLIMITS))],
        ("clone", _) => &[(0, CloneFlags)],
        ("wait4" | "waitpid", _) => &[(2, Flags(WAIT))],
        ("futex" | "futex_time64", _) => &[(1, Futex)],
        ("pipe2", _) => &[(1, Flags(OPEN))],
        ("dup3", _) => &[(2, Flags(OPEN))],
        ("fcntl" | "fcntl64", _) => &[(1, Value(FCNTL))],
        ("socket" | "socketpair", _) => &[(0, Value(AF)), (1, SockType)],
        ("accept4", _) => &[(3, Flags(SOCK_FLAGS))],
        ("sendto" | "recvfrom", _) => &[(3, Flags(MSG))],
        ("sendmsg" | "recvmsg", _) => &[(2, Flags(MSG))],
        ("shutdown", _) => &[(1, Value(SHUT))],
        _ => &[],
    }
}

/// `"bytes"`, escaped like C, with `...` after it if it was cut short.
fn quote(bytes: &[u8], cut: bool) -> String {
    let mut out = String::from("\"");
    for &b in bytes {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\t' => out.push_str("\\t"),
            b'\r' => out.push_str("\\r"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push('"');
    if cut {
        out.push_str("...");
    }
    out
}

fn dir_fd(fd: u64) -> String {
    match fd as i32 {
        AT_FDCWD => "AT_FDCWD".into(),
        fd => fd.to_string(),
    }
}

fn string(mem: &dyn UserMemory, va: u64) -> Option<String> {
    if va == 0 {
        return Some("NULL".into());
    }
    let bytes = mem.string(va, MAX_STRING + 1)?;
    let cut = bytes.len() > MAX_STRING;
    Some(quote(&bytes[..bytes.len().min(MAX_STRING)], cut))
}

/// The first bytes of a `len`-byte buffer.
fn buffer(mem: &dyn UserMemory, va: u64, len: u64) -> Option<String> {
    if va == 0 {
        return Some("NULL".into());
    }
    let n = len.min(MAX_BUFFER as u64) as usize;
    Some(quote(&mem.bytes(va, n)?, len > MAX_BUFFER as u64))
}

fn string_array(mem: &dyn UserMemory, va: u64, abi: Abi) -> Option<String> {
    if va == 0 {
        return Some("NULL".into());
    }
    let mut items = Vec::new();
    for i in 0..=MAX_ARGV as u64 {
        let at = va.wrapping_add(abi.pointer_size() * i);
        let ptr = match abi {
            Abi::X64 => mem.u64(at)?,
            Abi::Ia32 => u64::from(mem.u32(at)?),
        };
        if ptr == 0 {
            return Some(format!("[{}]", items.join(", ")));
        }
        if items.len() == MAX_ARGV {
            items.push("...".into());
            break;
        }
        items.push(string(mem, ptr).unwrap_or_else(|| format!("{ptr:#x}")));
    }
    Some(format!("[{}]", items.join(", ")))
}

/// `{tv_sec=1, tv_nsec=500}`, from 64-bit fields if `wide`, else from 32-bit ones.
fn timespec(mem: &dyn UserMemory, va: u64, wide: bool) -> Option<String> {
    seconds_and(mem, va, wide, "tv_nsec")
}

/// `{tv_sec=1, tv_usec=500}`, the same way.
fn timeval(mem: &dyn UserMemory, va: u64, wide: bool) -> Option<String> {
    seconds_and(mem, va, wide, "tv_usec")
}

/// A struct of seconds and a fraction of them, `fraction` named.
fn seconds_and(mem: &dyn UserMemory, va: u64, wide: bool, fraction: &str) -> Option<String> {
    if va == 0 {
        return Some("NULL".into());
    }
    let (sec, nsec) = if wide {
        (mem.u64(va)? as i64, mem.u64(va + 8)? as i64)
    } else {
        (i64::from(mem.u32(va)? as i32), i64::from(mem.u32(va + 4)? as i32))
    };
    Some(format!("{{tv_sec={sec}, {fraction}={nsec}}}"))
}

/// `makedev(0x5, 0x1)`, from the kernel's 64-bit device number encoding.
fn makedev(dev: u64) -> String {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    format!("makedev({major:#x}, {minor:#x})")
}

/// The interesting part of the x86-64 `struct stat`: its type and mode, and its size or, for
/// a device, its number.
fn stat(mem: &dyn UserMemory, va: u64) -> Option<String> {
    let mode = u64::from(mem.u32(va + 24)?);
    let last = if matches!(mode & 0o170_000, 0o020_000 | 0o060_000) {
        format!("st_rdev={}", makedev(mem.u64(va + 40)?))
    } else {
        format!("st_size={}", mem.u64(va + 48)? as i64)
    };
    Some(format!("{{st_mode={}, {last}, ...}}", decode::file_mode(mode)))
}

/// The same for a `struct statx`, whose layout both ABIs share.
fn statx(mem: &dyn UserMemory, va: u64) -> Option<String> {
    let mode = u64::from(u16::from_le_bytes(mem.bytes(va + 28, 2)?.try_into().ok()?));
    let size = mem.u64(va + 40)?;
    Some(format!("{{stx_mode={}, stx_size={size}, ...}}", decode::file_mode(mode)))
}

/// The directory entries in the first `len` bytes at `va`, like `strace -v`:
/// `[{d_ino=2, d_type=DT_DIR, d_name="."}, ...]`, and how many there are when not all are shown.
fn dirents(mem: &dyn UserMemory, va: u64, len: u64) -> Option<String> {
    let bytes = mem.bytes(va, len.min(MAX_DIRENTS as u64) as usize)?;
    let (mut items, mut count, mut at) = (Vec::new(), 0, 0);
    // `d_ino` (8 bytes), `d_off` (8), `d_reclen` (2), `d_type` (1), then the name.
    while let Some(head) = bytes.get(at..at + 19) {
        let reclen = usize::from(u16::from_le_bytes([head[16], head[17]]));
        let Some(record) = bytes.get(at..at + reclen).filter(|_| reclen > 19) else { break };
        count += 1;
        if items.len() < MAX_ARGV {
            let ino = u64::from_le_bytes(head[..8].try_into().ok()?);
            let name = &record[19..];
            let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())];
            let ty = decode::dirent_type(head[18]);
            items.push(format!("{{d_ino={ino}, d_type={ty}, d_name={}}}", quote(name, false)));
        }
        at += reclen;
    }
    if count > items.len() {
        items.push("...".into());
        return Some(format!("[{}] /* {count} entries */", items.join(", ")));
    }
    Some(format!("[{}]", items.join(", ")))
}

/// A `struct sockaddr` of `len` bytes, like `strace`: `{sa_family=AF_INET, sin_port=htons(80),
/// sin_addr=inet_addr("127.0.0.1")}`.
fn sockaddr(mem: &dyn UserMemory, va: u64, len: Option<u64>) -> Option<String> {
    if va == 0 {
        return Some("NULL".into());
    }
    let b = mem.bytes(va, len?.min(MAX_SOCKADDR) as usize)?;
    let Some(family) = b.get(..2).map(|f| u16::from_le_bytes([f[0], f[1]])) else {
        return Some("{}".into());
    };
    let name = decode::value(family.into(), decode::AF).unwrap_or_else(|| family.to_string());
    let be16 = |at: usize| u16::from_be_bytes([b[at], b[at + 1]]);
    let le32 = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let rest = match family {
        decode::AF_UNIX => {
            let path = &b[2..];
            match path.first() {
                // Unnamed, as `socketpair`'s and unbound sockets are.
                None => String::new(),
                // Abstract: the name is all of it, NULs too.
                Some(0) => format!(", sun_path=@{}", quote(&path[1..], false)),
                Some(_) => {
                    let end = path.iter().position(|&c| c == 0).unwrap_or(path.len());
                    format!(", sun_path={}", quote(&path[..end], false))
                }
            }
        }
        decode::AF_INET if b.len() >= 8 => {
            let addr = std::net::Ipv4Addr::new(b[4], b[5], b[6], b[7]);
            format!(", sin_port=htons({}), sin_addr=inet_addr(\"{addr}\")", be16(2))
        }
        decode::AF_INET6 if b.len() >= 24 => {
            let addr = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&b[8..24]).unwrap());
            let flow = u32::from_be_bytes(b[4..8].try_into().unwrap());
            let scope =
                if b.len() >= 28 { format!(", sin6_scope_id={}", le32(24)) } else { String::new() };
            format!(
                ", sin6_port=htons({}), sin6_flowinfo=htonl({flow}), \
                 inet_pton(AF_INET6, \"{addr}\", &sin6_addr){scope}",
                be16(2)
            )
        }
        decode::AF_NETLINK if b.len() >= 12 => {
            format!(", nl_pid={}, nl_groups={:08x}", le32(4), le32(8))
        }
        _ if b.len() > 2 => ", ...".into(),
        _ => String::new(),
    };
    Some(format!("{{sa_family={name}{rest}}}"))
}

/// `n` `struct pollfd`s: `[{fd=3, events=POLLIN}]`, with what happened to each once the call
/// has returned: `[{fd=3, events=POLLIN, revents=POLLIN}]`.
fn pollfds(mem: &dyn UserMemory, va: u64, n: u64, returned: bool) -> Option<String> {
    if va == 0 {
        return Some("NULL".into());
    }
    let shown = n.min(MAX_ARGV as u64);
    let mut items = Vec::new();
    for i in 0..shown {
        // `int fd; short events; short revents;`
        let b = mem.bytes(va + 8 * i, 8)?;
        let fd = i32::from_le_bytes(b[..4].try_into().ok()?);
        let events = decode::flags(u16::from_le_bytes([b[4], b[5]]).into(), decode::POLL);
        let revents = u16::from_le_bytes([b[6], b[7]]);
        items.push(if returned && revents != 0 {
            let revents = decode::flags(revents.into(), decode::POLL);
            format!("{{fd={fd}, events={events}, revents={revents}}}")
        } else {
            format!("{{fd={fd}, events={events}}}")
        });
    }
    if n > shown {
        items.push("...".into());
    }
    Some(format!("[{}]", items.join(", ")))
}

/// The file descriptors set in the first `nfds` bits of the `fd_set` at `va`, like `strace`:
/// `[0 3]`. Its longs are little-endian, so it's the same bytes whatever their size.
fn fd_set(mem: &dyn UserMemory, va: u64, nfds: u64) -> Option<String> {
    if va == 0 {
        return Some("NULL".into());
    }
    let nfds = (nfds as i32).max(0) as u64;
    let bytes = mem.bytes(va, nfds.min(MAX_NFDS).div_ceil(8) as usize)?;
    let mut fds: Vec<String> = (0..nfds.min(MAX_NFDS))
        .filter(|&fd| bytes[fd as usize / 8] & (1 << (fd % 8)) != 0)
        .map(|fd| fd.to_string())
        .take(MAX_FDS + 1)
        .collect();
    if fds.len() > MAX_FDS {
        fds[MAX_FDS] = "...".into();
    }
    Some(format!("[{}]", fds.join(" ")))
}

/// `pselect6`'s last argument, a `sigset_t *` and its size, as `strace` shows it:
/// `{sigmask=[CHLD], sigsetsize=8}`.
fn pselect_sigmask(mem: &dyn UserMemory, va: u64, abi: Abi) -> Option<String> {
    if va == 0 {
        return Some("NULL".into());
    }
    let (set, size) = (word(mem, va, abi)?, word(mem, va + abi.pointer_size(), abi)?);
    let set = if set == 0 { "NULL".into() } else { decode::sigset(mem.u64(set)?) };
    Some(format!("{{sigmask={set}, sigsetsize={size}}}"))
}

/// A pointer or `long` of the ABI at `va`.
fn word(mem: &dyn UserMemory, va: u64, abi: Abi) -> Option<u64> {
    match abi {
        Abi::X64 => mem.u64(va),
        Abi::Ia32 => mem.u32(va).map(u64::from),
    }
}

/// A `struct msghdr`, like `strace`: its address, the first bytes of each buffer, and its
/// control messages. `received` is how many bytes `recvmsg` put in the buffers; without it,
/// the buffers are what `sendmsg` sends.
fn msghdr(mem: &dyn UserMemory, va: u64, abi: Abi, received: Option<u64>) -> Option<String> {
    if va == 0 {
        return Some("NULL".into());
    }
    // `name`, `namelen` (an int, alone in its word), `iov`, `iovlen`, `control`,
    // `controllen`, `flags`: one pointer-sized slot each.
    let p = abi.pointer_size();
    let field = |i: u64| word(mem, va + i * p, abi);
    let (name, namelen) = (field(0)?, u64::from(mem.u32(va + p)?));
    let (iov, iovlen) = (field(2)?, field(3)?);
    let (control, controllen) = (field(4)?, field(5)?);
    let flags = u64::from(mem.u32(va + 6 * p)?);

    let name = sockaddr(mem, name, Some(namelen)).unwrap_or_else(|| format!("{name:#x}"));
    let iovs = iovecs(mem, iov, iovlen, abi, received).unwrap_or_else(|| format!("{iov:#x}"));
    let control = if controllen == 0 {
        String::new()
    } else {
        let shown = cmsgs(mem, control, controllen, abi).unwrap_or_else(|| format!("{control:#x}"));
        format!("msg_control={shown}, ")
    };
    Some(format!(
        "{{msg_name={name}, msg_namelen={namelen}, msg_iov={iovs}, msg_iovlen={iovlen}, \
         {control}msg_controllen={controllen}, msg_flags={}}}",
        decode::flags(flags, decode::MSG)
    ))
}

/// `n` `struct iovec`s: `[{iov_base="hello", iov_len=5}]`. With `received`, each buffer shows
/// only its share of that many bytes, the way `recvmsg` fills them in order.
fn iovecs(
    mem: &dyn UserMemory,
    va: u64,
    n: u64,
    abi: Abi,
    received: Option<u64>,
) -> Option<String> {
    if va == 0 {
        return Some("NULL".into());
    }
    let p = abi.pointer_size();
    let mut left = received;
    let mut items = Vec::new();
    for i in 0..n.min(MAX_ARGV as u64) {
        let (base, len) = (word(mem, va + 2 * p * i, abi)?, word(mem, va + 2 * p * i + p, abi)?);
        let filled = left.map_or(len, |l| l.min(len));
        left = left.map(|l| l - filled);
        let data = buffer(mem, base, filled).unwrap_or_else(|| format!("{base:#x}"));
        items.push(format!("{{iov_base={data}, iov_len={len}}}"));
    }
    if n > MAX_ARGV as u64 {
        items.push("...".into());
    }
    Some(format!("[{}]", items.join(", ")))
}

/// The control messages in `len` bytes at `va`: `[{cmsg_len=20, cmsg_level=SOL_SOCKET,
/// cmsg_type=SCM_RIGHTS, cmsg_data=[3]}]`, with the data of the common socket ones.
fn cmsgs(mem: &dyn UserMemory, va: u64, len: u64, abi: Abi) -> Option<String> {
    let b = mem.bytes(va, len.min(MAX_CONTROL) as usize)?;
    // `size_t cmsg_len; int cmsg_level; int cmsg_type;`, then the data, aligned to a `long`.
    let p = abi.pointer_size() as usize;
    let head = p + 8;
    let int = |at: usize| i32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let (mut items, mut at) = (Vec::new(), 0);
    while at + head <= b.len() {
        let mut word = [0; 8];
        word[..p].copy_from_slice(&b[at..at + p]);
        let cmsg_len = u64::from_le_bytes(word);
        if cmsg_len < head as u64 || at as u64 + cmsg_len > b.len() as u64 {
            break;
        }
        if items.len() == MAX_ARGV {
            items.push("...".into());
            break;
        }
        let (level, ty) = (int(at + p), int(at + p + 4));
        let data = &b[at + head..at + cmsg_len as usize];
        let ints = |n: usize| {
            data.chunks_exact(4).take(n).map(|c| i32::from_le_bytes(c.try_into().unwrap()))
        };
        let (level_name, type_name, shown) = match (level, ty) {
            (decode::SOL_SOCKET, decode::SCM_RIGHTS) => {
                let fds: Vec<String> = ints(MAX_FDS).map(|fd| fd.to_string()).collect();
                ("SOL_SOCKET".into(), "SCM_RIGHTS".into(), format!("[{}]", fds.join(", ")))
            }
            (decode::SOL_SOCKET, decode::SCM_CREDENTIALS) if data.len() >= 12 => {
                let c: Vec<i32> = ints(3).collect();
                let shown = format!("{{pid={}, uid={}, gid={}}}", c[0], c[1] as u32, c[2] as u32);
                ("SOL_SOCKET".into(), "SCM_CREDENTIALS".into(), shown)
            }
            (decode::SOL_SOCKET, _) => ("SOL_SOCKET".into(), ty.to_string(), "...".into()),
            _ => (level.to_string(), ty.to_string(), "...".into()),
        };
        items.push(format!(
            "{{cmsg_len={cmsg_len}, cmsg_level={level_name}, cmsg_type={type_name}, \
             cmsg_data={shown}}}"
        ));
        at += (cmsg_len as usize).next_multiple_of(p);
    }
    Some(format!("[{}]", items.join(", ")))
}

/// An argument that points to memory, read from it. `len` is how many bytes a buffer holds,
/// or how many items; `returned` says whether the call has returned. `None` if the memory
/// isn't mapped.
fn memory(
    kind: Kind,
    a: u64,
    len: Option<u64>,
    abi: Abi,
    wide: bool,
    returned: bool,
    mem: &dyn UserMemory,
) -> Option<String> {
    match kind {
        Str | OutStr => string(mem, a),
        StrArray => string_array(mem, a, abi),
        InBuf(_) | OutBuf => buffer(mem, a, len?),
        SigSet | OutSigSet if a == 0 => Some("NULL".into()),
        SigSet | OutSigSet => mem.u64(a).map(decode::sigset),
        Timespec | OutTimespec => timespec(mem, a, wide),
        Stat if abi == Abi::X64 => stat(mem, a),
        Statx => statx(mem, a),
        // `wait4` with no child to report leaves it alone.
        OutWaitStatus if a == 0 => Some("NULL".into()),
        OutWaitStatus => mem.u32(a).map(|s| format!("[{}]", decode::wait_status(s))),
        OutFdPair => Some(format!("[{}, {}]", mem.u32(a)? as i32, mem.u32(a + 4)? as i32)),
        OutDirents => dirents(mem, a, len?),
        Sockaddr(_) | OutSockaddr(_) => sockaddr(mem, a, len),
        SockLen if a == 0 => Some("NULL".into()),
        SockLen => mem.u32(a).map(|n| format!("[{n}]")),
        Poll(_) => pollfds(mem, a, len?, returned),
        FdSet(_) => fd_set(mem, a, len?),
        Timeval => timeval(mem, a, wide),
        PselectSigmask => pselect_sigmask(mem, a, abi),
        Msghdr => msghdr(mem, a, abi, None),
        OutMsghdr => msghdr(mem, a, abi, len),
        _ => None,
    }
}

/// A number with a name, as `kind` says.
fn named(kind: Kind, a: u64) -> Option<String> {
    // These are all ints, whatever the rest of the register holds.
    let a = a & u64::from(u32::MAX);
    match kind {
        Value(names) => decode::value(a, names),
        Flags(names) => Some(decode::flags(a, names)),
        OpenFlags => Some(decode::open_flags(a)),
        AccessMode => Some(decode::access_mode(a)),
        Prot => Some(decode::prot(a)),
        MmapFlags => Some(decode::mmap_flags(a)),
        CloneFlags => Some(decode::clone_flags(a)),
        Signal => decode::signal(a),
        Futex => Some(decode::futex_op(a)),
        SockType => Some(decode::sock_type(a)),
        _ => None,
    }
}

/// A system call's arguments as shown on its way into the kernel, with what's left to read
/// once it returns.
#[derive(Debug, Clone)]
pub struct Args {
    shown: Vec<String>,
    /// The arguments to read again on the way out, by index: what the call writes, and what
    /// wasn't mapped yet on the way in (the kernel will have faulted it in to read it).
    later: Vec<(usize, Kind)>,
    raw: [Option<u64>; 6],
    abi: Abi,
    /// Whether the call's `timespec`s have 64-bit fields.
    wide: bool,
    /// For `select`, which returns its ready descriptors in its `fd_set`s: whether its timeout
    /// is a `timeval` rather than a `timespec`.
    select: Option<bool>,
}

impl Args {
    /// The arguments as the call got them, separated by commas.
    pub fn entry(&self) -> String {
        self.shown.join(", ")
    }

    /// The arguments once the call has returned `result`, with what it wrote: what a `read`
    /// read, what a `stat` found. `None` if the result is unknown.
    pub fn returned(&self, result: Option<i64>, mem: &dyn UserMemory) -> String {
        let mut shown = self.shown.clone();
        let ok = result.is_some_and(|r| r >= 0);
        for &(i, kind) in &self.later {
            let Some(a) = self.raw[i] else { continue };
            // `wait4` reports no child with 0, and leaves the status alone.
            if (kind.output() || kind.updated()) && !ok
                || kind == OutWaitStatus && result == Some(0)
            {
                continue;
            }
            let len = match kind {
                OutBuf | OutDirents | OutMsghdr => result.map(|r| r as u64),
                InBuf(n) | Sockaddr(n) | Poll(n) => self.raw[n],
                // What the kernel wrote there: the address's real size.
                OutSockaddr(n) => {
                    self.raw[n].filter(|&p| p != 0).and_then(|p| mem.u32(p)).map(u64::from)
                }
                _ => None,
            };
            if let Some(s) = memory(kind, a, len, self.abi, self.wide, true, mem) {
                shown[i] = s;
            }
        }
        shown.join(", ")
    }

    /// What `strace` shows after the result: for `select`, the descriptors that are ready and
    /// the time left, ` (in [3], left {tv_sec=4, tv_usec=999000})`, or ` (Timeout)`.
    pub fn note(&self, result: Option<i64>, mem: &dyn UserMemory) -> String {
        let (Some(usec), Some(r)) = (self.select, result) else { return String::new() };
        if r == 0 {
            return " (Timeout)".into();
        }
        if r < 0 {
            return String::new();
        }
        let nfds = self.raw[0].unwrap_or(0);
        let mut parts: Vec<String> = [(1, "in"), (2, "out"), (3, "except")]
            .into_iter()
            .filter_map(|(i, label)| {
                let va = self.raw[i].filter(|&va| va != 0)?;
                Some(format!("{label} {}", fd_set(mem, va, nfds)?)).filter(|s| !s.ends_with("[]"))
            })
            .collect();
        if let Some(va) = self.raw[4].filter(|&va| va != 0) {
            let left =
                if usec { timeval(mem, va, self.wide) } else { timespec(mem, va, self.wide) };
            parts.extend(left.map(|l| format!("left {l}")));
        }
        if parts.is_empty() { String::new() } else { format!(" ({})", parts.join(", ")) }
    }
}

/// The six arguments of the system call known by `names`, separated by commas, with `?` for
/// the ones that couldn't be read.
pub fn format(names: &[String], args: &[Option<u64>; 6], abi: Abi, mem: &dyn UserMemory) -> String {
    format_with(names, args, None, abi, mem).entry()
}

/// One parameter of a system call, as the kernel's tracing metadata records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Param {
    /// The C type: `unsigned int`, `const char *`, `size_t`.
    pub ty: String,
    pub name: String,
}

/// The arguments of the system call known by `names`, like `strace`: as many as `params`
/// lists, numbers in decimal, flags and constants by name, other pointers and flags in hex,
/// modes in octal. Without `params`, all six registers, in hex where nothing better is known.
pub fn format_with(
    names: &[String],
    args: &[Option<u64>; 6],
    params: Option<&[Param]>,
    abi: Abi,
    mem: &dyn UserMemory,
) -> Args {
    let first = |table: &dyn Fn(&str) -> &'static [(usize, Kind)]| {
        names.iter().map(|n| table(n)).find(|k| !k.is_empty()).unwrap_or(&[])
    };
    let memory_kinds = first(&|n| memory_args(n, abi));
    let value_kinds = first(&|n| value_args(n, abi));
    let kind_of =
        |i: usize| memory_kinds.iter().chain(value_kinds).find(|(at, _)| *at == i).map(|&(_, k)| k);
    let has = |name: &str| names.iter().any(|n| n == name);
    let wide = abi == Abi::X64 || names.iter().any(|n| n.ends_with("64"));
    // After a successful `execve`, the memory its arguments were in is gone.
    let retry = !has("execve") && !has("execveat");

    let mut count = params.map_or(args.len(), |p| p.len().min(args.len()));
    let mut later = Vec::new();
    let mut shown: Vec<String> = (0..count)
        .map(|i| {
            let Some(a) = args[i] else { return "?".to_owned() };
            let kind = kind_of(i);
            let pretty = match kind {
                None => None,
                Some(DirFd) => Some(dir_fd(a)),
                Some(k) if k.output() => {
                    later.push((i, k));
                    None
                }
                Some(
                    k @ (Str | StrArray | InBuf(_) | SigSet | Timespec | Sockaddr(_) | SockLen
                    | Poll(_) | FdSet(_) | Timeval | PselectSigmask | Msghdr),
                ) => {
                    let len = match k {
                        InBuf(n) | Sockaddr(n) | Poll(n) | FdSet(n) => args[n],
                        _ => None,
                    };
                    let shown = memory(k, a, len, abi, wide, false, mem);
                    if shown.is_none() && retry || k.updated() {
                        later.push((i, k));
                    }
                    shown
                }
                Some(k) => named(k, a),
            };
            pretty.unwrap_or_else(|| match params {
                Some(p) => typed(&p[i], a, abi),
                None => format!("{a:#x}"),
            })
        })
        .collect();

    // Arguments the kernel ignores, as `strace` leaves them out: `open`'s mode without
    // `O_CREAT`, the argument of `fcntl`'s getters.
    let flags_at = if has("openat") {
        Some(2)
    } else if has("open") {
        Some(1)
    } else {
        None
    };
    if let Some(Some(f)) = flags_at.and_then(|i| args.get(i))
        && f & decode::O_CREAT == 0
        && f & decode::O_TMPFILE != decode::O_TMPFILE
    {
        count = count.min(flags_at.unwrap() + 1);
    }
    if (has("fcntl") || has("fcntl64"))
        && let (Some(cmd), Some(arg)) = (args[1], args[2])
    {
        let cmd = cmd & u64::from(u32::MAX);
        if decode::FCNTL_NO_ARG.contains(&cmd) {
            count = count.min(2);
        } else if count > 2 && cmd == decode::F_SETFD {
            shown[2] = decode::flags(arg, decode::FD_FLAGS);
        } else if count > 2 && cmd == decode::F_SETFL {
            shown[2] = decode::open_flags(arg);
        }
    }
    shown.truncate(count);
    later.retain(|&(i, _)| i < count);
    let select = memory_kinds.iter().find_map(|&(_, k)| match k {
        Timeval => Some(true),
        PselectSigmask => Some(false),
        _ => None,
    });
    Args { shown, later, raw: *args, abi, wide, select }
}

/// A system call's result as a number, from the low 32 bits for a 32-bit call.
pub fn result_value(raw: u64, abi: Abi) -> i64 {
    match abi {
        Abi::X64 => raw as i64,
        Abi::Ia32 => i64::from(raw as u32 as i32),
    }
}
/// Signed integer types system calls take.
const SIGNED: &[&str] = &[
    "int",
    "long",
    "pid_t",
    "off_t",
    "loff_t",
    "ssize_t",
    "clockid_t",
    "timer_t",
    "key_serial_t",
    "rwf_t",
    "s32",
    "__s32",
    "compat_int_t",
    "compat_long_t",
    "compat_off_t",
];

/// One argument by its C type and name.
fn typed(param: &Param, a: u64, abi: Abi) -> String {
    let ty = param.ty.trim_start_matches("const ").trim();
    let name = param.name.as_str();
    let pointer = ty.contains('*')
        || matches!(name, "addr" | "brk" | "start" | "new_addr" | "ptr")
        || name.ends_with("_addr");
    if pointer {
        return if a == 0 { "NULL".into() } else { format!("{a:#x}") };
    }
    if name.contains("flag")
        || matches!(name, "prot" | "cmd" | "off" | "pgoff")
        || ty.contains("flag")
    {
        return if a == 0 { "0".into() } else { format!("{a:#x}") };
    }
    // File descriptors are ints, even where a call takes them as `unsigned long` (mmap).
    if name.ends_with("fd") && ty != "unsigned int" {
        return (a as u32 as i32).to_string();
    }
    if name == "mode" || ty == "umode_t" {
        return if a == 0 { "0".into() } else { format!("0{a:o}") };
    }
    if SIGNED.contains(&ty) {
        let narrow = abi == Abi::Ia32 || !matches!(ty, "long" | "off_t" | "loff_t" | "ssize_t");
        return if narrow { (a as u32 as i32).to_string() } else { (a as i64).to_string() };
    }
    // An unsigned long this large is an address or a mask.
    if a > u64::from(u32::MAX) { format!("{a:#x}") } else { a.to_string() }
}

/// The number of the error called `name` (`ENOENT`), as x86 Linux numbers them.
pub fn errno_number(name: &str) -> Option<u16> {
    let alias = match name {
        "EWOULDBLOCK" => "EAGAIN",
        "EDEADLOCK" => "EDEADLK",
        "ENOTSUP" => "EOPNOTSUPP",
        name => name,
    };
    ERRNO_NAMES.iter().position(|&n| !n.is_empty() && n == alias).map(|n| n as u16)
}

/// The name of error number `errno`, if it has one.
pub fn errno_name(errno: u16) -> Option<&'static str> {
    ERRNO_NAMES.get(usize::from(errno)).copied().filter(|n| !n.is_empty())
}

/// The names of the error numbers, indexed by number, from the kernel's
/// `asm-generic/errno-base.h` and `asm-generic/errno.h`, which x86 uses.
const ERRNO_NAMES: [&str; 134] = [
    "",
    "EPERM",
    "ENOENT",
    "ESRCH",
    "EINTR",
    "EIO",
    "ENXIO",
    "E2BIG",
    "ENOEXEC",
    "EBADF",
    "ECHILD",
    "EAGAIN",
    "ENOMEM",
    "EACCES",
    "EFAULT",
    "ENOTBLK",
    "EBUSY",
    "EEXIST",
    "EXDEV",
    "ENODEV",
    "ENOTDIR",
    "EISDIR",
    "EINVAL",
    "ENFILE",
    "EMFILE",
    "ENOTTY",
    "ETXTBSY",
    "EFBIG",
    "ENOSPC",
    "ESPIPE",
    "EROFS",
    "EMLINK",
    "EPIPE",
    "EDOM",
    "ERANGE",
    "EDEADLK",
    "ENAMETOOLONG",
    "ENOLCK",
    "ENOSYS",
    "ENOTEMPTY",
    "ELOOP",
    "",
    "ENOMSG",
    "EIDRM",
    "ECHRNG",
    "EL2NSYNC",
    "EL3HLT",
    "EL3RST",
    "ELNRNG",
    "EUNATCH",
    "ENOCSI",
    "EL2HLT",
    "EBADE",
    "EBADR",
    "EXFULL",
    "ENOANO",
    "EBADRQC",
    "EBADSLT",
    "",
    "EBFONT",
    "ENOSTR",
    "ENODATA",
    "ETIME",
    "ENOSR",
    "ENONET",
    "ENOPKG",
    "EREMOTE",
    "ENOLINK",
    "EADV",
    "ESRMNT",
    "ECOMM",
    "EPROTO",
    "EMULTIHOP",
    "EDOTDOT",
    "EBADMSG",
    "EOVERFLOW",
    "ENOTUNIQ",
    "EBADFD",
    "EREMCHG",
    "ELIBACC",
    "ELIBBAD",
    "ELIBSCN",
    "ELIBMAX",
    "ELIBEXEC",
    "EILSEQ",
    "ERESTART",
    "ESTRPIPE",
    "EUSERS",
    "ENOTSOCK",
    "EDESTADDRREQ",
    "EMSGSIZE",
    "EPROTOTYPE",
    "ENOPROTOOPT",
    "EPROTONOSUPPORT",
    "ESOCKTNOSUPPORT",
    "EOPNOTSUPP",
    "EPFNOSUPPORT",
    "EAFNOSUPPORT",
    "EADDRINUSE",
    "EADDRNOTAVAIL",
    "ENETDOWN",
    "ENETUNREACH",
    "ENETRESET",
    "ECONNABORTED",
    "ECONNRESET",
    "ENOBUFS",
    "EISCONN",
    "ENOTCONN",
    "ESHUTDOWN",
    "ETOOMANYREFS",
    "ETIMEDOUT",
    "ECONNREFUSED",
    "EHOSTDOWN",
    "EHOSTUNREACH",
    "EALREADY",
    "EINPROGRESS",
    "ESTALE",
    "EUCLEAN",
    "ENOTNAM",
    "ENAVAIL",
    "EISNAM",
    "EREMOTEIO",
    "EDQUOT",
    "ENOMEDIUM",
    "EMEDIUMTYPE",
    "ECANCELED",
    "ENOKEY",
    "EKEYEXPIRED",
    "EKEYREVOKED",
    "EKEYREJECTED",
    "EOWNERDEAD",
    "ENOTRECOVERABLE",
    "ERFKILL",
    "EHWPOISON",
];

/// Codes the kernel uses inside itself, which a traced call can still end with when a signal
/// interrupts it: the kernel restarts the call or returns EINTR afterwards.
const KERNEL_ERRNOS: &[(i64, &str, &str)] = &[
    (512, "ERESTARTSYS", "To be restarted if SA_RESTART is set"),
    (513, "ERESTARTNOINTR", "To be restarted"),
    (514, "ERESTARTNOHAND", "To be restarted if no handler"),
    (515, "ENOIOCTLCMD", "No ioctl command"),
    (516, "ERESTART_RESTARTBLOCK", "Interrupted by signal"),
];

/// Calls that return an address, shown in hex.
const RETURNS_ADDRESS: &[&str] =
    &["mmap", "mmap2", "mmap_pgoff", "old_mmap", "mremap", "brk", "shmat"];

/// A system call's return value as `strace` shows it: `3`, `0x7f...` for addresses, or
/// `-1 ENOENT (No such file or directory)` for an error. 32-bit calls return 32 bits.
pub fn format_return(names: &[String], raw: u64, abi: Abi) -> String {
    let value = result_value(raw, abi);
    let raw = match abi {
        Abi::X64 => raw,
        Abi::Ia32 => u64::from(raw as u32),
    };
    if (-4095..0).contains(&value) {
        let errno = -value;
        if let Some((_, name, text)) = KERNEL_ERRNOS.iter().find(|(n, ..)| *n == errno) {
            return format!("? {name} ({text})");
        }
        let text = std::io::Error::from_raw_os_error(errno as i32).to_string();
        let text = text.split(" (os error").next().unwrap_or_default().to_owned();
        return match ERRNO_NAMES.get(errno as usize).filter(|n| !n.is_empty()) {
            Some(name) => format!("-1 {name} ({text})"),
            None => format!("-1 errno {errno} ({text})"),
        };
    }
    let address = names.iter().any(|n| RETURNS_ADDRESS.contains(&n.as_str()));
    if address || value > i64::from(u32::MAX) { format!("{raw:#x}") } else { value.to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// Memory made of byte runs at addresses; anything else is unmapped.
    #[derive(Default)]
    struct Fake(BTreeMap<u64, Vec<u8>>);

    impl Fake {
        fn put(&mut self, va: u64, bytes: &[u8]) -> &mut Self {
            self.0.insert(va, bytes.to_vec());
            self
        }

        fn byte(&self, va: u64) -> Option<u8> {
            let (start, bytes) = self.0.range(..=va).next_back()?;
            bytes.get((va - start) as usize).copied()
        }

        fn array<const N: usize>(&self, va: u64) -> Option<[u8; N]> {
            let mut b = [0; N];
            for (i, x) in b.iter_mut().enumerate() {
                *x = self.byte(va + i as u64)?;
            }
            Some(b)
        }
    }

    /// The arguments as shown on the way in.
    fn fmt(
        names: &[String],
        args: &[Option<u64>; 6],
        params: Option<&[Param]>,
        abi: Abi,
        mem: &Fake,
    ) -> String {
        format_with(names, args, params, abi, mem).entry()
    }

    #[test]
    fn formats_typed_arguments() {
        let p = |ty: &str, name: &str| Param { ty: ty.into(), name: name.into() };
        let mut mem = Fake::default();
        mem.put(0x1000, b"/etc/passwd\0");
        let names = |n: &str| vec![n.to_owned()];
        let openat = [
            p("int", "dfd"),
            p("const char *", "filename"),
            p("int", "flags"),
            p("umode_t", "mode"),
        ];
        let args =
            [Some(-100i64 as u64), Some(0x1000), Some(0x80000), Some(0o644), Some(7), Some(8)];
        assert_eq!(
            fmt(&names("openat"), &args, Some(&openat), Abi::X64, &mem),
            "AT_FDCWD, \"/etc/passwd\", O_RDONLY|O_CLOEXEC"
        );
        // The mode only counts when the call can create the file.
        let args = [Some(-100i64 as u64), Some(0x1000), Some(0o1101), Some(0o644), None, None];
        assert_eq!(
            fmt(&names("openat"), &args, Some(&openat), Abi::X64, &mem),
            "AT_FDCWD, \"/etc/passwd\", O_WRONLY|O_CREAT|O_TRUNC, 0644"
        );
        let read = [p("unsigned int", "fd"), p("char *", "buf"), p("size_t", "count")];
        let args = [Some(3), Some(0x7f00_0000_1000), Some(262_144), Some(0), Some(0), Some(0)];
        assert_eq!(
            fmt(&names("read"), &args, Some(&read), Abi::X64, &mem),
            "3, 0x7f0000001000, 262144"
        );
        let lseek = [p("unsigned int", "fd"), p("off_t", "offset"), p("unsigned int", "whence")];
        let args = [Some(3), Some(-8i64 as u64), Some(2), None, None, None];
        assert_eq!(fmt(&names("lseek"), &args, Some(&lseek), Abi::X64, &mem), "3, -8, SEEK_END");
        let brk = [p("unsigned long", "brk")];
        let args = [Some(0), None, None, None, None, None];
        assert_eq!(fmt(&names("brk"), &args, Some(&brk), Abi::X64, &mem), "NULL");
        let ul = |n| p("unsigned long", n);
        let mmap = [ul("addr"), ul("len"), ul("prot"), ul("flags"), ul("fd"), ul("off")];
        let args = [Some(0), Some(8192), Some(3), Some(0x22), Some(u64::from(u32::MAX)), Some(0)];
        assert_eq!(
            fmt(&names("mmap"), &args, Some(&mmap), Abi::X64, &mem),
            "NULL, 8192, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0"
        );
        let prctl = [p("int", "option"), ul("arg2")];
        let args = [Some(23), Some(0xffff_ffff_ffff_ffb0), None, None, None, None];
        assert_eq!(
            fmt(&names("prctl"), &args, Some(&prctl), Abi::X64, &mem),
            "PR_CAPBSET_READ, 0xffffffffffffffb0"
        );
        let ioctl = [p("unsigned int", "fd"), p("unsigned int", "cmd"), ul("arg")];
        let args = [Some(1), Some(0x5413), Some(0x7ffc_0000_1000), None, None, None];
        assert_eq!(
            fmt(&names("ioctl"), &args, Some(&ioctl), Abi::X64, &mem),
            "1, TIOCGWINSZ, 0x7ffc00001000"
        );
        assert_eq!(fmt(&names("getpid"), &args, Some(&[]), Abi::X64, &mem), "");
        // A 32-bit call's int is 32 bits.
        let kill = [p("pid_t", "pid"), p("int", "sig")];
        let args = [Some(0xffff_ffff), Some(9), None, None, None, None];
        assert_eq!(fmt(&names("kill"), &args, Some(&kill), Abi::Ia32, &mem), "-1, SIGKILL");
        // Unknown values stay numbers.
        let args = [Some(0x1234), Some(9), None, None, None, None];
        assert_eq!(fmt(&names("ioctl"), &args, Some(&ioctl[..2]), Abi::X64, &mem), "4660, 0x9");
    }

    #[test]
    fn formats_return_values() {
        let names = |n: &str| vec![n.to_owned()];
        let ret = |name: &str, raw: u64, abi| format_return(&names(name), raw, abi);
        assert_eq!(ret("openat", 3, Abi::X64), "3");
        assert_eq!(ret("read", 0, Abi::X64), "0");
        assert_eq!(ret("openat", -2i64 as u64, Abi::X64), "-1 ENOENT (No such file or directory)");
        assert_eq!(
            ret("read", -512i64 as u64, Abi::X64),
            "? ERESTARTSYS (To be restarted if SA_RESTART is set)"
        );
        assert_eq!(ret("mmap", 0x7f12_3456_0000, Abi::X64), "0x7f1234560000");
        assert_eq!(ret("brk", 0x1000, Abi::X64), "0x1000");
        assert_eq!(ret("lseek", 0x1_0000_0000, Abi::X64), "0x100000000");
        // A 32-bit call's result is the low half, sign-extended.
        assert_eq!(ret("open", 0xffff_fffe, Abi::Ia32), "-1 ENOENT (No such file or directory)");
        assert_eq!(ret("mmap2", 0xf7f0_0000, Abi::Ia32), "0xf7f00000");
        assert_eq!(ret("getpid", 65, Abi::Ia32), "65");
    }

    impl UserMemory for Fake {
        fn string(&self, va: u64, max: usize) -> Option<Vec<u8>> {
            self.byte(va)?;
            let mut out = Vec::new();
            while let Some(b) = self.byte(va + out.len() as u64) {
                if b == 0 || out.len() == max {
                    break;
                }
                out.push(b);
            }
            Some(out)
        }

        fn bytes(&self, va: u64, len: usize) -> Option<Vec<u8>> {
            (0..len as u64).map(|i| self.byte(va + i)).collect()
        }

        fn u32(&self, va: u64) -> Option<u32> {
            Some(u32::from_le_bytes(self.array(va)?))
        }

        fn u64(&self, va: u64) -> Option<u64> {
            Some(u64::from_le_bytes(self.array(va)?))
        }
    }

    fn names(n: &str) -> Vec<String> {
        vec![n.into()]
    }

    /// A 64-bit call's arguments, all read.
    fn x64(names: &[String], args: &[u64; 6], mem: &Fake) -> String {
        format(names, &args.map(Some), Abi::X64, mem)
    }

    #[test]
    fn shows_paths() {
        let mut mem = Fake::default();
        mem.put(0x1000, b"/etc/passwd\0");
        let args = [AT_FDCWD as u64, 0x1000, 0x80000, 0, 0, 0];
        assert_eq!(
            x64(&names("openat"), &args, &mem),
            "AT_FDCWD, \"/etc/passwd\", O_RDONLY|O_CLOEXEC"
        );
        // Another system call takes the same numbers as numbers.
        assert_eq!(
            x64(&names("read"), &args, &mem),
            "0xffffffffffffff9c, 0x1000, 0x80000, 0x0, 0x0, 0x0"
        );
        let args = [3, 0x1000, 0xffff_ff9c, 0x1000, 0, 0];
        assert_eq!(
            x64(&names("renameat2"), &args, &mem),
            "3, \"/etc/passwd\", AT_FDCWD, \"/etc/passwd\", 0x0, 0x0"
        );
        // Aliases: the first one with string arguments counts.
        let both = vec!["fstatat".to_owned(), "newfstatat".to_owned()];
        assert!(x64(&both, &args, &mem).contains("\"/etc/passwd\""));
    }

    #[test]
    fn falls_back_to_hex() {
        let mem = Fake::default();
        let args = [0x2000, 0, 0, 0, 0, 0];
        assert_eq!(x64(&names("unlink"), &args, &mem), "0x2000, 0x0, 0x0, 0x0, 0x0, 0x0");
        let args = [0, 0, 0, 0, 0, 0];
        assert_eq!(x64(&names("unlink"), &args, &mem), "NULL, 0x0, 0x0, 0x0, 0x0, 0x0");
    }

    #[test]
    fn escapes_and_cuts_strings() {
        let mut mem = Fake::default();
        mem.put(0x1000, b"a\"b\\c\n\x01\xff\0");
        let long = [b'x'; 100];
        mem.put(0x3000, &long);
        mem.put(0x4000, &[b'y'; 64]).put(0x4040, b"\0");
        assert_eq!(string(&mem, 0x1000).unwrap(), r#""a\"b\\c\n\x01\xff""#);
        // Cut at the end of what's mapped, too.
        assert_eq!(string(&mem, 0x3000).unwrap(), format!("\"{}\"...", "x".repeat(64)));
        assert_eq!(string(&mem, 0x4000).unwrap(), format!("\"{}\"", "y".repeat(64)));
    }

    #[test]
    fn shows_argument_vectors() {
        let mut mem = Fake::default();
        mem.put(0x1000, b"/usr/bin/ls\0").put(0x1100, b"ls\0").put(0x1200, b"-l\0");
        let argv: Vec<u8> =
            [0x1100u64, 0x1200, 0x9999, 0].iter().flat_map(|p| p.to_le_bytes()).collect();
        mem.put(0x2000, &argv);
        let args = [0x1000, 0x2000, 0x5000, 0, 0, 0];
        assert_eq!(
            x64(&names("execve"), &args, &mem),
            "\"/usr/bin/ls\", [\"ls\", \"-l\", 0x9999], 0x5000, 0x0, 0x0, 0x0"
        );

        let many: Vec<u8> =
            std::iter::repeat_n(0x1100u64, 12).chain([0]).flat_map(|p| p.to_le_bytes()).collect();
        mem.put(0x3000, &many);
        let shown = string_array(&mem, 0x3000, Abi::X64).unwrap();
        assert_eq!(shown, format!("[{}, ...]", ["\"ls\""; MAX_ARGV].join(", ")));
        // An array running into unmapped memory is shown as a pointer.
        mem.put(0x6000, &0x1100u64.to_le_bytes());
        assert_eq!(string_array(&mem, 0x6000, Abi::X64), None);
    }

    #[test]
    fn shows_32_bit_calls() {
        let mut mem = Fake::default();
        mem.put(0x1000, b"/bin/ls\0").put(0x1100, b"ls\0").put(0x1200, b"/tmp\0");
        // 32-bit pointers: four bytes each, then the NULL.
        let argv: Vec<u8> = [0x1100u32, 0x1200, 0].iter().flat_map(|p| p.to_le_bytes()).collect();
        mem.put(0x2000, &argv);
        let args = [Some(0x1000), Some(0x2000), Some(0), Some(0), Some(0), None];
        assert_eq!(
            format(&names("execve"), &args, Abi::Ia32, &mem),
            "\"/bin/ls\", [\"ls\", \"/tmp\"], 0x0, 0x0, 0x0, ?"
        );
        // Read as 64-bit pointers, the same array is garbage.
        assert_ne!(
            format(&names("execve"), &args, Abi::X64, &mem),
            format(&names("execve"), &args, Abi::Ia32, &mem)
        );
        // 32-bit AT_FDCWD has no sign extension.
        let args = [Some(0xffff_ff9c), Some(0x1200), Some(0), Some(0), Some(0), Some(0)];
        assert_eq!(
            format(&names("fstatat64"), &args, Abi::Ia32, &mem),
            "AT_FDCWD, \"/tmp\", 0x0, 0, 0x0, 0x0"
        );
    }

    fn p(ty: &str, name: &str) -> Param {
        Param { ty: ty.into(), name: name.into() }
    }

    #[test]
    fn shows_buffers() {
        let mut mem = Fake::default();
        mem.put(0x1000, b"hello\n").put(0x2000, &[b'z'; 100]);
        let write = [p("unsigned int", "fd"), p("const char *", "buf"), p("size_t", "count")];
        let args = [Some(1), Some(0x1000), Some(6), None, None, None];
        let a = format_with(&names("write"), &args, Some(&write), Abi::X64, &mem);
        assert_eq!(a.entry(), "1, \"hello\\n\", 6");
        let args = [Some(1), Some(0x2000), Some(100), None, None, None];
        let a = format_with(&names("write"), &args, Some(&write), Abi::X64, &mem);
        assert_eq!(a.entry(), format!("1, \"{}\"..., 100", "z".repeat(MAX_BUFFER)));

        // A read's buffer holds what it read once it returns, as much as the result says.
        let read = [p("unsigned int", "fd"), p("char *", "buf"), p("size_t", "count")];
        let args = [Some(3), Some(0x1000), Some(4096), None, None, None];
        let a = format_with(&names("read"), &args, Some(&read), Abi::X64, &mem);
        assert_eq!(a.entry(), "3, 0x1000, 4096");
        assert_eq!(a.returned(Some(5), &mem), "3, \"hello\", 4096");
        assert_eq!(a.returned(Some(0), &mem), "3, \"\", 4096");
        // A failed read wrote nothing.
        assert_eq!(a.returned(Some(-9), &mem), "3, 0x1000, 4096");
        assert_eq!(a.returned(None, &mem), "3, 0x1000, 4096");
    }

    #[test]
    fn shows_wait_status_only_for_a_child() {
        let mut mem = Fake::default();
        mem.put(0x1000, &(2u32 << 8).to_le_bytes());
        let wait4 = [p("pid_t", "upid"), p("int *", "stat_addr"), p("int", "options")];
        let args = [Some(-1i64 as u64), Some(0x1000), Some(1), None, None, None];
        let a = format_with(&names("wait4"), &args, Some(&wait4), Abi::X64, &mem);
        assert_eq!(
            a.returned(Some(66), &mem),
            "-1, [{WIFEXITED(s) && WEXITSTATUS(s) == 2}], WNOHANG"
        );
        assert_eq!(a.returned(Some(0), &mem), "-1, 0x1000, WNOHANG");
    }

    #[test]
    fn reads_late_what_was_unmapped() {
        let stat = [p("int", "dfd"), p("const char *", "filename"), p("struct stat *", "statbuf")];
        let stat = [stat[0].clone(), stat[1].clone(), stat[2].clone(), p("int", "flag")];
        let args = [Some(AT_FDCWD as u64), Some(0x1000), Some(0x3000), Some(0x100), None, None];
        let a = format_with(&names("newfstatat"), &args, Some(&stat), Abi::X64, &Fake::default());
        assert_eq!(a.entry(), "AT_FDCWD, 0x1000, 0x3000, AT_SYMLINK_NOFOLLOW");
        // By the time the call returns, the kernel has faulted the path in to read it, and
        // filled the struct.
        let mut mem = Fake::default();
        mem.put(0x1000, b"/etc\0");
        let mut st = [0u8; 144];
        st[24..28].copy_from_slice(&0o40755u32.to_le_bytes());
        st[48..56].copy_from_slice(&4096u64.to_le_bytes());
        mem.put(0x3000, &st);
        assert_eq!(
            a.returned(Some(0), &mem),
            "AT_FDCWD, \"/etc\", {st_mode=S_IFDIR|0755, st_size=4096, ...}, AT_SYMLINK_NOFOLLOW"
        );
        // A device shows its number instead.
        st[24..28].copy_from_slice(&0o20666u32.to_le_bytes());
        st[40..48].copy_from_slice(&0x0501u64.to_le_bytes());
        mem.put(0x3000, &st);
        assert!(
            a.returned(Some(0), &mem)
                .contains("{st_mode=S_IFCHR|0666, st_rdev=makedev(0x5, 0x1), ...}")
        );
    }

    /// A `struct linux_dirent64`, padded to 8 bytes as the kernel does.
    fn dirent(ino: u64, ty: u8, name: &str) -> Vec<u8> {
        let reclen = (19 + name.len() + 1).next_multiple_of(8);
        let mut d = Vec::new();
        d.extend(ino.to_le_bytes());
        d.extend(0i64.to_le_bytes());
        d.extend((reclen as u16).to_le_bytes());
        d.push(ty);
        d.extend(name.as_bytes());
        d.resize(reclen, 0);
        d
    }

    #[test]
    fn shows_directory_entries() {
        let getdents = [
            p("unsigned int", "fd"),
            p("struct linux_dirent64 *", "dirent"),
            p("unsigned int", "count"),
        ];
        let entries: Vec<u8> =
            [dirent(2, 4, "."), dirent(1, 4, ".."), dirent(13, 8, "a \"b\"")].concat();
        let mut mem = Fake::default();
        mem.put(0x1000, &entries);
        let args = [Some(3), Some(0x1000), Some(32768), None, None, None];
        let a = format_with(&names("getdents64"), &args, Some(&getdents), Abi::X64, &mem);
        assert_eq!(a.entry(), "3, 0x1000, 32768");
        assert_eq!(
            a.returned(Some(entries.len() as i64), &mem),
            "3, [{d_ino=2, d_type=DT_DIR, d_name=\".\"}, {d_ino=1, d_type=DT_DIR, d_name=\"..\"}, \
             {d_ino=13, d_type=DT_REG, d_name=\"a \\\"b\\\"\"}], 32768"
        );
        // At the end of the directory.
        assert_eq!(a.returned(Some(0), &mem), "3, [], 32768");
        assert_eq!(a.returned(Some(-9), &mem), "3, 0x1000, 32768");

        let many: Vec<u8> = (0..20).flat_map(|i| dirent(i, 8, &format!("f{i}"))).collect();
        mem.put(0x2000, &many);
        let args = [Some(3), Some(0x2000), Some(32768), None, None, None];
        let a = format_with(&names("getdents64"), &args, Some(&getdents), Abi::X64, &mem);
        let shown = a.returned(Some(many.len() as i64), &mem);
        assert!(shown.contains("d_name=\"f7\"}, ...] /* 20 entries */, 32768"), "{shown}");
        assert!(!shown.contains("\"f8\""), "{shown}");
    }

    #[test]
    fn shows_socket_addresses() {
        let connect = [p("int", "fd"), p("struct sockaddr *", "uservaddr"), p("int", "addrlen")];
        let mut mem = Fake::default();
        let inet =
            [&2u16.to_le_bytes()[..], &80u16.to_be_bytes(), &[127, 0, 0, 1], &[0; 8]].concat();
        let mut unix = 1u16.to_le_bytes().to_vec();
        unix.extend(b"/run/dbus/socket\0");
        let mut abstract_ = 1u16.to_le_bytes().to_vec();
        abstract_.extend(b"\0hidden");
        let mut inet6 = [&10u16.to_le_bytes()[..], &443u16.to_be_bytes(), &[0; 4]].concat();
        inet6.extend(std::net::Ipv6Addr::LOCALHOST.octets());
        inet6.extend(2u32.to_le_bytes());
        let netlink =
            [&16u16.to_le_bytes()[..], &[0; 2], &0u32.to_le_bytes(), &1u32.to_le_bytes()].concat();
        mem.put(0x1000, &inet).put(0x2000, &unix).put(0x3000, &abstract_).put(0x4000, &inet6);
        mem.put(0x5000, &netlink).put(0x6000, &[0x99, 0x99, 1, 2]);
        let connected = |va: u64, len: usize| {
            let args = [Some(3), Some(va), Some(len as u64), None, None, None];
            fmt(&names("connect"), &args, Some(&connect), Abi::X64, &mem)
        };
        assert_eq!(
            connected(0x1000, 16),
            "3, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr(\"127.0.0.1\")}, 16"
        );
        assert_eq!(
            connected(0x2000, unix.len()),
            "3, {sa_family=AF_UNIX, sun_path=\"/run/dbus/socket\"}, 19"
        );
        assert_eq!(
            connected(0x3000, abstract_.len()),
            "3, {sa_family=AF_UNIX, sun_path=@\"hidden\"}, 9"
        );
        assert_eq!(
            connected(0x4000, 28),
            "3, {sa_family=AF_INET6, sin6_port=htons(443), sin6_flowinfo=htonl(0), \
             inet_pton(AF_INET6, \"::1\", &sin6_addr), sin6_scope_id=2}, 28"
        );
        assert_eq!(
            connected(0x5000, 12),
            "3, {sa_family=AF_NETLINK, nl_pid=0, nl_groups=00000001}, 12"
        );
        assert_eq!(connected(0x6000, 4), "3, {sa_family=39321, ...}, 4");
        assert_eq!(connected(0x2000, 2), "3, {sa_family=AF_UNIX}, 2");
        assert_eq!(connected(0, 0), "3, NULL, 0");

        // accept4 fills the address and its length.
        let accept = [
            p("int", "fd"),
            p("struct sockaddr *", "upeer_sockaddr"),
            p("int *", "upeer_addrlen"),
            p("int", "flags"),
        ];
        let mut before = Fake::default();
        before.put(0x7000, &110u32.to_le_bytes());
        let mut after = Fake::default();
        after.put(0x1000, &inet).put(0x7000, &16u32.to_le_bytes());
        let args = [Some(3), Some(0x1000), Some(0x7000), Some(0o2_000_000), None, None];
        let a = format_with(&names("accept4"), &args, Some(&accept), Abi::X64, &before);
        assert_eq!(a.entry(), "3, 0x1000, [110], SOCK_CLOEXEC");
        assert_eq!(
            a.returned(Some(4), &after),
            "3, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr(\"127.0.0.1\")}, [16], \
             SOCK_CLOEXEC"
        );
        assert_eq!(a.returned(Some(-11), &after), "3, 0x1000, [110], SOCK_CLOEXEC");

        let socket = [p("int", "family"), p("int", "type"), p("int", "protocol")];
        let args = [Some(10), Some(0o2_004_002), Some(0), None, None, None];
        assert_eq!(
            fmt(&names("socket"), &args, Some(&socket), Abi::X64, &mem),
            "AF_INET6, SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0"
        );
    }

    #[test]
    fn shows_polled_fds() {
        let poll =
            [p("struct pollfd *", "ufds"), p("unsigned int", "nfds"), p("int", "timeout_msecs")];
        let pollfd = |fd: i32, events: u16, revents: u16| {
            [&fd.to_le_bytes()[..], &events.to_le_bytes(), &revents.to_le_bytes()].concat()
        };
        let mut before = Fake::default();
        before.put(0x1000, &[pollfd(3, 1, 0), pollfd(4, 4, 0)].concat());
        let mut after = Fake::default();
        after.put(0x1000, &[pollfd(3, 1, 0x11), pollfd(4, 4, 0)].concat());
        let args = [Some(0x1000), Some(2), Some(-1i64 as u64), None, None, None];
        let a = format_with(&names("poll"), &args, Some(&poll), Abi::X64, &before);
        assert_eq!(a.entry(), "[{fd=3, events=POLLIN}, {fd=4, events=POLLOUT}], 2, -1");
        assert_eq!(
            a.returned(Some(1), &after),
            "[{fd=3, events=POLLIN, revents=POLLIN|POLLHUP}, {fd=4, events=POLLOUT}], 2, -1"
        );
        // Interrupted, it reports nothing new.
        assert_eq!(a.returned(Some(-4), &after), a.entry());
    }

    #[test]
    fn shows_select_fd_sets() {
        let select = [
            p("int", "n"),
            p("fd_set *", "inp"),
            p("fd_set *", "outp"),
            p("fd_set *", "exp"),
            p("struct __kernel_old_timeval *", "tvp"),
        ];
        let tv = |sec: u64, usec: u64| [sec.to_le_bytes(), usec.to_le_bytes()].concat();
        let mut before = Fake::default();
        before.put(0x1000, &[0b1001]).put(0x1100, &[0]).put(0x1200, &tv(5, 0));
        let mut after = Fake::default();
        after.put(0x1000, &[0b1000]).put(0x1100, &[0]).put(0x1200, &tv(4, 999_000));
        let args = [Some(4), Some(0x1000), Some(0), Some(0x1100), Some(0x1200), None];
        let a = format_with(&names("select"), &args, Some(&select), Abi::X64, &before);
        assert_eq!(a.entry(), "4, [0 3], NULL, [], {tv_sec=5, tv_usec=0}");
        // The sets are shown as they went in; what's ready, and the time left, come after.
        assert_eq!(a.returned(Some(1), &after), a.entry());
        assert_eq!(a.note(Some(1), &after), " (in [3], left {tv_sec=4, tv_usec=999000})");
        assert_eq!(a.note(Some(0), &after), " (Timeout)");
        assert_eq!(a.note(Some(-4), &after), "");

        // Many descriptors, past the first byte, and more than are shown.
        let mut mem = Fake::default();
        mem.put(0x1000, &[0, 0b10, 0xff, 0xff, 0xff, 0xff, 0xff]);
        let args = [Some(56), Some(0x1000), Some(0), Some(0), Some(0), None];
        let shown = fmt(&names("select"), &args, Some(&select), Abi::X64, &mem);
        assert!(shown.starts_with("56, [9 16 17 18 "), "{shown}");
        assert!(shown.ends_with(" 45 46 ...], NULL, NULL, NULL"), "{shown}");

        // The 32-bit `pselect6`: a 32-bit `timespec`, and its signal mask in a struct.
        let pselect = [
            p("int", "n"),
            p("fd_set *", "inp"),
            p("fd_set *", "outp"),
            p("fd_set *", "exp"),
            p("struct old_timespec32 *", "tsp"),
            p("void *", "sig"),
        ];
        let mut mem = Fake::default();
        mem.put(0x1000, &[1]).put(0x1200, &[5u32.to_le_bytes(), 0u32.to_le_bytes()].concat());
        mem.put(0x1300, &[0x1400u32.to_le_bytes(), 8u32.to_le_bytes()].concat());
        mem.put(0x1400, &(1u64 << 16).to_le_bytes());
        let args = [Some(1), Some(0x1000), Some(0), Some(0), Some(0x1200), Some(0x1300)];
        let a = format_with(&names("pselect6"), &args, Some(&pselect), Abi::Ia32, &mem);
        assert_eq!(
            a.entry(),
            "1, [0], NULL, NULL, {tv_sec=5, tv_nsec=0}, {sigmask=[CHLD], sigsetsize=8}"
        );
        assert_eq!(a.note(Some(1), &mem), " (in [0], left {tv_sec=5, tv_nsec=0})");
        // The 32-bit `select` takes a struct, which isn't decoded.
        assert_eq!(
            fmt(&names("select"), &args, None, Abi::Ia32, &mem),
            "0x1, 0x1000, 0x0, 0x0, 0x1200, 0x1300"
        );
    }

    #[test]
    fn shows_message_headers() {
        let call = [p("int", "fd"), p("struct user_msghdr *", "msg"), p("unsigned int", "flags")];
        let words = |w: &[u64]| w.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>();
        let mut mem = Fake::default();
        // `msg_name`, `msg_namelen`, `msg_iov`, `msg_iovlen`, `msg_control`, `msg_controllen`,
        // `msg_flags`.
        mem.put(0x1000, &words(&[0x2000, 5, 0x3000, 2, 0x4000, 24, 0]));
        mem.put(0x2000, b"\x01\x00/s\x00");
        mem.put(0x3000, &words(&[0x5000, 5, 0x5100, 3]));
        mem.put(0x5000, b"hello").put(0x5100, b"abc");
        // One `SCM_RIGHTS` message with two descriptors: a 16-byte header, then two ints.
        mem.put(0x4000, &[&words(&[24])[..], &1i32.to_le_bytes(), &1i32.to_le_bytes()].concat());
        mem.put(0x4010, &[3i32.to_le_bytes(), 4i32.to_le_bytes()].concat());
        let args = [Some(5), Some(0x1000), Some(0x4000), None, None, None];
        assert_eq!(
            fmt(&names("sendmsg"), &args, Some(&call), Abi::X64, &mem),
            "5, {msg_name={sa_family=AF_UNIX, sun_path=\"/s\"}, msg_namelen=5, \
             msg_iov=[{iov_base=\"hello\", iov_len=5}, {iov_base=\"abc\", iov_len=3}], \
             msg_iovlen=2, msg_control=[{cmsg_len=24, cmsg_level=SOL_SOCKET, \
             cmsg_type=SCM_RIGHTS, cmsg_data=[3, 4]}], msg_controllen=24, msg_flags=0}, \
             MSG_NOSIGNAL"
        );

        // `recvmsg` filled 6 bytes: all of the first buffer and one of the second, and cut
        // the message short.
        let mut after = Fake::default();
        after.put(0x1000, &words(&[0, 0, 0x3000, 2, 0, 0, 0x20]));
        after.put(0x3000, &words(&[0x5000, 5, 0x5100, 8]));
        after.put(0x5000, b"hello").put(0x5100, b"world\0\0\0");
        let args = [Some(5), Some(0x1000), Some(0), None, None, None];
        let a = format_with(&names("recvmsg"), &args, Some(&call), Abi::X64, &Fake::default());
        assert_eq!(
            a.returned(Some(6), &after),
            "5, {msg_name=NULL, msg_namelen=0, msg_iov=[{iov_base=\"hello\", iov_len=5}, \
             {iov_base=\"w\", iov_len=8}], msg_iovlen=2, msg_controllen=0, \
             msg_flags=MSG_TRUNC}, 0"
        );
        assert_eq!(a.returned(Some(-11), &after), "5, 0x1000, 0");

        // The 32-bit layout: 4-byte pointers and lengths, and a 12-byte control header.
        let words32 = |w: &[u32]| w.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>();
        let mut mem = Fake::default();
        mem.put(0x1000, &words32(&[0, 0, 0x3000, 1, 0x4000, 24, 0]));
        mem.put(0x3000, &words32(&[0x5000, 2])).put(0x5000, b"hi");
        mem.put(0x4000, &words32(&[24, 1, 2, 64, 0, 0]));
        let args = [Some(5), Some(0x1000), Some(0), None, None, None];
        assert_eq!(
            fmt(&names("sendmsg"), &args, Some(&call), Abi::Ia32, &mem),
            "5, {msg_name=NULL, msg_namelen=0, msg_iov=[{iov_base=\"hi\", iov_len=2}], \
             msg_iovlen=1, msg_control=[{cmsg_len=24, cmsg_level=SOL_SOCKET, \
             cmsg_type=SCM_CREDENTIALS, cmsg_data={pid=64, uid=0, gid=0}}], \
             msg_controllen=24, msg_flags=0}, 0"
        );
    }

    #[test]
    fn shows_small_structs() {
        let mut mem = Fake::default();
        let ts: Vec<u8> = [0u64, 100_000_000].iter().flat_map(|v| v.to_le_bytes()).collect();
        mem.put(0x1000, &ts);
        let sleep = [p("clockid_t", "which_clock"), p("int", "flags")];
        let sleep = [
            sleep[0].clone(),
            sleep[1].clone(),
            p("const struct __kernel_timespec *", "rqtp"),
            p("struct __kernel_timespec *", "rmtp"),
        ];
        let args = [Some(1), Some(0), Some(0x1000), Some(0), None, None];
        assert_eq!(
            fmt(&names("clock_nanosleep"), &args, Some(&sleep), Abi::X64, &mem),
            "CLOCK_MONOTONIC, 0, {tv_sec=0, tv_nsec=100000000}, NULL"
        );
        // A 32-bit timespec has 32-bit fields, unless the call is a _time64 one.
        let ts32: Vec<u8> = [2u32, 5].iter().flat_map(|v| v.to_le_bytes()).collect();
        mem.put(0x2000, &ts32);
        let args = [Some(0), Some(0), Some(0x2000), Some(0), None, None];
        assert_eq!(
            fmt(&names("clock_nanosleep"), &args, Some(&sleep), Abi::Ia32, &mem),
            "CLOCK_REALTIME, 0, {tv_sec=2, tv_nsec=5}, NULL"
        );
        let mask = (1u64 << 1) | (1 << 16);
        mem.put(0x3000, &mask.to_le_bytes());
        let procmask = [
            p("int", "how"),
            p("sigset_t *", "nset"),
            p("sigset_t *", "oset"),
            p("size_t", "sigsetsize"),
        ];
        let args = [Some(0), Some(0x3000), Some(0x3000), Some(8), None, None];
        let a = format_with(&names("rt_sigprocmask"), &args, Some(&procmask), Abi::X64, &mem);
        assert_eq!(a.entry(), "SIG_BLOCK, [INT CHLD], 0x3000, 8");
        assert_eq!(a.returned(Some(0), &mem), "SIG_BLOCK, [INT CHLD], [INT CHLD], 8");
    }

    #[test]
    fn leaves_out_ignored_arguments() {
        let mem = Fake::default();
        let fcntl = [p("unsigned int", "fd"), p("unsigned int", "cmd"), p("unsigned long", "arg")];
        let call = |cmd, arg| {
            let args = [Some(1), Some(cmd), Some(arg), None, None, None];
            fmt(&names("fcntl"), &args, Some(&fcntl), Abi::X64, &mem)
        };
        assert_eq!(call(3, 0x5555_0000), "1, F_GETFL");
        assert_eq!(call(2, 1), "1, F_SETFD, FD_CLOEXEC");
        assert_eq!(call(4, 0o4002), "1, F_SETFL, O_RDWR|O_NONBLOCK");
        assert_eq!(call(1030, 10), "1, F_DUPFD_CLOEXEC, 10");
    }
}
