//! Names for the numbers and flags system calls take, as `strace` shows them: `O_RDONLY|
//! O_CLOEXEC`, `PROT_READ|PROT_WRITE`, `SIGINT`. The values are the x86 ones, from the kernel's
//! UAPI headers; the 32-bit ABI uses the same values.

/// A table of names: values for [`value`], bits for [`flags`].
pub type Names = &'static [(u64, &'static str)];

/// The name of `v` in `names`.
pub fn value(v: u64, names: Names) -> Option<String> {
    names.iter().find(|(n, _)| *n == v).map(|(_, name)| (*name).to_owned())
}

/// The names of the bits set in `v`, joined by `|`, with any bits left over in hex. Several
/// bits in one entry must all be set; earlier entries win, so a combination goes first.
pub fn flags(v: u64, names: Names) -> String {
    if v == 0 {
        return "0".into();
    }
    let mut parts = Vec::new();
    let mut rest = v;
    for &(bits, name) in names {
        if bits != 0 && rest & bits == bits {
            parts.push(name.to_owned());
            rest &= !bits;
        }
    }
    if rest != 0 {
        parts.push(format!("{rest:#x}"));
    }
    parts.join("|")
}

pub const O_CREAT: u64 = 0o100;
pub const O_TMPFILE: u64 = 0o20_200_000;

/// The flags of `open`, after the access mode.
pub const OPEN: Names = &[
    (O_TMPFILE, "O_TMPFILE"),
    (0o4_010_000, "O_SYNC"),
    (O_CREAT, "O_CREAT"),
    (0o200, "O_EXCL"),
    (0o400, "O_NOCTTY"),
    (0o1000, "O_TRUNC"),
    (0o2000, "O_APPEND"),
    (0o4000, "O_NONBLOCK"),
    (0o10_000, "O_DSYNC"),
    (0o20_000, "O_ASYNC"),
    (0o40_000, "O_DIRECT"),
    (0o100_000, "O_LARGEFILE"),
    (0o200_000, "O_DIRECTORY"),
    (0o400_000, "O_NOFOLLOW"),
    (0o1_000_000, "O_NOATIME"),
    (0o2_000_000, "O_CLOEXEC"),
    (0o10_000_000, "O_PATH"),
];

/// `open`'s flags with the access mode first: `O_RDONLY|O_CLOEXEC`.
pub fn open_flags(v: u64) -> String {
    let mode = match v & 3 {
        0 => "O_RDONLY",
        1 => "O_WRONLY",
        2 => "O_RDWR",
        _ => "3",
    };
    match v & !3 {
        0 => mode.into(),
        rest => format!("{mode}|{}", flags(rest, OPEN)),
    }
}

/// `access`'s mode: `F_OK` or `R_OK|X_OK`.
pub fn access_mode(v: u64) -> String {
    if v == 0 { "F_OK".into() } else { flags(v, &[(4, "R_OK"), (2, "W_OK"), (1, "X_OK")]) }
}

pub const PROT: Names = &[
    (1, "PROT_READ"),
    (2, "PROT_WRITE"),
    (4, "PROT_EXEC"),
    (8, "PROT_SEM"),
    (0x0100_0000, "PROT_GROWSDOWN"),
    (0x0200_0000, "PROT_GROWSUP"),
];

/// `PROT_NONE`, or the protection bits.
pub fn prot(v: u64) -> String {
    if v == 0 { "PROT_NONE".into() } else { flags(v, PROT) }
}

const MAP: Names = &[
    (0x10, "MAP_FIXED"),
    (0x20, "MAP_ANONYMOUS"),
    (0x40, "MAP_32BIT"),
    (0x100, "MAP_GROWSDOWN"),
    (0x800, "MAP_DENYWRITE"),
    (0x1000, "MAP_EXECUTABLE"),
    (0x2000, "MAP_LOCKED"),
    (0x4000, "MAP_NORESERVE"),
    (0x8000, "MAP_POPULATE"),
    (0x10000, "MAP_NONBLOCK"),
    (0x20000, "MAP_STACK"),
    (0x40000, "MAP_HUGETLB"),
    (0x80000, "MAP_SYNC"),
    (0x10_0000, "MAP_FIXED_NOREPLACE"),
    (0x400_0000, "MAP_UNINITIALIZED"),
];

/// `mmap`'s flags, the mapping type first: `MAP_PRIVATE|MAP_ANONYMOUS`.
pub fn mmap_flags(v: u64) -> String {
    let kind = match v & 0xf {
        0 => None,
        1 => Some("MAP_SHARED".to_owned()),
        2 => Some("MAP_PRIVATE".to_owned()),
        3 => Some("MAP_SHARED_VALIDATE".to_owned()),
        k => Some(format!("{k:#x}")),
    };
    let rest = (v & !0xf != 0).then(|| flags(v & !0xf, MAP));
    let parts: Vec<String> = kind.into_iter().chain(rest).collect();
    if parts.is_empty() { "0".into() } else { parts.join("|") }
}

pub const MREMAP: Names = &[(1, "MREMAP_MAYMOVE"), (2, "MREMAP_FIXED"), (4, "MREMAP_DONTUNMAP")];

pub const MADV: Names = &[
    (0, "MADV_NORMAL"),
    (1, "MADV_RANDOM"),
    (2, "MADV_SEQUENTIAL"),
    (3, "MADV_WILLNEED"),
    (4, "MADV_DONTNEED"),
    (8, "MADV_FREE"),
    (9, "MADV_REMOVE"),
    (10, "MADV_DONTFORK"),
    (11, "MADV_DOFORK"),
    (12, "MADV_MERGEABLE"),
    (13, "MADV_UNMERGEABLE"),
    (14, "MADV_HUGEPAGE"),
    (15, "MADV_NOHUGEPAGE"),
    (16, "MADV_DONTDUMP"),
    (17, "MADV_DODUMP"),
    (18, "MADV_WIPEONFORK"),
    (19, "MADV_KEEPONFORK"),
    (20, "MADV_COLD"),
    (21, "MADV_PAGEOUT"),
    (22, "MADV_POPULATE_READ"),
    (23, "MADV_POPULATE_WRITE"),
    (24, "MADV_DONTNEED_LOCKED"),
    (25, "MADV_COLLAPSE"),
    (100, "MADV_HWPOISON"),
    (102, "MADV_GUARD_INSTALL"),
    (103, "MADV_GUARD_REMOVE"),
];

pub const FADV: Names = &[
    (0, "POSIX_FADV_NORMAL"),
    (1, "POSIX_FADV_RANDOM"),
    (2, "POSIX_FADV_SEQUENTIAL"),
    (3, "POSIX_FADV_WILLNEED"),
    (4, "POSIX_FADV_DONTNEED"),
    (5, "POSIX_FADV_NOREUSE"),
];

/// The `AT_*` flags of the `*at` calls. 0x200 means something different to each call that
/// takes it, so it's in [`UNLINKAT`] and [`FACCESSAT`].
pub const AT: Names = &[
    (0x100, "AT_SYMLINK_NOFOLLOW"),
    (0x400, "AT_SYMLINK_FOLLOW"),
    (0x800, "AT_NO_AUTOMOUNT"),
    (0x1000, "AT_EMPTY_PATH"),
    (0x2000, "AT_STATX_FORCE_SYNC"),
    (0x4000, "AT_STATX_DONT_SYNC"),
    (0x8000, "AT_RECURSIVE"),
];
pub const UNLINKAT: Names = &[(0x200, "AT_REMOVEDIR")];
pub const FACCESSAT: Names =
    &[(0x200, "AT_EACCESS"), (0x100, "AT_SYMLINK_NOFOLLOW"), (0x1000, "AT_EMPTY_PATH")];

pub const STATX: Names = &[
    (0x7ff, "STATX_BASIC_STATS"),
    (1, "STATX_TYPE"),
    (2, "STATX_MODE"),
    (4, "STATX_NLINK"),
    (8, "STATX_UID"),
    (0x10, "STATX_GID"),
    (0x20, "STATX_ATIME"),
    (0x40, "STATX_MTIME"),
    (0x80, "STATX_CTIME"),
    (0x100, "STATX_INO"),
    (0x200, "STATX_SIZE"),
    (0x400, "STATX_BLOCKS"),
    (0x800, "STATX_BTIME"),
    (0x1000, "STATX_MNT_ID"),
    (0x2000, "STATX_DIOALIGN"),
    (0x4000, "STATX_MNT_ID_UNIQUE"),
    (0x8000, "STATX_SUBVOL"),
    (0x10000, "STATX_WRITE_ATOMIC"),
    (0x20000, "STATX_DIO_READ_ALIGN"),
];

pub const WHENCE: Names =
    &[(0, "SEEK_SET"), (1, "SEEK_CUR"), (2, "SEEK_END"), (3, "SEEK_DATA"), (4, "SEEK_HOLE")];

pub const ARCH_PRCTL: Names = &[
    (0x1001, "ARCH_SET_GS"),
    (0x1002, "ARCH_SET_FS"),
    (0x1003, "ARCH_GET_FS"),
    (0x1004, "ARCH_GET_GS"),
    (0x1011, "ARCH_GET_CPUID"),
    (0x1012, "ARCH_SET_CPUID"),
    (0x1021, "ARCH_GET_XCOMP_SUPP"),
    (0x1022, "ARCH_GET_XCOMP_PERM"),
    (0x1023, "ARCH_REQ_XCOMP_PERM"),
    (0x1024, "ARCH_GET_XCOMP_GUEST_PERM"),
    (0x1025, "ARCH_REQ_XCOMP_GUEST_PERM"),
    (0x2001, "ARCH_MAP_VDSO_X32"),
    (0x2002, "ARCH_MAP_VDSO_32"),
    (0x2003, "ARCH_MAP_VDSO_64"),
    (0x4001, "ARCH_GET_UNTAG_MASK"),
    (0x4002, "ARCH_ENABLE_TAGGED_ADDR"),
    (0x4003, "ARCH_GET_MAX_TAG_BITS"),
    (0x4004, "ARCH_FORCE_TAGGED_SVA"),
    (0x5001, "ARCH_SHSTK_ENABLE"),
    (0x5002, "ARCH_SHSTK_DISABLE"),
    (0x5003, "ARCH_SHSTK_LOCK"),
    (0x5004, "ARCH_SHSTK_UNLOCK"),
    (0x5005, "ARCH_SHSTK_STATUS"),
];

pub const PRCTL: Names = &[
    (1, "PR_SET_PDEATHSIG"),
    (2, "PR_GET_PDEATHSIG"),
    (3, "PR_GET_DUMPABLE"),
    (4, "PR_SET_DUMPABLE"),
    (7, "PR_GET_KEEPCAPS"),
    (8, "PR_SET_KEEPCAPS"),
    (15, "PR_SET_NAME"),
    (16, "PR_GET_NAME"),
    (21, "PR_GET_SECCOMP"),
    (22, "PR_SET_SECCOMP"),
    (23, "PR_CAPBSET_READ"),
    (24, "PR_CAPBSET_DROP"),
    (29, "PR_SET_TIMERSLACK"),
    (30, "PR_GET_TIMERSLACK"),
    (35, "PR_SET_MM"),
    (36, "PR_SET_CHILD_SUBREAPER"),
    (37, "PR_GET_CHILD_SUBREAPER"),
    (38, "PR_SET_NO_NEW_PRIVS"),
    (39, "PR_GET_NO_NEW_PRIVS"),
    (41, "PR_SET_THP_DISABLE"),
    (42, "PR_GET_THP_DISABLE"),
    (47, "PR_CAP_AMBIENT"),
    (0x5356_4d41, "PR_SET_VMA"),
];

pub const CLOCKS: Names = &[
    (0, "CLOCK_REALTIME"),
    (1, "CLOCK_MONOTONIC"),
    (2, "CLOCK_PROCESS_CPUTIME_ID"),
    (3, "CLOCK_THREAD_CPUTIME_ID"),
    (4, "CLOCK_MONOTONIC_RAW"),
    (5, "CLOCK_REALTIME_COARSE"),
    (6, "CLOCK_MONOTONIC_COARSE"),
    (7, "CLOCK_BOOTTIME"),
    (8, "CLOCK_REALTIME_ALARM"),
    (9, "CLOCK_BOOTTIME_ALARM"),
    (11, "CLOCK_TAI"),
];
pub const TIMER: Names = &[(1, "TIMER_ABSTIME")];

pub const SIG_HOW: Names = &[(0, "SIG_BLOCK"), (1, "SIG_UNBLOCK"), (2, "SIG_SETMASK")];

pub const RLIMITS: Names = &[
    (0, "RLIMIT_CPU"),
    (1, "RLIMIT_FSIZE"),
    (2, "RLIMIT_DATA"),
    (3, "RLIMIT_STACK"),
    (4, "RLIMIT_CORE"),
    (5, "RLIMIT_RSS"),
    (6, "RLIMIT_NPROC"),
    (7, "RLIMIT_NOFILE"),
    (8, "RLIMIT_MEMLOCK"),
    (9, "RLIMIT_AS"),
    (10, "RLIMIT_LOCKS"),
    (11, "RLIMIT_SIGPENDING"),
    (12, "RLIMIT_MSGQUEUE"),
    (13, "RLIMIT_NICE"),
    (14, "RLIMIT_RTPRIO"),
    (15, "RLIMIT_RTTIME"),
];

pub const GRND: Names = &[(1, "GRND_NONBLOCK"), (2, "GRND_RANDOM"), (4, "GRND_INSECURE")];

pub const WAIT: Names = &[
    (1, "WNOHANG"),
    (2, "WUNTRACED"),
    (8, "WCONTINUED"),
    (0x2000_0000, "__WNOTHREAD"),
    (0x4000_0000, "__WALL"),
    (0x8000_0000, "__WCLONE"),
];

/// Terminal and file `ioctl`s a shell and coreutils make.
pub const IOCTLS: Names = &[
    (0x5401, "TCGETS"),
    (0x5402, "TCSETS"),
    (0x5403, "TCSETSW"),
    (0x5404, "TCSETSF"),
    (0x540f, "TIOCGPGRP"),
    (0x5410, "TIOCSPGRP"),
    (0x5413, "TIOCGWINSZ"),
    (0x5414, "TIOCSWINSZ"),
    (0x541b, "FIONREAD"),
    (0x5421, "FIONBIO"),
    (0x5450, "FIONCLEX"),
    (0x5451, "FIOCLEX"),
    (0x802c_542a, "TCGETS2"),
    (0x402c_542b, "TCSETS2"),
    (0x402c_542c, "TCSETSW2"),
    (0x402c_542d, "TCSETSF2"),
    (0x8004_5430, "TIOCGPTN"),
    (0x4004_5431, "TIOCSPTLCK"),
];

pub const F_SETFD: u64 = 2;
pub const F_SETFL: u64 = 4;

pub const FCNTL: Names = &[
    (0, "F_DUPFD"),
    (1, "F_GETFD"),
    (F_SETFD, "F_SETFD"),
    (3, "F_GETFL"),
    (F_SETFL, "F_SETFL"),
    (5, "F_GETLK"),
    (6, "F_SETLK"),
    (7, "F_SETLKW"),
    (8, "F_SETOWN"),
    (9, "F_GETOWN"),
    (10, "F_SETSIG"),
    (11, "F_GETSIG"),
    (12, "F_GETLK64"),
    (13, "F_SETLK64"),
    (14, "F_SETLKW64"),
    (15, "F_SETOWN_EX"),
    (16, "F_GETOWN_EX"),
    (36, "F_OFD_GETLK"),
    (37, "F_OFD_SETLK"),
    (38, "F_OFD_SETLKW"),
    (1024, "F_SETLEASE"),
    (1025, "F_GETLEASE"),
    (1026, "F_NOTIFY"),
    (1030, "F_DUPFD_CLOEXEC"),
    (1031, "F_SETPIPE_SZ"),
    (1032, "F_GETPIPE_SZ"),
    (1033, "F_ADD_SEALS"),
    (1034, "F_GET_SEALS"),
];

/// `fcntl` commands whose argument the kernel ignores, so it isn't shown.
pub const FCNTL_NO_ARG: &[u64] = &[1, 3, 9, 11, 1025, 1032, 1034];

pub const FD_FLAGS: Names = &[(1, "FD_CLOEXEC")];

const CLONE: Names = &[
    (0x100, "CLONE_VM"),
    (0x200, "CLONE_FS"),
    (0x400, "CLONE_FILES"),
    (0x800, "CLONE_SIGHAND"),
    (0x1000, "CLONE_PIDFD"),
    (0x2000, "CLONE_PTRACE"),
    (0x4000, "CLONE_VFORK"),
    (0x8000, "CLONE_PARENT"),
    (0x10000, "CLONE_THREAD"),
    (0x20000, "CLONE_NEWNS"),
    (0x40000, "CLONE_SYSVSEM"),
    (0x80000, "CLONE_SETTLS"),
    (0x10_0000, "CLONE_PARENT_SETTID"),
    (0x20_0000, "CLONE_CHILD_CLEARTID"),
    (0x40_0000, "CLONE_DETACHED"),
    (0x80_0000, "CLONE_UNTRACED"),
    (0x100_0000, "CLONE_CHILD_SETTID"),
    (0x200_0000, "CLONE_NEWCGROUP"),
    (0x400_0000, "CLONE_NEWUTS"),
    (0x800_0000, "CLONE_NEWIPC"),
    (0x1000_0000, "CLONE_NEWUSER"),
    (0x2000_0000, "CLONE_NEWPID"),
    (0x4000_0000, "CLONE_NEWNET"),
    (0x8000_0000, "CLONE_IO"),
];

/// `clone`'s flags, with the signal the child sends when it ends in the low byte:
/// `CLONE_CHILD_SETTID|CLONE_CHILD_CLEARTID|SIGCHLD`.
pub fn clone_flags(v: u64) -> String {
    let sig = v & 0xff;
    let mut parts = Vec::new();
    if v & !0xff != 0 {
        parts.push(flags(v & !0xff, CLONE));
    }
    if sig != 0 {
        parts.push(signal(sig).unwrap_or_else(|| sig.to_string()));
    }
    if parts.is_empty() { "0".into() } else { parts.join("|") }
}

const FUTEX_OPS: Names = &[
    (0, "FUTEX_WAIT"),
    (1, "FUTEX_WAKE"),
    (2, "FUTEX_FD"),
    (3, "FUTEX_REQUEUE"),
    (4, "FUTEX_CMP_REQUEUE"),
    (5, "FUTEX_WAKE_OP"),
    (6, "FUTEX_LOCK_PI"),
    (7, "FUTEX_UNLOCK_PI"),
    (8, "FUTEX_TRYLOCK_PI"),
    (9, "FUTEX_WAIT_BITSET"),
    (10, "FUTEX_WAKE_BITSET"),
    (11, "FUTEX_WAIT_REQUEUE_PI"),
    (12, "FUTEX_CMP_REQUEUE_PI"),
    (13, "FUTEX_LOCK_PI2"),
];

/// A `futex` operation: `FUTEX_WAIT_BITSET_PRIVATE|FUTEX_CLOCK_REALTIME`.
pub fn futex_op(v: u64) -> String {
    let mut out = value(v & 0x7f, FUTEX_OPS).unwrap_or_else(|| (v & 0x7f).to_string());
    if v & 0x80 != 0 {
        out.push_str("_PRIVATE");
    }
    if v & 0x100 != 0 {
        out.push_str("|FUTEX_CLOCK_REALTIME");
    }
    match v & !0x1ff {
        0 => out,
        rest => format!("{out}|{rest:#x}"),
    }
}

const SIGNALS: [&str; 32] = [
    "", "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS", "FPE", "KILL", "USR1", "SEGV", "USR2",
    "PIPE", "ALRM", "TERM", "STKFLT", "CHLD", "CONT", "STOP", "TSTP", "TTIN", "TTOU", "URG",
    "XCPU", "XFSZ", "VTALRM", "PROF", "WINCH", "IO", "PWR", "SYS",
];

/// A signal's name without `SIG`: `INT`, `RTMIN`, `RT_3`.
fn signal_short(n: u64) -> Option<String> {
    match n {
        1..=31 => Some(SIGNALS[n as usize].to_owned()),
        32 => Some("RTMIN".to_owned()),
        33..=64 => Some(format!("RT_{}", n - 32)),
        _ => None,
    }
}

/// A signal number's name: `SIGINT`. 0, which checks a process exists, has none.
pub fn signal(n: u64) -> Option<String> {
    signal_short(n).map(|s| format!("SIG{s}"))
}

/// A 64-bit signal mask, like `strace`: `[INT TERM]`, or `~[KILL STOP]` when most signals are
/// in it.
pub fn sigset(mask: u64) -> String {
    let (prefix, mask) = if mask.count_ones() > 32 { ("~", !mask) } else { ("", mask) };
    let names: Vec<String> =
        (1..=64).filter(|n| mask & (1 << (n - 1)) != 0).filter_map(signal_short).collect();
    format!("{prefix}[{}]", names.join(" "))
}

/// A wait status, as `strace` shows it: `{WIFEXITED(s) && WEXITSTATUS(s) == 0}`.
pub fn wait_status(s: u32) -> String {
    let sig = u64::from(s & 0x7f);
    let name = |n: u64| signal(n).unwrap_or_else(|| n.to_string());
    match s & 0x7f {
        0 => format!("{{WIFEXITED(s) && WEXITSTATUS(s) == {}}}", (s >> 8) & 0xff),
        0x7f if s & 0xffff == 0xffff => "{WIFCONTINUED(s)}".into(),
        0x7f => format!("{{WIFSTOPPED(s) && WSTOPSIG(s) == {}}}", name(u64::from((s >> 8) & 0xff))),
        _ if s & 0x80 != 0 => {
            format!("{{WIFSIGNALED(s) && WTERMSIG(s) == {} && WCOREDUMP(s)}}", name(sig))
        }
        _ => format!("{{WIFSIGNALED(s) && WTERMSIG(s) == {}}}", name(sig)),
    }
}

/// A file mode: `S_IFREG|0644`.
pub fn file_mode(mode: u64) -> String {
    let kind = match mode & 0o170_000 {
        0o140_000 => "S_IFSOCK",
        0o120_000 => "S_IFLNK",
        0o100_000 => "S_IFREG",
        0o060_000 => "S_IFBLK",
        0o040_000 => "S_IFDIR",
        0o020_000 => "S_IFCHR",
        0o010_000 => "S_IFIFO",
        0 => return format!("{:04o}", mode & 0o7777),
        other => return format!("{other:#o}|{:04o}", mode & 0o7777),
    };
    format!("{kind}|{:04o}", mode & 0o7777)
}

/// Address families, as `socket` and a `struct sockaddr` take them.
pub const AF: Names = &[
    (0, "AF_UNSPEC"),
    (1, "AF_UNIX"),
    (2, "AF_INET"),
    (10, "AF_INET6"),
    (16, "AF_NETLINK"),
    (17, "AF_PACKET"),
    (31, "AF_BLUETOOTH"),
    (38, "AF_ALG"),
    (40, "AF_VSOCK"),
    (44, "AF_XDP"),
];
pub const AF_UNIX: u16 = 1;
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;
pub const AF_NETLINK: u16 = 16;

const SOCK_TYPES: Names = &[
    (1, "SOCK_STREAM"),
    (2, "SOCK_DGRAM"),
    (3, "SOCK_RAW"),
    (4, "SOCK_RDM"),
    (5, "SOCK_SEQPACKET"),
    (6, "SOCK_DCCP"),
    (10, "SOCK_PACKET"),
];

/// The flags `socket`'s type and `accept4` take.
pub const SOCK_FLAGS: Names = &[(0o4000, "SOCK_NONBLOCK"), (0o2_000_000, "SOCK_CLOEXEC")];

/// `socket`'s type: `SOCK_STREAM|SOCK_CLOEXEC`.
pub fn sock_type(v: u64) -> String {
    let kind = value(v & 0xf, SOCK_TYPES).unwrap_or_else(|| (v & 0xf).to_string());
    match v & !0xf {
        0 => kind,
        rest => format!("{kind}|{}", flags(rest, SOCK_FLAGS)),
    }
}

/// The socket level of `setsockopt` and control messages, and its control message types.
pub const SOL_SOCKET: i32 = 1;
pub const SCM_RIGHTS: i32 = 1;
pub const SCM_CREDENTIALS: i32 = 2;

pub const MSG: Names = &[
    (0x1, "MSG_OOB"),
    (0x2, "MSG_PEEK"),
    (0x4, "MSG_DONTROUTE"),
    (0x8, "MSG_CTRUNC"),
    (0x20, "MSG_TRUNC"),
    (0x40, "MSG_DONTWAIT"),
    (0x80, "MSG_EOR"),
    (0x100, "MSG_WAITALL"),
    (0x4000, "MSG_NOSIGNAL"),
    (0x8000, "MSG_MORE"),
    (0x10000, "MSG_WAITFORONE"),
    (0x4000_0000, "MSG_CMSG_CLOEXEC"),
];

pub const SHUT: Names = &[(0, "SHUT_RD"), (1, "SHUT_WR"), (2, "SHUT_RDWR")];

/// `poll` events.
pub const POLL: Names = &[
    (0x1, "POLLIN"),
    (0x2, "POLLPRI"),
    (0x4, "POLLOUT"),
    (0x8, "POLLERR"),
    (0x10, "POLLHUP"),
    (0x20, "POLLNVAL"),
    (0x40, "POLLRDNORM"),
    (0x80, "POLLRDBAND"),
    (0x100, "POLLWRNORM"),
    (0x200, "POLLWRBAND"),
    (0x400, "POLLMSG"),
    (0x1000, "POLLREMOVE"),
    (0x2000, "POLLRDHUP"),
];

/// A directory entry's type, from `getdents64`: `DT_DIR`.
pub fn dirent_type(t: u8) -> String {
    let name = match t {
        0 => "DT_UNKNOWN",
        1 => "DT_FIFO",
        2 => "DT_CHR",
        4 => "DT_DIR",
        6 => "DT_BLK",
        8 => "DT_REG",
        10 => "DT_LNK",
        12 => "DT_SOCK",
        14 => "DT_WHT",
        other => return other.to_string(),
    };
    name.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_flags() {
        assert_eq!(open_flags(0o2_000_000), "O_RDONLY|O_CLOEXEC");
        assert_eq!(open_flags(0o1101), "O_WRONLY|O_CREAT|O_TRUNC");
        assert_eq!(open_flags(0o4_010_002), "O_RDWR|O_SYNC");
        assert_eq!(open_flags(0o10_000), "O_RDONLY|O_DSYNC");
        assert_eq!(open_flags(0o20_200_002), "O_RDWR|O_TMPFILE");
        assert_eq!(open_flags(0x8000_0000), "O_RDONLY|0x80000000");
        assert_eq!(prot(0), "PROT_NONE");
        assert_eq!(prot(5), "PROT_READ|PROT_EXEC");
        assert_eq!(mmap_flags(0x22), "MAP_PRIVATE|MAP_ANONYMOUS");
        assert_eq!(mmap_flags(0x812), "MAP_PRIVATE|MAP_FIXED|MAP_DENYWRITE");
        assert_eq!(mmap_flags(0x20), "MAP_ANONYMOUS");
        assert_eq!(mmap_flags(0), "0");
        assert_eq!(access_mode(0), "F_OK");
        assert_eq!(access_mode(5), "R_OK|X_OK");
        assert_eq!(flags(0x800, AT), "AT_NO_AUTOMOUNT");
        assert_eq!(flags(0x7ff, STATX), "STATX_BASIC_STATS");
        assert_eq!(flags(0xfff, STATX), "STATX_BASIC_STATS|STATX_BTIME");
        assert_eq!(flags(0, AT), "0");
        assert_eq!(clone_flags(0x0120_0011), "CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD");
        assert_eq!(futex_op(0x189), "FUTEX_WAIT_BITSET_PRIVATE|FUTEX_CLOCK_REALTIME");
        assert_eq!(futex_op(0x81), "FUTEX_WAKE_PRIVATE");
        assert_eq!(value(0x1002, ARCH_PRCTL).as_deref(), Some("ARCH_SET_FS"));
        assert_eq!(value(0x9999, ARCH_PRCTL), None);
    }

    #[test]
    fn names_signals_and_modes() {
        assert_eq!(signal(2).as_deref(), Some("SIGINT"));
        assert_eq!(signal(34).as_deref(), Some("SIGRT_2"));
        assert_eq!(signal(0), None);
        assert_eq!(sigset(0), "[]");
        assert_eq!(sigset((1 << 1) | (1 << 16)), "[INT CHLD]");
        assert_eq!(sigset(!((1 << 8) | (1 << 18))), "~[KILL STOP]");
        assert_eq!(file_mode(0o100_644), "S_IFREG|0644");
        assert_eq!(file_mode(0o040_755), "S_IFDIR|0755");
        assert_eq!(file_mode(0o4755), "4755");
        assert_eq!(wait_status(2 << 8), "{WIFEXITED(s) && WEXITSTATUS(s) == 2}");
        assert_eq!(wait_status(11), "{WIFSIGNALED(s) && WTERMSIG(s) == SIGSEGV}");
        assert_eq!(wait_status(0x86), "{WIFSIGNALED(s) && WTERMSIG(s) == SIGABRT && WCOREDUMP(s)}");
        assert_eq!(wait_status(0x137f), "{WIFSTOPPED(s) && WSTOPSIG(s) == SIGSTOP}");
        assert_eq!(wait_status(0xffff), "{WIFCONTINUED(s)}");
    }

    #[test]
    fn names_socket_and_poll_values() {
        assert_eq!(sock_type(1), "SOCK_STREAM");
        assert_eq!(sock_type(0o2_004_002), "SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC");
        assert_eq!(sock_type(0x40000 | 3), "SOCK_RAW|0x40000");
        assert_eq!(value(10, AF).as_deref(), Some("AF_INET6"));
        assert_eq!(flags(0x4040, MSG), "MSG_DONTWAIT|MSG_NOSIGNAL");
        assert_eq!(flags(0x2005, POLL), "POLLIN|POLLOUT|POLLRDHUP");
        assert_eq!(dirent_type(4), "DT_DIR");
        assert_eq!(dirent_type(3), "3");
    }
}
