# Tracing and fault injection

[← hyperlens](../README.md)

## Tracing system calls

`--trace` prints the system calls of the processes you name, with their arguments and results,
like `strace -f`. Nothing runs in the guest to do it, so the program can't notice:

```
$ hyperlens linux /boot/vmlinuz-linux --initrd /tmp/initramfs.cpio \
      --run 'cat /proc/version' --trace all --trace-process cat
hyperlens: syscall trace 1: every system call for `cat`
[cat 64] newfstatat(AT_FDCWD, "/etc/ld.so.cache", 0x7ffcbbbbe250, 0) = -1 ENOENT (No such file or directory)
...
[cat 64] openat(AT_FDCWD, "/usr/lib/libc.so.6", O_RDONLY|O_CLOEXEC) = 3
[cat 64] read(3, "\x7fELF\x02\x01\x01\x03\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00>\x00\x01\x00\x00\x00P\x7f\x02\x00\x00\x00\x00\x00"..., 1024) = 1024
[cat 64] newfstat(3, {st_mode=S_IFREG|0755, st_size=2440544, ...}) = 0
...
[cat 64] openat(AT_FDCWD, "/proc/version", O_RDONLY) = 3
[cat 64] newfstat(3, {st_mode=S_IFREG|0444, st_size=0, ...}) = 0
[cat 64] fadvise64(3, 0, 0, POSIX_FADV_SEQUENTIAL) = 0
[cat 64] mmap(NULL, 270336, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x7ff7dfa5a000
[cat 64] read(3, "Linux version 7.3.5-2-cachyos (l"..., 262144) = 144
Linux version 7.3.5-2-cachyos ...
[cat 64] write(1, "Linux version 7.3.5-2-cachyos (l"..., 144) = 144
[cat 64] read(3, "", 262144) = 0
[cat 64] close(3) = 0
[cat 64] exit_group(0) = ?
```

- **From the first instruction.** Until the kernel starts its first program it still patches
  its own code, so hyperlens waits: once it finds the kernel during boot, it puts a hardware
  breakpoint on `kernel_execve` and plants the traces when that runs `/init`. A program run
  with `--run` is traced from its first call.
- **Arguments** have the names and types the kernel's tracing metadata (`__syscall_meta__*`,
  from `CONFIG_FTRACE_SYSCALLS`) gives them, so each call shows its real argument count:
  numbers in decimal, pointers in hex, modes in octal, paths and `argv` as strings. Without
  the metadata all six registers show.
- **Flags and constants** have their names for the calls a program typically makes: `open`
  flags, `mmap` protections and flags, `AT_*` flags, `fcntl`, `lseek`, `arch_prctl`, `prctl`
  and `futex` operations, clocks, signals, resource limits, common terminal `ioctl`s, socket
  domains, types, `MSG_*` flags and control message types. Arguments
  the kernel ignores are left out, like `strace` does: `open`'s mode without `O_CREAT`, the
  argument of `fcntl(fd, F_GETFL)`. Values hyperlens has no name for stay numbers.
- **Memory** the call reads or writes is shown from the process: the first 32 bytes of a
  `write`'s buffer, what a `read` or `readlink` read, the `struct stat` a `stat` filled in,
  `wait4`'s status, `pipe`'s descriptors, `timespec`s and signal masks, the entries a
  `getdents64` read (the first 8, and how many), socket addresses (`AF_UNIX`, `AF_INET`,
  `AF_INET6`, `AF_NETLINK`) for `connect`, `bind`, `accept`, `sendto`, `recvfrom` and
  `getsockname`, `poll`'s descriptors, with what happened to each once it returns
  (`{fd=3, events=POLLIN, revents=POLLIN}`), `select`'s and `pselect6`'s descriptor sets, with
  the ready ones and the time left after the result (`= 1 (in [0], left {tv_sec=0,
  tv_nsec=999967560})`, or `= 0 (Timeout)`), and the `struct msghdr` of `sendmsg` and
  `recvmsg`: its address, the first bytes of each buffer (for `recvmsg`, as many as it
  received), and its control messages, with the descriptors an `SCM_RIGHTS` one passes and the
  sender of an `SCM_CREDENTIALS` one. What the call writes is read when it returns,
  and only if it succeeded. So is a path that wasn't mapped yet on the way in, as when the
  dynamic loader passes a string from a page it hasn't touched: by then the kernel has
  faulted it in.
- **Results** come from a second breakpoint where the entry function returns into the entry
  code, learned from the stack on the first traced call: `= 3`, `= 0x7f...` for addresses,
  `= -1 ENOENT (No such file or directory)` for errors. A line prints when its call returns, so
  a call that blocks shows up late, and `exit` and `exit_group` show `= ?`.
- **Exits.** A traced process's end shows as `+++ exited with 0 +++`, or `+++ killed by
  SIGSEGV +++`, from a breakpoint on the kernel's `do_exit`, whichever calls are traced. A call
  it was in the middle of shows `= ?` there.
- **Cost.** While a trace is set, every system call of its ABI exits to hyperlens twice on the
  way in and twice on the way out, traced or not. Booting and running `ls -lR /usr` takes 1.25
  s traced instead of 0.9 s; a guest busy with system calls slows down more.
- **With gdb.** `monitor trace-syscall` adds traces from gdb, and traces stay when gdb
  detaches, unlike breakpoints. Trace lines go to hyperlens's terminal, or to `--trace-out`.
- The guest's console and the trace share the terminal; a line of the program's output may be
  cut by a trace line. `--trace-out` keeps them apart.

### Following children

`--trace-children` traces what the traced processes start too, through their `execve`s, as
`strace -f` does. A child counts from the moment it exists: hyperlens has a breakpoint on
`wake_up_new_task`, which the parent runs before the child's first instruction. Here bash's
children run `cat` and `ls`, and one gets a signal:

```
$ hyperlens linux /boot/vmlinuz-linux --initrd /tmp/initramfs.cpio \
      --run 'timeout 5 bash -c "ls /nope | cat; sleep 10 & kill -SEGV \$!; wait"' \
      --trace execve,wait4,pipe2,exit_group --trace-process timeout --trace-children
[timeout 64] wait4(65, 0x7ffe99f4edfc, WNOHANG, NULL) = 0
[timeout 65] execve("/usr/bin/bash", ["bash", "-c", "ls /nope | cat; sleep 10 & kill -SEGV $!; wait"], 0x7ffe99f4f0c8) = 0
[bash 65] pipe2([3, 4], 0) = 0
[bash 66] execve("/usr/bin/ls", ["ls", "/nope"], 0x562a9a985220) = 0
[bash 67] execve("/usr/bin/cat", ["cat"], 0x562a9a985220) = 0
[cat 67] pipe2([3, 4], 0) = 0
[ls 66] exit_group(2) = ?
[ls 66] +++ exited with 2 +++
[cat 67] exit_group(0) = ?
[cat 67] +++ exited with 0 +++
[bash 65] wait4(-1, [{WIFEXITED(s) && WEXITSTATUS(s) == 2}], 0, NULL) = 66
[bash 65] wait4(-1, [{WIFEXITED(s) && WEXITSTATUS(s) == 0}], 0, NULL) = 67
[bash 65] wait4(-1, 0x7ffd644e5a54, WNOHANG, NULL) = -1 ECHILD (No child processes)
[bash 68] +++ killed by SIGSEGV +++
[bash 65] wait4(-1, [{WIFSIGNALED(s) && WTERMSIG(s) == SIGSEGV}], 0, NULL) = 68
[bash 65] wait4(-1, 0x7ffd644e5254, WNOHANG, NULL) = -1 ECHILD (No child processes)
[bash 65] exit_group(0) = ?
[bash 65] +++ exited with 0 +++
[timeout 64] wait4(65, [{WIFEXITED(s) && WEXITSTATUS(s) == 0}], WNOHANG, NULL) = 65
[timeout 64] exit_group(0) = ?
[timeout 64] +++ exited with 0 +++
```

(`timeout` isn't in the default initramfs: `mkinitramfs.py --add timeout`.) Without
`--trace-children`, a name only covers the processes running a program by that name: here
`timeout`, and its child only until that runs bash. In gdb, `-f` does the same for
`monitor trace-syscall` and `monitor break-syscall`.

### Timing calls

`--trace-time` starts each line with the time the call went into the kernel, and
`--trace-durations` ends it with how long the call took, like `strace -tt -T`:

```
$ hyperlens linux /boot/vmlinuz-linux --initrd /tmp/initramfs.cpio --run 'sleep 0.3' \
      --trace openat,clock_nanosleep,exit_group --trace-process sleep \
      --trace-time --trace-durations
...
[sleep 64] 20:50:06.815857 openat(AT_FDCWD, "/usr/lib/libc.so.6", O_RDONLY|O_CLOEXEC) = 3 <0.000021>
[sleep 64] 20:50:06.816790 clock_nanosleep(CLOCK_REALTIME, 0, {tv_sec=0, tv_nsec=300000001}, 0x7ffe0af4ecf0) = 0 <0.300132>
[sleep 64] 20:50:07.117068 exit_group(0) = ?
[sleep 64] 20:50:07.117105 +++ exited with 0 +++
```

The clock is the host's. A duration includes hyperlens's own few microseconds per call, and
calls that never return, and exits, have none. From gdb, `monitor trace-time` sets the same,
with strace's flags: `-t` to the second, `-tt` to the microsecond, `-ttt` as seconds since
1970, and `-T`.

### Counting calls

`--trace-summary` counts the calls instead of printing them, and prints a table when the guest
ends, like `strace -c`:

```
$ hyperlens linux /boot/vmlinuz-linux --initrd /tmp/initramfs.cpio \
      --run 'ls -lR /usr/lib > /dev/null; ls /nope' --trace-summary --trace-process ls
  calls  errors      seconds system call
------- ------- ------------ ----------------
      5             0.000735 write
     22             0.000559 mmap
     16       2     0.000357 statx
     13             0.000287 llistxattr
     13      12     0.000284 newfstatat
     13       8     0.000281 openat
...
------- ------- ------------ ----------------
    152      34     0.003888 total
```

The time is from the call going into the kernel to it coming back, so a call that waits, like
a `write` to the console or a `wait4`, takes long. It includes hyperlens's own few
microseconds per call. `monitor trace-summary` shows the table so far from gdb.

## Injecting faults

`--inject` makes system calls fail, or return a value of your choosing, without the kernel
running them, like `strace -e inject`, but from outside: the program can't detect it. It tests
the error paths a program rarely takes, or keeps a sample from doing what it shouldn't:

```
$ hyperlens linux /boot/vmlinuz-linux --initrd /tmp/initramfs.cpio \
      --run 'cat /proc/version; mkdir /tmp/x && ls -d /tmp/x; ls /' \
      --trace openat,mkdir,getdents64 --trace-process cat,mkdir,ls \
      --inject openat:error=EACCES:when=3 --inject mkdir:retval=0 --inject getdents64:retval=0
hyperlens: syscall injection 4: openat (257, 32-bit 295) for `cat` or `mkdir` or `ls`: fail with EACCES, call 3
...
[cat 66] openat(AT_FDCWD, "/usr/lib/glibc-hwcaps/x86-64-v2/libc.so.6", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
[cat 66] openat(AT_FDCWD, "/usr/lib/libc.so.6", O_RDONLY|O_CLOEXEC) = -1 EACCES (Permission denied) (INJECTED)
cat: error while loading shared libraries: libc.so.6: cannot open shared object file: Permission denied
[mkdir 67] mkdir("/tmp/x", 0777) = 0 (INJECTED)
ls: cannot access '/tmp/x': No such file or directory
[ls 69] getdents64(3, [], 32768) = 0 (INJECTED)
```

`mkdir` said it made the directory, and made none; `ls` read an empty `/`.

- **Faults.** `CALLS:error=ERRNO` fails the calls with an error, by name (`ENOENT`) or number;
  `CALLS:retval=N` has them return `N`, as if they had worked. CALLS is a name, a list or
  `all`, as for `--trace`, and the processes are the ones `--trace-process` names (and with
  `--trace-children` what they start), or all of them. `--inject` can be given several times.
- **Which calls.** `:when=N` picks the Nth call the injection is on, counting from 1 across
  its processes, `:when=N+` that one and every one after it, and `:when=N+S` that one and every
  Sth after it, as in strace; every call without it. The first injection to pick a call has it.
- **How.** At `do_syscall_64(regs, nr)`, the breakpoint system call breakpoints use, hyperlens
  sets `nr` to -1, which the kernel's dispatcher skips: no handler runs, and nothing the call
  would have done happens. Where the entry function returns into the entry code, hyperlens
  puts the result in `regs->ax`, which the entry code hands the program. 32-bit calls are
  skipped the same way through `orig_ax` (or `ax`, for `int $0x80` since 6.7), which hyperlens
  puts back on the way out. Nothing in the guest's memory but those registers changes.
- **Seeing them.** A trace of the same calls marks the ones injected into with `(INJECTED)`,
  and shows the result they were given. Without a trace, the program only sees the result.
- **With gdb.** `monitor inject-syscall [-32|-64] [-f] CALLS:FAULT[:when=W] [COMM|PID]` adds
  an injection; `syscall-breaks` lists them with the breakpoints and traces, and
  `delete-syscall` removes them. Like traces, they stay when gdb detaches.
- An injected call costs what a traced one does: while one is set, every system call of its ABI
  exits to hyperlens on its way in and out.
