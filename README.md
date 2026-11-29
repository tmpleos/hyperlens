# hyperlens

**A KVM hypervisor in Rust for debugging a running Linux guest from the outside.**

hyperlens is a small virtual machine monitor (VMM) built directly on `/dev/kvm`. It boots a
guest at native speed, then stops it, inspects it and sets breakpoints from outside, where the
guest can't see or tamper with the debugger.

<p align="center">
  <img src="docs/demo.svg" width="100%" alt="hyperlens running a Linux guest: gdb attaches from outside, lists the guest's processes, stops when bash runs cat and when cat opens /proc/version, shows cat's memory map, then traces cat's remaining system calls and detaches, and the trace prints on the guest's console as it runs on">
</p>

## Why outside the guest

A debugger or security tool that runs inside the guest shares its fate: a rootkit can hide from it,
a program can detect it, and a stopped kernel can't run it. hyperlens sits one level down, in the
hypervisor, so it works the same on a guest that is hostile, hung or mid-boot, and the guest needs
no agent, no symbol files and no changes.

## Quick start

You need `/dev/kvm` and a Rust toolchain ([details](#requirements)).

```sh
cargo build --release
hyperlens run -- uname -a                   # run a host program in a throwaway guest, about a second
hyperlens run --gui -- glxgears             # in a window, on the host's GPU
hyperlens run --gdb 1234 -- bash            # then: gdb -ex 'target remote :1234'
hyperlens run --seal -- bash                # report writes to the kernel's code and tables
```

## What it does

- **Boots Linux**, a distribution kernel or the host's own kernel and root
  ([`hyperlens run`](#running-the-hosts-programs)), with several vCPUs, virtio disks, host
  directories over virtio-fs, a network card, and a screen, keyboard and mouse; its GPU runs the
  guest's OpenGL and Vulkan on the host's GPU.
- **Debugs it from outside** with gdb: attach at any time, hardware and software breakpoints,
  [`watch` on ranges of any length](#watching-writes), and
  [breakpoints on a named process's system calls](#breaking-on-system-calls).
- **Reads the kernel's own data structures** with no symbol files or guest agent: processes,
  memory maps, and a [live, typed kernel browser](#browsing-the-kernel), from kallsyms and BTF.
- **Traces system calls** like `strace`, but invisible to the program, and
  [makes them fail](#injecting-faults).
- **Seals the kernel against rootkits**: [reports, or refuses](#sealing-the-kernel-against-rootkits),
  writes to its code, read-only data and IDT, from under the guest's own page tables.
- **Lets host programs read and write a process's memory and draw over the screen** while the
  guest runs ([the lens](#drawing-over-the-screen-from-the-host)), shown on
  [Doom](#running-doom), [AssaultCube](#running-assaultcube) and
  [Team Fortress 2](#running-team-fortress-2).

> **Status: early.** Tested on real KVM on AMD SVM (Zen 3), with Linux 6.18 and 7.3 guests, KASLR
> and KPTI on. See [Goals and milestones](#goals-and-milestones) for what's done and what's out of
> scope.

## Contents

- [Why outside the guest](#why-outside-the-guest), [Quick start](#quick-start)
- [Getting started](#getting-started): requirements, building, booting Linux, running the host's
  programs
- [Setting up the guest](#setting-up-the-guest): your own programs, networking, disks
- [Debugging](#debugging): gdb, the kernel's data structures, the kernel browser, system call
  breakpoints, watching writes
- [Tracing and fault injection](#tracing-and-fault-injection)
- [Sealing the kernel against rootkits](#sealing-the-kernel-against-rootkits)
- [Drawing over the screen from the host](#drawing-over-the-screen-from-the-host)
- [Games](#games): Doom, AssaultCube, Team Fortress 2
- [Options](#options)
- [How it works](#how-it-works)
- [Goals and milestones](#goals-and-milestones), [Source layout](#source-layout),
  [Tests](#tests), [License](#license)

## Getting started

### Requirements

- Linux on x86-64 with hardware virtualization: AMD SVM or Intel VT-x, enabled in the BIOS.
- Read/write access to `/dev/kvm` (usually the `kvm` group).
- A recent stable Rust toolchain.

Check your machine:

```sh
ls -l /dev/kvm                      # must exist
grep -cE 'vmx|svm' /proc/cpuinfo    # non-zero: the CPU supports it
journalctl -k -b | grep -i 'disabled (by BIOS)'  # set "SVM Mode"/"VT-x" to enabled if this prints
```

### Building

```sh
cargo build --release
```

This puts the binary at `target/release/hyperlens`, and next to it `libhyperlens_vklayer.so`, a
Vulkan layer `--vulkan` uses (see [Vulkan](#vulkan-venus)); the examples below call it
`hyperlens`. `cargo run --` builds and runs it in one go:

```sh
cargo run -- hello
# Hello from the guest
```

### Booting Linux

Any x86-64 bzImage with `virtio_pci` and `virtio_console` built in works, such as
your distribution's kernel; the console is then `hvc0`. For a kernel with only the 8250 serial
console, add `--console serial`. `scripts/mkinitramfs.py` packs the host's bash and coreutils into
an initramfs with a shell on the kernel's console:

```sh
scripts/mkinitramfs.py /tmp/initramfs.cpio
cargo run --release -- linux /boot/vmlinuz-linux --initrd /tmp/initramfs.cpio
```

The terminal is in raw mode, so Ctrl-C goes to the guest. **Ctrl-A x** quits; Ctrl-A Ctrl-A sends
a literal Ctrl-A. Exiting the guest shell reboots the guest, which ends hyperlens. On the virtio
console the guest knows the terminal's size and follows it when the window is resized, so
full-screen programs fill the window; on `--console serial` it stays at the kernel's default.

### Running the host's programs

`hyperlens run` runs a program that's installed on the host, with nothing to build or copy:
the guest boots the host's own running kernel on the host's own root, so every program has
its real libraries, configuration and kernel modules. The root is read-only, shared through
[virtiofsd](https://gitlab.com/virtio-fs/virtiofsd) (which has to be installed), with a tmpfs
laid over it, so the guest can write anywhere and none of it reaches the host. The program
runs as you, with your user ID, groups and home, in the directory hyperlens was started in, on
the terminal; hyperlens ends with its exit status. It takes about a second:

```sh
hyperlens run -- uname -a
hyperlens run --net -- curl -sI https://example.com
hyperlens run --gui -- glxgears                     # in a window, on the host's GPU
hyperlens run --gui --vulkan -- vkcube              # Vulkan too
```

- `--gui` runs the program in a sway session (sway has to be installed) on a 3D GPU
  (`--virgl`), in a 1280x800 window unless `--screen` says otherwise; sway's output takes
  `--screen`'s refresh rate too. X11 programs get Xwayland. Ctrl+Alt+F makes the window
  fullscreen. `--vulkan` gives the program Vulkan as well ([Venus](#vulkan-venus)), which games
  that have no OpenGL renderer and Proton's DXVK need; see
  [Running Team Fortress 2](#running-team-fortress-2) for a game through Steam. With `--gpu`
  the GPU has no 3D, and sway and the program draw on the vCPUs. The
  keyboard layout is the host's X11 one (`localectl`'s). The program's output still comes to
  the terminal.
- `--rw DIR` makes a host directory writable to the guest, at its own path, so what the guest
  writes there stays: a game's saves, or Steam's library (`--rw ~/.local/share/Steam`). Don't
  give a directory a program on the host is using at the same time.
- `--kernel FILE` boots another bzImage, whose modules have to be in the host's
  `/usr/lib/modules` too. By default it's the running kernel, `/usr/lib/modules/RELEASE/vmlinuz`
  or the `/boot/vmlinuz*` of that release.
- The guest has 2048 MiB and up to 4 vCPUs unless `--mem` and `--cpus` say otherwise. All of `hyperlens linux`'s options work, `--net`, `--gdb`,
  `--trace` and `--seal` among them.
- The guest can read whatever you can read on the host, and through the network card reach
  whatever the host can.

How the guest boots the host's root is in [How it works](#booting-the-hosts-root).

## Setting up the guest

### Running your own programs

`mkinitramfs.py --add` copies more programs or files into the initramfs, with the shared
libraries they load: a path, or the name of a program on the host's `PATH`. Programs go to
`/usr/bin` and other files to `/root`, unless `:GUEST_PATH` says where. `--run` then runs a
command in the guest instead of the shell, and the guest reboots when it ends, which ends
hyperlens:

```sh
scripts/mkinitramfs.py /tmp/initramfs.cpio --add ./myprog --add data.bin:/root/data.bin
hyperlens linux /boot/vmlinuz-linux --initrd /tmp/initramfs.cpio --run 'myprog /root/data.bin'
```

The command goes to the guest on the kernel command line, hex-encoded, so anything a shell
takes works, pipes and quotes too, up to about 900 bytes. Only the files and their libraries are
copied: an interpreter's modules, or a program's data files, need an `--add` of their own.

### Networking

With `--net` the guest gets a network card whose cable runs to passt, a user-mode network stack
that hyperlens starts on the other end of a socket pair. No root is needed: the guest's TCP, UDP
and ICMP become ordinary sockets of passt's, so the guest reaches whatever the host can. The
addresses are fixed, as in QEMU's user networking: the guest is 10.0.2.15/24, its gateway
10.0.2.2 is also the host's own loopback (a server on the host's 127.0.0.1:8000 is the guest's
10.0.2.2:8000), and 10.0.2.3 forwards DNS to the host's resolver. IPv4 only.

Most distribution kernels build `virtio_net` as a module, so `mkinitramfs.py --net BZIMAGE`
copies it in, with the modules it depends on, from the host's `/lib/modules` for that kernel's
version, plus `ip` and `insmod`. Init loads them and sets `eth0` up from the `hyperlens.net=`
option `--net` adds to the kernel command line:

```sh
scripts/mkinitramfs.py /tmp/initramfs.cpio --net /boot/vmlinuz-linux
hyperlens linux /boot/vmlinuz-linux --initrd /tmp/initramfs.cpio --net \
    --run 'exec 3<>/dev/tcp/example.com/80; printf "HEAD / HTTP/1.0\r\nHost: example.com\r\n\r\n" >&3; head -1 <&3'
```

The test initramfs has no `curl`, but bash's `/dev/tcp` does for a quick check, and
`--add curl` adds it (HTTPS also needs the CA certificates: `--add /etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt`).

### Disks

`--disk FILE` gives the guest a virtio disk whose sectors are FILE's bytes, read and written in
place as the guest asks; `:ro` makes it read-only. Linux has `virtio_blk` built in on most
distribution kernels, so no module is needed. hyperlens locks the file while it runs (shared
with `:ro`), so a second one can't write it at the same time.

`scripts/mkdisk.py` builds an ext4 image holding what `mkinitramfs.py` would put in an
initramfs, with the same `--add` and `--net` options, and the guest boots from it: without
`--initrd`, hyperlens adds `root=/dev/vda rw` to the kernel command line (unless `--append` names
a `root=`). It needs `mkfs.ext4` (e2fsprogs) but no root, and the kernel needs ext4 built in.
The image is sparse, `--size MiB` big (the files plus 256 MiB by default); what the guest writes
stays on it, since init syncs and remounts the root read-only before it resets the guest:

```sh
scripts/mkdisk.py /tmp/disk.img --add curl
hyperlens linux /boot/vmlinuz-linux --disk /tmp/disk.img
```

A disk can also be raw data next to an initramfs, as `/dev/vda` here:

```sh
hyperlens linux /boot/vmlinuz-linux --initrd /tmp/initramfs.cpio --disk data.bin:ro \
    --run 'head -c 64 /dev/vda | od -c'
```

## Debugging

### Debugging with gdb

`--gdb PORT` starts a gdb server on localhost. gdb can connect whenever it likes; connecting
stops the guest, and detaching or quitting gdb lets it run on.

```sh
cargo run --release -- linux /boot/vmlinuz-linux --initrd /tmp/initramfs.cpio --gdb 1234
gdb -ex 'target remote :1234'        # in another terminal
```

`--gdb-wait` holds the guest at the kernel's first instruction until gdb connects, for
debugging early boot. Kernel virtual addresses aren't mapped until the decompressor has run, so
break there with `hbreak` (a debug register) rather than `break`:

```
(gdb) hbreak *0xffffffff84200a50     # start_kernel, from the guest's /proc/kallsyms
(gdb) continue
```

With `--gdb`, hyperlens adds `nokaslr` to the kernel command line so addresses match the
kernel's symbols, unless `--append` already mentions `kaslr`. For source-level debugging, give
gdb the `vmlinux` with debug info that matches the bzImage (`gdb vmlinux`). Distribution kernels
usually don't ship one; the guest's `/proc/kallsyms` has the addresses.

What works: registers (including `$cr0`, `$cr3`, `$cr4`, `$efer`, `$fs_base` and `$gs_base`),
memory reads and writes at guest-virtual addresses, `stepi`, `break` (int3, hidden from memory
reads), `hbreak` and `awatch` (debug registers; four in all), `watch` on any range (see
[Watching writes](#watching-writes)), Ctrl-C, `detach` and `kill`. Limits for now:

- With `--cpus`, each vCPU is a gdb thread (`info threads`, `thread 2`), and a stop stops them
  all. Stepping runs only the thread stepped, with the others stopped; `continue` runs them all.
  Registers, memory and `monitor` commands are about the thread gdb has selected.
- Memory goes through the page tables the vCPU is using right then. Stopped in a user process,
  that's the process's address space; kernel addresses still work under KPTI, which hides most
  of the kernel from user page tables, because hyperlens falls back to the kernel's tables.
- `rwatch` isn't possible: x86 debug registers can't watch reads alone. `awatch` stays within
  the debug registers: 1, 2, 4 or 8 aligned bytes.
- Segment selectors are read-only from gdb.
- One gdb connection at a time.
- `stepi` on a `hlt` waits until Ctrl-C, because interrupts are held off while stepping.

### Looking inside the guest kernel

gdb's `monitor` command reaches hyperlens's introspection, which reads the running kernel's data
structures from outside:

```
(gdb) monitor ps
  PID  PPID   UID S COMMAND
    0     0     0 R [swapper/0]
    1     0     0 S /bin/bash /init
    2     0     0 S [kthreadd]
  ...
   64     1     0 S bash -l
>  65    64     0 R sleep 1000
(gdb) monitor maps 65
55958c994000-55958c996000 r--p 00000000 /usr/bin/sleep
...
7fff3f9f6000-7fff3fa17000 rw-p 00000000 [stack]
ffffffffff600000-ffffffffff601000 --xp 00000000 [vsyscall]
```

| Command | Shows |
|---|---|
| `monitor ps` | processes and kernel threads; `>` marks the one on the vCPU |
| `monitor maps PID` | a process's memory mappings, like `/proc/PID/maps` without device and inode |
| `monitor sym NAME\|ADDR` | a kernel symbol's address, or the symbol an address is in |
| `monitor v2p ADDR [PID]` | each page-table level for ADDR, in the vCPU's or a process's address space |
| `monitor read COMM\|PID ADDR LEN` | LEN bytes (up to 64 KiB) at ADDR in a process's memory, in hex, whichever process the vCPU is in |
| `monitor write COMM\|PID ADDR HEX` | write those bytes at ADDR in a process's memory: all of them, or nothing if a page isn't mapped or isn't writable by the process |
| `monitor kernel` | the kernel version, where hyperlens found its tables, and its system call entry functions |
| `monitor print EXPR` | a C expression's value, over the kernel's own types: see [Browsing the kernel](#browsing-the-kernel) |
| `monitor browse [EXPR]` | EXPR member by member, `>` on the lines that lead to another page; the processes without EXPR |
| `monitor break-syscall [-32\|-64] [-f] CALLS [COMM\|PID]` | stop at system calls (`NAME[,NAME...]`, `NR` or `all`), 64-bit, 32-bit or both, from any process, from those named COMM, from PID's threads, or from a list like `cat,ls`; `-f` adds the processes and threads they start |
| `monitor trace-syscall [-32\|-64] [-f] CALLS [COMM\|PID]` | print those calls and their results without stopping, and how the processes end, as `--trace` does |
| `monitor syscall-breaks` | the system call breakpoints and traces |
| `monitor delete-syscall N\|all` | remove one, or all |
| `monitor trace-summary` | the traced calls so far: how many, how many failed, and their time |
| `monitor trace-time [-t\|-tt\|-ttt] [-T] \| off` | start trace lines with the time, and end them with each call's duration, like strace; no arguments shows the setting |

`read` and `write` go through the process's own page tables, so they reach a process whatever
the vCPU is running, and a COMM must name exactly one process. `write` refuses pages the process
can't write itself: such a page may be shared, copy-on-write after a fork or a file's cached
contents, and writing it from outside would change every process that maps it. Planted `int3`s
stay hidden from `read` and in place through `write`, as with gdb's own memory access.

`hyperlens monitor [HOST:]PORT COMMAND...` runs one of these commands without gdb, on the
hyperlens running with `--gdb PORT`, and prints its output. It stops the guest for the command
and detaches, so the guest runs on, and it exits with 1 when the command fails. While gdb is
attached the server refuses it, since it takes one connection at a time:

```
$ hyperlens monitor 1234 read fbdoom 0x54f2ac 4
64000000
$ hyperlens monitor 1234 write fbdoom 0x54f2ac 39050000
wrote 4 bytes at 0x54f2ac in PID 69 (fbdoom)
```

No `System.map`, `vmlinux` or guest agent is needed. The first command finds everything in
guest RAM, which takes a fraction of a second:

- **Symbols** come from the kernel's own kallsyms tables, found by the run of digit tokens in
  their token table and decoded like `/proc/kallsyms`. LSTAR (the system call entry point) or the
  tables' base pointer gives the addresses, so KASLR doesn't matter.
- **Struct layouts** come from the kernel's BTF (`CONFIG_DEBUG_INFO_BTF`, enabled by most
  distributions), so the offsets of `task_struct.tasks`, `mm_struct.mm_mt` and the rest are
  right for that exact build.
- **Page tables** are walked by hyperlens itself from any top-level table: the kernel's
  `init_top_pgt` for kernel memory, a process's `mm->pgd` for its memory.

From there it follows `init_task.tasks` for the process list, the running task through the
per-CPU `current_task`, the maple tree in `mm_struct.mm_mt` for memory maps, and dentries and
mounts for file paths. `ps` lists one line per process, not per thread.

### Browsing the kernel

`hyperlens browse PATH` browses the running kernel's data structures, on the hyperlens running
with `--lens PATH`, like a hyperlinked document: every field typed from the kernel's own BTF,
every pointer a link, and every value read again four times a second while the guest runs on,
yellow for a moment when it changes:

```
$ hyperlens linux bzImage --lens /tmp/lens
$ hyperlens browse /tmp/lens 'task(70).se'        # in another terminal
 hyperlens browse: task(70).se
 struct sched_entity at 0xffff8a4982b3d540
> load                   struct load_weight     {weight=1048576 (0x100000), inv_weight=4194304 (0x400000)}
> run_node               struct rb_node         {__rb_parent_color=1, rb_right=NULL, rb_left=NULL}
  deadline               u64                    13208965643 (0x31350d20b)
  on_rq                  unsigned char          1
  exec_start             u64                    13220224479 (0x313fc9ddf)
  sum_exec_runtime       u64                    13048383582 (0x309be885e)
  vruntime               u64                    13208165643 (0x313449d0b)
> parent                 struct sched_entity *  0xffff8a499eb3fd80
> cfs_rq                 struct cfs_rq *        0xffff8a499eb3fb80
  ...
up/down move  enter open  backspace back  w watch  : expression  p processes  space pause  q quit
```

It starts at the processes. Enter, or a click, opens the line under the cursor: a process's
`task_struct`, a struct member, or what a pointer points to. Backspace goes back. Each page is
a C expression, built from the last one as you go (`task(70).mm->mmap_base`), and `:` edits it or
takes another:

| Expression | Is |
|---|---|
| `init_task.comm`, `jiffies` | a kernel symbol, its members, and C's `.` `->` `[]` `*` `&` |
| `task(1).flags & 0x200000`, `x >> 20 == 3` | C's arithmetic, comparisons, `!` `~` `&&` `\|\|`, numbers (`0x10ul`) and characters (`'k'`), typed as C types them |
| `sizeof(struct task_struct)`, `sizeof x`, `offsetof(struct task_struct, se.vruntime)` | sizes and offsets from BTF |
| `TASK_COMM_LEN` | an enum's value, by name |
| `(struct file *)0xffff888004c1e000` | any address, as any type BTF has; `(struct module)sym` reads a symbol as one |
| `task(1)`, `task("sleep")` | a process's `task_struct`, by PID or by name (which one process must have) |
| `per_cpu(runqueues, 1)` | a per-CPU variable's copy for CPU 1 |
| `container_of(PTR, struct task_struct, tasks)` | the struct whose member (a dotted path) `PTR` points to |
| `list(modules, struct module, list)` | a page of the structs on a `list_head`, each a link |
| `list(modules, struct module, list, it.state == MODULE_STATE_LIVE)` | those of them a filter is true for, `it` being each one |
| `tasks()` | the processes and kernel threads, the first page |
| `tasks(it.mm && it.mm->map_count > 100)` | those a filter is true for, `it` being each one's `task_struct` |

```
$ hyperlens monitor 1234 print 'task("sleep")->mm->map_count'
(int) 23
$ hyperlens monitor 1234 print 'task("sleep").files->fdt->fd[1]->f_path.dentry->d_name.name'
(unsigned char *) 0xffff88800540e0f8 "hvc0"
$ hyperlens monitor 1234 print init_uts_ns.name.release
(char [65]) "7.3.5-2-cachyos"
$ hyperlens monitor 1234 print 'sizeof(struct task_struct)'
(unsigned long) 6208
```

A filter shows the entries it's true for, and says how many of how many: `tasks(it.prio < 120)`
is `33 of 62 processes and kernel threads`. One it can't work out for an entry (`it.mm->...` on a
kernel thread, whose `mm` is NULL) leaves that entry out, and the page says on how many it failed
and why; `it.mm && ...` checks first, since `&&` and `||` stop as soon as they know. A filter that
fails on every entry is a mistake (`it.nmae`), and says so instead of showing an empty page.
`sizeof` evaluates what it's given, unlike C's, so `sizeof *p` needs a `p` that isn't NULL;
`sizeof(struct ...)` needs nothing.

`monitor print` and `monitor browse` evaluate the same expressions through gdb or `hyperlens
monitor`, with the guest stopped, and `Lens.page` in `scripts/lens.py` reads a page over the
lens. Like everything else here, it needs no symbol files: types come from the BTF in guest
memory (GCC's and Clang's spellings of `unsigned long` both work), names from kallsyms.
vmlinux's BTF has types only for per-CPU variables, so those of the well-known globals
(`init_task`, `init_mm`, `modules`, `jiffies` and a few more) are built in, and any other symbol
shows its first bytes until cast. The browser only reads, and reads without stopping the guest:
a value can be halfway through changing, as it can for the kernel's own lockless readers.

#### Watching fields

`w`, or a right click, watches the value on the line under the cursor: from then on every
write the guest makes to it shows in a log at the bottom, with the member or element it changed,
the value before and after (typed as on the page), the task that wrote it, and the kernel
function it came from. `w` again ends the watch, and `W` ends them all; quitting ends them too.
The lines watched have a `*`:

```
*  nodename    char [65]  "host27"
 ...
 watching 1: init_uts_ns.name.nodename
    2.500  init_uts_ns.name.nodename  "host23" -> "host24"  [bash 70] __pi_memcpy
    3.500  init_uts_ns.name.nodename  "host24" -> "host25"  [bash 70] __pi_memcpy
```

A watch is on the memory the expression named when it began: `task(70).mm->map_count` stays on
that `mm_struct`, wherever the expression would lead later, until it ends, even once the kernel
frees that memory for something else. A whole struct can be watched too (up to 64 KiB), and each
write names the member it went to (`se.vruntime`). The guest doesn't stop: hyperlens seals the
watched bytes' pages as `--seal` seals the kernel, does every write to them itself and notes
those to the watched bytes, so a watch on a busy page (a running task's `task_struct`, a run
queue) slows the guest down while it's on. KVM hands over a `memcpy` a piece at a time; the
pieces one task's code writes one after another come back together as one write. A value only
changes in RAM when a CPU writes it: `jiffies` on an idle guest stands still between the
ticks of a CPU that wakes up.

`Lens.watch`, `Lens.writes` and `Lens.unwatch` in `scripts/lens.py` do the same from a script:

```python
with Lens("/tmp/lens") as lens:
    n, what = lens.watch('task("sleep")->cred')
    ...
    for w in lens.writes():
        print(w.place, w.old, "->", w.new, w.who, w.code)
```

### Breaking on system calls

```
(gdb) monitor break-syscall execve
syscall breakpoint 1: execve (59, 32-bit 11) for any process
(gdb) monitor break-syscall openat ls
syscall breakpoint 2: openat (257, 32-bit 295) for `ls`
(gdb) continue
syscall breakpoint 1: bash (PID 65) calls execve("/usr/bin/ls", ["ls", "-l", "/etc"], 0x55ad037e68c0)

Program received signal SIGTRAP, Trace/breakpoint trap.
0xffffffff8268a0b0 in ?? ()
(gdb) continue
syscall breakpoint 2: ls (PID 65) calls openat(AT_FDCWD, "/usr/lib/glibc-hwcaps/x86-64-v3/libcap.so.2", O_RDONLY|O_CLOEXEC)
```

The arguments are shown as [traces](#tracing-system-calls) show them, as far as they're
known on the way in: paths and the argument vectors of `execve` and `execveat` as strings
(cut at 64 bytes and 8 entries), flags by name, a `write`'s buffer. What the call will write,
like a `read`'s buffer, isn't there yet, so it shows as a pointer, as does memory that isn't
mapped yet. `$rdi` has all six registers, below.

The guest stops at the entry of `do_syscall_64(regs, nr)`, before the kernel has done anything
with the call: `$rdi` points to the `pt_regs` the entry code saved, holding the caller's
registers (`di` is at offset 0x70), and the process's memory is readable. `continue` runs to
the next matching call, `stepi` steps into the kernel, and detaching drops the breakpoints.

The breakpoint is an `int3` hyperlens plants on `do_syscall_64` itself, the C function the
entry assembly calls, rather than on `__x64_sys_openat`: compilers inline most of those into the
dispatcher (an LTO build of 7.3 keeps only 16 of 360 as real calls), so a breakpoint there
would never fire. Every 64-bit system call therefore traps once while a breakpoint is set, and
hyperlens checks the number, then the running task, and steps the calls that don't match over
their own `int3` without gdb noticing. That costs two VM exits per system call, which a shell
doesn't notice but a busy guest does. Names come from the guest's `sys_call_table`.

#### 32-bit system calls

32-bit programs, and 64-bit ones using `int $0x80`, make i386 system calls, with their own
numbers. A breakpoint by name stops at the call in both ABIs; `-32` and `-64` pick one, and a
number is 64-bit unless `-32` is given:

```
(gdb) monitor break-syscall openat
syscall breakpoint 1: openat (257, 32-bit 295) for any process
(gdb) monitor break-syscall -32 getpid
syscall breakpoint 2: getpid (32-bit 20) for any process
(gdb) continue
syscall breakpoint 1: sys32 (PID 65) calls openat(AT_FDCWD, "/proc/version", O_RDONLY) [32-bit int $0x80]
...
syscall breakpoint 2: sys32 (PID 65) calls getpid() [32-bit sysenter/syscall]
```

These calls don't go through `do_syscall_64`, so the breakpoints are on the 32-bit entry
functions instead, with `$rdi` pointing to `pt_regs` too: `do_int80_emulation` for `int $0x80`
(`do_int80_syscall_32` before 6.7, `fred_int80_emulation` on FRED machines), and
`do_fast_syscall_32` for the `sysenter` or 32-bit `syscall` that the vDSO's
`__kernel_vsyscall` makes. Arguments are ebx, ecx, edx, esi, edi and ebp, cut to 32 bits;
through the vDSO the sixth is on the caller's stack, where hyperlens reads it. Since 6.9 the
kernel has no `ia32_sys_call_table` to read names from, so they come from the fixed i386
numbering (`src/vmi/syscalls32.rs`, generated from `asm/unistd_32.h` by
`scripts/syscalls32.py`). Every 32-bit call traps while a 32-bit breakpoint is set. That's
cheap, since few programs make them.

### Watching writes

gdb's `watch` works on ranges of any length up to 1 MiB, and on more than four at a time:

```
(gdb) watch -l *(char(*)[65])0xffffffff83c7d001     # init_uts_ns.name.nodename
Hardware watchpoint 1: -location *(char(*)[65])0xffffffff83c7d001
(gdb) continue

Hardware watchpoint 1: -location *(char(*)[65])0xffffffff83c7d001

Old value = "cachyos", '\000' <repeats 57 times>
New value = "fachyos", '\000' <repeats 57 times>
0xffffffff826894ec in ?? ()
```

A watch of 1, 2, 4 or 8 aligned bytes goes into a free debug register, which costs nothing
while the guest runs. Anything else is kept by write-protecting the guest pages under it: they
become a read-only KVM memory slot, so every guest write to them exits to hyperlens, which does
the write itself and stops if it touched a watched byte. The guest can't see this, since its own
page tables don't change. The stop comes after the write, as with a debug register; inside a
`rep movs` or `rep stos` that is after one iteration, so a kernel `memcpy` into the watch stops
once per byte.

- The watch is on the memory the address maps to when gdb sets it, in the address space the
  vCPU is in right then. Stop in the process first (a system call breakpoint does that) to
  watch its memory. Pages not mapped yet can't be watched. A write to a watched page through
  any other mapping still stops.
- In a process, the watch follows the memory when the guest moves it to other pages:
  copy-on-write after a `fork`, a fresh page after `madvise(MADV_DONTNEED)`, swapping, page
  migration. hyperlens puts tripwires on the page-table entries on the way to each watched page:
  write watches in debug registers, on the addresses the kernel writes those entries through.
  The CPU's own page walks don't trip them, so the guest still can't tell. When the kernel
  changes one, hyperlens looks up where the memory is now and moves the protection there, then
  lets the guest run on; gdb sees nothing of it. When the process exits or `execve`s, the watch
  ends, and hyperlens says so on its terminal. Watches on kernel memory, which doesn't move,
  stay on their pages.
- Each followed page takes two debug registers, for the entry mapping it and the one above,
  which neighbouring pages share: a range within one page takes two, and one across two pages
  of the same page table three. Without enough free registers (gdb's `hbreak`s and short
  watches use them too), the watch stays on its pages, and hyperlens says so. On several vCPUs,
  another thread of the process could write the new page in the instant before the watch moves
  there.
- Every write to a protected page costs a VM exit, including writes next to the watched range,
  and KVM emulates the instruction. A watch on a busy page, like a kernel stack, slows the guest
  down a lot.
- Don't watch guest page tables, or KVM's shared pages such as kvmclock. The CPU treats every
  page walk through a guest page table as a write (AMD's nested paging, and Intel's with EPT
  accessed and dirty bits), so a protected table faults on each use, in a way KVM can't
  emulate. That's why following a watch takes debug registers instead.
- Writes KVM's instruction emulator can't decode stop hyperlens with an "unhandled vCPU exit"
  error. On a Linux 7.3 host that includes AVX and SSE stores, which are tested; older host
  kernels may not emulate AVX.
- Single-stepping an instruction that writes a protected page works, although KVM doesn't
  report a step for an instruction it had to emulate; hyperlens reports it instead.

## Tracing and fault injection

### Tracing system calls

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

#### Following children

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

#### Timing calls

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

#### Counting calls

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

### Injecting faults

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

## Sealing the kernel against rootkits

`--seal` write-protects the running kernel's code, its read-only data (which holds the system
call table and everything marked `__ro_after_init`) and its interrupt descriptor table, and
reports every write to them as the guest runs, without stopping it:

```sh
hyperlens linux bzImage --initrd initramfs.cpio --seal
# hyperlens: sealed kernel text (23217 KiB), read-only data (17720 KiB), the IDT (4 KiB)
# [bash 412] changed read-only data at sys_call_table+0x400, from module rootkit:
#   0xffffffff81234560 (__x64_sys_getdents64) -> 0xffffffffc0a01000 (module rootkit)
```

<p align="center">
  <img src="docs/seal.svg" width="100%" alt="A write to a sealed or watched page: the guest's page tables allow it, the read-only KVM memory slot exits to hyperlens, which does the write itself, reports where, what and who, and resumes the guest">
</p>

Linux already maps these read-only to itself, but code running in the kernel can clear the
write-protect bit (`CR0.WP`), or make a fresh writable mapping of the pages, and write them
anyway: that is how most rootkits hook a system call or the IDT. hyperlens protects the pages
in the KVM memory slots **under** the guest's own page tables, where nothing in the guest
reaches, so the guest can't lift the seal even from its own kernel. A write still goes through
(the guest never faults), but hyperlens does it, logs it, and names:

- **where** it landed, as a symbol and offset (`sys_call_table+0x400`), in which sealed area;
- **the bytes** before and after, as `old -> new`; an aligned pointer is shown with what it
  points to, so a system call hooked to a module reads plainly;
- **the task** that made it (`[bash 412]`), from the kernel's own `current`;
- **the code** behind it: a kernel function, a module by name, or, for a module that has
  unlinked itself from the module list to hide, *code outside the kernel and its listed
  modules* — itself a tell.

The seal goes on once the kernel finishes booting (`system_state == SYSTEM_RUNNING`), after it
has made its own text and rodata read-only; hyperlens waits for that the way `--trace` waits for
the first program. KASLR and KPTI don't matter: the addresses and struct layouts come from the
guest kernel's own kallsyms and BTF, as everywhere else.

Linux does patch its own code at runtime, through `text_poke`: static keys and jump labels,
ftrace, kprobes, static calls, BPF trampolines. Those writes show too, attributed to the
`text_poke` functions and the task that asked for them, so a real change stands out from the
legitimate ones by where it comes from, not by the mere fact of a write. Writes a task makes
from the same place in a burst are gathered and reported together once they settle, so patching
one instruction in several steps reads as one line, byte for byte as it ended up.

- `--seal-out FILE` sends the reports to `FILE` instead of the terminal, like `--trace-out`.
- `--seal-enforce` refuses the writes as well as reporting them; see below.
- Every write to a sealed page costs a VM exit, as a write watch does, but the kernel almost
  never writes these pages, so an ordinary workload runs at close to full speed; the cost is
  the one-time boot patching and whatever `text_poke` the guest triggers afterward.
- Sealing takes a handful of KVM memory slots (the areas are contiguous in RAM), independent of
  gdb's watches, which keep working alongside it.
- Without `--seal-enforce`, the seal only watches; it doesn't roll a write back. A write that
  matters has already happened by the time its line prints, as with a gdb watchpoint.

### Refusing writes

`--seal-enforce` refuses the writes instead of doing them. The guest runs on as if the write
had been done (the instruction completes, and nothing faults), but the memory keeps what it
held, so a rootkit's hook never takes:

```sh
hyperlens linux bzImage --initrd initramfs.cpio --seal-enforce
# hyperlens: sealed kernel text (23217 KiB), read-only data (17720 KiB), the IDT (4 KiB), refusing writes
# [insmod 73] tried to change read-only data at sys_call_table+0x6c8, from module rootkit:
#   0xffffffff845f8fb0 (__x64_sys_getdents64) -> 0xffffffffc0600010 (module rootkit) (refused)
```

Linux leaves its read-only data and IDT alone once it runs, so every write to them is refused.
It does patch its code, but only through `text_poke`, which maps the page it patches in an
address space of its own, `text_poke_mm`, and writes it there. A write to the kernel's code
goes through when the vCPU making it is in that address space (its CR3 holds
`text_poke_mm->pgd`), and is refused otherwise. A rootkit writing through the kernel's own
mapping with CR0.WP cleared, or through a fresh writable mapping of its own (`vmap`), writes
from the address space of whatever task it runs in, and is refused; static keys, ftrace,
kprobes and BPF trampolines keep working. What's refused is reported as above, with
`tried to` and `(refused)`.

- Code in the kernel that calls `text_poke` itself, as a rootkit that found its address could,
  still gets through; its write is reported, from the `text_poke` functions and the task that
  asked.
- If hyperlens can't find `text_poke_mm` (`poking_mm` before Linux 6.15), it says so and only
  watches the kernel's code, still refusing writes to its read-only data and IDT.
- A refused write never changes memory, so a gdb watch or a lens tap on those bytes doesn't
  see it.

## Drawing over the screen from the host

`--lens PATH` opens a Unix socket (mode 0600) on which a program on the host reads and writes a
guest process's memory while the guest runs, draws over the guest's screen in the window, and
sees which mouse buttons are held there; `hyperlens browse` reads the kernel's data structures
and watches their fields through it too (see [Browsing the kernel](#browsing-the-kernel)). `scripts/lens.py` is a Python client:

```python
from lens import Lens, box, line, text, BUTTON_FORWARD

with Lens("/tmp/lens") as lens:
    lens.process("linux_64_client")           # by name or PID, as for monitor read
    (value,) = lens.unpack("<i", addr)        # read as the guest runs
    lens.write(addr, b"\x64\x00\x00\x00")
    for m in lens.maps():                     # its mappings, as /proc/PID/maps lists them
        ...
    if lens.buttons() & BUTTON_FORWARD:       # "mouse 5", while the window has the mouse
        ...
    lens.draw([box(10, 10, 50, 80, 0xffff0000, 2), text(10, 0, 8, 0xffffffff, "hello")])
```

Memory goes through the process's own page tables, as for `monitor read` and `monitor write`
(see [Looking inside the guest kernel](#looking-inside-the-guest-kernel)), but no gdb is needed
and nothing stops the guest: guest RAM is the host's memory, so a read takes no VM exit. A read
can see a value the guest is halfway through changing, as another thread of the process could,
and gdb's watchpoints don't see a lens's writes. gdb's breakpoints stay out of the way, as for
gdb's own reads and writes: a read shows the code they cover, and a write goes under them. A
write to a watched page still counts for the guest's locked instructions there, so one racing it
doesn't write back over it. Writes go only to pages the process can write itself. The first
process looked up has hyperlens find the guest's kernel, which takes the
vCPU's registers once; the vCPU loop hands them over between two runs of the guest.

Shapes are lines, box outlines, filled boxes and text, in any color and see-through
(`0xAARRGGBB`), in the guest's screen pixels: they scale with the picture as the window does,
and nothing of them goes outside it. Text is in hyperlens's own 5x7 font: capitals, digits and
some punctuation. Each connection's shapes replace its last ones, and go when it closes. They're
drawn on the window's pixels, never in the framebuffer, so the guest can't see them, and only in
hyperlens's own window: not in `hyperlens view`. The protocol is described in `src/lens.rs`.

## Games

### Running Doom

`scripts/doom.sh` runs Doom in the guest, in a window. It builds
[fbDOOM](https://github.com/maximevince/fbDOOM), the original Doom source ported to the Linux
framebuffer, statically linked, and fetches the free [Freedoom](https://freedoom.github.io) game
data, both pinned and cached in `target/doom`, then puts them on a disk image
(`target/doom/disk.img`, rebuilt by `scripts/mkdisk.py` on every run) and boots from it. Saved
games and settings go on a second disk, `target/doom/saves.img`, which is made once (`mkdisk.py
--empty`) and kept between runs; delete it to start over. The kernel needs virtio_blk and ext4
built in. Its options go to hyperlens:

```sh
scripts/doom.sh                          # HYPERLENS_KERNEL picks the kernel
scripts/doom.sh --gdb 1234               # to debug it from another terminal
scripts/doom.sh --display-socket PATH    # no window: hyperlens view PATH shows it
```

fbDOOM draws to `/dev/fb0`, the 640x400 screen being exactly Doom's 320x200 doubled, and reads
the window's keys from the console keyboard in raw mode, so the keymap doesn't matter. The keys
are Doom's: the arrows move, Ctrl fires, Space opens doors and Esc shows the menu. Quit Game in
the menu ends it and the guest. `DOOM_ARGS` go to it (`DOOM_ARGS="-warp 1 1"` skips the menu
and starts the first level).

`scripts/doom-health.py [VALUE]` sets the player's health in a Doom started with
`scripts/doom.sh --gdb 1234`, from the host, while it runs: with `hyperlens monitor` (see
[Looking inside the guest kernel](#looking-inside-the-guest-kernel)) it reads the player's map
object pointer in the `fbdoom` process and writes both healths there (1337 by default), at the
addresses fbDOOM's debug information gives. No gdb attaches, and nothing runs in the guest.

fbDOOM is built with debug information and without PIE, so gdb takes its symbols as they are.
Stop the guest in Doom's process with a system call breakpoint, then read its state, change it,
or watch it:

```
$ gdb -ex 'target remote :1234' target/doom/fbdoom/fbdoom/fbdoom
(gdb) monitor break-syscall clock_nanosleep fbdoom
(gdb) continue
syscall breakpoint 1: fbdoom (PID 69) calls clock_nanosleep(CLOCK_REALTIME, 0, {tv_sec=0, tv_nsec=1000000}, NULL)
(gdb) monitor delete-syscall all
(gdb) print players[0].health
$1 = 100
(gdb) watch -l players[0].health
(gdb) set var players[0].mo->health = 1337
(gdb) set var players[0].health = 1337
(gdb) continue
```

The watch is four aligned bytes, so it's a debug register and costs nothing while Doom runs; it
stops the guest when something hurts the player, and `bt` then shows what did. The player's
health is its map object's, `mo->health`; `players[0].health` is the copy the status bar shows,
in three digits, so 1337 reads 337%.

### Running AssaultCube

`scripts/assaultcube.sh` runs [AssaultCube](https://assault.cubers.net), a free first-person
shooter in OpenGL, in the guest, in a window. It fetches the official Linux release, pinned and
cached in `target/assaultcube`, and puts it on a disk image with the libraries it needs from the
host: SDL2, SDL2_image, OpenAL, libvorbis, libX11 and Mesa (on Arch, `sdl2-compat sdl2_image
openal libvorbis libx11 mesa`). The disk is rebuilt when the scripts that make it change. The
game's settings go on a second disk, `target/assaultcube/home.img`, kept between runs; delete it
to start over. The kernel needs virtio_blk, ext4 and simpledrm built in. Its options go to
hyperlens, after the script's own `--mem 2048 --cpus 4`:

```sh
scripts/assaultcube.sh                          # HYPERLENS_KERNEL picks the kernel
scripts/assaultcube.sh --cpus 8                 # more cores for the renderer
scripts/assaultcube.sh --virgl                  # rendered on the host's GPU
scripts/assaultcube.sh --virgl --screen 2560x1440   # the game plays at the screen's size
scripts/assaultcube.sh --display-socket PATH    # no window: hyperlens view PATH shows it
```

Without `--gpu` or `--virgl` there's no GPU: the kernel's simpledrm makes the framebuffer a DRM
device, SDL opens it through KMS, and Mesa's llvmpipe renders on the vCPUs, through GBM, into
the 640x400 screen (the game plays at the screen's size, `--screen`'s if given). The game holds
its 200 frames per second cap on `ac_origin`, using about three host cores. There's no sound
card, so it plays silently. A bot match on `ac_africa` runs at about 130 frames per second on
the 4 vCPUs.

With `--virgl` Mesa's virgl driver renders on the host's GPU through the virtio GPU (see
[OpenGL](#opengl-virgl)), and the game runs at the screen's 60 frames per second, as SDL
waits for each page flip; `--gpu` gives it the virtio GPU without 3D, and llvmpipe. Linux's
virtio_gpu shows only XRGB8888 framebuffers, and SDL 3's KMSDRM backend makes ARGB8888 ones,
which the kernel takes and then refuses to show (`SETCRTC` fails with EINVAL, under QEMU's
virtio-gpu-gl too). So with either the game gets `scripts/kms-xrgb.c` preloaded, which makes the
framebuffers XRGB8888 as they're made: the layout is the same, and the screen ignores alpha
anyway.

Click in the window to give the game the mouse, and Ctrl+Alt to take it back (see
[Keyboard and mouse](#keyboard-and-mouse)): the mouse aims, the left button fires, and W, A, S and D move. The
disk has psmouse for it (`mkdisk.py --mouse`). Starting a match takes the menus: Singleplayer, a
game mode, the bots' skill and a map. T then `/quit` and Enter ends the game and the guest, and
saves its settings; closing the window doesn't. `AC_ARGS` go to the game.

`scripts/assaultcube-esp.py` draws a box around each bot (and other player) in the window, from
the host, while the game runs: red for enemies, green for teammates, with its name above it and
its health beside it. Holding the mouse's forward side button ("mouse 5") in the window, while
it has the mouse, turns the player to the enemy nearest the crosshair (within `--aim-fov`
degrees, 60 by default) and keeps it there, its box yellow. It works through the
[lens](#drawing-over-the-screen-from-the-host) that `scripts/assaultcube.sh` opens on
`target/assaultcube/lens` (unless it's given `--lens` itself): every frame it reads the game's
players and the matrix it projects the world onto the screen with, projects each player's feet
and the top of its head, and draws the box between them; aiming writes the player's yaw and
pitch, worked out as the game's own bots work theirs. Nothing stops the guest, and nothing runs
in it:

```sh
scripts/assaultcube.sh --virgl          # start a bot match
scripts/assaultcube-esp.py              # in another terminal; Ctrl-C takes the boxes off
```

The game isn't PIE, so its globals (`players`, `player1`, `mvpmatrix`, ...) come from its symbol
table. Its debug information covers only ENet, so the offsets in a player come from
AssaultCube 1.3.0.2's source, laid out by the compiler, and checked against the game's own
code (its constructor sets the radius, health and team at those offsets) and in play. There's
no looking through walls: it boxes, and turns to, enemies behind them
too.

### Running Team Fortress 2

TF2 runs through Steam with `hyperlens run`, its library writable so updates and settings stay,
on a 165 Hz monitor here:

```sh
hyperlens run --gui --vulkan --net --mem 8192 --cpus 8 --screen 2560x1440@165 \
    --rw ~/.local/share/Steam --rw ~/.steam -- steam -applaunch 440
```

Ctrl+Alt+F makes the window fullscreen. TF2's 64-bit Linux build renders through DXVK on Venus
by default, at 90 to 130 FPS in game (its own counter, `cl_showfps 1`); with `-gl` after `440`
it renders through OpenGL on virgl instead, at about 200. On first start Steam pre-compiles its
Vulkan shaders, in `fossilize_replay` processes, unless Shader Pre-Caching is off.

`scripts/tf2-esp.py` draws a box around each player of a Team Fortress 2 game in the window,
from the host, through the [lens](#drawing-over-the-screen-from-the-host): red or blue for the
team, with the name and health above it and a health bar beside it, through walls too. Only in
a game the game hosts itself: it draws nothing unless its connection to the server is the
loopback one (`map ctf_2fort` in the console, then `tf_bot_add 8` for bots). It only reads:

```sh
hyperlens run --gui --net --mem 8192 --cpus 8 --screen 2560x1440@165 --lens target/tf2/lens \
    --rw ~/.local/share/Steam --rw ~/.steam -- steam -applaunch 440 -gl
scripts/tf2-esp.py                  # in another terminal; Ctrl-C takes the boxes off
```

TF2's libraries export only `CreateInterface`, and change with each update, so the script
finds everything anew each time from the game's own code, disassembled with objdump: where
the lens's `M` says client.so and engine.so are mapped, the interfaces their
`CreateInterface` lists, the engine client's getters (the local player, whether it's in a game,
its network channel, the world-to-screen matrix the frame was drawn with), the entity list's
array, each entity's class, dormant flag and drawn position (`GetAbsOrigin`, which moves as
smoothly as the model, `cl_interp` behind the server), and the offsets of the fields the server
sends, from the client's class tables. Players' names come from the player resource entity.

## Options

`hyperlens hello` runs the built-in test guest. `hyperlens linux BZIMAGE [OPTIONS]` boots a
kernel; `hyperlens run [OPTIONS] -- PROGRAM [ARGS]` boots the host's own and runs a program on
the host's root, and takes the same options except `--initrd` and `--run`. `hyperlens view
PATH`, `hyperlens monitor [HOST:]PORT COMMAND...` and `hyperlens browse PATH [EXPR]` attach to
a running one.

**Machine**

| Option | Default | Meaning |
|---|---|---|
| `--initrd FILE` | none | initramfs to load |
| `--append ARGS` | none | added to the kernel command line `reboot=k panic=1 earlycon=uart8250,io,0x3f8 console=hvc0 8250_base.probe_rsa=0x3f8` |
| `--console virtio\|serial` | virtio | the guest's console: a virtio console (`hvc0`), or COM1 (`ttyS0`, with `console=ttyS0` in place of `earlycon` and `console=hvc0`), about 10 times slower |
| `--mem MiB` | 512 | guest RAM, up to 256 GiB |
| `--cpus N` | 1 | vCPUs, up to 254: one package with a core per vCPU; gdb sees each as a thread |
| `--dedicated-cpus` | off | tell the guest each vCPU has a host core to itself (`KVM_HINTS_REALTIME`), so Linux idles with `cpuidle-haltpoll`, when built in or loaded (`mkinitramfs.py --dedicated-cpus BZIMAGE` copies the module in): a vCPU wakes another in 4 us instead of 8, at no cost while idle. Its spinlocks then stall if the host preempts a vCPU, so leave a core free for each one |
| `--run CMD` | shell | run CMD instead of the shell, then reboot (needs the `mkinitramfs.py` initramfs) |

**Screen and input**

| Option | Default | Meaning |
|---|---|---|
| `--display` | off | open a window showing the guest's screen, a 640x400 framebuffer (`/dev/fb0`), with the kernel's messages on it (`console=tty0`), and a PS/2 keyboard that the window's keys go to (`/dev/input/event0`, and a second shell on `tty1`); closing the window quits |
| `--screen WxH[@HZ]` | 640x400@60 | the screen's size in pixels, such as `2560x1440`, and how often it refreshes, such as `2560x1440@165` (needs `--display` or `--display-socket`) |
| `--display-socket PATH` | off | give the guest the same screen and keyboard, and share them on the Unix socket PATH for `hyperlens view PATH` to show in a window from another process |
| `--keymap NAME` | host's | the layout the guest's console reads the keyboard with (`loadkeys NAME`, such as `de`); by default the host's `KEYMAP` in `/etc/vconsole.conf`, else US |
| `--gpu` | off | drive the screen with a virtio GPU (`/dev/dri/card0`, 2D) instead of the framebuffer (needs `--display` or `--display-socket`); see [GPU](#gpu) |
| `--virgl` | off | the same GPU with 3D: the guest's OpenGL renders on the host's GPU through virglrenderer (needs `--display` or `--display-socket`) |
| `--vulkan` | off | `--virgl`, and the guest's Vulkan on the host's GPU too, through virglrenderer's Venus; the guest needs Mesa's venus driver (`vulkan-virtio`); see [Vulkan](#vulkan-venus) |
| `--lens PATH` | off | a Unix socket on which a host program reads and writes a process's memory as the guest runs, and draws over the window; see [Drawing over the screen from the host](#drawing-over-the-screen-from-the-host). `hyperlens browse PATH` browses the kernel and watches its fields through it: see [Browsing the kernel](#browsing-the-kernel) |

**Network, disks and directories**

| Option | Default | Meaning |
|---|---|---|
| `--net` | off | give the guest a virtio network card (`eth0`) connected to the host's network through [passt](https://passt.top), which has to be installed; see [Networking](#networking) |
| `--disk FILE[:ro]` | none | give the guest a virtio disk holding FILE's contents (`/dev/vda`, then `vdb`, ... when repeated), read-only with `:ro`; without `--initrd` the guest boots from the first one; see [Disks](#disks) |
| `--share DIR:TAG[:ro]` | none | give the guest a host directory over virtio-fs, which it mounts by TAG (`mount -t virtiofs TAG /mnt`); needs virtiofsd |

**Debugging**

| Option | Default | Meaning |
|---|---|---|
| `--gdb [HOST:]PORT` | off | gdb server; a bare port listens on 127.0.0.1 only |
| `--gdb-wait` | off | with `--gdb`: wait for gdb before running the guest |

**Tracing and fault injection**

| Option | Default | Meaning |
|---|---|---|
| `--trace CALLS` | off | print system calls as the guest makes them: `NAME[,NAME...]` or `all` |
| `--trace-summary` | off | count the traced calls instead, like `strace -c`; without `--trace`, all of them |
| `--trace-process P` | any | trace only these processes: a name, a PID, or a list like `cat,ls` |
| `--trace-children` | off | also trace the processes and threads those start, like `strace -f` |
| `--trace-time` | off | start each line with the time of day, to the microsecond, like `strace -tt` |
| `--trace-durations` | off | end each call's line with the seconds it took, like `strace -T` |
| `--trace-out FILE` | terminal | write the trace to FILE instead of between the console output |
| `--inject CALLS:FAULT[:when=W]` | none | make system calls fail (`error=ERRNO`) or return a value (`retval=N`) without running them, for the processes `--trace-process` names; repeatable; see [Injecting faults](#injecting-faults) |

**Sealing**

| Option | Default | Meaning |
|---|---|---|
| `--seal` | off | write-protect the booted kernel's code, read-only data (with the system call table) and IDT under its page tables, and report every write there, kernel patching or rootkit; see [Sealing the kernel against rootkits](#sealing-the-kernel-against-rootkits) |
| `--seal-out FILE` | terminal | write the seal's reports to FILE instead of between the console output |
| `--seal-enforce` | off | `--seal`, and refuse the writes too, except the kernel's own `text_poke`; see [Refusing writes](#refusing-writes) |

**`hyperlens run` also takes**


| Option | Default | Meaning |
|---|---|---|
| `--gui` | off | run the program in a sway session on a 3D GPU (`--virgl`), in a window, 1280x800 unless `--screen` says otherwise |
| `--rw DIR` | none | make a host directory writable to the guest, at its own path; repeatable |
| `--kernel FILE` | running kernel | boot another bzImage, whose modules are in the host's `/usr/lib/modules` |

Its guest has 2048 MiB and up to 4 vCPUs unless `--mem` and `--cpus` say otherwise.

## How it works

<p align="center">
  <img src="docs/architecture.svg" width="100%" alt="hyperlens architecture: the guest runs on KVM; hyperlens's vCPU threads, devices, introspection and watch, seal and trace machinery sit in one host process; gdb, lens clients, a viewer window and the host GPU connect from outside">
</p>

### The machine

The machine is deliberately small: one vCPU or more, RAM, KVM's in-kernel PIC, IOAPIC, local
APICs and PIT, a 16550A UART on COM1 (IRQ 4) with an RSA FIFO, a CMOS clock, a PCI bus with a
virtio console, with `--net` a virtio network card, with `--disk` virtio disks, and with
`--display` a framebuffer and a PS/2 keyboard. There's no ACPI, so the kernel logs that it found
no ACPI tables, and finds the CPUs and the IOAPIC in an Intel MultiProcessor table instead, at
0xf0000. The ISA interrupts reach the IOAPIC pin for pin.

RAM is laid out as on a PC: the first 3 GiB at guest physical address 0, and the rest from
4 GiB up, leaving the addresses in between for the framebuffer (0xd0000000), the PCI BARs
(from 0xe0000000) and the IOAPIC. The host maps it all as one piece, the high part right after
the low, and hyperlens translates a guest physical address to its place there; an access that
would span the hole is refused. Each part is a KVM memory slot of its own (or several, when
pages are write-protected for a watch or the seal), and an e820 entry of its own.

<p align="center">
  <img src="docs/memory-map.svg" width="100%" alt="Guest physical address space: 3 GiB of RAM from 0, the framebuffer at 0xd0000000, PCI BARs from 0xe0000000, then the rest of RAM from 4 GiB">
</p>

vCPU 0 boots the kernel; the others wait, in KVM, until the kernel starts them with INIT and
SIPI interrupts. Each vCPU has its own CPUID: its APIC ID, and a topology of one package with a
core per vCPU and one thread per core, in place of the host's. vCPU 0 runs on hyperlens's main
thread and every other vCPU on a thread of its own, each handling its own exits against the
devices they share. When one stops for the debugger, it kicks the others out of KVM_RUN, and
the debugger only sees the guest once all of them have stopped (gdb's all-stop mode). A stop
another vCPU reaches meanwhile is kept for the next time the guest would run, except a
breakpoint, which that vCPU hits again anyway.

### PCI and virtio

The PCI bus is configuration mechanism #1 on ports 0xcf8 and 0xcfc, a host bridge in slot 0, and
devices after it, whose memory BARs hyperlens places from 0xe0000000 up, as firmware would.
Devices are modern (virtio 1.x) virtio-pci: one BAR holds the common configuration, the
notification area, the device configuration and an MSI-X table. Without ACPI or an MP table
Linux leaves the IOAPIC alone and can't route a PCI interrupt line, so interrupts are MSI-X only,
sent with `KVM_SIGNAL_MSI` to the in-kernel local APIC; Linux takes one vector per queue. The
input thread writes received bytes straight into the guest's receive buffers, without stopping
the vCPU, so the queue indexes are read and written as atomics.

### Console

The console is the guest's main output, so it has to be fast. On the virtio console a tty write
is one buffer of up to a page; in practice a line, as the tty layer writes each line's `\r\n` on
its own. Each buffer is a notification, and Linux's driver spins until the buffer comes back
before it sends the next. A notification that exited to hyperlens cost the guest about 10 µs, so
KVM signals an eventfd instead (an ioeventfd, registered at each queue's notify address while
the guest decodes the BAR, and moved with it), and a thread of the device's own writes the
buffer out. Writing 2 MB of text takes 0.43 s, about 4.7 MB/s, where exits took 0.9 s. An output
error, such as a closed pipe, stops the eventfds, and the next notification exits and ends the
run with it. Boot messages from before the PCI bus is up go to COM1 through `earlycon`, which
Linux turns off once `hvc0` takes over, so nothing is printed twice.

The terminal's size is in the console's device configuration (`VIRTIO_CONSOLE_F_SIZE`), which
Linux reads at the end of probe and again on each configuration change interrupt. On SIGWINCH
hyperlens updates it and sends that interrupt, and Linux resizes `hvc0`, which sends SIGWINCH on
to the guest's foreground program. SIGWINCH is blocked in every thread but the one that waits for
it: on a vCPU thread it would interrupt KVM_RUN, which under the debugger reads as a stop.

### Network card

The network card offers no offloads, so each packet is a plain Ethernet frame behind a 12-byte
header, and Linux posts receive buffers of 1518 bytes (a 1500-byte MTU). Its cable is a stream
of frames, each after its length as a 32-bit big-endian number, the format of QEMU's
`-netdev stream`, which passt speaks. Transmitted frames are written to it by the notification
thread; a thread of their own reads incoming ones and copies them into receive buffers, holding
up to 256 while the driver has none, and dropping any after that, as a real card would. passt
writes many frames at a time, so that thread reads the stream through a 64 KiB buffer and hands
over every frame that has arrived whole in one go, with one interrupt for them all: a frame at a
time, the guest took an interrupt for every two or three. With one vCPU, a 512 MiB download from
a server on the host's loopback runs at about 1.8 GB/s and an upload at about 700 MB/s, as fast
as QEMU with the same passt.

### Disks and shared directories

A disk has 8 queues, which Linux shares out among its CPUs, and each queue has a notification
thread of its own. Each request is a header (type and sector), the data, and a status byte; the
queue's thread carries it out with `preadv` or `pwritev` on the file, straight into or out of
guest memory, without holding the device's lock, so the queues' requests run at the same time.
A reset waits for the requests running. With 8 vCPUs and the file in the host's page cache, a
1 MiB `O_DIRECT` read takes about 160 us (6.5 GB/s; QEMU's virtio-blk with io_uring, 6.1),
four readers at once get 24 GB/s between them (QEMU, 15), and a 4 KiB read takes 16 us
(QEMU, 27). Reads, writes, flushes (`fdatasync`) and the
serial number (`hyperlens1`, `hyperlens2`, ...) are supported; anything else, such as discard,
is answered unsupported. Offering flushes makes Linux treat the disk as a write-back cache and
send one wherever a filesystem needs its writes to have landed.

With `--share DIR:TAG` the guest gets a host directory as a virtio file system (virtio 1.2,
section 5.11), which it mounts by its tag (`mount -t virtiofs TAG /mnt`) or boots from. The
requests are FUSE's, and virtiofsd answers them, a process of its own, through the vhost-user
protocol: once the driver has set the queues up, the device hands virtiofsd the guest's RAM,
the rings' addresses, and two eventfds per queue, and virtiofsd reads requests and writes
replies straight in guest memory. KVM signals its kick eventfds when the driver notifies a
queue, without an exit, and a thread of hyperlens's turns its call eventfds into the queues'
MSI-X interrupts. For that, the guest's RAM is a memfd instead of anonymous memory, sealed
against changing size, with transparent huge pages asked for (`MADV_HUGEPAGE`, which shmem
needs). virtiofsd runs as you, unsandboxed (`--sandbox none`), so the guest's file accesses are
yours; it listens on a socket hyperlens makes in your runtime directory and connects to before
starting it, so no other process can get to it. A read-only share is cached for as long as the
guest likes, and the host's mounts under it show as part of it, so an overlay laid over it
covers all of them.

### Screen

With `--display` the guest also has a screen: a 640x400 linear framebuffer (`--screen` picks
another size) of 32-bit XRGB pixels at 0xd0000000, in a memory slot of its own between RAM and
the BARs. There's no device
behind it. hyperlens describes it in the zero page's `screen_info`, as a boot loader does after
setting a VESA mode, and reserves it in the e820 map, and Linux's built-in simpledrm driver makes
it `/dev/fb0`. A thread of hyperlens's looks at it as often as the screen refreshes (60 times a
second, or `--screen`'s `@HZ`) and redraws a window (winit and softbuffer, on Wayland or X11)
when it changed, scaled to fit, which costs the guest nothing. Ctrl+Alt+F makes the window
fullscreen and back; with `HYPERLENS_FPS` set, hyperlens says how many pictures it drew each
second. DRM's emulated fbdev draws in a shadow
buffer and copies it to the framebuffer only while a mode is set, so a program that writes to
`/dev/fb0` before fbcon has taken over the screen has to set one (`FBIOPUT_VSCREENINFO`).

### GPU

With `--gpu` as well, a virtio GPU (virtio 1.2, section 5.7) on the PCI bus drives the screen in
place of the framebuffer, and Linux's virtio_gpu driver makes it `/dev/dri/card0`, a DRM device
with mode setting and a cursor plane, and `/dev/fb0` through DRM's fbdev emulation. It's 2D
only: Mesa renders with llvmpipe on the vCPUs, as with simpledrm. The guest draws in images
(resources) whose pages are in its own RAM; a transfer copies a rectangle of one into the
device's copy, and a flush of the image on the scanout copies the rectangle to the screen, so
the window and the viewer read the same memfd as before. The cursor is a 64x64 image the device
blends over the picture where the guest's pointer is, as a display controller's cursor plane
does. Its EDID (`VIRTIO_GPU_F_EDID`, in `src/virtio/edid.rs`) describes a monitor whose
preferred mode is the screen's size at its refresh rate, as one detailed timing with as little
blanking as Linux takes, so its pixel clock fits: 2560x1440 goes to 172 Hz, 3840x2160 to 77 Hz,
and a screen past that has no EDID. Linux paces page flips to the mode's refresh rate, and so
the compositor and the games it shows. It also offers the screen's size at 60 Hz, and the usual
modes up to 8K, of which only the part that fits on the screen shows. The device tells the
window each time it has put a picture on the screen, and the window draws it then, rather than
looking for changes. Nothing shows before the
driver has loaded, as there's no firmware framebuffer. Most distribution kernels build
virtio_gpu as a module; `mkinitramfs.py --gpu BZIMAGE` and `mkdisk.py --gpu BZIMAGE` copy it in.

### OpenGL (virgl)

With `--virgl` the GPU is 3D: the guest's OpenGL runs on the host's GPU. Mesa's virgl driver in
the guest encodes Gallium state and draws into command streams, and
[virglrenderer](https://gitlab.freedesktop.org/virgl/virglrenderer) on the host turns them into
OpenGL calls, through EGL and GBM on the host's render node; on an RTX 3070 Ti, `eglinfo` in the
guest reports `virgl (NVIDIA GeForce RTX 3070 Ti/PCIe/SSE2)`, OpenGL 4.2 and OpenGL ES 3.2.
hyperlens loads libvirglrenderer when `--virgl` asks for it, so it runs without it otherwise.
The library keeps its GL context current on one thread, so the device hands each queue's
commands to a thread of hyperlens's that runs them there: it answers a fenced command once
virglrenderer says the host GPU has done the work before the fence, looking every millisecond
while fences are pending (a fence takes about 0.1 ms). The resources live on the host's GPU, so
a flush of the one on the scanout reads the changed part back to the screen's memfd. A picture
the size of the screen in its pixel format, as a compositor's, is read straight onto the screen,
the cursor blended back over it, and its unused fourth bytes left as the GPU has them. The flush
is answered first, so the guest goes on to the next picture while this one comes back, before
any command after it runs. A page flip between two such pictures reads nothing: the flush after
it says what changed, and the rest is the same. Reading back 2560x1440 takes about 3 ms on an
RTX 3070 Ti, so glxgears runs at 165 FPS on a 165 Hz screen (`--screen 2560x1440@165`), and at
about 800 without vsync. The guest
needs Mesa's `virtio_gpu_dri.so` (the same libgallium as llvmpipe's) as well as the module.
Linux's virtio_gpu shows only XRGB8888 framebuffers on its primary plane, which SDL 3's KMSDRM
backend doesn't fall back to (see [Running AssaultCube](#running-assaultcube)).

### Vulkan (Venus)

With `--vulkan` the guest's Vulkan runs on the host's GPU too: Mesa's venus driver in the guest
serializes Vulkan calls, and virglrenderer's Venus runs them in its render server
(`virgl_render_server`, a process it starts) on the host's Vulkan driver; on an RTX 3070 Ti,
`vulkaninfo` in the guest reports `Virtio-GPU Venus (NVIDIA GeForce RTX 3070 Ti)`, Vulkan 1.4.
The guest needs the venus driver, `virtio_icd.json` (Arch's `vulkan-virtio`, and
`lib32-vulkan-virtio` for 32-bit programs), which `hyperlens run` finds on the host's root. The
GPU then offers blobs (`VIRTIO_GPU_F_RESOURCE_BLOB`): buffers the host allocates, which the
guest maps through a shared memory region, an 8 GiB 64-bit BAR placed far above RAM. Each
mapped blob is a KVM memory slot of its own, pointing at virglrenderer's mapping, from 1024 slots
the VM keeps for it. Contexts say which API they are for (`VIRTIO_GPU_F_CONTEXT_INIT`), and a
Venus context's fences are on rings, each answered in its own order; hyperlens looks for those
every 0.1 ms while one is pending, as a frame's present waits for one.

The render server makes a host fence for each of those, exportable as a sync file, and a
thread of its own waits on it with `vkWaitForFences`. NVIDIA's driver (620) doesn't wake such a
wait when the fence signals: it sleeps until a millisecond before the deadline, at most 10 ms,
so each fence completed 10 ms late, and Vulkan in the guest ran at about 97 FPS whatever it
drew (a clear and its fence took 10.3 ms, where the same on the host takes 0.07). A wait of a
millisecond or less notices the fence at once. hyperlens's Vulkan layer (`vklayer/`) waits that
way on NVIDIA devices, a millisecond at a time, which costs the render server's waiting thread
about a tenth of a CPU. `--vulkan` loads it into the render server: hyperlens writes the layer's
manifest to `$XDG_RUNTIME_DIR/hyperlens-vklayer.json`, naming the library next to the
executable, and sets `VK_ADD_LAYER_PATH` and `VK_INSTANCE_LAYERS`, which the render server
inherits and the guest doesn't. Without the library, hyperlens says so and runs on, 10 ms
slower a frame. A clear and its fence then take 0.2 ms.

A fullscreen Vulkan
window goes on the screen as it is (sway's direct scanout): the device copies it on the GPU
into a picture of its own, with a blit vrend draws with a shader, and reads that back. Reading
the window's image directly, or copying it with a plain copy or a framebuffer blit, left
NVIDIA's EGL (driver 620) crashing when the image was freed later, as `vkgears` ended. vkcube
and vkgears run; vkgears holds 165 FPS at 2560x1440 on a 165 Hz screen, as glxgears does, and
vkcube with mailbox or immediate presents goes past it. TF2 renders through DXVK at 90 to 130
FPS in game, up from about 100 without the layer.

### Viewing from another process

With `--display-socket PATH` the window is a process of its own: `hyperlens view PATH`. The
framebuffer is a memfd, and hyperlens passes it to each viewer that connects to the socket
(`SCM_RIGHTS`, after a 10-byte hello with the mode), so the viewer maps the same memory and no
pixels are copied between them. The memfd is sealed after hyperlens maps it: no one can map it
writable again, write to it, or change its size, so a viewer can neither draw on the screen nor
shrink it from under KVM. The socket is mode 0600. Closing the viewer leaves the guest running,
another viewer can attach at any time, and a viewer ends when hyperlens does.

```sh
hyperlens linux /boot/vmlinuz-linux --initrd initramfs.cpio --display-socket /run/user/$UID/hl.sock
hyperlens view /run/user/$UID/hl.sock     # in another terminal
```

### Keyboard and mouse

The screen comes with a keyboard: an i8042 keyboard controller on ports 0x60 and 0x64 with an AT
keyboard behind it, on IRQ 1, which Linux's built-in i8042 and atkbd drivers find by probing the
ports (there's no ACPI to describe them) and make `/dev/input/event0` and the console keyboard.
The window turns each key pressed, repeated or released in it into the physical key's Linux
input code (`KEY_A` is 30 wherever the host's layout puts the letter A), the viewer sends that
back on the socket (4 bytes: `K`, down or up, the code; the protocol is in `src/view.rs`), and
the keyboard sends it to the guest
as a set 1 scan code, as a PC's controller passes keys on with translation on. Keys still held
when the window loses focus are released. Like a real keyboard, it doesn't know the layout: the
guest's keymap does. Programs reading `/dev/input/event0` see physical keys; the console reads
them with the keymap `--keymap` names, which the test initramfs loads with the host's
`loadkeys` and keymaps on `tty1`, so a German keyboard types German there. The test initramfs
runs a second shell on `tty1`, the screen, so you can type in the window.

A PS/2 mouse sits on the controller's AUX port, on IRQ 12. Click in the window to give it the
mouse: the pointer disappears and stays put (Wayland locks it; X11 can only keep it inside the
window), and the mouse's own movements, before the host's acceleration, go to the guest with its
three buttons and wheel, as a game wants them. Ctrl+Alt gives it back, as does the window losing
focus, which also releases the guest's buttons; the title says which it is. Movements are
gathered and sent once per pass of the window's event loop, so a fast mouse doesn't send the
guest a packet per count. The guest's psmouse finds an IntelliMouse (`ImPS/2 Generic Wheel
Mouse`, an event device of its own): it answers each of the touchpad probes Linux tries first at once, as
a plain mouse does, so probing takes about 10 ms. Most distribution kernels build psmouse as a
module; `mkinitramfs.py --mouse BZIMAGE` and `mkdisk.py --mouse BZIMAGE` copy it in.

The controller hands the guest one byte at a time, as a real one does, and after each byte the
guest reads it waits 100 µs before raising the interrupt for the next, taking a byte from the
keyboard and from the mouse in turn while both have some. A real keyboard or mouse takes about a
millisecond to send a byte. Without the gap, a guest that the host didn't run for a while (keys
and movements pile up meanwhile) would take them all in one interrupt after another, and the
programs reading them would get no turn in between: Linux's evdev holds 64 events per reader,
about 21 keyboard bytes, and throws away all it holds when it overflows.

### Serial port

COM1 is still there, for `--console serial`. Each port access the guest makes is
a VM exit, and on a Zen 3 host with the SRSO mitigation an exit to hyperlens costs about 5 µs.
So KVM queues writes to the UART's data register in a ring page shared with hyperlens (coalesced
I/O) instead of exiting for each byte, and hyperlens hands them to the UART before it handles the
next exit, which the driver's next status read causes. Output goes to the terminal once per
burst. And the driver reads three status registers per "transmitter empty" interrupt, which a
16550A raises every 16 bytes; so the UART also has the registers of an RSA board, whose
2048-byte FIFO Linux finds when hyperlens adds `8250_base.probe_rsa=0x3f8` to the command line.
Writing 2 MB of text then takes 4.2 s instead of 6.3 s, about 470 KB/s. What's left is mostly
KVM trapping each byte in its own kernel, which is cheaper than an exit to hyperlens but not free,
and which the virtio console avoids.

### Booting the host's root

The kernel mounts the root itself (`root=hostroot rootfstype=virtiofs`), with no initramfs. Its
init is a script hyperlens writes into a directory of the run's own, in `$XDG_RUNTIME_DIR`,
which the root shows too; that directory is shared writable as well, and the exit status comes
back through it. The script loads overlayfs from the host's modules and moves the overlay onto
`/`, as `switch_root` does (the kernel refuses user namespaces, which bwrap and so Steam and
Flatpak need, to a process that's merely chrooted), names the guest as the host is (Steam's
saved login is the machine's), starts the host's udev, which loads the drivers the devices need (virtio_gpu,
psmouse, virtio_net) and describes them to libinput and Mesa, sets up the network card, and
starts the program with `setpriv`. Only the kinds of device a program uses are replayed through
udev: the host's rules for the rest can take a while, NFS's in particular, which waits ten
seconds for a mount on each new backing device and is masked. The guest resets when the
program ends, with the kernel's messages turned off first, so nothing follows its output.

## Goals and milestones

- **Outside-the-guest debugging.** Pause the vCPUs, read and write registers and guest memory,
  single-step.
- **Breakpoints the guest can't detect.** Hardware breakpoints and watchpoints live in debug
  registers KVM virtualizes, so the guest sees only its own values. Write-watching any memory
  range works by mapping those pages read-only to the guest and handling the write exits.
- **OS awareness (VM introspection).** Read the Linux kernel's own data structures from guest
  memory to list processes and break on things like "`bash` calls `open()`", all without code
  running inside the guest.

The milestones, all done:

1. **Hello guest.** Create a VM, enter 64-bit long mode (GDT, identity-mapped page tables), run a
   built-in program that prints through an emulated 16550 serial port, halt.
   *Done; verified on real KVM.*
2. **Boot Linux.** Load a `bzImage` with the x86 64-bit boot protocol, emulate the serial
   console, the PIT and an in-kernel interrupt controller, and boot to a shell on an initramfs.
   *Done; boots Linux 6.18 and 7.3 to `/init` in about half a second.*
3. **Debugger.** Pause and resume, registers and memory, single-step, software breakpoints and
   the four hardware breakpoints and watchpoints (`KVM_SET_GUEST_DEBUG`), through a GDB remote
   protocol server.
   *Done; gdb attaches to a running guest, and the guest's own `int3`s (kprobes) keep working.*
4. **Introspection.** Walk guest page tables to translate virtual addresses, find the kernel's
   task list, and show processes and their memory maps.
   *Done; symbols and struct layouts come from the guest kernel's own memory (kallsyms and BTF),
   tested on Linux 6.18 and 7.3 with KASLR and KPTI.*
5. **OS-aware breakpoints.** Break on a syscall from a named process, and watch writes to
   arbitrary guest memory ranges.
   *Done; system call breakpoints by name or PID, and gdb `watch` on any range (write-protected
   pages, which follow process memory when the guest moves it), on Linux 6.18 and 7.3.*
6. **Tracing.** Print a program's system calls with their arguments and results as the guest
   runs, without gdb, from the guest's first program on.
   *Done; `--trace`, with the argument names and types from the kernel's own metadata.*

Out of scope: snapshots or reverse execution, and page-level execute or read traps. Those need
control over AMD NPT or Intel EPT that mainline KVM doesn't give userspace.

## Source layout

| Path | What it does |
|---|---|
| `src/vm/mod.rs` | VM and vCPU creation (bare or PC machine), the exit loop, port I/O and MMIO dispatch, MSI delivery |
| `src/vm/crew.rs` | The threads running vCPUs 1 and up, and stopping them all when one stops |
| `src/vm/debug.rs` | Breakpoints, debug registers, guest-virtual memory, stopping running vCPUs |
| `src/vm/coalesced.rs` | KVM's coalesced I/O ring, which queues the UART's output bytes without exits |
| `src/vm/watch.rs` | Write watches by page protection: which watch a write hits, the memory slot layout |
| `src/vm/locked.rs` | Locked instructions on write-protected pages, which KVM emulates as plain writes, made atomic again |
| `src/debugger.rs` | Runs the VM with a gdb server and traces: connections, stop events, re-injection, stepping over hyperlens's own breakpoints, starting traces at boot |
| `src/gdb/` | GDB remote protocol: packet framing, the register layout, the command stub, and the client `hyperlens monitor` uses |
| `src/vmi/` | Introspection: page-table walker, kallsyms and BTF readers, maple tree, Linux model, `monitor` commands (with fault injection), the kernel browser's expressions and pages, kernel sealing (`--seal`) |
| `src/linux.rs` | The x86 64-bit boot protocol: setup header, zero page, e820 map, initrd placement, `screen_info` |
| `src/mptable.rs` | The MultiProcessor table telling the guest about its CPUs and IOAPIC |
| `src/x86.rs` | GDT encoding, identity-mapped page tables, long-mode control registers |
| `src/memory.rs` | Guest RAM as one anonymous mapping, shared by handles, with bounds-checked access; sealed memfds for memory other processes map |
| `src/framebuffer.rs` | A linear framebuffer outside RAM that Linux drives with simpledrm, and the host reads |
| `src/display.rs` | The window that shows the framebuffer, with the overlay over it, for `--display` and `hyperlens view`, and the mouse buttons held in it |
| `src/overlay.rs` | Lines, boxes, fills and text over the window's picture, in layers, scaled with it; `src/overlay/font.rs` is its 5x7 font |
| `src/lens.rs` | `--lens`: reads and writes a process's memory while the guest runs, serves the kernel browser's pages and watches, and takes shapes to draw, over a Unix socket |
| `src/browser.rs` | `hyperlens browse`: the kernel browser in a terminal, over the lens socket |
| `src/view.rs` | `--display-socket`: hands the framebuffer's memfd to `hyperlens view` over a Unix socket, and takes its keys and mouse back |
| `src/i8042.rs` | The PS/2 keyboard controller, its keyboard, which takes physical keys as Linux input codes, and its IntelliMouse |
| `src/pci.rs` | PCI bus: configuration mechanism #1, configuration space, BAR placement and decoding, the host bridge |
| `src/virtio/mod.rs` | virtio-pci transport: capabilities, common configuration, notifications, MSI-X |
| `src/virtio/notify.rs` | Notifications through ioeventfds and the thread that handles them |
| `src/virtio/queue.rs` | Split virtqueues: descriptor chains, available and used rings |
| `src/virtio/console.rs` | virtio console with one port, `hvc0` in Linux |
| `src/virtio/net.rs` | virtio network card, `eth0` in Linux, and its length-prefixed frame stream |
| `src/virtio/blk.rs` | virtio disk backed by a host file, `vda` in Linux |
| `src/virtio/gpu.rs` | virtio GPU with one scanout: its commands, resources, flushes and the cursor onto the screen's memfd, and the 2D backend |
| `src/virtio/gpu3d.rs` | `--virgl` and `--vulkan`: the 3D backend on virglrenderer, the thread that runs its commands and answers fenced ones, and the window blobs are mapped into |
| `src/virtio/virgl.rs` | virglrenderer, loaded with `dlopen`: its entry points and fence callbacks, Venus and blobs, and loading the Vulkan layer into its render server |
| `vklayer/src/lib.rs` | The Vulkan layer for virglrenderer's render server: fence waits on NVIDIA in slices of a millisecond, which wake on time |
| `src/virtio/fs.rs` | virtio-fs: the device's configuration, handing its queues to the vhost-user back end, and the thread passing its interrupts on |
| `src/virtio/vhost_user.rs` | The front end of the vhost-user protocol: features, the memory table, and each queue's rings and eventfds |
| `src/virtiofsd.rs` | `--share`: starts virtiofsd on a host directory, on a socket only hyperlens can reach |
| `src/hostrun.rs` | `hyperlens run`: finding the host's kernel, and the init that boots the host's root under an overlay and runs the program |
| `src/passt.rs` | `--net`: starts passt on the other end of the network card's cable, and the guest's addresses |
| `src/serial.rs` | 16550A UART on COM1 with a receive FIFO, interrupts and an RSA board's FIFO |
| `src/rtc.rs` | CMOS real-time clock showing the host's UTC time |
| `src/console.rs` | Raw terminal mode, the Ctrl-A escape, the terminal size and SIGWINCH |
| `scripts/mkinitramfs.py` | Builds a test initramfs from host binaries, no root needed |
| `scripts/mkdisk.py` | Builds a bootable ext4 disk image with the same files, no root needed |
| `scripts/doom.sh` | Builds fbDOOM and fetches Freedoom, then runs them in a guest, in a window |
| `scripts/doom-health.py` | Sets the health in a running fbDOOM with `hyperlens monitor write` |
| `scripts/assaultcube.sh` | Fetches AssaultCube and runs it in a guest, rendered by Mesa's llvmpipe or, with `--virgl`, the host's GPU, in a window |
| `scripts/lens.py` | A Python client for `--lens` |
| `scripts/assaultcube-esp.py` | Boxes AssaultCube's players in the window through the lens, with names and health, and aims at them on mouse 5 |
| `scripts/tf2-esp.py` | Boxes the players of a Team Fortress 2 game hosted locally (loopback only) in the window through the lens, with names and health |
| `scripts/guest-kernel.sh` | Picks the kernel for those two and checks it has the drivers they need built in |
| `scripts/kms-xrgb.c` | Preloaded into AssaultCube on the virtio GPU: makes its ARGB8888 framebuffers XRGB8888, which virtio_gpu shows |
| `scripts/demo-svg.py` | Writes `docs/demo.svg`, the animated session above, from a recorded transcript |
| `scripts/syscalls32.py` | Writes `src/vmi/syscalls32.rs`, the 32-bit system call names, from the kernel's UAPI header |
| `tests/guest/virgl-clear.c` | A virgl client without Mesa, which the virgl test builds and runs in the guest |
| `tests/guest/rootkit.c` | A kernel module that hooks the system call table the way rootkits do, for the seal's tests |
| `src/guest.rs` | The built-in test guest, 20 bytes of hand-assembled x86-64 |

## Tests

```sh
cargo test
```

The unit tests need no KVM. `tests/hello.rs` boots the test guest on real KVM and skips with a
note when `/dev/kvm` is missing; `tests/gdb.rs` drives the gdb server against it (breakpoints, a
watchpoint, a step and the exit). `tests/linux.rs` boots a real kernel when `HYPERLENS_KERNEL`
points at a bzImage:

```sh
HYPERLENS_KERNEL=/boot/vmlinuz-linux cargo test --release
```

Its tests cover:

- **Introspection:** every `monitor` command against a guest with KASLR and KPTI, compared with
  the guest's own `/proc`; rewriting a sleeping process's arguments with `hyperlens monitor`'s
  client and reading them back.
- **System call breakpoints:** bash's `execve` of `cat`, `cat`'s `openat` calls and bash's
  `write` by PID, checking the paths and `argv` in the hit messages.
- **Watches:** a buffer written with AVX and SSE stores, and the kernel's hostname with all four
  debug registers taken; a buffer that moves under a program, by copy-on-write after a `fork`
  and `MADV_DONTNEED`, followed there (or kept on its page when no debug register is free); and
  six tests counting with locked instructions (`cmpxchg`, `cmpxchg16b`, `inc`, `add`/`adc`,
  `sub`/`sbb`, and `xadd` from 16-bit code) on watched pages from two vCPUs at once, some across
  a page boundary, losing no count.
- **The seal:** enforced, with a static key flipped from the guest, its `text_poke` writes caught
  and let through with their symbols, bytes and task; and, where the guest kernel's build tree is
  in `/usr/lib/modules`, `tests/guest/rootkit.c` hooking the system call table, reported and,
  enforced, refused.
- **The kernel browser:** a guest with two vCPUs, KASLR and KPTI, through `monitor print`,
  `browse` and the lens: a process's name and mappings, the kernel's release, a per-CPU run queue
  and the task list; then watches on the host name, one write naming `nodename`, the shell and
  the code, and on `jiffies`, which only goes up.
- **Tracing and faults:** `cat` and the 32-bit `sys32`, traced from `cat`'s first `openat` on,
  then counted; faults injected into `mkdir`, `ls`'s `getdents64` and `sys32`'s calls through
  both ways into the kernel, not run; a renamed bash's children followed through `execve`, exits
  and a `SIGSEGV`; a descriptor passed with `sendmsg` and `recvmsg`; bash in `pselect6`.
- **The machine:** vCPUs as gdb threads, interrupting a busy guest, haltpoll on dedicated CPUs;
  the console following the terminal's size; 5 GiB of RAM with KASLR, the part past 3 GiB above
  4 GiB; the framebuffer, the kernel's messages on it and a viewer's mapping of it; the keyboard
  and mouse, with keys and movements kept apart; and the virtio GPU in 2D and with virgl
  (skipped where virglrenderer can't start).
- **Host integration**, where installed: virtiofsd sharing a read-only and a writable directory;
  `hyperlens run` on the host's kernel and root, as the user, in its directory, with its exit
  status and writes reaching only the `--rw` directory; passt, with a server on the host's
  loopback; and two disks read and written.

## License

MIT
