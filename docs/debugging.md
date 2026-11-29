# Debugging

[← hyperlens](../README.md)

## Debugging with gdb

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

## Looking inside the guest kernel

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

## Browsing the kernel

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

### Watching fields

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

## Breaking on system calls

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

The arguments are shown as [traces](tracing.md#tracing-system-calls) show them, as far as they're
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

### 32-bit system calls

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

## Watching writes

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
