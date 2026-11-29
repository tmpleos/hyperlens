# Development

[← hyperlens](../README.md)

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
