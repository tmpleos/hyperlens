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

Compared with QEMU's gdb stub, which gives raw registers and memory, hyperlens reads the guest
kernel's own data structures, so gdb can break on "`bash` calls `open()`", watch any range of
memory, and trace system calls without the program seeing it.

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
  [`watch` on ranges of any length](docs/debugging.md#watching-writes), and
  [breakpoints on a named process's system calls](docs/debugging.md#breaking-on-system-calls).
- **Reads the kernel's own data structures** with no symbol files or guest agent: processes,
  memory maps, and a [live, typed kernel browser](docs/debugging.md#browsing-the-kernel), from kallsyms and BTF.
- **Traces system calls** like `strace`, but invisible to the program, and
  [makes them fail](docs/tracing.md#injecting-faults).
- **Seals the kernel against rootkits**: [reports, or refuses](docs/sealing.md#sealing-the-kernel-against-rootkits),
  writes to its code, read-only data and IDT, from under the guest's own page tables.
- **Lets host programs read and write a process's memory and draw over the screen** while the
  guest runs ([the lens](docs/lens.md#drawing-over-the-screen-from-the-host)), shown on
  [Doom](docs/games.md#running-doom), [AssaultCube](docs/games.md#running-assaultcube) and
  [Team Fortress 2](docs/games.md#running-team-fortress-2).

## Tested on, and limits

> **Status: early.**

- **Tested:** real KVM on AMD SVM (Zen 3), Linux 6.18 and 7.3 guests, KASLR and KPTI on. Not tested
  on Intel VT-x.
- **Out of scope:** snapshots and reverse execution, and page-level execute or read traps, which
  need control over AMD NPT or Intel EPT that mainline KVM doesn't give userspace.
- **Deliberately small machine:** no ACPI, a PCI bus with virtio devices, one package of vCPUs.
  [How it works](docs/how-it-works.md) has the details, and
  [Goals and milestones](docs/development.md#goals-and-milestones) what's done.

## Documentation

| | |
|---|---|
| [Setting up the guest](docs/guest.md) | your own programs, networking, disks |
| [Debugging](docs/debugging.md) | gdb, the kernel's data structures, the kernel browser, system call breakpoints, watching writes |
| [Tracing and fault injection](docs/tracing.md) | `strace`-like traces that the program can't see, and making calls fail |
| [Sealing the kernel](docs/sealing.md) | reporting or refusing writes to kernel code, read-only data and the IDT |
| [The lens](docs/lens.md) | host programs reading guest memory and drawing over the screen |
| [Games](docs/games.md) | Doom, AssaultCube, Team Fortress 2 |
| [Options](docs/options.md) | every command-line option |
| [How it works](docs/how-it-works.md) | the machine, virtio, GPU, Vulkan, booting the host's root |
| [Development](docs/development.md) | goals and milestones, source layout, tests |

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
Vulkan layer `--vulkan` uses (see [Vulkan](docs/how-it-works.md#vulkan-venus)); the examples below call it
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
  fullscreen. `--vulkan` gives the program Vulkan as well ([Venus](docs/how-it-works.md#vulkan-venus)), which games
  that have no OpenGL renderer and Proton's DXVK need; see
  [Running Team Fortress 2](docs/games.md#running-team-fortress-2) for a game through Steam. With `--gpu`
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

How the guest boots the host's root is in [How it works](docs/how-it-works.md#booting-the-hosts-root).

## License

MIT
