# Options

[← hyperlens](../README.md)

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
| `--gpu` | off | drive the screen with a virtio GPU (`/dev/dri/card0`, 2D) instead of the framebuffer (needs `--display` or `--display-socket`); see [GPU](how-it-works.md#gpu) |
| `--virgl` | off | the same GPU with 3D: the guest's OpenGL renders on the host's GPU through virglrenderer (needs `--display` or `--display-socket`) |
| `--vulkan` | off | `--virgl`, and the guest's Vulkan on the host's GPU too, through virglrenderer's Venus; the guest needs Mesa's venus driver (`vulkan-virtio`); see [Vulkan](how-it-works.md#vulkan-venus) |
| `--lens PATH` | off | a Unix socket on which a host program reads and writes a process's memory as the guest runs, and draws over the window; see [Drawing over the screen from the host](lens.md#drawing-over-the-screen-from-the-host). `hyperlens browse PATH` browses the kernel and watches its fields through it: see [Browsing the kernel](debugging.md#browsing-the-kernel) |

**Network, disks and directories**

| Option | Default | Meaning |
|---|---|---|
| `--net` | off | give the guest a virtio network card (`eth0`) connected to the host's network through [passt](https://passt.top), which has to be installed; see [Networking](guest.md#networking) |
| `--disk FILE[:ro]` | none | give the guest a virtio disk holding FILE's contents (`/dev/vda`, then `vdb`, ... when repeated), read-only with `:ro`; without `--initrd` the guest boots from the first one; see [Disks](guest.md#disks) |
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
| `--inject CALLS:FAULT[:when=W]` | none | make system calls fail (`error=ERRNO`) or return a value (`retval=N`) without running them, for the processes `--trace-process` names; repeatable; see [Injecting faults](tracing.md#injecting-faults) |

**Sealing**

| Option | Default | Meaning |
|---|---|---|
| `--seal` | off | write-protect the booted kernel's code, read-only data (with the system call table) and IDT under its page tables, and report every write there, kernel patching or rootkit; see [Sealing the kernel against rootkits](sealing.md#sealing-the-kernel-against-rootkits) |
| `--seal-out FILE` | terminal | write the seal's reports to FILE instead of between the console output |
| `--seal-enforce` | off | `--seal`, and refuse the writes too, except the kernel's own `text_poke`; see [Refusing writes](sealing.md#refusing-writes) |

**`hyperlens run` also takes**


| Option | Default | Meaning |
|---|---|---|
| `--gui` | off | run the program in a sway session on a 3D GPU (`--virgl`), in a window, 1280x800 unless `--screen` says otherwise |
| `--rw DIR` | none | make a host directory writable to the guest, at its own path; repeatable |
| `--kernel FILE` | running kernel | boot another bzImage, whose modules are in the host's `/usr/lib/modules` |

Its guest has 2048 MiB and up to 4 vCPUs unless `--mem` and `--cpus` say otherwise.
