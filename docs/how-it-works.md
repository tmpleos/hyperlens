# How it works

[← hyperlens](../README.md)

<p align="center">
  <img src="architecture.svg" width="100%" alt="hyperlens architecture: the guest runs on KVM; hyperlens's vCPU threads, devices, introspection and watch, seal and trace machinery sit in one host process; gdb, lens clients, a viewer window and the host GPU connect from outside">
</p>

## The machine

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
  <img src="memory-map.svg" width="100%" alt="Guest physical address space: 3 GiB of RAM from 0, the framebuffer at 0xd0000000, PCI BARs from 0xe0000000, then the rest of RAM from 4 GiB">
</p>

vCPU 0 boots the kernel; the others wait, in KVM, until the kernel starts them with INIT and
SIPI interrupts. Each vCPU has its own CPUID: its APIC ID, and a topology of one package with a
core per vCPU and one thread per core, in place of the host's. vCPU 0 runs on hyperlens's main
thread and every other vCPU on a thread of its own, each handling its own exits against the
devices they share. When one stops for the debugger, it kicks the others out of KVM_RUN, and
the debugger only sees the guest once all of them have stopped (gdb's all-stop mode). A stop
another vCPU reaches meanwhile is kept for the next time the guest would run, except a
breakpoint, which that vCPU hits again anyway.

## PCI and virtio

The PCI bus is configuration mechanism #1 on ports 0xcf8 and 0xcfc, a host bridge in slot 0, and
devices after it, whose memory BARs hyperlens places from 0xe0000000 up, as firmware would.
Devices are modern (virtio 1.x) virtio-pci: one BAR holds the common configuration, the
notification area, the device configuration and an MSI-X table. Without ACPI or an MP table
Linux leaves the IOAPIC alone and can't route a PCI interrupt line, so interrupts are MSI-X only,
sent with `KVM_SIGNAL_MSI` to the in-kernel local APIC; Linux takes one vector per queue. The
input thread writes received bytes straight into the guest's receive buffers, without stopping
the vCPU, so the queue indexes are read and written as atomics.

## Console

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

## Network card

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

## Disks and shared directories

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

## Screen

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

## GPU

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

## OpenGL (virgl)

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
backend doesn't fall back to (see [Running AssaultCube](games.md#running-assaultcube)).

## Vulkan (Venus)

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

## Viewing from another process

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

## Keyboard and mouse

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

## Serial port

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

## Booting the host's root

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
