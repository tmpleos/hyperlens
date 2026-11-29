//! Boots a real Linux kernel to userspace under KVM.
//!
//! Needs a bzImage in `HYPERLENS_KERNEL` (for example `/boot/vmlinuz-linux`) and skips without one.
//! The initramfs comes from `HYPERLENS_INITRD`, or is built with `scripts/mkinitramfs.py`.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use hyperlens::debugger::{self, Outcome, Start};
use hyperlens::framebuffer::Mode;
use hyperlens::gdb::client;
use hyperlens::gdb::packet::{Decoder, Incoming, encode, from_hex};
use hyperlens::i8042::{BUTTON_LEFT, Motion};
use hyperlens::lens::{self, Client};
use hyperlens::passt::{self, Passt};
use hyperlens::serial::LINUX_PROBE_RSA;
use hyperlens::view;
use hyperlens::virtio::console::LINUX_CONSOLE;
use hyperlens::virtio::net::DEFAULT_MAC;
use hyperlens::vm::{Acceleration, Cpus, ExitReason, Machine, Vm};
use hyperlens::vmi::monitor::is_failure;
use vmm_sys_util::tempdir::TempDir;

const MARKER: &str = "hyperlens-test: init ran on ";
const TIMEOUT: Duration = Duration::from_secs(60);

/// Ends the whole test binary if its test is still running after `TIMEOUT`: a hung vCPU can't be
/// interrupted from the test. Dropping it at the end of the test calls it off, so a watchdog
/// only ever fires for its own test and the message names the test that hung.
struct Watchdog {
    _done: mpsc::Sender<()>,
}

/// Starts a watchdog for test `name`; when it fires it shows the end of `console`, if given.
fn watchdog(name: &str, console: Option<SharedBuf>) -> Watchdog {
    let (done, finished) = mpsc::channel();
    let name = name.to_owned();
    std::thread::spawn(move || {
        if finished.recv_timeout(TIMEOUT) != Err(RecvTimeoutError::Timeout) {
            return;
        }
        let text = console.map(|c| c.text()).unwrap_or_default();
        let tail = &text[text.floor_char_boundary(text.len().saturating_sub(3000))..];
        // Straight to stderr: the test harness keeps what `eprintln!` prints, and `exit` would
        // throw it away.
        let _ = writeln!(io::stderr(), "{name}: still running after {TIMEOUT:?}; console:\n{tail}");
        std::process::exit(1);
    });
    Watchdog { _done: done }
}

/// Built once per test run: the tests run in parallel and would otherwise race on the file.
fn initrd() -> PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        if let Some(path) = std::env::var_os("HYPERLENS_INITRD") {
            return path.into();
        }
        let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join("initramfs.cpio");
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/mkinitramfs.py");
        let status = Command::new(script).arg(&out).status().expect("run mkinitramfs.py");
        assert!(status.success(), "mkinitramfs.py failed");
        out
    })
    .clone()
}

#[test]
fn linux_boots_to_init_and_resets() {
    let Some(kernel) = std::env::var_os("HYPERLENS_KERNEL") else {
        eprintln!("skipping linux_boots_to_init_and_resets: set HYPERLENS_KERNEL to a bzImage");
        return;
    };
    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping linux_boots_to_init_and_resets: /dev/kvm not available");
        return;
    }
    let kernel = std::fs::read(&kernel).expect("read HYPERLENS_KERNEL");
    let initrd = std::fs::read(initrd()).expect("read initramfs");

    let _watchdog = watchdog("linux_boots_to_init_and_resets", None);

    for virtio in [false, true] {
        let mut vm = Vm::new(Machine::Pc, 512 << 20, Vec::new()).expect("create VM");
        let console = if virtio { LINUX_CONSOLE } else { "console=ttyS0" };
        if virtio {
            vm.add_virtio_console().expect("add the virtio console");
        }
        let cmdline = format!("{console} reboot=k panic=1 {LINUX_PROBE_RSA} hyperlens.test");
        vm.load_linux(&kernel, Some(&initrd), &cmdline).expect("load kernel");
        let reason = vm.run().expect("run guest");

        let out = vm.with_console_output(|out| String::from_utf8_lossy(out).into_owned());
        assert_eq!(reason, ExitReason::Reset, "{console}; console output:\n{out}");
        assert!(out.contains(MARKER), "{console}: init never ran; console output:\n{out}");
        let tty = if virtio { "hvc0" } else { "ttyS0" };
        let on_tty = out.lines().any(|l| l.trim_end().ends_with(&format!(", console {tty}")));
        assert!(on_tty, "init's console isn't {tty}:\n{out}");
    }
}

/// The guest reads and writes a disk, which the host sees in the file behind it, and can't write
/// one that's read-only.
#[test]
fn guest_reads_and_writes_its_disks() {
    let name = "guest_reads_and_writes_its_disks";
    let Some(kernel) = std::env::var_os("HYPERLENS_KERNEL") else {
        eprintln!("skipping {name}: set HYPERLENS_KERNEL to a bzImage");
        return;
    };
    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping {name}: /dev/kvm not available");
        return;
    }
    let console = SharedBuf::default();
    let _watchdog = watchdog(name, Some(console.clone()));
    let dir = TempDir::new().expect("make a directory");
    let path = |n: &str| dir.as_path().join(n);
    let mut contents = vec![0u8; 1 << 20];
    contents[..15].copy_from_slice(b"from-the-host!\n");
    std::fs::write(path("rw.img"), &contents).unwrap();
    std::fs::write(path("ro.img"), &contents[..4096]).unwrap();
    let open = |n: &str, write: bool| {
        std::fs::OpenOptions::new().read(true).write(write).open(path(n)).unwrap()
    };

    let command = "head -c 15 /dev/vda && \
         echo -n from-the-guest | dd of=/dev/vda bs=512 seek=1 conv=sync,fsync status=none && \
         echo \"vda $(cat /sys/block/vda/size) sectors, serial $(cat /sys/block/vda/serial)\" && \
         echo \"vdb ro=$(cat /sys/block/vdb/ro) $(head -c 14 /dev/vdb)\" && \
         ! echo x 2>/dev/null >/dev/vdb";
    let hex: String = command.bytes().map(|b| format!("{b:02x}")).collect();
    let mut vm = Vm::new(Machine::Pc, 512 << 20, console.clone()).expect("create VM");
    vm.add_virtio_console().expect("add the virtio console");
    vm.add_virtio_blk(open("rw.img", true), false).expect("add vda");
    vm.add_virtio_blk(open("ro.img", false), true).expect("add vdb");
    let cmdline =
        format!("{LINUX_CONSOLE} reboot=k panic=1 {LINUX_PROBE_RSA} quiet hyperlens.run={hex}");
    let kernel = std::fs::read(&kernel).expect("read HYPERLENS_KERNEL");
    let initrd = std::fs::read(initrd()).expect("read initramfs");
    vm.load_linux(&kernel, Some(&initrd), &cmdline).expect("load kernel");
    let reason = vm.run().expect("run guest");
    let out = console.text();
    assert_eq!(reason, ExitReason::Reset, "{out}");
    assert!(out.contains("from-the-host!"), "{out}");
    assert!(out.contains("vda 2048 sectors, serial hyperlens1"), "{out}");
    assert!(out.contains("vdb ro=1 from-the-host!"), "{out}");
    assert!(out.contains("the command exited with status 0"), "{out}");
    let written = std::fs::read(path("rw.img")).unwrap();
    assert_eq!(&written[512..526], b"from-the-guest");
    assert!(written[526..1024].iter().all(|&b| b == 0), "padded to a sector");
    assert_eq!(&written[..15], b"from-the-host!\n");
    assert_eq!(std::fs::read(path("ro.img")).unwrap(), &contents[..4096]);
}

/// With a network card and passt, the guest reaches a server on the host's loopback through
/// its gateway, and the conversation goes both ways.
#[test]
fn guest_talks_to_the_host_through_passt() {
    let name = "guest_talks_to_the_host_through_passt";
    let Some(kernel_path) = std::env::var_os("HYPERLENS_KERNEL") else {
        eprintln!("skipping {name}: set HYPERLENS_KERNEL to a bzImage");
        return;
    };
    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping {name}: /dev/kvm not available");
        return;
    }
    let (passt, cable) = match Passt::start("passt") {
        Ok(started) => started,
        Err(e) => {
            eprintln!("skipping {name}: {e}");
            return;
        }
    };
    let console = SharedBuf::default();
    let _watchdog = watchdog(name, Some(console.clone()));
    // An initramfs of its own, with the network modules for this kernel.
    let initrd = Path::new(env!("CARGO_TARGET_TMPDIR")).join("initramfs-net.cpio");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/mkinitramfs.py");
    let status = Command::new(script).arg(&initrd).arg("--net").arg(&kernel_path).status();
    assert!(status.expect("run mkinitramfs.py").success(), "mkinitramfs.py --net failed");

    let listener = TcpListener::bind("127.0.0.1:0").expect("listen on the host");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("the guest connects");
        let mut line = String::new();
        let mut byte = [0u8];
        while stream.read(&mut byte).expect("read from the guest") == 1 && byte[0] != b'\n' {
            line.push(byte[0] as char);
        }
        stream.write_all(format!("host heard: {line}\n").as_bytes()).expect("answer");
        line
    });
    let command = format!(
        "exec 3<>/dev/tcp/{}/{port} && echo hello-from-guest >&3 && read -r reply <&3 && \
         echo \"reply: $reply\"",
        passt::GATEWAY
    );
    let hex: String = command.bytes().map(|b| format!("{b:02x}")).collect();
    let mut vm = Vm::new(Machine::Pc, 512 << 20, console.clone()).expect("create VM");
    vm.add_virtio_console().expect("add the virtio console");
    vm.add_virtio_net(cable, DEFAULT_MAC).expect("add the network card");
    let cmdline = format!(
        "{LINUX_CONSOLE} reboot=k panic=1 {LINUX_PROBE_RSA} quiet {} hyperlens.run={hex}",
        passt::linux_option()
    );
    let kernel = std::fs::read(&kernel_path).expect("read HYPERLENS_KERNEL");
    let initrd = std::fs::read(initrd).expect("read initramfs");
    vm.load_linux(&kernel, Some(&initrd), &cmdline).expect("load kernel");
    let reason = vm.run().expect("run guest");
    let out = console.text();
    assert_eq!(reason, ExitReason::Reset, "{out}");
    assert_eq!(server.join().unwrap(), "hello-from-guest", "{out}");
    assert!(out.contains("reply: host heard: hello-from-guest"), "{out}");
    assert!(out.contains("the command exited with status 0"), "{out}");
    drop(passt);
}

/// The virtio console tells the guest the terminal's size, at boot and when it changes, and
/// the program in the foreground gets SIGWINCH.
#[test]
fn guest_follows_the_terminal_size() {
    let Some(guest) = traced_guest("guest_follows_the_terminal_size") else { return };
    let console = SharedBuf::default();
    let command = "stty size; trap 'stty size; exit 0' WINCH; echo resize-me; \
                   while :; do sleep 0.05; done";
    let hex: String = command.bytes().map(|b| format!("{b:02x}")).collect();
    let mut vm = Vm::new(Machine::Pc, 512 << 20, console.clone()).expect("create VM");
    vm.add_virtio_console().expect("add the virtio console");
    let input = vm.console_input();
    input.resize(100, 30).expect("set the size");
    let cmdline =
        format!("{LINUX_CONSOLE} reboot=k panic=1 {LINUX_PROBE_RSA} quiet hyperlens.run={hex}");
    vm.load_linux(&guest.kernel, Some(&guest.initrd), &cmdline).expect("load kernel");
    let resizer = {
        let console = console.clone();
        std::thread::spawn(move || {
            console.wait_for(0, "resize-me\r\n");
            input.resize(77, 22).expect("resize");
        })
    };
    let reason = vm.run().expect("run guest");
    resizer.join().unwrap();
    let out = console.text();
    assert_eq!(reason, ExitReason::Reset, "{out}");
    let sizes: Vec<&str> =
        out.lines().map(str::trim_end).filter(|l| *l == "30 100" || *l == "22 77").collect();
    assert_eq!(sizes, ["30 100", "22 77"], "{out}");
    assert!(out.contains("the command exited with status 0"), "{out}");
}

/// The guest gets a framebuffer it can draw in through `/dev/fb0`, and the host sees what it
/// draws.
#[test]
fn guest_draws_in_the_framebuffer() {
    let Some(guest) = traced_guest("guest_draws_in_the_framebuffer") else { return };
    const PICTURE: &str = "hyperlens framebuffer";
    // DRM's emulated fbdev draws in a shadow buffer and copies it to the framebuffer only while
    // a mode is set, which no one has done yet: fbcon defers taking over the screen until
    // something prints on it. Setting a sysfs attribute sets the mode, even to the same value.
    // The copy happens a moment after the write, so the guest waits before it ends.
    let command = format!(
        "cd /sys/class/graphics/fb0 && \
         echo \"fb0: $(cat virtual_size) stride $(cat stride) bpp $(cat bits_per_pixel)\" && \
         echo 32 > bits_per_pixel && \
         printf '{PICTURE}' | dd of=/dev/fb0 bs=2560 seek=200 conv=notrunc status=none && \
         sleep 0.3 || dmesg | grep -iE 'fb|drm|vesa|screen'"
    );
    let hex: String = command.bytes().map(|b| format!("{b:02x}")).collect();
    let console = SharedBuf::default();
    let mut vm = Vm::new(Machine::Pc, 512 << 20, console.clone()).expect("create VM");
    vm.add_virtio_console().expect("add the virtio console");
    let fb = vm.add_framebuffer(Mode::new(640, 400).unwrap()).expect("add the framebuffer");
    let cmdline =
        format!("{LINUX_CONSOLE} reboot=k panic=1 {LINUX_PROBE_RSA} quiet hyperlens.run={hex}");
    vm.load_linux(&guest.kernel, Some(&guest.initrd), &cmdline).expect("load kernel");
    let reason = vm.run().expect("run guest");
    let out = console.text();
    assert_eq!(reason, ExitReason::Reset, "{out}");
    assert!(out.contains("fb0: 640,400 stride 2560 bpp 32"), "{out}");
    assert!(out.contains("the command exited with status 0"), "{out}");
    let mut drawn = [0; PICTURE.len()];
    fb.read_at(200 * 2560, &mut drawn).unwrap();
    assert_eq!(String::from_utf8_lossy(&drawn), PICTURE, "{out}");
}

/// virtio_gpu, from the initramfs `mkinitramfs.py --gpu` builds, makes the virtio GPU a DRM
/// device whose preferred mode is the screen's size, and what the guest draws in its emulated
/// fbdev reaches the screen through transfers and flushes.
#[test]
fn guest_draws_through_the_virtio_gpu() {
    let name = "guest_draws_through_the_virtio_gpu";
    let Some(kernel_path) = std::env::var_os("HYPERLENS_KERNEL") else {
        eprintln!("skipping {name}: set HYPERLENS_KERNEL to a bzImage");
        return;
    };
    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping {name}: /dev/kvm not available");
        return;
    }
    let console = SharedBuf::default();
    let _watchdog = watchdog(name, Some(console.clone()));
    let initrd = Path::new(env!("CARGO_TARGET_TMPDIR")).join("initramfs-gpu.cpio");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/mkinitramfs.py");
    let status = Command::new(script).arg(&initrd).arg("--gpu").arg(&kernel_path).status();
    assert!(status.expect("run mkinitramfs.py").success(), "mkinitramfs.py --gpu failed");
    // Five pixels; the device shows their fourth bytes, which XRGB leaves unused, as 0.
    const PICTURE: &str = "hyperlens virtio-gpu";
    // As with the framebuffer, setting a sysfs attribute sets the mode, and the copy (here a
    // transfer and a flush) happens a moment after the write.
    let command = format!(
        "echo modes: $(head -2 /sys/class/drm/card*-Virtual-1/modes) end && \
         cd /sys/class/graphics/fb0 && \
         echo \"fb0: $(cat name) $(cat virtual_size) stride $(cat stride)\" && \
         echo 32 > bits_per_pixel && \
         printf '{PICTURE}' | dd of=/dev/fb0 bs=2560 seek=200 conv=notrunc status=none && \
         sleep 0.3 || dmesg | grep -iE 'virtio|drm|fb'"
    );
    let hex: String = command.bytes().map(|b| format!("{b:02x}")).collect();
    let mut vm = Vm::new(Machine::Pc, 512 << 20, console.clone()).expect("create VM");
    vm.add_virtio_console().expect("add the virtio console");
    let screen =
        vm.add_virtio_gpu(Mode::new(640, 400).unwrap(), Acceleration::None).expect("add the GPU");
    let cmdline =
        format!("{LINUX_CONSOLE} reboot=k panic=1 {LINUX_PROBE_RSA} quiet hyperlens.run={hex}");
    let kernel = std::fs::read(&kernel_path).expect("read HYPERLENS_KERNEL");
    let initrd = std::fs::read(initrd).expect("read initramfs");
    vm.load_linux(&kernel, Some(&initrd), &cmdline).expect("load kernel");
    let reason = vm.run().expect("run guest");
    let out = console.text();
    assert_eq!(reason, ExitReason::Reset, "{out}");
    assert!(out.contains("modes: 640x400 "), "the preferred mode first\n{out}");
    assert!(out.contains("fb0: virtio_gpudrmfb 640,400 stride 2560"), "{out}");
    assert!(out.contains("the command exited with status 0"), "{out}");
    let mut drawn = [0; PICTURE.len()];
    screen.read_at(200 * 2560, &mut drawn).unwrap();
    let expected: Vec<u8> =
        PICTURE.bytes().enumerate().map(|(i, b)| if i % 4 == 3 { 0 } else { b }).collect();
    assert_eq!(drawn.to_vec(), expected, "{out}");
}

/// With virgl the GPU runs the guest's command streams on the host's GPU: a client without
/// Mesa (`tests/guest/virgl-clear.c`) clears a render target there and writes four pixels into
/// its corner, reads it back, and shows it with KMS, which reads it back onto the screen the
/// same way up. Skipped where virglrenderer can't start, such as on a host without a GPU.
#[test]
fn guest_renders_on_the_host_gpu_with_virgl() {
    let name = "guest_renders_on_the_host_gpu_with_virgl";
    let Some(kernel_path) = std::env::var_os("HYPERLENS_KERNEL") else {
        eprintln!("skipping {name}: set HYPERLENS_KERNEL to a bzImage");
        return;
    };
    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping {name}: /dev/kvm not available");
        return;
    }
    let console = SharedBuf::default();
    let mut vm = Vm::new(Machine::Pc, 512 << 20, console.clone()).expect("create VM");
    vm.add_virtio_console().expect("add the virtio console");
    let screen = match vm.add_virtio_gpu(Mode::new(640, 400).unwrap(), Acceleration::OpenGl) {
        Ok(screen) => screen,
        Err(e) => {
            eprintln!("skipping {name}: {e}");
            return;
        }
    };
    let _watchdog = watchdog(name, Some(console.clone()));
    let tmp = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let client = tmp.join("virgl-clear");
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/guest/virgl-clear.c");
    let status = Command::new("cc").arg("-O2").arg("-o").arg(&client).arg(&source).status();
    assert!(status.expect("run cc").success(), "cc virgl-clear.c failed");
    let initrd = tmp.join("initramfs-virgl.cpio");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/mkinitramfs.py");
    let status = Command::new(script)
        .arg(&initrd)
        .arg("--gpu")
        .arg(&kernel_path)
        .arg("--add")
        .arg(&client)
        .status();
    assert!(status.expect("run mkinitramfs.py").success(), "mkinitramfs.py --gpu failed");
    let hex: String = "virgl-clear".bytes().map(|b| format!("{b:02x}")).collect();
    let cmdline =
        format!("{LINUX_CONSOLE} reboot=k panic=1 {LINUX_PROBE_RSA} quiet hyperlens.run={hex}");
    let kernel = std::fs::read(&kernel_path).expect("read HYPERLENS_KERNEL");
    let initrd = std::fs::read(initrd).expect("read initramfs");
    vm.load_linux(&kernel, Some(&initrd), &cmdline).expect("load kernel");
    // The screen while the client holds it; it goes back to fbcon's when the client ends.
    // The screen shows the picture only once the host has run the SET_SCANOUT and the
    // RESOURCE_FLUSH. virtio_gpu doesn't fence those for a buffer that isn't dumb, so SETCRTC
    // can return, and "shown" come out, first. Watch the screen until it shows the picture, for
    // as long as the client keeps it there.
    // The fourth byte, unused, is left out: a whole-screen picture is read back onto the
    // screen as the GPU has it.
    const SHOWN: [u32; 5] = [0x00ff_0000, 0x00ff_0033, 0x0000_80ff, 0x0000_80ff, 0x0000_80ff];
    let looker = {
        let console = console.clone();
        std::thread::spawn(move || {
            console.wait_for(0, "shown\r\n");
            let pixel = |x: usize, y: usize| {
                let mut px = [0; 4];
                screen.read_at((y * 640 + x) * 4, &mut px).unwrap();
                u32::from_le_bytes(px) & 0x00ff_ffff
            };
            let deadline = Instant::now() + Duration::from_secs(1);
            loop {
                let shown = [pixel(0, 0), pixel(3, 0), pixel(4, 0), pixel(0, 1), pixel(639, 399)];
                if shown == SHOWN || Instant::now() >= deadline {
                    return shown;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        })
    };
    let reason = vm.run().expect("run guest");
    let out = console.text();
    assert_eq!(reason, ExitReason::Reset, "{out}");
    assert!(out.contains("3d=1\r\nvirgl2 caps max_version=2\r\n"), "{out}");
    // B8G8R8X8, read as little-endian u32s: the clear colour is 0080ff (no red, half green,
    // full blue), and the pixels written into the corner red, with 0, 0x11, 0x22, 0x33 blue.
    assert!(out.contains("read back: 00ff0000 00ff0033 ff0080ff ff0080ff ff0080ff"), "{out}");
    assert!(out.contains("the command exited with status 0"), "{out}");
    let shown = looker.join().expect("look at the screen");
    assert_eq!(shown, SHOWN, "{out}");
}

/// With `console=tty0` the kernel's messages appear on the framebuffer, as `--display` shows
/// them, and a viewer connected the way `hyperlens view` connects sees them in its own mapping.
#[test]
fn kernel_messages_appear_on_the_framebuffer() {
    let Some(guest) = traced_guest("kernel_messages_appear_on_the_framebuffer") else { return };
    let console = SharedBuf::default();
    let mut vm = Vm::new(Machine::Pc, 512 << 20, console.clone()).expect("create VM");
    vm.add_virtio_console().expect("add the virtio console");
    let fb = vm.add_framebuffer(Mode::new(640, 400).unwrap()).expect("add the framebuffer");
    let dir = TempDir::new().expect("temporary directory");
    let socket = dir.as_path().join("screen");
    let _server = view::serve(&socket, fb.clone(), |_, _| {}, |_| {}).expect("serve the screen");
    let viewer = view::connect(&socket).expect("connect a viewer");
    let cmdline =
        format!("console=tty0 {LINUX_CONSOLE} reboot=k panic=1 {LINUX_PROBE_RSA} hyperlens.test");
    vm.load_linux(&guest.kernel, Some(&guest.initrd), &cmdline).expect("load kernel");
    let reason = vm.run().expect("run guest");
    let out = console.text();
    assert_eq!(reason, ExitReason::Reset, "{out}");
    // fbcon draws the text in the top rows. Count the lit pixels in the first 16, a line of
    // text in its 8x16 font.
    for (who, fb) in [("hyperlens", &fb), ("the viewer", &viewer.framebuffer)] {
        let mut frame = vec![0; 2560 * 400];
        fb.read(&mut frame);
        let lit = frame[..2560 * 16].chunks_exact(4).filter(|px| px[..3] != [0, 0, 0]).count();
        assert!(lit > 100, "{who}: {lit} pixels lit in the first line of text\n{out}");
    }
}

/// The guest finds the keyboard, and keys pressed on it from the host come out of
/// `/dev/input/event0` with the same Linux key codes.
#[test]
fn guest_reads_keys_from_its_keyboard() {
    let Some(guest) = traced_guest("guest_reads_keys_from_its_keyboard") else { return };
    const KEY_A: u16 = 30;
    const KEY_UP: u16 = 103;
    // The reader opens the device before the host is told to type: keys before that are lost.
    let command = "grep -A4 'AT Translated' /proc/bus/input/devices; \
                   timeout 1.5 cat /dev/input/event0 > /tmp/ev & sleep 0.3; echo type-now; wait; \
                   od -An -tu2 -w24 -v /tmp/ev";
    let hex: String = command.bytes().map(|b| format!("{b:02x}")).collect();
    let console = SharedBuf::default();
    let mut vm = Vm::new(Machine::Pc, 512 << 20, console.clone()).expect("create VM");
    vm.add_virtio_console().expect("add the virtio console");
    let keyboard = vm.add_keyboard().expect("add the keyboard");
    let cmdline =
        format!("{LINUX_CONSOLE} reboot=k panic=1 {LINUX_PROBE_RSA} quiet hyperlens.run={hex}");
    vm.load_linux(&guest.kernel, Some(&guest.initrd), &cmdline).expect("load kernel");
    let typist = {
        let console = console.clone();
        std::thread::spawn(move || {
            console.wait_for(0, "type-now\r\n");
            for (code, pressed) in [(KEY_A, true), (KEY_A, false), (KEY_UP, true), (KEY_UP, false)]
            {
                assert!(keyboard.key(code, pressed).expect("press a key"));
            }
        })
    };
    let started = Instant::now();
    let reason = vm.run().expect("run guest");
    typist.join().unwrap();
    let out = console.text();
    assert_eq!(reason, ExitReason::Reset, "{out}");
    assert!(out.contains("N: Name=\"AT Translated Set 2 keyboard\""), "{out}");
    assert!(out.contains("P: Phys=isa0060/serio0/input0"), "{out}");
    // struct input_event in u16s: the time (8), type, code, and the value's low half.
    let keys: Vec<(u16, u16)> = out
        .lines()
        .map(|line| line.split_whitespace().filter_map(|n| n.parse().ok()).collect::<Vec<u16>>())
        .filter(|event| event.len() == 12 && event[8] == 1) // EV_KEY
        .map(|event| (event[9], event[10]))
        .collect();
    assert_eq!(keys, [(KEY_A, 1), (KEY_A, 0), (KEY_UP, 1), (KEY_UP, 0)], "{out}");
    // Probing the mouse port, had it gone unanswered, would take seconds.
    assert!(started.elapsed() < Duration::from_secs(5), "took {:?}\n{out}", started.elapsed());
}

/// psmouse, from the initramfs `mkinitramfs.py --mouse` builds, finds the mouse behind the
/// keyboard controller, and what the host does with it comes out of its event device.
#[test]
fn guest_reads_its_mouse() {
    let name = "guest_reads_its_mouse";
    let Some(kernel_path) = std::env::var_os("HYPERLENS_KERNEL") else {
        eprintln!("skipping {name}: set HYPERLENS_KERNEL to a bzImage");
        return;
    };
    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping {name}: /dev/kvm not available");
        return;
    }
    let console = SharedBuf::default();
    let _watchdog = watchdog(name, Some(console.clone()));
    let initrd = Path::new(env!("CARGO_TARGET_TMPDIR")).join("initramfs-mouse.cpio");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/mkinitramfs.py");
    let status = Command::new(script).arg(&initrd).arg("--mouse").arg(&kernel_path).status();
    assert!(status.expect("run mkinitramfs.py").success(), "mkinitramfs.py --mouse failed");
    // The mouse's event device is the one psmouse's input device has, once its probe, which
    // goes on after insmod returns, is done.
    let command = "until ev=$(ls -d /sys/devices/platform/i8042/serio1/input/input*/event* \
                     2>/dev/null | head -1); [ -n \"$ev\" ]; do sleep 0.01; done; \
                   grep -A5 PS/2 /proc/bus/input/devices; \
                   timeout 1.5 cat /dev/input/${ev##*/} > /tmp/ev & sleep 0.3; echo move-now; \
                   wait; od -An -td2 -w24 -v /tmp/ev";
    let hex: String = command.bytes().map(|b| format!("{b:02x}")).collect();
    let mut vm = Vm::new(Machine::Pc, 512 << 20, console.clone()).expect("create VM");
    vm.add_virtio_console().expect("add the virtio console");
    let mouse = vm.add_keyboard().expect("add the keyboard and mouse");
    let cmdline =
        format!("{LINUX_CONSOLE} reboot=k panic=1 {LINUX_PROBE_RSA} quiet hyperlens.run={hex}");
    let kernel = std::fs::read(&kernel_path).expect("read HYPERLENS_KERNEL");
    let initrd = std::fs::read(initrd).expect("read initramfs");
    vm.load_linux(&kernel, Some(&initrd), &cmdline).expect("load kernel");
    let hand = {
        let console = console.clone();
        std::thread::spawn(move || {
            console.wait_for(0, "move-now\r\n");
            // Right 5 and up 3, a notch away on the wheel, then a click.
            for motion in [
                Motion { dx: 5, dy: -3, wheel: 1, buttons: 0 },
                Motion { buttons: BUTTON_LEFT, ..Motion::default() },
                Motion::default(),
            ] {
                assert!(mouse.mouse(motion).expect("move the mouse"));
            }
        })
    };
    let started = Instant::now();
    let reason = vm.run().expect("run guest");
    hand.join().unwrap();
    let out = console.text();
    assert_eq!(reason, ExitReason::Reset, "{out}");
    assert!(out.contains("N: Name=\"ImPS/2 Generic Wheel Mouse\""), "{out}");
    // struct input_event in i16s: the time (8), type, code, and the value's low half.
    let events: Vec<(i16, i16, i16)> = out
        .lines()
        .map(|line| line.split_whitespace().filter_map(|n| n.parse().ok()).collect::<Vec<i16>>())
        .filter(|event| event.len() == 12 && (event[8] == 1 || event[8] == 2)) // EV_KEY, EV_REL
        .map(|event| (event[8], event[9], event[10]))
        .collect();
    const BTN_LEFT: i16 = 0x110;
    // REL_WHEEL (psmouse reports it first), REL_X, REL_Y, then the click.
    let expected = [(2, 8, 1), (2, 0, 5), (2, 1, -3), (1, BTN_LEFT, 1), (1, BTN_LEFT, 0)];
    assert_eq!(events, expected, "{out}");
    // Linux tries a dozen touchpads' probes before it settles on a wheel mouse; the mouse
    // answers each at once, so that takes no time.
    assert!(started.elapsed() < Duration::from_secs(5), "took {:?}\n{out}", started.elapsed());
}

/// Keys typed while the mouse moves reach the keyboard, and the movements the mouse, all of
/// them: no byte of one ends up in the other's stream, which would throw psmouse's packets out
/// of step (the view spinning, in a game).
#[test]
fn guest_keeps_keys_and_movements_apart() {
    let name = "guest_keeps_keys_and_movements_apart";
    let Some(kernel_path) = std::env::var_os("HYPERLENS_KERNEL") else {
        eprintln!("skipping {name}: set HYPERLENS_KERNEL to a bzImage");
        return;
    };
    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping {name}: /dev/kvm not available");
        return;
    }
    let console = SharedBuf::default();
    let _watchdog = watchdog(name, Some(console.clone()));
    let initrd = Path::new(env!("CARGO_TARGET_TMPDIR")).join("initramfs-mouse.cpio");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/mkinitramfs.py");
    let status = Command::new(script).arg(&initrd).arg("--mouse").arg(&kernel_path).status();
    assert!(status.expect("run mkinitramfs.py").success(), "mkinitramfs.py --mouse failed");
    // Sums each device's events in the guest: presses and releases, and REL_X, REL_Y and
    // REL_WHEEL. struct input_event in i16s: the time (8), type, code, and the value's low half.
    let command = "until ev=$(ls -d /sys/devices/platform/i8042/serio1/input/input*/event* \
                     2>/dev/null | head -1); [ -n \"$ev\" ]; do sleep 0.01; done; \
                   timeout 3 cat /dev/input/event0 > /tmp/kbd & \
                   timeout 3 cat /dev/input/${ev##*/} > /tmp/mouse & sleep 0.3; echo go-now; wait; \
                   sum() { od -An -td2 -w24 -v $1 | { s=(0 0 0 0 0 0); \
                     while read -ra e; do case ${e[8]}:${e[9]} in \
                       1:30) s[e[10]]=$((s[e[10]]+1));; 2:0) s[2]=$((s[2]+e[10]));; \
                       2:1) s[3]=$((s[3]+e[10]));; 2:8) s[4]=$((s[4]+e[10]));; \
                       0:*|4:*) ;; *) s[5]=$((s[5]+1));; esac; \
                     done; echo \"$1 ${s[*]}\"; }; }; \
                   sum /tmp/kbd; sum /tmp/mouse; dmesg | grep -i psmouse";
    let hex: String = command.bytes().map(|b| format!("{b:02x}")).collect();
    let mut vm = Vm::new(Machine::Pc, 512 << 20, console.clone()).expect("create VM");
    vm.add_virtio_console().expect("add the virtio console");
    let input = vm.add_keyboard().expect("add the keyboard and mouse");
    let cmdline =
        format!("{LINUX_CONSOLE} reboot=k panic=1 {LINUX_PROBE_RSA} quiet hyperlens.run={hex}");
    let kernel = std::fs::read(&kernel_path).expect("read HYPERLENS_KERNEL");
    let initrd = std::fs::read(initrd).expect("read initramfs");
    vm.load_linux(&kernel, Some(&initrd), &cmdline).expect("load kernel");
    const KEY_A: u16 = 30;
    const ROUNDS: usize = 3000;
    let typist = {
        let (console, input) = (console.clone(), input.clone());
        std::thread::spawn(move || {
            console.wait_for(0, "go-now\r\n");
            let mut typed = 0;
            for _ in 0..ROUNDS {
                // Released only if pressed, so the guest never sees a key repeat.
                if input.key(KEY_A, true).expect("press A") {
                    while !input.key(KEY_A, false).expect("release A") {
                        std::thread::sleep(Duration::from_micros(50));
                    }
                    typed += 1;
                }
                std::thread::sleep(Duration::from_micros(300));
            }
            typed
        })
    };
    let hand = {
        let console = console.clone();
        std::thread::spawn(move || {
            console.wait_for(0, "go-now\r\n");
            let mut moved = 0;
            for _ in 0..ROUNDS {
                let motion = Motion { dx: 3, dy: 1, wheel: 1, buttons: 0 };
                if input.mouse(motion).expect("move the mouse") {
                    moved += 1;
                }
                std::thread::sleep(Duration::from_micros(300));
            }
            moved
        })
    };
    let reason = vm.run().expect("run guest");
    let (typed, moved): (i32, i32) = (typist.join().unwrap(), hand.join().unwrap());
    let out = console.text();
    assert_eq!(reason, ExitReason::Reset, "{out}");
    assert!(typed > 100 && moved > 100, "typed {typed}, moved {moved}\n{out}");
    // Releases, presses, REL_X, REL_Y, REL_WHEEL, and events of any other kind but EV_SYN and
    // EV_MSC (the keyboard's scan codes).
    let keys = format!("/tmp/kbd {typed} {typed} 0 0 0 0");
    let movements = format!("/tmp/mouse 0 0 {} {moved} {moved} 0", 3 * moved);
    assert!(out.contains(&keys), "expected {keys:?}\n{out}");
    assert!(out.contains(&movements), "expected {movements:?}\n{out}");
}

/// A `Write` the test can read while the VM owns it.
#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuf {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl SharedBuf {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }

    /// Waits until the console shows `needle` somewhere after byte offset `from`, and returns
    /// the console text after `from`.
    fn wait_for(&self, from: usize, needle: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let text = self.text();
            if text.get(from..).is_some_and(|t| t.contains(needle)) {
                return text[from..].to_owned();
            }
            assert!(Instant::now() < deadline, "console never showed {needle:?}:\n{text}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// Just enough of a gdb client: no-ack mode and request/reply.
struct Gdb {
    stream: TcpStream,
    decoder: Decoder,
    pending: Vec<Incoming>,
}

impl Gdb {
    fn connect(addr: std::net::SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).unwrap();
        let mut gdb = Self { stream, decoder: Decoder::default(), pending: Vec::new() };
        // The stub acks this one packet before switching acks off; the decoder drops the `+`.
        gdb.stream.write_all(&encode(b"QStartNoAckMode")).unwrap();
        assert_eq!(gdb.recv(), "OK");
        gdb
    }

    fn recv(&mut self) -> String {
        let mut buf = [0u8; 8192];
        while self.pending.is_empty() {
            let n = self.stream.read(&mut buf).unwrap();
            assert!(n > 0, "stub closed the connection");
            self.decoder.feed(&buf[..n], &mut self.pending);
        }
        match self.pending.remove(0) {
            Incoming::Packet(p) => String::from_utf8(p).unwrap(),
            other => panic!("unexpected {other:?}"),
        }
    }

    fn ask(&mut self, packet: &str) -> String {
        self.stream.write_all(&encode(packet.as_bytes())).unwrap();
        self.recv()
    }

    /// Runs a `monitor` command and collects its output.
    fn monitor(&mut self, command: &str) -> String {
        let hex: String = command.bytes().map(|b| format!("{b:02x}")).collect();
        self.stream.write_all(&encode(format!("qRcmd,{hex}").as_bytes())).unwrap();
        let mut out = String::new();
        loop {
            match self.recv() {
                reply if reply == "OK" => return out,
                reply if reply.starts_with('O') => {
                    out.push_str(&String::from_utf8(from_hex(&reply[1..]).unwrap()).unwrap());
                }
                other => panic!("unexpected reply to monitor {command}: {other}"),
            }
        }
    }

    /// Waits for the target to stop after a resume. Returns the console text sent before the
    /// stop reply (`O` packets) and the stop reply.
    fn wait_stop(&mut self) -> (String, String) {
        let mut out = String::new();
        loop {
            let reply = self.recv();
            match reply.strip_prefix('O') {
                Some(hex) if reply != "OK" => {
                    out.push_str(&String::from_utf8(from_hex(hex).unwrap()).unwrap());
                }
                _ => return (out, reply),
            }
        }
    }

    /// A NUL-terminated string in guest memory.
    fn cstr(&mut self, addr: u64) -> String {
        let bytes = from_hex(&self.ask(&format!("m{addr:x},80"))).unwrap();
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[..end]).into_owned()
    }

    /// The code segment selector: its low two bits are the privilege level.
    fn cs(&mut self) -> u32 {
        u32::from_le_bytes(from_hex(&self.ask("p12")).unwrap().try_into().unwrap())
    }

    fn rip(&mut self) -> u64 {
        let g = self.ask("g");
        u64::from_le_bytes(from_hex(&g[16 * 16..17 * 16]).unwrap().try_into().unwrap())
    }
}

#[test]
fn gdb_attaches_to_running_linux() {
    with_gdb_guest("gdb_attaches_to_running_linux", "nokaslr", drive_guest);
}

/// The test script: types into the guest's console and talks to the stub like gdb.
fn drive_guest(console: &SharedBuf, type_line: &dyn Fn(&str), addr: SocketAddr) {
    console.wait_for(0, "[guest /]# ");
    let mark = console.text().len();
    type_line("grep -w __x64_sys_newuname /proc/kallsyms; echo end-$((40 + 2))");
    let out = console.wait_for(mark, "end-42\r\n");
    let (sys_newuname, _) = kallsyms_entry(&out, "__x64_sys_newuname");

    // Attaching stops the guest wherever it is: usually idle in the kernel, sometimes in bash,
    // even on a code page not faulted in yet, so nothing more can be assumed about rip here.
    let mut gdb = Gdb::connect(addr);
    assert_eq!(gdb.ask("?"), "T05thread:1;");
    assert_eq!(gdb.ask("g").len(), 2 * 600, "full register set");
    let original = gdb.ask(&format!("m{sys_newuname:x},10"));
    assert_eq!(original.len(), 32, "kernel text is readable");

    // Break on the uname syscall.
    assert_eq!(gdb.ask(&format!("Z0,{sys_newuname:x},1")), "OK");
    gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    type_line("uname -r");
    assert_eq!(gdb.recv(), "T05thread:1;swbreak:;");
    assert_eq!(gdb.rip(), sys_newuname);
    assert_eq!(gdb.ask(&format!("m{sys_newuname:x},10")), original, "the int3 stays hidden");
    assert_eq!(gdb.ask(&format!("z0,{sys_newuname:x},1")), "OK");

    // Still attached, so every guest int3 comes to us first and must go back in unchanged:
    // one in userspace, which dies of SIGTRAP, and a kprobe's in the kernel, whose handler
    // relies on the exact rip KVM injects. Offset 9 skips the endbr64 and the 5-byte ftrace
    // nop, since a probe on the ftrace site wouldn't use int3; optimization is off, since an
    // optimized probe becomes a jump.
    gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    let mark = console.text().len();
    type_line(
        "int3; echo status=$?; mount -t tracefs none /sys/kernel/tracing; \
             echo 0 >/proc/sys/debug/kprobes-optimization; \
             echo 'p:ow __x64_sys_newuname+9' >/sys/kernel/tracing/kprobe_events; \
             echo 1 >/sys/kernel/tracing/events/kprobes/ow/enable; uname -r >/dev/null; \
             echo hits=$(grep -c ' ow:' /sys/kernel/tracing/trace)-end-$((40 + 2))",
    );
    // The echo of the typed line holds the text before `$(`, so wait for what only the output has.
    let out = console.wait_for(mark, "-end-42\r\n");
    assert!(out.contains("status=133"), "int3 should die of SIGTRAP:\n{out}");
    assert!(out.contains("hits=1-end-42"), "the kprobe should fire once:\n{out}");
    assert!(!out.contains("Oops") && !out.contains("BUG"), "guest kernel complained:\n{out}");

    // Ctrl-C stops it again; detaching lets it run on.
    gdb.stream.write_all(b"\x03").unwrap();
    assert_eq!(gdb.recv(), "T02thread:1;");
    assert_eq!(gdb.ask("D"), "OK");
    let mark = console.text().len();
    type_line("echo after-detach-$((40 + 2))");
    console.wait_for(mark, "after-detach-42\r\n");
    type_line("exit");
}

/// gdb sees each vCPU as a thread: it can list them, read each one's registers, and learns
/// which one stopped. Pinned to a vCPU, a process stops gdb on that one, and stepping and
/// hyperlens's own system call breakpoints work there too, whichever thread gdb has selected.
#[test]
fn gdb_sees_each_vcpu_as_a_thread() {
    with_gdb_guest_on("gdb_sees_each_vcpu_as_a_thread", "nokaslr", 4, drive_smp_guest);
}

fn drive_smp_guest(console: &SharedBuf, type_line: &dyn Fn(&str), addr: SocketAddr) {
    console.wait_for(0, "[guest /]# ");
    let mark = console.text().len();
    type_line("grep -w __x64_sys_newuname /proc/kallsyms; echo cpus=$(nproc) end-$((40 + 2))");
    let out = console.wait_for(mark, "end-42\r\n");
    assert!(out.contains("cpus=4 end-42"), "{out}");
    let (sys_newuname, _) = kallsyms_entry(&out, "__x64_sys_newuname");

    let mut gdb = Gdb::connect(addr);
    assert_eq!(gdb.ask("qfThreadInfo"), "m1,2,3,4");
    assert_eq!(gdb.ask("qsThreadInfo"), "l");
    assert_eq!(gdb.ask("T4"), "OK");
    assert_eq!(gdb.ask("T5"), "E03");
    for thread in 1..=4 {
        assert_eq!(gdb.ask(&format!("Hg{thread}")), "OK");
        assert_eq!(gdb.ask("g").len(), 2 * 600, "thread {thread}'s registers");
    }

    // uname on the third vCPU stops gdb there.
    assert_eq!(gdb.ask(&format!("Z0,{sys_newuname:x},1")), "OK");
    gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    type_line("taskset -c 2 uname -r");
    assert_eq!(gdb.recv(), "T05thread:3;swbreak:;");
    assert_eq!(gdb.ask("qC"), "QC3");
    assert_eq!(gdb.rip(), sys_newuname);
    assert_eq!(gdb.ask("Hg1"), "OK");
    assert_ne!(gdb.rip(), sys_newuname, "thread 1 is somewhere else");

    // Stepping thread 3 runs one instruction there, with the others stopped.
    assert_eq!(gdb.ask(&format!("z0,{sys_newuname:x},1")), "OK");
    gdb.stream.write_all(&encode(b"vCont;s:3;c")).unwrap();
    assert_eq!(gdb.recv(), "T05thread:3;");
    let after = gdb.rip();
    assert!(after > sys_newuname && after < sys_newuname + 16, "{after:#x}");

    // cat's openat calls stop on the fourth vCPU, each once: the stub steps cat's vCPU over
    // its system call breakpoint, though gdb selects thread 1 every time before going on.
    assert_eq!(
        gdb.monitor("break-syscall -64 openat cat"),
        "syscall breakpoint 1: openat (257) for `cat`\n"
    );
    gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    let mark = console.text().len();
    type_line("taskset -c 3 cat /proc/version >/dev/null; echo end-$((40 + 3))");
    let mut paths = Vec::new();
    while !paths.iter().any(|p| p == "/proc/version") {
        assert!(paths.len() < 10, "cat never opened its file: {paths:?}");
        let (text, stop) = gdb.wait_stop();
        assert_eq!(stop, "T05thread:4;", "{text}");
        let args = hit_args(&text);
        let path = unquote(&args[1]).to_owned();
        assert!(!paths.contains(&path), "{path} stopped twice: {paths:?}");
        paths.push(path);
        assert_eq!(gdb.ask("Hg1"), "OK");
        gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    }
    console.wait_for(mark, "end-43\r\n");
    gdb.stream.write_all(b"\x03").unwrap();
    assert_eq!(gdb.recv(), "T02thread:1;");
    assert_eq!(gdb.monitor("delete-syscall 1"), "deleted system call breakpoint 1\n");
    assert_eq!(gdb.ask("D"), "OK");
    type_line("exit");
}

#[test]
fn gdb_interrupts_a_guest_busy_with_system_calls() {
    with_gdb_guest_on(
        "gdb_interrupts_a_guest_busy_with_system_calls",
        "nokaslr",
        4,
        drive_busy_guest,
    );
}

/// Ctrl-C while three vCPUs keep stopping on hyperlens's own `int3`s, for system calls no
/// breakpoint wants: each stops the guest, and names the thread gdb has selected, not one of
/// those vCPUs, which hyperlens let run on without telling gdb.
fn drive_busy_guest(console: &SharedBuf, type_line: &dyn Fn(&str), addr: SocketAddr) {
    console.wait_for(0, "[guest /]# ");
    let mark = console.text().len();
    for cpu in 1..=3 {
        type_line(&format!("taskset -c {cpu} bash -c 'while :; do echo; done' >/dev/null &"));
    }
    type_line("echo end-$((40 + 4))");
    console.wait_for(mark, "end-44\r\n");

    let mut gdb = Gdb::connect(addr);
    assert_eq!(
        gdb.monitor("break-syscall -64 write nobody"),
        "syscall breakpoint 1: write (1) for `nobody`\n"
    );
    for round in 0..50 {
        gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
        std::thread::sleep(Duration::from_millis(2));
        gdb.stream.write_all(b"\x03").unwrap();
        assert_eq!(gdb.recv(), "T02thread:1;", "round {round}");
    }
    assert_eq!(gdb.monitor("delete-syscall 1"), "deleted system call breakpoint 1\n");
    assert_eq!(gdb.ask("D"), "OK");
    type_line("kill %1 %2 %3; exit");
}

#[test]
fn gdb_interrupts_a_step_into_a_halt() {
    with_gdb_guest_on("gdb_interrupts_a_step_into_a_halt", "nokaslr", 4, drive_halted_step);
}

/// Ctrl-C right behind a step of an idle vCPU, which only a kick ever ends: its kick arrives
/// while the stub is still taking the step, between two runs of the guest, and must stop the
/// step that comes next rather than none.
fn drive_halted_step(console: &SharedBuf, type_line: &dyn Fn(&str), addr: SocketAddr) {
    console.wait_for(0, "[guest /]# ");
    let mut gdb = Gdb::connect(addr);
    for round in 0..20 {
        gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        gdb.stream.write_all(b"\x03").unwrap();
        assert_eq!(gdb.recv(), "T02thread:1;", "round {round}");
        let mut step = encode(b"vCont;s:4");
        step.push(0x03);
        gdb.stream.write_all(&step).unwrap();
        assert_eq!(gdb.recv(), "T02thread:4;", "round {round}");
    }
    assert_eq!(gdb.ask("D"), "OK");
    type_line("exit");
}

/// Boots a kernel in a VM with a gdb server and runs `script` against it, as gdb would.
/// A test script: it gets the console, a way to type a line into it, and the gdb server.
type Script = fn(&SharedBuf, &dyn Fn(&str), SocketAddr);

fn with_gdb_guest(name: &str, append: &str, script: Script) {
    with_gdb_guest_on(name, append, 1, script);
}

/// `with_gdb_guest` with `cpus` vCPUs.
fn with_gdb_guest_on(name: &str, append: &str, cpus: usize, script: Script) {
    gdb_guest(name, append, cpus, None, move |console, type_line, addr| {
        script(console, type_line, addr)
    });
}

/// `with_gdb_guest_on`, with a lens socket at `lens` too, if given.
fn gdb_guest(
    name: &str,
    append: &str,
    cpus: usize,
    lens: Option<&Path>,
    script: impl FnOnce(&SharedBuf, &dyn Fn(&str), SocketAddr) + Send + 'static,
) {
    let Some(kernel) = std::env::var_os("HYPERLENS_KERNEL") else {
        eprintln!("skipping {name}: set HYPERLENS_KERNEL to a bzImage");
        return;
    };
    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping {name}: /dev/kvm not available");
        return;
    }
    let kernel = std::fs::read(&kernel).expect("read HYPERLENS_KERNEL");
    let initrd = std::fs::read(initrd()).expect("read initramfs");
    let console = SharedBuf::default();
    let _watchdog = watchdog(name, Some(console.clone()));

    let mut vm = Vm::with_cpus(Machine::Pc, 512 << 20, cpus, console.clone()).expect("create VM");
    vm.add_virtio_console().expect("add the virtio console");
    let cmdline = format!("{LINUX_CONSOLE} reboot=k panic=1 {LINUX_PROBE_RSA} quiet {append}");
    vm.load_linux(&kernel, Some(&initrd), &cmdline).expect("load kernel");
    let input = vm.console_input();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let lens = lens.map(|path| {
        let (overlay, buttons) = (Default::default(), Default::default());
        lens::serve(path, vm.debug_ram(), None, overlay, buttons).expect("lens socket")
    });

    let client = std::thread::spawn(move || {
        let type_line = |line: &str| {
            let mut data = format!("{line}\r").into_bytes();
            while !data.is_empty() {
                let n = input.send(&data).unwrap();
                data.drain(..n);
            }
        };
        let run = std::panic::AssertUnwindSafe(|| script(&console, &type_line, addr));
        if let Err(panic) = std::panic::catch_unwind(run) {
            // Make the guest exit, so the test reports this failure instead of the watchdog.
            type_line("kill %1; exit");
            std::panic::resume_unwind(panic);
        }
    });

    let attach = |probe| {
        if let Some(lens) = &lens {
            lens.attach(probe);
        }
    };
    let outcome = debugger::run(&mut vm, Some(listener), Start::Running, None, None, attach)
        .expect("debugger run");
    client.join().unwrap_or_else(|_| panic!("{name}: client assertions failed"));
    assert_eq!(outcome, Outcome::Exited(ExitReason::Reset));
}

/// The lines of `/proc/PID/maps` without the device and inode columns, which hyperlens leaves
/// out: `start-end perms offset [name]`.
fn maps_lines(text: &str) -> Vec<String> {
    text.lines()
        .filter(|l| {
            l.split('-')
                .next()
                .is_some_and(|a| a.len() >= 8 && a.bytes().all(|b| b.is_ascii_hexdigit()))
        })
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let name = if f.len() > 5 {
                f[5..].join(" ")
            } else if f.len() == 5 {
                String::new()
            } else {
                f[3..].join(" ")
            };
            let (range, perms, offset) = (f[0], f[1], f[2]);
            format!("{range} {perms} {offset} {name}").trim_end().to_owned()
        })
        .collect()
}

/// The address and type letter of `name` in `/proc/kallsyms` output. The letter is `T` or `t`
/// for a global function depending on the build: LTO makes most functions local.
fn kallsyms_entry(text: &str, name: &str) -> (u64, char) {
    text.lines()
        .find_map(|l| {
            let mut f = l.split_whitespace();
            let (addr, kind) = (f.next()?, f.next()?);
            (f.next() == Some(name) && kind.len() == 1)
                .then(|| (u64::from_str_radix(addr, 16).ok(), kind.chars().next().unwrap()))
        })
        .and_then(|(addr, kind)| Some((addr?, kind)))
        .unwrap_or_else(|| panic!("no {name} in:\n{text}"))
}

/// With KASLR on and KPTI forced, so symbols are relocated and the vCPU often stops on user page
/// tables that hide the kernel.
#[test]
fn introspects_running_linux() {
    with_gdb_guest("introspects_running_linux", "kaslr pti=on", introspect);
}

fn introspect(console: &SharedBuf, type_line: &dyn Fn(&str), addr: SocketAddr) {
    console.wait_for(0, "[guest /]# ");
    let mark = console.text().len();
    type_line(
        "sleep 1000 & p=$!; echo pid=$p; \
         until grep -qx sleep /proc/$p/comm && grep -q '^State:.S' /proc/$p/status; do :; done; \
         cat /proc/$p/maps; \
         grep -w -e init_task -e __x64_sys_newuname /proc/kallsyms; echo shell=$$ end-$((40 + 2))",
    );
    // Waiting until sleep sleeps makes sure it has exec'd and its loader is done mapping.
    // Only the output has the computed marker; the echoed command line has the expression.
    let out = console.wait_for(mark, "end-42\r\n");
    // The value after `key` on an output line, not on the echoed command.
    let number = |key: &str| -> i32 {
        out.lines()
            .filter_map(|l| l.strip_prefix(key))
            .find_map(|v| v.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok())
            .unwrap_or_else(|| panic!("no {key} in:\n{out}"))
    };
    let (sleep_pid, shell_pid) = (number("pid="), number("shell="));
    let proc_maps = maps_lines(&out);
    assert!(proc_maps.len() > 10, "too few maps lines:\n{out}");
    let (init_task, _) = kallsyms_entry(&out, "init_task");
    let (sys_newuname, kind) = kallsyms_entry(&out, "__x64_sys_newuname");

    let mut gdb = Gdb::connect(addr);
    let kernel = gdb.monitor("kernel");
    assert!(kernel.starts_with("Linux version "), "{kernel}");
    assert_eq!(gdb.monitor("sym init_task"), format!("{init_task:#x} init_task\n"));
    assert_eq!(
        gdb.monitor(&format!("sym {:#x}", sys_newuname + 4)),
        format!("__x64_sys_newuname+0x4 ({kind})\n")
    );

    let ps = gdb.monitor("ps");
    let row = |pid: i32| {
        ps.lines()
            .find(|l| l[1..].split_whitespace().next() == Some(&pid.to_string()))
            .unwrap_or_else(|| panic!("no PID {pid} in:\n{ps}"))
            .to_owned()
    };
    let fields = |l: &str| l[1..].split_whitespace().map(str::to_owned).collect::<Vec<_>>();
    assert_eq!(fields(&row(0))[4], "[swapper/0]");
    assert_eq!(fields(&row(1))[4], "/bin/bash");
    let sleep = fields(&row(sleep_pid));
    assert_eq!((sleep[1].as_str(), sleep[2].as_str()), (shell_pid.to_string().as_str(), "0"));
    assert_eq!(sleep[4..], ["sleep", "1000"], "{ps}");
    assert!(ps.lines().any(|l| l.starts_with('>')), "no running task marked:\n{ps}");
    assert!(ps.contains("[kthreadd]"), "{ps}");

    assert_eq!(maps_lines(&gdb.monitor(&format!("maps {sleep_pid}"))), proc_maps);
    let user_code = u64::from_str_radix(proc_maps[0].split('-').next().unwrap(), 16).unwrap();
    let walk = gdb.monitor(&format!("v2p {user_code:#x} {sleep_pid}"));
    assert!(walk.contains("(4K page, read-only, user"), "{walk}");
    assert!(gdb.monitor("maps 2").contains("kernel thread"));
    assert!(gdb.monitor("maps 999999").contains("no process with PID 999999"));

    // Stop the guest in a user process: kernel memory and introspection must still work, with
    // KPTI's user page tables loaded and the kernel's GS base swapped out.
    assert_eq!(gdb.ask("D"), "OK");
    type_line("while :; do :; done &");
    let mut in_user_mode = false;
    for _ in 0..200 {
        std::thread::sleep(Duration::from_millis(20));
        let mut gdb = Gdb::connect(addr);
        if gdb.cs() & 3 == 3 {
            assert_eq!(gdb.ask(&format!("m{sys_newuname:x},4")), "f30f1efa", "endbr64");
            let ps = gdb.monitor("ps");
            let running = ps.lines().find(|l| l.starts_with('>')).unwrap_or_else(|| panic!("{ps}"));
            assert!(running.ends_with("bash -l"), "the busy loop runs:\n{ps}");
            in_user_mode = true;
        }
        assert_eq!(gdb.ask("D"), "OK");
        if in_user_mode {
            break;
        }
    }
    assert!(in_user_mode, "never stopped in user mode");
    type_line("kill %1; kill %2; exit");
}

/// The kernel browser's expressions and pages, through `monitor print` and `browse`, and live
/// over the lens socket, on two vCPUs with KASLR and KPTI.
#[test]
fn browses_the_kernel() {
    let dir = vmm_sys_util::tempdir::TempDir::new().unwrap();
    let path = dir.as_path().join("lens");
    let lens = path.clone();
    gdb_guest(
        "browses_the_kernel",
        "kaslr pti=on",
        2,
        Some(&path),
        move |console, type_line, addr| browse_kernel(console, type_line, addr, &lens),
    );
}

fn browse_kernel(console: &SharedBuf, type_line: &dyn Fn(&str), addr: SocketAddr, lens: &Path) {
    console.wait_for(0, "[guest /]# ");
    let mark = console.text().len();
    type_line(
        "sleep 1000 & p=$!; until grep -qx sleep /proc/$p/comm; do :; done; \
         echo pid=$p maps=$(grep -vc vsyscall /proc/$p/maps) release=$(uname -r) end-$((40 + 2))",
    );
    let out = console.wait_for(mark, "end-42\r\n");
    let line = out.lines().find(|l| l.starts_with("pid=")).unwrap_or_else(|| panic!("{out}"));
    let field = |key: &str| {
        line.split_whitespace()
            .find_map(|w| w.strip_prefix(key))
            .unwrap_or_else(|| panic!("{line}"))
    };
    let (pid, maps, release) = (field("pid="), field("maps="), field("release="));

    let server = addr.to_string();
    let monitor = |command: &str| client::monitor(&server, command).unwrap();
    assert_eq!(monitor(&format!("print task({pid}).pid")), format!("(pid_t) {pid}\n"));
    assert_eq!(monitor("print task(\"sleep\").comm"), "(char [16]) \"sleep\"\n");
    let map_count = monitor("print task(\"sleep\")->mm->map_count");
    assert_eq!(map_count, format!("(int) {maps}\n"), "as many as /proc/PID/maps lists");
    assert_eq!(monitor("print init_uts_ns.name.release"), format!("(char [65]) \"{release}\"\n"));
    assert_eq!(monitor("print per_cpu(runqueues, 1).cpu"), "(int) 1\n");
    assert_eq!(monitor("print (unsigned long)&init_task == 0"), "(int) 0\n");
    assert_eq!(
        monitor("print init_task.pid = 0").lines().next().unwrap(),
        "error: unexpected `=`; compare with `==`"
    );
    assert_eq!(monitor("print TASK_COMM_LEN == sizeof init_task.comm"), "(int) 1\n");
    assert_eq!(
        monitor(
            "print offsetof(struct task_struct, tasks.next) \
             == (unsigned long)&init_task.tasks.next - (unsigned long)&init_task"
        ),
        "(int) 1\n"
    );
    // Filters: a PID is one process; a kernel thread has no mm, and PF_KTHREAD.
    let one = monitor(&format!("browse tasks(it.pid == {pid})"));
    assert!(one.starts_with(&format!("tasks(it.pid == {pid}) = 1 of ")), "{one}");
    assert!(one.contains(" sleep"), "{one}");
    let threads = monitor("browse tasks(!it.mm)");
    let flagged = monitor("browse tasks(it.flags & 0x200000)");
    let count = |page: &str| page.lines().count();
    assert!(count(&threads) > 10, "{threads}");
    assert_eq!(count(&threads), count(&flagged), "{threads}\n{flagged}");
    let users = monitor("browse tasks(it.mm && it.mm->map_count > 0)");
    assert!(users.contains(" sleep"), "{users}");
    assert!(!users.contains("failed"), "{users}");
    assert_eq!(monitor("print task(999999)"), "error: no process with PID 999999\n");
    assert!(is_failure(&monitor("print nosuch")));

    let page = monitor(&format!("browse task({pid})"));
    assert!(page.starts_with(&format!("task({pid}) = struct task_struct at 0xffff")), "{page}");
    let has = |page: &str, start: &str, end: &str| {
        page.lines().any(|l| {
            let words: Vec<&str> = l.split_whitespace().collect();
            words.join(" ").starts_with(start) && l.ends_with(end)
        })
    };
    assert!(has(&page, "comm char [16] \"sleep\"", "\"sleep\""), "{page}");
    assert!(has(&page, "mm struct mm_struct * 0xffff", " >"), "{page}");
    assert!(has(&monitor("browse"), &format!("{pid} struct task_struct sleep"), " >"));
    let list = monitor("browse list(init_task.tasks, struct task_struct, tasks)");
    assert!(list.contains(&format!("pid={pid} comm=\"sleep\"")), "{list}");

    // Over the lens, while the guest runs on.
    let mut lens = Client::connect(lens).unwrap();
    let page = lens.page(&format!("task({pid})")).unwrap().unwrap();
    let line = |name: &str| page.lines.iter().find(|l| l.name == name).unwrap();
    assert_eq!(line("comm").value, "\"sleep\"");
    assert_eq!(line("mm").link.as_deref(), Some(format!("task({pid}).mm").as_str()));
    let mm = lens.page(line("mm").link.as_deref().unwrap()).unwrap().unwrap();
    assert!(mm.what.ends_with(&format!("struct mm_struct at {}", line("mm").value)), "{mm:?}");
    assert_eq!(lens.page("task(999999)").unwrap(), Err("no process with PID 999999".into()));

    // Watches: each write, with what it changed, who made it, and from where.
    assert_eq!(line("comm").watch.as_deref(), Some(format!("task({pid}).comm").as_str()));
    let (name, what) = lens.watch("init_uts_ns.name").unwrap().unwrap();
    assert!(what.starts_with("struct new_utsname at 0xffff"), "{what}");
    let (nodename, _) = lens.watch("init_uts_ns.name.nodename").unwrap().unwrap();
    let mark = console.text().len();
    type_line("echo lensy > /proc/sys/kernel/hostname; echo shell=$$ end-$((40 + 2))");
    let out = console.wait_for(mark, "end-42\r\n");
    let shell =
        out.lines().find_map(|l| l.strip_prefix("shell=")).unwrap_or_else(|| panic!("{out}"));
    let shell = shell.split_whitespace().next().unwrap();
    let writes = lens.writes().unwrap().unwrap();
    assert_eq!(writes.dropped, 0);
    let to = |id| writes.writes.iter().filter(move |w| w.watch == id).collect::<Vec<_>>();
    let (by_name, by_nodename) = (to(name), to(nodename));
    // memcpy's pieces, put together again.
    assert!(by_nodename.len() == 1 && by_name.len() == 1, "{writes:?}");
    for w in &by_nodename {
        assert_eq!(w.change.place, "");
        assert!(w.who.ends_with(&format!(" {shell}]")), "{w:?}");
        assert!(!w.from.is_empty() && !w.from.contains("outside"), "{w:?}");
    }
    assert_eq!(by_nodename[0].change.new, "\"lensy\"");
    assert_ne!(by_nodename[0].change.old, by_nodename[0].change.new);
    assert!(by_name.iter().all(|w| w.change.place == "nodename"), "{writes:?}");
    lens.unwatch(nodename).unwrap().unwrap();
    assert_eq!(lens.unwatch(nodename).unwrap(), Err(format!("no watch {nodename}")));

    // jiffies goes up on every tick, from timer interrupts, while a CPU is busy: an idle one
    // stops its tick.
    let (jiffies, what) = lens.watch("jiffies").unwrap().unwrap();
    assert!(what.contains("<jiffies"), "{what}");
    let mark = console.text().len();
    type_line("s=$SECONDS; while [ $((SECONDS - s)) -lt 1 ]; do :; done; echo end-$((40 + 2))");
    console.wait_for(mark, "end-42\r\n");
    let writes = lens.writes().unwrap().unwrap();
    let ticks: Vec<_> = writes.writes.iter().filter(|w| w.watch == jiffies).collect();
    assert!(!ticks.is_empty(), "{writes:?}");
    let number = |s: &str| s.split_whitespace().next().unwrap().parse::<u64>().unwrap();
    assert!(ticks.iter().all(|w| number(&w.change.new) > number(&w.change.old)), "{ticks:?}");
    lens.unwatch(jiffies).unwrap().unwrap();
    lens.unwatch(name).unwrap().unwrap();
    lens.writes().unwrap().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(lens.writes().unwrap().unwrap(), Default::default(), "none once they end");

    assert_eq!(
        lens.watch("&init_task").unwrap(),
        Err("that value isn't in memory, so nothing writes it".into())
    );
    assert_eq!(
        lens.watch("*(int *)0x1000").unwrap(),
        Err("0x1000 isn't kernel memory; watch the kernel's".into())
    );
    type_line("kill %1; exit");
}

/// `monitor read` and `write` on a process the vCPU isn't in, through `hyperlens monitor`'s
/// client, with KASLR and KPTI.
#[test]
fn reads_and_writes_process_memory() {
    with_gdb_guest("reads_and_writes_process_memory", "kaslr pti=on", process_memory);
}

fn process_memory(console: &SharedBuf, type_line: &dyn Fn(&str), addr: SocketAddr) {
    console.wait_for(0, "[guest /]# ");
    let mark = console.text().len();
    // Field 48 of /proc/PID/stat is where the arguments start, on the process's stack.
    type_line(
        "sleep 1000 & p=$!; \
         until grep -qx sleep /proc/$p/comm && grep -q '^State:.S' /proc/$p/status; do :; done; \
         read -a s < /proc/$p/stat; read -r m _ < /proc/$p/maps; \
         echo pid=$p args=${s[47]} code=${m%%-*} end-$((40 + 2))",
    );
    let out = console.wait_for(mark, "end-42\r\n");
    let line = out.lines().find(|l| l.starts_with("pid=")).unwrap_or_else(|| panic!("{out}"));
    let field = |key: &str| {
        line.split_whitespace()
            .find_map(|w| w.strip_prefix(key))
            .unwrap_or_else(|| panic!("{line}"))
    };
    let pid: i32 = field("pid=").parse().unwrap();
    let args: u64 = field("args=").parse().unwrap();
    let code = u64::from_str_radix(field("code="), 16).unwrap();

    let server = addr.to_string();
    let monitor = |command: &str| client::monitor(&server, command).unwrap();
    let hex = |b: &[u8]| -> String { b.iter().map(|b| format!("{b:02x}")).collect() };
    assert_eq!(monitor(&format!("read {pid} {args:#x} 11")), hex(b"sleep\x001000\x00") + "\n");
    assert_eq!(monitor(&format!("read sleep {args} 5")), hex(b"sleep") + "\n");
    let at = args + 6;
    assert_eq!(
        monitor(&format!("write sleep {at:#x} {}", hex(b"4242"))),
        format!("wrote 4 bytes at {at:#x} in PID {pid} (sleep)\n")
    );
    // The guest's kernel reads the arguments from the process's memory too.
    let mark = console.text().len();
    type_line(&format!(
        "mapfile -d '' a < /proc/{pid}/cmdline; echo \"[${{a[*]}}]\" end-$((40 + 3))"
    ));
    console.wait_for(mark, "[sleep 4242] end-43\r\n");

    let refused = monitor(&format!("write {pid} {code:#x} 00"));
    assert!(refused.starts_with("error: ") && refused.contains("read-only"), "{refused}");
    assert!(is_failure(&refused));
    assert!(monitor("read 2 0 1").contains("kernel thread"));
    assert!(monitor(&format!("read {pid} 0x10 1")).contains("isn't mapped"));
    assert!(monitor("read nosuch 0 1").starts_with("error: no process `nosuch`"));
    assert!(monitor("read sleep 0").starts_with("wrong arguments"));
    type_line("kill %1; exit");
}

/// System call breakpoints, with KASLR and KPTI so the dispatcher is relocated and most system
/// calls enter on user page tables.
#[test]
fn breaks_on_syscalls() {
    with_gdb_guest("breaks_on_syscalls", "kaslr pti=on", break_on_syscalls);
}

/// The same on four vCPUs, where processes move between them and the others run on.
#[test]
fn breaks_on_syscalls_on_several_cpus() {
    with_gdb_guest_on("breaks_on_syscalls_on_several_cpus", "kaslr pti=on", 4, break_on_syscalls);
}

/// A stop reply with its thread ID as `*`, and that ID: `T05thread:3;watch:1000;` is
/// `("T05thread:*;watch:1000;", 3)`. On several vCPUs, a process stops on whichever one it's on.
fn any_thread(stop: &str) -> (String, u32) {
    let (head, tail) = stop.split_once("thread:").unwrap_or_else(|| panic!("no thread: {stop}"));
    let (id, rest) = tail.split_once(';').unwrap_or_else(|| panic!("no thread: {stop}"));
    let id = u32::from_str_radix(id, 16).unwrap_or_else(|_| panic!("bad thread: {stop}"));
    (format!("{head}thread:*;{rest}"), id)
}

/// The arguments in a hit message, as written: `... calls openat(0x1, "/a, b", ...)`.
fn hit_args(text: &str) -> Vec<String> {
    let call = text.split_once(" calls ").map_or("", |c| c.1);
    let inner = call.split_once('(').and_then(|(_, rest)| rest.rsplit_once(')'));
    let inner = inner.unwrap_or_else(|| panic!("no arguments in {text:?}")).0;
    let (mut args, mut arg) = (Vec::new(), String::new());
    let (mut quoted, mut escaped, mut depth) = (false, false, 0);
    for c in inner.chars() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            '[' if !quoted => depth += 1,
            ']' if !quoted => depth -= 1,
            ',' if !quoted && depth == 0 => {
                args.push(std::mem::take(&mut arg).trim().to_owned());
                continue;
            }
            _ => {}
        }
        arg.push(c);
    }
    args.push(arg.trim().to_owned());
    args
}

/// A quoted string argument without its quotes (and with no escapes in it).
fn unquote(arg: &str) -> &str {
    let inner = arg.strip_prefix('"').and_then(|a| a.strip_suffix('"'));
    let inner = inner.unwrap_or_else(|| panic!("not a string: {arg}"));
    assert!(!inner.contains('\\'), "{arg}");
    inner
}

/// A kernel symbol's address, from `monitor sym`.
fn symbol(gdb: &mut Gdb, name: &str) -> u64 {
    let out = gdb.monitor(&format!("sym {name}"));
    let addr = out.split_whitespace().next().unwrap_or_default().trim_start_matches("0x");
    u64::from_str_radix(addr, 16).unwrap_or_else(|_| panic!("{out}"))
}

fn break_on_syscalls(console: &SharedBuf, type_line: &dyn Fn(&str), addr: SocketAddr) {
    console.wait_for(0, "[guest /]# ");
    let mark = console.text().len();
    type_line("echo shell=$$ end-$((40 + 2))");
    let out = console.wait_for(mark, "end-42\r\n");
    let shell: i32 = out
        .lines()
        .find_map(|l| l.strip_prefix("shell=")?.split(' ').next()?.parse().ok())
        .unwrap_or_else(|| panic!("no shell PID in:\n{out}"));

    let mut gdb = Gdb::connect(addr);
    let entry = symbol(&mut gdb, "do_syscall_64");
    assert_eq!(
        gdb.monitor("break-syscall -64 openat cat"),
        "syscall breakpoint 1: openat (257) for `cat`\n"
    );
    assert_eq!(gdb.monitor("break-syscall frobnicate"), "no system call `frobnicate`\n");
    assert_eq!(gdb.monitor("syscall-breaks"), "  1  openat (257) for `cat`\n");
    assert!(gdb.monitor("break-syscall execve bash").starts_with("syscall breakpoint 2: execve"));
    let original = gdb.ask(&format!("m{entry:x},4"));

    // Every system call now traps. bash's child runs cat, showing the path and argv.
    gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    let mark = console.text().len();
    type_line("cat /proc/version; echo end-$((40 + 2))");
    let (text, stop) = gdb.wait_stop();
    assert_eq!(any_thread(&stop).0, "T05thread:*;", "{text}");
    assert!(text.starts_with("syscall breakpoint 2: bash (PID "), "{text}");
    let args = hit_args(&text);
    assert_eq!(args.len(), 3, "execve(filename, argv, envp): {text}");
    assert!(unquote(&args[0]).ends_with("/cat"), "{text}");
    assert_eq!(args[1], r#"["cat", "/proc/version"]"#, "{text}");
    assert!(args[2].starts_with("0x"), "envp is a pointer: {text}");
    gdb.stream.write_all(&encode(b"vCont;c")).unwrap();

    // Then only cat's openat calls stop. The first ones are the loader's, then cat opens its
    // argument.
    let mut paths = Vec::new();
    let mut cat_pid = None;
    while !paths.iter().any(|p| p == "/proc/version") {
        assert!(paths.len() < 10, "cat never opened its file: {paths:?}");
        let (text, stop) = gdb.wait_stop();
        assert_eq!(any_thread(&stop).0, "T05thread:*;", "{text}");
        let who = text
            .strip_prefix("syscall breakpoint 1: cat (PID ")
            .and_then(|t| t.split_once(") calls openat("))
            .unwrap_or_else(|| panic!("unexpected hit: {text:?}"))
            .0
            .to_owned();
        assert_eq!(*cat_pid.get_or_insert_with(|| who.clone()), who, "one cat process");
        assert_eq!(gdb.rip(), entry);
        assert_eq!(gdb.cs() & 3, 0);
        assert_eq!(gdb.ask(&format!("m{entry:x},4")), original, "the int3 stays hidden");
        let ps = gdb.monitor("ps");
        let running = ps.lines().find(|l| l.starts_with('>')).unwrap_or_else(|| panic!("{ps}"));
        assert!(running.ends_with(" cat /proc/version"), "{ps}");
        // openat(dirfd, path, flags): the path is in cat's memory, and the mode only shows
        // with O_CREAT.
        let args = hit_args(&text);
        assert_eq!(args.len(), 3, "{text}");
        assert_eq!(args[0], "AT_FDCWD", "{text}");
        assert!(args[2].starts_with("O_RDONLY"), "{text}");
        paths.push(unquote(&args[1]).to_owned());
        if paths.len() == 1 {
            // Stepping off the breakpoint runs the instruction under it.
            assert_eq!(gdb.ask("vCont;s"), stop, "the same thread");
            assert_ne!(gdb.rip(), entry);
        }
        gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    }
    assert!(paths.iter().all(|p| p.starts_with('/')), "{paths:?}");

    // Breaking by PID: bash's next write, echoing what's typed.
    gdb.stream.write_all(b"\x03").unwrap();
    assert_eq!(any_thread(&gdb.wait_stop().1).0, "T02thread:*;");
    assert_eq!(gdb.monitor("delete-syscall 1"), "deleted system call breakpoint 1\n");
    assert_eq!(gdb.monitor("delete-syscall 1"), "no system call breakpoint 1\n");
    assert_eq!(gdb.monitor("delete-syscall 2"), "deleted system call breakpoint 2\n");
    assert_eq!(gdb.monitor("syscall-breaks"), "no system call breakpoints\n");
    assert_eq!(gdb.ask(&format!("m{entry:x},4")), original);
    assert!(
        gdb.monitor(&format!("break-syscall write {shell}"))
            .starts_with("syscall breakpoint 3: write (1, 32-bit 4) for PID ")
    );
    gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    type_line("true"); // bash waits for input; it writes the echo.
    let (text, stop) = gdb.wait_stop();
    assert_eq!(any_thread(&stop).0, "T05thread:*;", "{text}");
    assert!(
        text.starts_with(&format!("syscall breakpoint 3: bash (PID {shell}) calls write(")),
        "{text}"
    );

    // Detaching drops the breakpoints and lets everything run.
    assert_eq!(gdb.ask("D"), "OK");
    let out = console.wait_for(mark, "end-42\r\n");
    assert!(out.contains("Linux version "), "cat's output:\n{out}");
    assert!(!out.contains("Oops") && !out.contains("BUG"), "guest kernel complained:\n{out}");
    let mut gdb = Gdb::connect(addr);
    assert_eq!(gdb.ask(&format!("m{entry:x},4")), original);
    assert_eq!(gdb.monitor("syscall-breaks"), "no system call breakpoints\n");

    // 32-bit calls: a name means the call in both ABIs, -32 takes i386 numbers. sys32 makes
    // them through `int $0x80`, then through the vDSO with sysenter or 32-bit syscall.
    let int80 = symbol(&mut gdb, "do_int80_emulation");
    let fast = symbol(&mut gdb, "do_fast_syscall_32");
    let kernel = gdb.monitor("kernel");
    assert!(kernel.contains(&format!("do_int80_emulation ({int80:#x})")), "{kernel}");
    assert!(kernel.contains(&format!("do_fast_syscall_32 ({fast:#x})")), "{kernel}");
    assert_eq!(
        gdb.monitor("break-syscall openat sys32"),
        "syscall breakpoint 4: openat (257, 32-bit 295) for `sys32`\n"
    );
    assert_eq!(
        gdb.monitor("break-syscall -32 20 sys32"),
        "syscall breakpoint 5: getpid (32-bit 20) for `sys32`\n"
    );
    assert_eq!(
        gdb.monitor("break-syscall -32 mmap2 sys32"),
        "syscall breakpoint 6: mmap2 (32-bit 192) for `sys32`\n"
    );
    assert_eq!(gdb.monitor("break-syscall -64 mmap2"), "no 64-bit system call `mmap2`\n");
    assert_eq!(
        gdb.monitor("break-syscall -32 1000"),
        "no 32-bit system call number 1000 (there are 472)\n"
    );
    assert_eq!(
        gdb.monitor("break-syscall -32"),
        "wrong arguments for `break-syscall`; try `monitor help`\n"
    );
    assert_eq!(
        gdb.monitor("syscall-breaks"),
        "  4  openat (257, 32-bit 295) for `sys32`\n  5  getpid (32-bit 20) for `sys32`\n  \
         6  mmap2 (32-bit 192) for `sys32`\n"
    );
    let original32 = gdb.ask(&format!("m{int80:x},4"));
    gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    let mark = console.text().len();
    type_line("sys32; echo sys32-status=$?");
    let expected = [
        (int80, "4", "openat", r#"AT_FDCWD, "/proc/version", O_RDONLY"#, "int $0x80"),
        // getpid takes no arguments, whatever is in the registers.
        (int80, "5", "getpid", "", "int $0x80"),
        (fast, "5", "getpid", "", "sysenter/syscall"),
        // The vDSO passes the sixth argument on the stack.
        (
            fast,
            "6",
            "mmap2",
            "NULL, 8192, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0x666",
            "sysenter/syscall",
        ),
    ];
    let mut pid = None;
    for (at, id, call, args, how) in expected {
        let (text, stop) = gdb.wait_stop();
        assert_eq!(any_thread(&stop).0, "T05thread:*;", "{text}");
        let rest = text
            .strip_prefix(&format!("syscall breakpoint {id}: sys32 (PID "))
            .unwrap_or_else(|| panic!("unexpected hit: {text:?}"));
        let (who, rest) = rest.split_once(") calls ").unwrap_or_else(|| panic!("{text:?}"));
        assert_eq!(*pid.get_or_insert_with(|| who.to_owned()), who, "one sys32 process");
        assert_eq!(rest, format!("{call}({args}) [32-bit {how}]\n"), "{text:?}");
        assert_eq!(gdb.rip(), at, "{text}");
        assert_eq!(gdb.ask(&format!("m{int80:x},4")), original32, "the int3 stays hidden");
        gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    }
    console.wait_for(mark, "sys32-status=0");
    gdb.stream.write_all(b"\x03").unwrap();
    assert_eq!(any_thread(&gdb.wait_stop().1).0, "T02thread:*;");
    assert_eq!(gdb.ask("D"), "OK");
    type_line("exit");
}

#[test]
fn watches_writes_to_ranges() {
    with_gdb_guest("watches_writes_to_ranges", "kaslr pti=on", watch_writes);
}

/// The same on four vCPUs: a write-protected page is shared by all of them.
#[test]
fn watches_writes_on_several_cpus() {
    with_gdb_guest_on("watches_writes_on_several_cpus", "kaslr pti=on", 4, watch_writes);
}

/// `avxstore` from mkinitramfs.py: its buffer, and the instructions after its two stores.
const AVX_BUFFER: u64 = 0x40_1000;
const AFTER_VMOVDQU: u64 = 0x40_008f;
const AFTER_MOVDQU: u64 = 0x40_0094;

fn watch_writes(console: &SharedBuf, type_line: &dyn Fn(&str), addr: SocketAddr) {
    console.wait_for(0, "[guest /]# ");
    let mut gdb = Gdb::connect(addr);

    // User memory, written by vector stores: a 32-byte watch is too long for a debug register.
    assert!(gdb.monitor("break-syscall getpid avxstore").starts_with("syscall breakpoint 1:"));
    gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    let mark = console.text().len();
    type_line("avxstore; echo status=$?");
    let (text, stop) = gdb.wait_stop();
    assert_eq!(any_thread(&stop).0, "T05thread:*;", "{text}");
    assert!(text.contains("avxstore (PID "), "{text}");
    assert_eq!(gdb.monitor("delete-syscall all"), "deleted 1 system call breakpoint\n");
    assert_eq!(gdb.ask(&format!("Z2,{AVX_BUFFER:x},20")), "OK");
    gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    let (stop, thread) = any_thread(&gdb.wait_stop().1);
    assert_eq!(stop, format!("T05thread:*;watch:{AVX_BUFFER:x};"));
    assert_eq!(gdb.rip(), AFTER_VMOVDQU, "stops after the AVX store");
    assert_eq!(gdb.cs() & 3, 3);
    assert_eq!(
        gdb.ask(&format!("m{AVX_BUFFER:x},30")),
        format!("{}{}", "ff".repeat(32), "00".repeat(16))
    );
    // The SSE store writes the same page outside the watch. KVM emulates it and reports no
    // step, so hyperlens has to.
    assert_eq!(gdb.ask("vCont;s"), format!("T05thread:{thread:x};"), "the same thread");
    assert_eq!(gdb.rip(), AFTER_MOVDQU);
    assert_eq!(gdb.ask(&format!("m{AVX_BUFFER:x},30")), "ff".repeat(48));
    assert_eq!(gdb.ask(&format!("z2,{AVX_BUFFER:x},20")), "OK");
    gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    console.wait_for(mark, "status=255\r\n");

    // Kernel memory, with every debug register taken: the hostname, in init_uts_ns.name, is
    // 65 bytes after sysname, which never changes.
    gdb.stream.write_all(b"\x03").unwrap();
    assert_eq!(any_thread(&gdb.wait_stop().1).0, "T02thread:*;");
    let uts = gdb.monitor("sym init_uts_ns");
    let uts =
        u64::from_str_radix(uts.split_whitespace().next().unwrap().trim_start_matches("0x"), 16)
            .unwrap_or_else(|_| panic!("{uts}"));
    assert_eq!(gdb.cstr(uts), "Linux");
    let nodename = uts + 65;
    let old_name = gdb.cstr(nodename);
    for i in 0..4 {
        assert_eq!(gdb.ask(&format!("Z2,{:x},8", uts + 8 * i)), "OK");
    }
    assert_eq!(gdb.ask(&format!("Z2,{nodename:x},41")), "OK");
    gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    let mark = console.text().len();
    type_line("echo watched > /proc/sys/kernel/hostname; cat /proc/sys/kernel/hostname");
    let (_, stop) = gdb.wait_stop();
    let hit = any_thread(&stop)
        .0
        .strip_prefix("T05thread:*;watch:")
        .and_then(|a| u64::from_str_radix(a.strip_suffix(';')?, 16).ok())
        .unwrap_or_else(|| panic!("not a watch stop: {stop}"));
    assert!((nodename..nodename + 65).contains(&hit), "{hit:#x} isn't in the hostname");
    assert_eq!(gdb.cs() & 3, 0);
    assert_ne!(gdb.cstr(nodename), old_name, "the stop comes after a write");
    for i in 0..4 {
        assert_eq!(gdb.ask(&format!("z2,{:x},8", uts + 8 * i)), "OK");
    }
    assert_eq!(gdb.ask(&format!("z2,{nodename:x},41")), "OK");
    gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    console.wait_for(mark, "\r\nwatched\r\n");

    // Watches that can't be set: unmapped memory, too long.
    gdb.stream.write_all(b"\x03").unwrap();
    assert_eq!(any_thread(&gdb.wait_stop().1).0, "T02thread:*;");
    assert_eq!(gdb.ask("Z2,0,100"), "E0e");
    assert_eq!(gdb.ask(&format!("Z2,{nodename:x},100001")), "E16");

    // Detaching takes the protection away with the watch.
    assert_eq!(gdb.ask(&format!("Z2,{nodename:x},41")), "OK");
    assert_eq!(gdb.ask("D"), "OK");
    let mark = console.text().len();
    type_line("echo after > /proc/sys/kernel/hostname; cat /proc/sys/kernel/hostname");
    let out = console.wait_for(mark, "\r\nafter\r\n");
    assert!(!out.contains("Oops") && !out.contains("BUG"), "guest kernel complained:\n{out}");
    type_line("exit");
}

/// Locked instructions on a watched page stay atomic: two processes sharing it count with
/// `lock cmpxchg` and `lock inc` on two vCPUs at once, while gdb watches other bytes of the
/// page, and no count is lost. KVM emulates each of those writes, and does a locked one as a
/// plain write when the page is read-only to the guest.
#[test]
fn locked_writes_to_a_watched_page_stay_atomic() {
    let name = "locked_writes_to_a_watched_page_stay_atomic";
    with_gdb_guest_on(name, "", 2, |console, type_line, addr| {
        lock_count(console, type_line, addr, "lockcount", "cmpxchg, bit 1: inc", &[0]);
    });
}

/// The same with `lock cmpxchg16b`, which KVM can't emulate at all: the host has to do it.
#[test]
fn wide_locked_writes_to_a_watched_page_stay_atomic() {
    let name = "wide_locked_writes_to_a_watched_page_stay_atomic";
    with_gdb_guest_on(name, "", 2, |console, type_line, addr| {
        lock_count(console, type_line, addr, "lockwide", "low qword, bit 1: high qword", &[0]);
    });
}

/// The same with `lock adc` and `lock sbb`, which read the carry the instruction before left:
/// KVM's flags after them don't show it, so the host has to know it otherwise.
#[test]
fn carrying_locked_writes_to_a_watched_page_stay_atomic() {
    let name = "carrying_locked_writes_to_a_watched_page_stay_atomic";
    with_gdb_guest_on(name, "", 2, |console, type_line, addr| {
        lock_count(
            console,
            type_line,
            addr,
            "lockcarry",
            "add/adc qword, bit 1: sub/sbb qword",
            &[0],
        );
    });
}

/// The same on operands that cross a page boundary, which KVM writes a page at a time: the host
/// has to put the pieces together, as one atomic write.
#[test]
fn locked_writes_across_watched_pages_stay_atomic() {
    let name = "locked_writes_across_watched_pages_stay_atomic";
    with_gdb_guest_on(name, "", 2, |console, type_line, addr| {
        lock_count(
            console,
            type_line,
            addr,
            "locksplit",
            "cmpxchg dword, bit 1: inc qword",
            &[0, 1, 2],
        );
    });
}

/// The same with only the middle page watched: each operand has a part on a page that isn't
/// watched, which KVM would write itself, so the host protects the pages next to the watch too,
/// from the start: two vCPUs counting on the first crossing at once used to lose one there.
#[test]
fn locked_writes_partly_on_a_watched_page_stay_atomic() {
    let name = "locked_writes_partly_on_a_watched_page_stay_atomic";
    with_gdb_guest_on(name, "", 2, |console, type_line, addr| {
        lock_count(console, type_line, addr, "locksplit", "cmpxchg dword, bit 1: inc qword", &[1]);
    });
}

/// The same in 16-bit code, from a code segment in the LDT, with 16-bit and 32-bit operands and
/// addresses.
#[test]
fn locked_writes_from_16_bit_code_stay_atomic() {
    let name = "locked_writes_from_16_bit_code_stay_atomic";
    with_gdb_guest_on(name, "", 2, |console, type_line, addr| {
        let bits = "cmpxchg [si], bit 1: inc word, bit 2: inc [edi + 8], bit 3: xadd word";
        lock_count(console, type_line, addr, "lock16", bits, &[0]);
    });
}

/// `lockcount`, `lockwide`, `lockcarry`, `locksplit` and `lock16` from mkinitramfs.py: their
/// buffer, with the counts in it.
const LOCK_BUFFER: u64 = 0x40_1000;

/// Runs `program`, which counts with locked instructions while gdb watches other bytes of each
/// of the `pages` of its buffer, by number, and checks its exit status; `bits` says what the
/// status bits mean.
fn lock_count(
    console: &SharedBuf,
    type_line: &dyn Fn(&str),
    addr: SocketAddr,
    program: &str,
    bits: &str,
    pages: &[u64],
) {
    console.wait_for(0, "[guest /]# ");
    let mut gdb = Gdb::connect(addr);
    let set = gdb.monitor(&format!("break-syscall getpid {program}"));
    assert!(set.starts_with("syscall breakpoint 1:"), "{set}");
    gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    let mark = console.text().len();
    type_line(&format!("{program}; echo status=$?"));
    let (text, stop) = gdb.wait_stop();
    assert_eq!(any_thread(&stop).0, "T05thread:*;", "{text}");
    assert_eq!(gdb.monitor("delete-syscall all"), "deleted 1 system call breakpoint\n");
    // 16 bytes are too many for a debug register: the page gets write-protected.
    for page in pages {
        assert_eq!(gdb.ask(&format!("Z2,{:x},10", LOCK_BUFFER + page * 0x1000 + 0x800)), "OK");
    }
    gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    // The echoed command line holds "status=" too, but not at a line's start.
    let at = mark + console.wait_for(mark, "\nstatus=").find("\nstatus=").unwrap() + 8;
    let status = console.wait_for(at, "\r\n");
    let status = &status[..status.find('\r').unwrap()];
    assert_eq!(status, "0", "counts lost (bit 0: {bits})");
    type_line("exit");
}

/// A watch on process memory follows it to other pages: to the copy a write after `fork`
/// makes, then to a fresh page after `MADV_DONTNEED`, and doesn't stop for the child's write
/// to the page the process left. KASLR and KPTI on, so the kernel's map of RAM, where the
/// tripwires go, is relocated.
#[test]
fn watches_follow_moved_memory() {
    with_gdb_guest("watches_follow_moved_memory", "kaslr pti=on", follow_moved_memory);
}

/// The same on four vCPUs, where parent and child can run at once.
#[test]
fn watches_follow_moved_memory_on_several_cpus() {
    let name = "watches_follow_moved_memory_on_several_cpus";
    with_gdb_guest_on(name, "kaslr pti=on", 4, follow_moved_memory);
}

/// `movestore` from mkinitramfs.py: its buffer, and the instructions after the parent's writes.
const MOVE_BUFFER: u64 = 0x40_1000;
const AFTER_COPIED_WRITE: u64 = 0x40_009b;
const AFTER_FRESH_WRITE: u64 = 0x40_00b5;

fn follow_moved_memory(console: &SharedBuf, type_line: &dyn Fn(&str), addr: SocketAddr) {
    console.wait_for(0, "[guest /]# ");
    let mut gdb = Gdb::connect(addr);
    assert!(gdb.monitor("break-syscall getpid movestore").starts_with("syscall breakpoint 1:"));
    gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    let mark = console.text().len();
    type_line("movestore; echo status=$?");
    let (text, stop) = gdb.wait_stop();
    assert_eq!(any_thread(&stop).0, "T05thread:*;", "{text}");
    assert_eq!(gdb.monitor("delete-syscall all"), "deleted 1 system call breakpoint\n");
    // 32 bytes: too long for a debug register, so the pages are protected.
    assert_eq!(gdb.ask(&format!("Z2,{MOVE_BUFFER:x},20")), "OK");

    let writes = [(1, AFTER_COPIED_WRITE, "00010000"), (2, AFTER_FRESH_WRITE, "00000200")];
    for (byte, after, contents) in writes {
        gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
        let (text, stop) = gdb.wait_stop();
        let watch = format!("T05thread:*;watch:{:x};", MOVE_BUFFER + byte);
        assert_eq!(any_thread(&stop).0, watch, "the write to byte {byte}: {text}");
        assert_eq!(gdb.rip(), after);
        assert_eq!(gdb.ask(&format!("m{MOVE_BUFFER:x},4")), contents);
    }

    // The child writes the page the parent had, which isn't watched any more, and both exit.
    gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    console.wait_for(mark, "\r\nstatus=2\r\n");
    gdb.stream.write_all(b"\x03").unwrap();
    assert_eq!(any_thread(&gdb.wait_stop().1).0, "T02thread:*;", "no stop before");
    assert_eq!(gdb.ask(&format!("z2,{MOVE_BUFFER:x},20")), "OK");
    assert_eq!(gdb.ask("D"), "OK");

    // Nothing of the watch is left to get in the way.
    let mark = console.text().len();
    type_line("movestore; echo again=$?");
    let out = console.wait_for(mark, "\r\nagain=2\r\n");
    assert!(!out.contains("Oops") && !out.contains("BUG"), "guest kernel complained:\n{out}");
    type_line("exit");
}

/// With every debug register taken, a watch on process memory can't follow it: it stays on the
/// page it was on, so it misses the parent's writes to the copy and to the fresh page, and
/// stops for the child's write to the page the parent left.
#[test]
fn watches_stay_on_their_pages_without_free_debug_registers() {
    let name = "watches_stay_on_their_pages_without_free_debug_registers";
    with_gdb_guest(name, "kaslr pti=on", stay_on_pages);
}

/// `movestore`: the instruction after the child's write.
const AFTER_CHILD_WRITE: u64 = 0x40_00fa;

fn stay_on_pages(console: &SharedBuf, type_line: &dyn Fn(&str), addr: SocketAddr) {
    console.wait_for(0, "[guest /]# ");
    let mut gdb = Gdb::connect(addr);
    // The four debug registers, on sysname in init_uts_ns, which never changes.
    let uts = gdb.monitor("sym init_uts_ns");
    let uts =
        u64::from_str_radix(uts.split_whitespace().next().unwrap().trim_start_matches("0x"), 16)
            .unwrap_or_else(|_| panic!("{uts}"));
    for i in 0..4 {
        assert_eq!(gdb.ask(&format!("Z2,{:x},8", uts + 8 * i)), "OK");
    }
    assert!(gdb.monitor("break-syscall getpid movestore").starts_with("syscall breakpoint 1:"));
    gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    let mark = console.text().len();
    type_line("movestore; echo status=$?");
    let (text, stop) = gdb.wait_stop();
    assert_eq!(any_thread(&stop).0, "T05thread:*;", "{text}");
    assert_eq!(gdb.monitor("delete-syscall all"), "deleted 1 system call breakpoint\n");
    assert_eq!(gdb.ask(&format!("Z2,{MOVE_BUFFER:x},20")), "OK");

    // The first stop is the child's write, on the page the parent had before its copy.
    gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    let (text, stop) = gdb.wait_stop();
    let watch = format!("T05thread:*;watch:{:x};", MOVE_BUFFER + 3);
    assert_eq!(any_thread(&stop).0, watch, "the child's write: {text}");
    assert_eq!(gdb.rip(), AFTER_CHILD_WRITE);
    assert_eq!(gdb.ask(&format!("m{MOVE_BUFFER:x},4")), "00000003");

    // Before the child exits and its page is freed, which the guest may write.
    assert_eq!(gdb.ask(&format!("z2,{MOVE_BUFFER:x},20")), "OK");
    for i in 0..4 {
        assert_eq!(gdb.ask(&format!("z2,{:x},8", uts + 8 * i)), "OK");
    }
    gdb.stream.write_all(&encode(b"vCont;c")).unwrap();
    console.wait_for(mark, "\r\nstatus=2\r\n");
    gdb.stream.write_all(b"\x03").unwrap();
    assert_eq!(any_thread(&gdb.wait_stop().1).0, "T02thread:*;", "no stop before");
    assert_eq!(gdb.ask("D"), "OK");
    type_line("exit");
}

/// A kernel and initramfs to boot, for one test, which `_watchdog` guards.
struct Guest {
    kernel: Vec<u8>,
    initrd: Vec<u8>,
    _watchdog: Watchdog,
}

fn traced_guest(name: &str) -> Option<Guest> {
    let Some(kernel) = std::env::var_os("HYPERLENS_KERNEL") else {
        eprintln!("skipping {name}: set HYPERLENS_KERNEL to a bzImage");
        return None;
    };
    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping {name}: /dev/kvm not available");
        return None;
    }
    let _watchdog = watchdog(name, None);
    let kernel = std::fs::read(&kernel).expect("read HYPERLENS_KERNEL");
    Some(Guest { kernel, initrd: std::fs::read(initrd()).expect("read initramfs"), _watchdog })
}

/// Boots the guest to run `command` with `hyperlens.run`, tracing what `spec` says (as
/// `monitor trace-syscall` takes it) into a file, with the times `time` asks for (as
/// `monitor trace-time` takes them). Returns the console and the trace.
fn run_traced(
    guest: &Guest,
    file: &str,
    command: &str,
    spec: &str,
    summary: bool,
    time: &str,
) -> (String, String) {
    run_traced_on(guest, Extra { cpus: 1, inject: &[] }, file, command, spec, summary, time)
}

/// What `run_traced_on` adds to `run_traced`.
struct Extra<'a> {
    cpus: usize,
    /// Injections, as `monitor inject-syscall` takes them.
    inject: &'a [&'a str],
}

/// `run_traced` with `extra.cpus` vCPUs, injecting `extra.inject`.
fn run_traced_on(
    Guest { kernel, initrd, .. }: &Guest,
    Extra { cpus, inject }: Extra,
    file: &str,
    command: &str,
    spec: &str,
    summary: bool,
    time: &str,
) -> (String, String) {
    let console = SharedBuf::default();
    let hex: String = command.bytes().map(|b| format!("{b:02x}")).collect();
    let mut vm = Vm::with_cpus(Machine::Pc, 512 << 20, cpus, console.clone()).expect("create VM");
    vm.add_virtio_console().expect("add the virtio console");
    let cmdline =
        format!("{LINUX_CONSOLE} reboot=k panic=1 {LINUX_PROBE_RSA} quiet hyperlens.run={hex}");
    vm.load_linux(kernel, Some(initrd), &cmdline).expect("load kernel");
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(file);
    let out = std::fs::File::create(&path).expect("create the trace file");
    let trace = debugger::Trace {
        spec: Some(spec.into()),
        inject: inject.iter().map(|&i| i.to_owned()).collect(),
        out: debugger::TraceOut::File(std::io::LineWriter::new(out)),
        summary,
        time: time.into(),
    };
    let outcome =
        debugger::run(&mut vm, None, Start::Running, Some(trace), None, |_| {}).expect("run");
    let console = console.text();
    assert_eq!(outcome, Outcome::Exited(ExitReason::Reset), "{console}");
    (console, std::fs::read_to_string(&path).expect("read the trace"))
}

/// Runs a command in the guest with system calls traced from outside, without gdb: the trace
/// starts at the first program, has the paths, numbers and results, and only the processes
/// asked for. KASLR stays on.
#[test]
fn traces_system_calls_without_gdb() {
    let Some(guest) = traced_guest("traces_system_calls_without_gdb") else { return };
    let command = "cat /proc/version; sys32; exit 3";
    let spec = "openat,read,getpid,exit,exit_group cat,sys32";
    let (console, trace) = run_traced(&guest, "trace.txt", command, spec, false, "");
    assert!(console.contains("the command exited with status 3"), "{console}");

    let has = |text: &str| trace.lines().any(|l| l.contains(text));
    assert!(trace.lines().all(|l| l.starts_with("[cat ") || l.starts_with("[sys32 ")), "{trace}");
    // From cat's start: the dynamic loader looking for libc.
    assert!(has("/libc.so.6\", O_RDONLY|O_CLOEXEC) = 3"), "{trace}");
    assert!(has("openat(AT_FDCWD, \"/proc/version\", O_RDONLY) = 3"), "{trace}");
    // What a read read, once it returns.
    assert!(has("read(3, \"\\x7fELF\\x02\\x01\\x01"), "the loader reads libc:\n{trace}");
    assert!(has("read(3, \"Linux version "), "{trace}");
    let banner = console.lines().find(|l| l.starts_with("Linux version")).expect("cat's output");
    assert!(
        has(&format!(") = {}", banner.trim_end().len() + 1)),
        "read of /proc/version:\n{trace}"
    );
    assert!(has("exit_group(0) = ?"), "{trace}");
    let last = trace.lines().rfind(|l| l.starts_with("[cat ")).unwrap();
    assert!(last.ends_with("] +++ exited with 0 +++"), "how cat ended:\n{trace}");

    // sys32 makes 32-bit calls both ways, and getpid returns its own PID.
    let line = trace.lines().find(|l| l.contains("getpid() = ")).expect("sys32's getpid");
    let pid = line.trim_start_matches("[sys32 ").split(']').next().unwrap();
    assert!(has(&format!("getpid() = {pid} [32-bit int $0x80]")), "{trace}");
    assert!(has(&format!("getpid() = {pid} [32-bit sysenter/syscall]")), "{trace}");
    assert!(has("openat(AT_FDCWD, \"/proc/version\", O_RDONLY) = 3 [32-bit int $0x80]"), "{trace}");
    assert!(has("exit(0) = ? [32-bit int $0x80]"), "{trace}");
    assert!(trace.ends_with(&format!("[sys32 {pid}] +++ exited with 0 +++\n")), "{trace}");

    // A summary counts the same calls instead.
    let spec = "openat,getpid,exit,exit_group cat,sys32";
    let (_, summary) = run_traced(&guest, "summary.txt", command, spec, true, "");
    let row = |name: &str| {
        let line = summary.lines().find(|l| l.ends_with(&format!(" {name}")));
        let line = line.unwrap_or_else(|| panic!("no {name}:\n{summary}"));
        let numbers: Vec<&str> = line.split_whitespace().collect();
        (numbers[0].parse::<u64>().unwrap(), numbers.len())
    };
    assert!(summary.starts_with("  calls  errors      seconds system call\n"), "{summary}");
    // Both getpid calls, through int $0x80 and the vDSO; a successful call has no errors
    // column.
    assert_eq!(row("getpid (32-bit)"), (2, 4), "{summary}");
    assert_eq!(row("exit_group"), (1, 3), "{summary}");
    assert_eq!(row("exit (32-bit)"), (1, 4), "{summary}");
    // The loader tries libc in a few places that don't exist.
    let (calls, columns) = row("openat");
    assert!(calls >= 3 && columns == 4, "{summary}");
    assert!(!summary.contains("[cat ") && !summary.contains("+++"), "no lines:\n{summary}");
}

/// The guest gets the vCPUs asked for, one core each in one package, and runs on all of them.
#[test]
fn linux_runs_on_several_cpus() {
    let Some(guest) = traced_guest("linux_runs_on_several_cpus") else { return };
    let command = "echo cpus=$(nproc) online=$(cat /sys/devices/system/cpu/online) \
         $(dmesg | grep -o 'cores per package: *[0-9]*'); \
         for c in 0 1 2 3; do taskset -c $c bash -c 'read -a f </proc/self/stat; \
         echo on-cpu-${f[38]}' & done; wait";
    let hex: String = command.bytes().map(|b| format!("{b:02x}")).collect();
    let console = SharedBuf::default();
    let mut vm = Vm::with_cpus(Machine::Pc, 512 << 20, 4, console.clone()).expect("create VM");
    let cmdline = format!("console=ttyS0 reboot=k panic=1 {LINUX_PROBE_RSA} hyperlens.run={hex}");
    vm.load_linux(&guest.kernel, Some(&guest.initrd), &cmdline).expect("load kernel");
    assert_eq!(vm.run().expect("run guest"), ExitReason::Reset);
    let out = console.text();
    assert!(out.contains("cpus=4 online=0-3 cores per package: 4"), "{out}");
    for cpu in 0..4 {
        assert!(out.contains(&format!("on-cpu-{cpu}\r\n")), "nothing ran on CPU {cpu}:\n{out}");
    }
    assert!(!out.contains("Firmware Bug") && !out.contains("WARNING"), "{out}");
}

/// With dedicated CPUs the guest idles with cpuidle-haltpoll, which `mkinitramfs.py
/// --dedicated-cpus` copies in when the kernel builds it as a module, and without them it doesn't.
#[test]
fn guest_idles_with_haltpoll_on_dedicated_cpus() {
    let name = "guest_idles_with_haltpoll_on_dedicated_cpus";
    let Some(kernel_path) = std::env::var_os("HYPERLENS_KERNEL") else {
        eprintln!("skipping {name}: set HYPERLENS_KERNEL to a bzImage");
        return;
    };
    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping {name}: /dev/kvm not available");
        return;
    }
    let _watchdog = watchdog(name, None);
    let initrd = Path::new(env!("CARGO_TARGET_TMPDIR")).join("initramfs-haltpoll.cpio");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/mkinitramfs.py");
    let status =
        Command::new(script).arg(&initrd).arg("--dedicated-cpus").arg(&kernel_path).status();
    assert!(status.expect("run mkinitramfs.py").success(), "mkinitramfs.py failed");
    let kernel = std::fs::read(&kernel_path).expect("read HYPERLENS_KERNEL");
    let initrd = std::fs::read(initrd).expect("read initramfs");
    let command = "echo idle-driver=$(cat /sys/devices/system/cpu/cpuidle/current_driver)";
    let hex: String = command.bytes().map(|b| format!("{b:02x}")).collect();
    let cmdline = format!("console=ttyS0 reboot=k panic=1 {LINUX_PROBE_RSA} hyperlens.run={hex}");
    for (dedicated, driver) in [(true, "haltpoll"), (false, "none")] {
        let console = SharedBuf::default();
        let cpus = Cpus { count: 2, dedicated };
        let mut vm = Vm::with_cpus(Machine::Pc, 512 << 20, cpus, console.clone()).expect("VM");
        vm.load_linux(&kernel, Some(&initrd), &cmdline).expect("load kernel");
        assert_eq!(vm.run().expect("run guest"), ExitReason::Reset);
        let out = console.text();
        assert!(out.contains(&format!("idle-driver={driver}\r\n")), "{out}");
    }
}

/// Calls made on several vCPUs at once are each traced once, with their results.
#[test]
fn traces_system_calls_on_several_cpus() {
    let Some(guest) = traced_guest("traces_system_calls_on_several_cpus") else { return };
    let command = "for c in 0 1 2 3 0 1 2 3; do taskset -c $c cat /proc/version >/dev/null & \
                   done; wait";
    let spec = "openat,exit_group cat";
    let (console, trace) =
        run_traced_on(&guest, Extra { cpus: 4, inject: &[] }, "smp.txt", command, spec, false, "");
    assert!(console.contains("the command exited with status 0"), "{console}");
    let pids = |text: &str| -> Vec<String> {
        let mut pids: Vec<String> = trace
            .lines()
            .filter(|l| l.contains(text))
            .map(|l| l.trim_start_matches("[cat ").split(']').next().unwrap().to_owned())
            .collect();
        pids.sort();
        pids
    };
    let opens = pids("openat(AT_FDCWD, \"/proc/version\", O_RDONLY) = 3");
    let exits = pids("] +++ exited with 0 +++");
    assert_eq!(opens.len(), 8, "{trace}");
    assert_eq!(opens.windows(2).filter(|w| w[0] == w[1]).count(), 0, "one each:\n{trace}");
    assert_eq!(opens, exits, "{trace}");
}

/// Boots the guest with its kernel sealed, refusing writes if `enforce`, runs `command`, and
/// returns the console and the seal's report.
fn run_sealed(
    kernel: &[u8],
    initrd: &[u8],
    file: &str,
    command: &str,
    enforce: bool,
) -> (String, String) {
    let console = SharedBuf::default();
    let hex: String = command.bytes().map(|b| format!("{b:02x}")).collect();
    let mut vm =
        Vm::with_cpus(Machine::Pc, 512 << 20, Cpus::from(2), console.clone()).expect("create VM");
    vm.add_virtio_console().expect("add the virtio console");
    let cmdline =
        format!("{LINUX_CONSOLE} reboot=k panic=1 {LINUX_PROBE_RSA} quiet hyperlens.run={hex}");
    vm.load_linux(kernel, Some(initrd), &cmdline).expect("load kernel");
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(file);
    let out = std::fs::File::create(&path).expect("create the seal file");
    let sealing =
        debugger::Sealing { out: debugger::TraceOut::File(std::io::LineWriter::new(out)), enforce };
    let outcome =
        debugger::run(&mut vm, None, Start::Running, None, Some(sealing), |_| {}).expect("run");
    let console = console.text();
    assert_eq!(outcome, Outcome::Exited(ExitReason::Reset), "{console}");
    (console, std::fs::read_to_string(&path).expect("read the seal report"))
}

/// Seals the kernel and catches the writes to its code when the guest flips a static key: the
/// kernel patches jump labels in place through `text_poke`, past its own write protection, and
/// hyperlens reports each one with the symbol, the bytes, the task and the code that wrote it,
/// without stopping the guest. The seal is enforced, which lets `text_poke` through: it patches
/// from its own address space. KASLR stays on.
#[test]
fn seals_the_kernel_and_catches_writes_to_its_code() {
    let Some(guest) = traced_guest("seals_the_kernel_and_catches_writes_to_its_code") else {
        return;
    };
    // Flipping sched_schedstats toggles a static key, which rewrites the jump labels that guard
    // it across the kernel's scheduler code.
    let key = "/proc/sys/kernel/sched_schedstats";
    // On, then off after a pause: each flip is its own burst, so the change shows both ways
    // instead of the on and off bytes cancelling in one report.
    let command = format!(
        "if [ -e {key} ]; then echo 1 >{key}; sleep 0.4; echo 0 >{key}; sleep 0.4; \
         else echo no-schedstats; fi; echo marker"
    );
    let (console, report) = run_sealed(&guest.kernel, &guest.initrd, "seal.txt", &command, true);
    assert!(console.contains("marker"), "{console}");
    if console.contains("no-schedstats") {
        eprintln!("skipping the check: this kernel has no sched_schedstats static key");
        return;
    }

    // Every line names a sealed area, a place in it, the task, and the code behind the write.
    assert!(!report.trim().is_empty(), "no writes were caught:\n{console}");
    for line in report.lines() {
        assert!(line.starts_with("[bash "), "the writer is bash:\n{line}");
        assert!(line.contains("kernel text at "), "a place in the kernel's code:\n{line}");
        // The kernel patches its code through text_poke.
        assert!(line.contains("text_poke"), "from text_poke:\n{line}");
        // A write that changes bytes shows old -> new; one that puts the same bytes back says so.
        assert!(line.contains(" -> ") || line.contains("unchanged"), "the bytes written:\n{line}");
        assert!(!line.contains("refused"), "the kernel's own patching goes through:\n{line}");
    }
    // At least one write really changed the code (flipping the key patches jumps).
    assert!(report.lines().any(|l| l.contains(" -> ")), "a changed instruction:\n{report}");
    // The writes land in the scheduler code the key guards.
    assert!(
        report.lines().any(|l| l.contains("__schedule") || l.contains("_fair")),
        "writes to the scheduler:\n{report}"
    );
}

/// The release of a bzImage (`7.3.5-2-cachyos`): the first word of the version string its setup
/// header's `kernel_version` points to, 0x200 bytes on.
fn kernel_release(bzimage: &[u8]) -> Option<String> {
    let at = usize::from(u16::from_le_bytes(bzimage.get(0x20e..0x210)?.try_into().ok()?)) + 0x200;
    let version = bzimage.get(at..)?.split(|&b| b == 0).next()?;
    Some(String::from_utf8_lossy(version).split(' ').next()?.to_owned())
}

/// An initramfs with insmod and `tests/guest/rootkit.c` built as a module for the kernel
/// `bzimage`, at /root/rootkit.ko. `None` without that kernel's build tree in /usr/lib/modules.
fn rootkit_initrd(bzimage: &[u8]) -> Option<Vec<u8>> {
    let release = kernel_release(bzimage)?;
    let tree = PathBuf::from(format!("/usr/lib/modules/{release}/build"));
    let config = std::fs::read_to_string(tree.join(".config")).ok()?;
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("rootkit");
    std::fs::create_dir_all(&dir).expect("make the module's directory");
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/guest/rootkit.c");
    std::fs::copy(source, dir.join("rootkit.c")).expect("copy rootkit.c");
    std::fs::write(dir.join("Makefile"), "obj-m := rootkit.o\n").expect("write the Makefile");
    let mut make = Command::new("make");
    make.arg("-s").arg("-C").arg(&tree).arg(format!("M={}", dir.display()));
    // A module is built with the compiler the kernel was.
    if config.lines().any(|l| l == "CONFIG_CC_IS_CLANG=y") {
        make.arg("LLVM=1");
    }
    let status = make.arg("modules").status();
    assert!(status.expect("run make").success(), "building rootkit.ko failed");
    let initrd = dir.join("initramfs-rootkit.cpio");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/mkinitramfs.py");
    let status = Command::new(script)
        .arg(&initrd)
        .args(["--add", "insmod", "--add"])
        .arg(format!("{}:root/rootkit.ko", dir.join("rootkit.ko").display()))
        .status();
    assert!(status.expect("run mkinitramfs.py").success(), "mkinitramfs.py failed");
    Some(std::fs::read(initrd).expect("read the initramfs"))
}

/// A module hooks `getdents64` in the system call table through a writable mapping of its own,
/// as rootkits do, and rewrites the kernel's first instruction bytes with what they hold. The
/// seal reports both, from the module; enforced, it refuses them, so the table keeps its entry,
/// and the guest runs on as if nothing had happened. Needs the guest kernel's build tree.
#[test]
fn enforced_seal_refuses_a_rootkit() {
    let Some(guest) = traced_guest("enforced_seal_refuses_a_rootkit") else { return };
    let Some(initrd) = rootkit_initrd(&guest.kernel) else {
        eprintln!("skipping enforced_seal_refuses_a_rootkit: no build tree for the guest kernel");
        return;
    };
    // getdents64 is 217: its entry is at sys_call_table+0x6c8.
    let command = "t=$(grep ' sys_call_table$' /proc/kallsyms); c=$(grep ' _stext$' /proc/kallsyms); \
                   insmod /root/rootkit.ko table=0x$(printf %x $((0x${t%% *} + 217 * 8))) \
                   code=0x${c%% *} && cd /sys/module/rootkit/parameters && \
                   printf 'held=%x seen=%x hook=%x\n' $(cat held) $(cat seen) $(cat hook)";
    for enforce in [false, true] {
        let file = if enforce { "rootkit-enforced.txt" } else { "rootkit.txt" };
        let (console, report) = run_sealed(&guest.kernel, &initrd, file, command, enforce);
        let line = console.lines().find(|l| l.starts_with("held=")).unwrap_or_else(|| {
            panic!("the module didn't load:\n{console}");
        });
        let value = |name: &str| {
            let word = line.split_whitespace().find_map(|w| w.strip_prefix(name));
            word.unwrap_or_else(|| panic!("no {name} in {line}")).to_owned()
        };
        let (held, seen, hook) = (value("held="), value("seen="), value("hook="));
        assert_ne!(held, hook, "{line}");
        let hooked = report
            .lines()
            .find(|l| l.contains(" read-only data at sys_call_table+0x6c8, from module rootkit: "))
            .unwrap_or_else(|| panic!("the hook isn't reported:\n{report}"));
        assert!(hooked.starts_with("[insmod "), "{hooked}");
        assert!(
            hooked
                .contains(&format!("0x{held} (__x64_sys_getdents64) -> 0x{hook} (module rootkit)")),
            "{hooked}"
        );
        let code = report
            .lines()
            .find(|l| l.contains(" kernel text at ") && l.contains("from module rootkit"))
            .unwrap_or_else(|| panic!("the write to the code isn't reported:\n{report}"));
        assert!(code.contains("unchanged"), "{code}");
        if enforce {
            assert_eq!(seen, held, "the hook was refused: {line}");
            assert!(
                hooked.contains("tried to change") && hooked.ends_with(" (refused)"),
                "{hooked}"
            );
            assert!(code.contains("tried to rewrite") && code.ends_with(" (refused)"), "{code}");
        } else {
            assert_eq!(seen, hook, "the hook went in: {line}");
            assert!(hooked.contains("] changed read-only data"), "{hooked}");
            assert!(!report.contains("refused"), "{report}");
        }
    }
}

/// Injections make calls fail or return a value without the kernel running them, in both ABIs
/// and through each way into the kernel: a `mkdir` that says it made the directory makes none,
/// `ls` can't read `/`, and sys32's `int $0x80` `openat` fails while only its second `getpid`,
/// through the vDSO, is faked. The trace marks the calls injected into.
#[test]
fn injects_faults_into_system_calls() {
    let Some(guest) = traced_guest("injects_faults_into_system_calls") else { return };
    let command = "mkdir /tmp/x && echo made; ls -d /tmp/x; ls /; echo ls=$?; sys32; echo sys32=$?";
    let spec = "mkdir,getdents64,openat,getpid mkdir,ls,sys32";
    let inject = [
        "mkdir:retval=0 mkdir",
        "getdents64:error=EIO ls",
        "openat:error=ENOENT sys32",
        "getpid:when=2:retval=4242 sys32",
    ];
    let extra = Extra { cpus: 1, inject: &inject };
    let (console, trace) = run_traced_on(&guest, extra, "inject.txt", command, spec, false, "");
    assert!(console.contains("the command exited with status 0"), "{console}");
    assert!(console.contains("made\r\n"), "{console}");
    assert!(console.contains("cannot access '/tmp/x': No such file or directory"), "{console}");
    assert!(console.contains("reading directory '/': Input/output error"), "{console}");
    assert!(console.contains("ls=2") && console.contains("sys32=0"), "{console}");
    let line = |what: &str| -> &str {
        let line = trace.lines().find(|l| l.contains(what));
        line.unwrap_or_else(|| panic!("no {what}:\n{trace}"))
    };
    assert!(line("] mkdir(").ends_with(r#"] mkdir("/tmp/x", 0777) = 0 (INJECTED)"#), "{trace}");
    assert!(
        line("] getdents64(").ends_with(" = -1 EIO (Input/output error) (INJECTED)"),
        "{trace}"
    );
    assert!(
        line(r#"openat(AT_FDCWD, "/proc/version""#).ends_with(
            r#"O_RDONLY) = -1 ENOENT (No such file or directory) (INJECTED) [32-bit int $0x80]"#
        ),
        "{trace}"
    );
    // The first getpid is the real one, the second is faked.
    let tag = line("] getpid(").split("] ").next().unwrap().to_owned() + "]";
    let pid = tag.trim_end_matches(']').split(' ').next_back().unwrap();
    assert!(
        line("getpid() = ").ends_with(&format!("getpid() = {pid} [32-bit int $0x80]")),
        "{trace}"
    );
    assert!(
        trace.contains(&format!("{tag} getpid() = 4242 (INJECTED) [32-bit sysenter/syscall]")),
        "{trace}"
    );
}

/// `-f` follows the processes a traced one starts, through their `execve`s, and shows how
/// each ends, by a signal too.
#[test]
fn follows_children_without_gdb() {
    let Some(guest) = traced_guest("follows_children_without_gdb") else { return };
    // A bash by another name, so only -f can find the programs it runs.
    let script = "cat /proc/version >/dev/null; ls /nope; sleep 10 & kill -SEGV $!; wait; (exit 7)";
    let command = format!("cp /usr/bin/bash /tmp/forker; /tmp/forker -c '{script}'; echo end");
    let spec = "-f execve,wait4,exit_group forker";
    let (console, trace) = run_traced(&guest, "follow.txt", &command, spec, false, "");
    assert!(console.contains("the command exited with status 0"), "{console}");

    let pid_of = |prefix: &str| -> String {
        let line = trace.lines().find(|l| l.contains(prefix));
        let line = line.unwrap_or_else(|| panic!("no {prefix}:\n{trace}"));
        line.split(' ').nth(1).unwrap().trim_end_matches(']').to_owned()
    };
    let lines: Vec<&str> = trace.lines().collect();
    let forker = pid_of("] wait4(");
    // The children start as forker, run cat and ls, and end.
    let cat = pid_of("execve(\"/usr/bin/cat\"");
    let ls = pid_of("execve(\"/usr/bin/ls\"");
    assert!(lines.contains(&format!("[cat {cat}] +++ exited with 0 +++").as_str()), "{trace}");
    assert!(lines.contains(&format!("[ls {ls}] +++ exited with 2 +++").as_str()), "{trace}");
    let killed = pid_of("+++ killed by SIGSEGV +++");
    // The kill races the child's execve: it dies as forker, or already as sleep.
    let died_as = |comm: &str| format!("[{comm} {killed}] +++ killed by SIGSEGV +++");
    assert!(
        lines.contains(&died_as("forker").as_str()) || lines.contains(&died_as("sleep").as_str()),
        "{trace}"
    );
    // forker waits for each, and sees how it ended; with WNOHANG when its SIGCHLD handler
    // gets there first.
    let waited = |pid: &str, status: &str| {
        let wait = format!("[forker {forker}] wait4(-1, [{{{status}}}], ");
        let end = format!(", NULL) = {pid}");
        let found = lines.iter().any(|l| l.starts_with(&wait) && l.ends_with(&end));
        assert!(found, "no {wait}...{end}:\n{trace}");
    };
    waited(&cat, "WIFEXITED(s) && WEXITSTATUS(s) == 0");
    waited(&ls, "WIFEXITED(s) && WEXITSTATUS(s) == 2");
    waited(&killed, "WIFSIGNALED(s) && WTERMSIG(s) == SIGSEGV");
    assert!(trace.contains("] +++ exited with 7 +++\n"), "the subshell:\n{trace}");
    assert!(trace.ends_with(&format!("[forker {forker}] +++ exited with 7 +++\n")), "{trace}");
    // The bash that ran forker, and cp before it, aren't forker's.
    assert!(lines.iter().all(|l| !l.starts_with("[bash ") && !l.starts_with("[cp ")), "{trace}");
}

/// Times on trace lines, like `strace -ttt -T`: when each call went in, as seconds since 1970,
/// and how long it took.
#[test]
fn times_traced_calls_without_gdb() {
    let Some(guest) = traced_guest("times_traced_calls_without_gdb") else { return };
    let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    let command = "cat /proc/version >/dev/null; sleep 0.3";
    let spec = "openat,clock_nanosleep,exit_group cat,sleep";
    let start = now().as_secs_f64();
    let (console, trace) = run_traced(&guest, "times.txt", command, spec, false, "-ttt -T");
    let end = now().as_secs_f64();
    assert!(console.contains("the command exited with status 0"), "{console}");

    let mut last = start;
    let mut slept = None;
    for line in trace.lines() {
        // `[cat 65] 1795694645.123456 openat(...) = 3 <0.000123>`
        let (_tag, rest) = line.split_once("] ").unwrap_or_else(|| panic!("{line}"));
        let (stamp, what) = rest.split_once(' ').unwrap_or_else(|| panic!("{line}"));
        let (secs, micros) = stamp.split_once('.').unwrap_or_else(|| panic!("{line}"));
        assert!(micros.len() == 6 && secs.len() >= 10, "{line}");
        let at: f64 = stamp.parse().unwrap_or_else(|_| panic!("{line}"));
        assert!((last..=end).contains(&at), "out of order or outside the run: {line}\n{trace}");
        last = at;
        // Exits, and calls that never came back, have no duration.
        if what.starts_with("+++ ") || what.ends_with(") = ?") {
            assert!(!what.ends_with('>'), "{line}");
            continue;
        }
        let took = what.rsplit_once(" <").and_then(|(_, d)| d.strip_suffix('>'));
        let took: f64 = took.and_then(|d| d.parse().ok()).unwrap_or_else(|| panic!("{line}"));
        assert!((0.0..=end - start).contains(&took), "{line}");
        if what.starts_with("clock_nanosleep(") {
            slept = Some(took);
        }
    }
    assert!(trace.contains(" openat(AT_FDCWD, \"/proc/version\", O_RDONLY) = 3 <"), "{trace}");
    let slept = slept.unwrap_or_else(|| panic!("no clock_nanosleep:\n{trace}"));
    assert!((0.3..0.3 + 2.0).contains(&slept), "slept {slept}s:\n{trace}");
    assert!(trace.ends_with(" +++ exited with 0 +++\n"), "{trace}");
}

/// Directory entries and socket addresses, read from the guest: `ls` listing a directory, and
/// bash's `/dev/tcp` connecting with no network up.
#[test]
fn shows_directories_and_sockets_without_gdb() {
    let Some(guest) = traced_guest("shows_directories_and_sockets_without_gdb") else { return };
    let command = "ls /etc; echo hi > /dev/tcp/127.0.0.1/80; exit 0";
    let spec = "getdents64,socket,connect ls,bash";
    let (console, trace) = run_traced(&guest, "sockets.txt", command, spec, false, "");
    assert!(console.contains("the command exited with status 0"), "{console}");

    let has = |text: &str| trace.lines().any(|l| l.contains(text));
    let listed = trace.lines().find(|l| l.contains("] getdents64(3, [{"));
    let listed = listed.unwrap_or_else(|| panic!("no entries:\n{trace}"));
    assert!(listed.contains("{d_ino=1, d_type=DT_DIR, d_name=\"..\"}"), "{trace}");
    assert!(listed.contains("d_type=DT_REG, d_name=\"profile\"}"), "{trace}");
    assert!(has("] getdents64(3, [], 32768) = 0"), "{trace}");
    assert!(has("] socket(AF_INET, SOCK_STREAM, 6) = 3"), "{trace}");
    assert!(
        has("] connect(3, {sa_family=AF_INET, sin_port=htons(80), \
             sin_addr=inet_addr(\"127.0.0.1\")}, 16) = -1 ENETUNREACH"),
        "{trace}"
    );
}

/// Messages and descriptor sets, read from the guest: `unixmsg` passing a descriptor over a
/// socket pair, and bash's `read -t` waiting in `pselect6`, once for input and once until it
/// times out.
#[test]
fn shows_messages_and_select_without_gdb() {
    let Some(guest) = traced_guest("shows_messages_and_select_without_gdb") else { return };
    let command = "unixmsg; echo hi | (read -t 1 x); sleep 0.3 | (read -t 0.1 x); exit 0";
    let spec = "sendmsg,recvmsg,pselect6 unixmsg,bash";
    let (console, trace) = run_traced(&guest, "messages.txt", command, spec, false, "");
    assert!(console.contains("the command exited with status 0"), "{console}");

    let has = |text: &str| trace.lines().any(|l| l.contains(text));
    let control = |fd| {
        format!(
            "msg_iovlen=1, msg_control=[{{cmsg_len=20, cmsg_level=SOL_SOCKET, \
             cmsg_type=SCM_RIGHTS, cmsg_data=[{fd}]}}], msg_controllen=24, msg_flags=0}}"
        )
    };
    assert!(
        has(&format!(
            "] sendmsg(3, {{msg_name=NULL, msg_namelen=0, msg_iov=[{{iov_base=\"hello\", \
             iov_len=5}}], {}, MSG_NOSIGNAL) = 5",
            control(1)
        )),
        "{trace}"
    );
    assert!(
        has(&format!(
            "] recvmsg(4, {{msg_name=NULL, msg_namelen=0, msg_iov=[{{iov_base=\"hello\", \
             iov_len=16}}], {}, 0) = 5",
            control(5)
        )),
        "{trace}"
    );
    let waits: Vec<&str> =
        trace.lines().filter(|l| l.contains("] pselect6(1, [0], NULL, NULL, {")).collect();
    assert!(
        waits.iter().any(|l| l
            .contains(", {sigmask=[CHLD], sigsetsize=8}) = 1 (in [0], left {tv_sec=0, tv_nsec=")),
        "{trace}"
    );
    assert!(waits.iter().any(|l| l.ends_with(") = 0 (Timeout)")), "{trace}");
}

/// Whether virtiofsd is installed, for the tests that share host directories.
fn have_virtiofsd(name: &str) -> bool {
    let found = Command::new(hyperlens::virtiofsd::PROGRAM).arg("--version").output().is_ok();
    if !found {
        eprintln!("skipping {name}: no virtiofsd");
    }
    found
}

/// RAM past 3 GiB goes above 4 GiB, past the hole for devices: a guest with 5 GiB sees all
/// of it, as two e820 entries, and fills more than the RAM below the hole holds. KASLR may put
/// the kernel in either part.
#[test]
fn uses_ram_above_4_gib() {
    let Some(guest) = traced_guest("uses_ram_above_4_gib") else { return };
    let command = "grep MemTotal /proc/meminfo; dmesg | grep 'BIOS-e820: .mem 0x0000000100000000'; \
                   mount -o remount,size=5G / && head -c 3500M /dev/zero >/big && \
                   echo filled $(od -An -tx1 -j 3000000000 -N 2 /big)";
    let hex: String = command.bytes().map(|b| format!("{b:02x}")).collect();
    let console = SharedBuf::default();
    let mut vm = Vm::with_cpus(Machine::Pc, 5 << 30, 2, console.clone()).expect("create VM");
    vm.add_virtio_console().expect("add the virtio console");
    let cmdline = format!(
        "{LINUX_CONSOLE} reboot=k panic=1 {LINUX_PROBE_RSA} quiet kaslr hyperlens.run={hex}"
    );
    vm.load_linux(&guest.kernel, Some(&guest.initrd), &cmdline).expect("load kernel");
    assert_eq!(vm.run().expect("run"), ExitReason::Reset);
    let console = console.text();
    let total: u64 = console
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .and_then(|l| l.trim().trim_end_matches(" kB").parse().ok())
        .unwrap_or_else(|| panic!("no MemTotal:\n{console}"));
    assert!(total > 4_900_000, "{total} kB:\n{console}");
    assert!(console.contains("0x0000000100000000-0x000000017fffffff]  System RAM"), "{console}");
    assert!(console.contains("filled 00 00"), "{console}");
}

/// Two host directories shared over virtio-fs, through virtiofsd: the guest reads a file in the
/// read-only one and can't write there, and what it writes in the writable one lands on the
/// host.
#[test]
fn shares_host_directories() {
    let Some(guest) = traced_guest("shares_host_directories") else { return };
    if !have_virtiofsd("shares_host_directories") {
        return;
    }
    let (ro, rw) = (TempDir::new().expect("a directory"), TempDir::new().expect("a directory"));
    std::fs::write(ro.as_path().join("hello"), "hello from the host\n").expect("write a file");
    let command = "mkdir -p /mnt/ro /mnt/rw && mount -t virtiofs ro /mnt/ro && \
                   mount -t virtiofs rw /mnt/rw && cat /mnt/ro/hello && \
                   echo from the guest >/mnt/rw/out && \
                   { echo no 2>/dev/null >/mnt/ro/no && echo ro-written || echo ro-refused; }";
    let hex: String = command.bytes().map(|b| format!("{b:02x}")).collect();
    let console = SharedBuf::default();
    let mut vm = Vm::with_ram(Machine::Pc, 512 << 20, true, 1, console.clone()).expect("create VM");
    vm.add_virtio_console().expect("add the virtio console");
    let mut daemons = Vec::new();
    for (dir, tag, read_only) in [(&ro, "ro", true), (&rw, "rw", false)] {
        let (daemon, socket) =
            hyperlens::virtiofsd::Virtiofsd::start(dir.as_path(), read_only).expect("virtiofsd");
        daemons.push(daemon);
        vm.add_virtio_fs(socket, tag).expect("add the file system");
    }
    let cmdline =
        format!("{LINUX_CONSOLE} reboot=k panic=1 {LINUX_PROBE_RSA} quiet hyperlens.run={hex}");
    vm.load_linux(&guest.kernel, Some(&guest.initrd), &cmdline).expect("load kernel");
    assert_eq!(vm.run().expect("run"), ExitReason::Reset);
    let console = console.text();
    assert!(console.contains("hello from the host"), "{console}");
    assert!(console.contains("ro-refused"), "{console}");
    assert!(console.contains("the command exited with status 0"), "{console}");
    let out = std::fs::read_to_string(rw.as_path().join("out")).expect("the guest's file");
    assert_eq!(out, "from the guest\n");
    assert!(!ro.as_path().join("no").exists());
}

/// `hyperlens run` boots the host's own kernel on the host's root and runs a program of the
/// host's in it, as the user and in the directory it was started in, and ends with its exit
/// status. What it writes outside `--rw`'s directory stays in the guest. It may make user
/// namespaces, as bwrap does for Steam and Flatpak, which a chroot can't, and is named as the
/// host is.
#[test]
fn runs_a_host_program_in_the_host_system() {
    let name = "runs_a_host_program_in_the_host_system";
    if !Path::new("/dev/kvm").exists() || !have_virtiofsd(name) {
        return;
    }
    if let Err(e) = hyperlens::hostrun::host_kernel() {
        eprintln!("skipping {name}: {e}");
        return;
    }
    let _watchdog = watchdog(name, None);
    let (kept, dropped) =
        (TempDir::new().expect("a directory"), TempDir::new().expect("a directory"));
    let (kept_dir, dropped_dir) = (kept.as_path().display(), dropped.as_path().display());
    let script = format!(
        "echo \"uid=$(id -u) cwd=$PWD kernel=$(uname -r)\"; echo kept >{kept_dir}/file; \
         echo dropped >{dropped_dir}/file && echo wrote-dropped; echo \"host=$(hostname)\"; \
         unshare --user --map-root-user true && echo made-userns; exit 5"
    );
    let output = Command::new(env!("CARGO_BIN_EXE_hyperlens"))
        .args(["run", "--mem", "1024", "--rw"])
        .arg(kept.as_path())
        .args(["--", "sh", "-c", &script])
        .current_dir(dropped.as_path())
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run hyperlens");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(5), "{stdout}\n{stderr}");
    // SAFETY: plain syscall with no arguments.
    let uid = unsafe { libc::getuid() };
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").expect("the release");
    let want = format!("uid={uid} cwd={dropped_dir} kernel={}", release.trim());
    assert!(stdout.contains(&want), "{stdout}\n{stderr}");
    assert!(stdout.contains("wrote-dropped"), "{stdout}");
    assert!(stdout.contains("made-userns"), "{stdout}\n{stderr}");
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").expect("the hostname");
    assert!(stdout.contains(&format!("host={}", host.trim())), "{stdout}");
    assert_eq!(std::fs::read_to_string(kept.as_path().join("file")).expect("kept"), "kept\n");
    assert!(!dropped.as_path().join("file").exists(), "the overlay keeps it in the guest");
    assert!(!stdout.contains("Restarting") && !stderr.contains("guest reset"), "{stdout}{stderr}");
}
