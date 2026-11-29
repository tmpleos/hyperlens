use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use hyperlens::console::{EscapeFilter, HELP, Input, RawTerminal, ResizeSignal, terminal_size};
use hyperlens::debugger::{self, Outcome, Sealing, Start, Trace, TraceOut};
use hyperlens::framebuffer::Mode;
use hyperlens::i8042::Motion;
use hyperlens::overlay::Overlay;
use hyperlens::passt::{self, Passt};
use hyperlens::serial::LINUX_PROBE_RSA;
use hyperlens::virtio::console::LINUX_CONSOLE;
use hyperlens::virtio::net::DEFAULT_MAC;
use hyperlens::virtiofsd::Virtiofsd;
use hyperlens::vm::{
    self, Acceleration, ConsoleInput, Cpus, ExitReason, KeyboardInput, Machine, Vm,
};
use hyperlens::{display, guest, lens, view};

const USAGE: &str = "\
usage: hyperlens hello
           run the built-in test guest
       hyperlens linux <bzImage> [--initrd FILE] [--append ARGS] [--mem MiB] [--cpus N]
                       [--dedicated-cpus] [--run CMD]
                       [--console virtio|serial] [--gdb [HOST:]PORT [--gdb-wait]]
                       [--trace CALLS] [--trace-summary] [--trace-process COMM|PID]
                       [--trace-children] [--trace-time] [--trace-durations]
                       [--trace-out FILE] [--inject CALLS:FAULT]...
                       [--seal] [--seal-enforce] [--seal-out FILE]
                       [--display] [--display-socket PATH]
                       [--screen WxH[@HZ]] [--keymap NAME] [--gpu] [--virgl] [--vulkan]
                       [--net]
                       [--lens PATH] [--disk FILE[:ro]]... [--share DIR:TAG[:ro]]...
           boot a Linux kernel with its console on the terminal; --gdb lets gdb attach
           at any time, --gdb-wait holds the guest at its first instruction until it does.
           --cpus N gives the guest N vCPUs (1 by default); gdb sees each as a thread.
           --dedicated-cpus tells the guest each vCPU has a host core to itself, which
           has Linux idle with cpuidle-haltpoll (built in, or loaded): vCPUs wake each
           other twice as fast. Its spinlocks then stall if the host is busy.
           --run has the initramfs from scripts/mkinitramfs.py run CMD instead of a shell.
           --console picks the guest's console: a virtio console (hvc0, the default) or
           COM1 (ttyS0), which is slower.
           --display opens a window showing the guest's screen: a 640x400 framebuffer
           (--screen WxH picks another size, such as 2560x1440), /dev/fb0 in the guest,
           which also shows the kernel's messages. --screen WxH@HZ also sets how often
           the window redraws, and with --gpu the guest's screen refreshes as often (its
           EDID says so): 2560x1440@165, say; 60 Hz by default. Keys pressed
           in it go to the guest's PS/2 keyboard (/dev/input/event0, and tty1); a click
           gives the mouse to its PS/2 mouse (psmouse), Ctrl+Alt takes it back, and
           Ctrl+Alt+F makes the window fullscreen and back. Closing the window quits. --display-socket PATH gives the guest the same screen,
           keyboard and mouse but no window: `hyperlens view PATH` shows it, from another
           process.
           The window sends physical keys; --keymap NAME is the layout the guest's
           console reads them with (loadkeys NAME, such as de), by default the host's
           KEYMAP in /etc/vconsole.conf, and US without one.
           --gpu puts a virtio GPU behind the screen in place of the framebuffer, which
           the guest's virtio_gpu driver makes /dev/dri/card0 (and /dev/fb0), with a
           cursor plane; the initramfs from scripts/mkinitramfs.py --gpu loads it.
           --virgl makes it a 3D GPU: the guest's OpenGL (Mesa's virgl driver) runs on
           the host's GPU through virglrenderer, which has to be installed. --vulkan
           runs its Vulkan there too (Mesa's venus driver, which the guest needs: the
           vulkan-virtio package), through virglrenderer's Venus and render server.
           --lens PATH listens on a Unix socket where programs on the host read a guest
           process's memory as the guest runs, without stopping it, and draw lines and
           boxes and text over the screen in the window, and see its mouse buttons (see
           src/lens.rs, and scripts/lens.py). It can write the process's memory too.
           --net gives the guest a virtio network card (eth0) connected to the host's
           network through passt, which has to be installed. The guest is 10.0.2.15/24,
           its gateway 10.0.2.2 is also the host's 127.0.0.1, and 10.0.2.3 is its DNS
           server; the initramfs from scripts/mkinitramfs.py --net sets that up.
           --disk FILE gives the guest a virtio disk holding FILE's contents, read-only
           with :ro; the disks are vda, vdb, ... in order. Without --initrd the guest's
           root is vda (unless --append says root=), such as an image from
           scripts/mkdisk.py.
           --share DIR:TAG gives the guest the host directory DIR as a virtio file system
           it mounts by TAG (mount -t virtiofs TAG /mnt), read-only with :ro, served by
           virtiofsd, which has to be installed. The guest's files are DIR's, as the
           user running hyperlens reads and writes them.
           --trace prints system calls as the guest makes them, from outside: CALLS is
           NAME[,NAME...] or all, for any process or the ones --trace-process names,
           and with --trace-children the processes and threads they start.
           --trace-time starts each line with the time of day, to the microsecond, and
           --trace-durations ends a call's line with the seconds it took, like strace -tt -T.
           --trace-summary counts them instead, like strace -c, and prints the counts
           when the guest ends; without --trace, it counts all of them.
           --inject makes system calls fail, or return a value, without the kernel
           running them, like strace's -e inject: FAULT is error=ERRNO (ENOENT, or a
           number) or retval=N, and :when=N, N+ or N+STEP after it picks which calls,
           counting from 1. It covers the processes --trace-process names, and with
           --trace-children what they start; a trace shows the calls with (INJECTED).
           --seal seals the guest kernel's code, read-only data (with the system call
           table) and IDT once it has booted, under its page tables where the guest
           can't lift it, and reports every write there, kernel or rootkit: the place,
           the bytes, the task and the code that wrote them. The guest runs on. With
           --seal-out FILE the reports go to FILE. --seal-enforce also refuses the
           writes: the guest runs on as if they were done, but the memory keeps what it
           held. Only the kernel's own patching of its code (text_poke) goes through.
       hyperlens run [--gui] [--rw DIR]... [--kernel FILE] [linux's options] [--] CMD...
           run CMD, a program of the host's, in a guest booted from the host itself: the
           running kernel (or --kernel's) on the host's root, read-only through virtiofsd
           with a tmpfs over it, so the guest can write anywhere and none of it reaches
           the host. CMD runs as you, in this directory, on the terminal, and hyperlens
           ends with its exit status. --gui runs it in a sway session in a window instead,
           on a 3D GPU (--virgl; --vulkan for Vulkan too; --gpu for one without 3D),
           1280x800 unless --screen says.
           --rw DIR makes DIR writable to the guest, so what it writes there stays.
           The guest has 2048 MiB and up to 4 vCPUs unless --mem and --cpus say; --net
           gives it the network.
       hyperlens view <PATH>
           show the screen of the hyperlens running with --display-socket PATH in a
           window, and send the keys pressed in it to the guest. The viewer maps the
           guest's framebuffer read-only, so no pixels are copied between the processes;
           closing the window leaves the guest running.
       hyperlens monitor [HOST:]PORT COMMAND...
           run a monitor command, as gdb's `monitor` does, on the hyperlens running with
           --gdb PORT, and print its output: `ps`, say, or `write PID ADDR HEX` to change
           a process's memory. The guest stops for it and runs on; `help` lists them.
           Exits with 1 when the command fails.
       hyperlens browse <PATH> [EXPR]
           browse the guest kernel's data structures live, on the hyperlens running with
           --lens PATH: the processes, or EXPR, a C expression over the kernel's own types
           such as 'task(\"bash\")->mm' or 'per_cpu(runqueues, 0)', member by member,
           read again four times a second while the guest runs on. Enter opens the line
           under the cursor, Backspace goes back, : takes an expression.";

/// Reset instead of halting, and on a panic. The command line also names the console and has
/// Linux look for COM1's RSA FIFO (`LINUX_PROBE_RSA`).
const BASE_CMDLINE: &str = "reboot=k panic=1";
const SERIAL_CONSOLE: &str = "console=ttyS0";
/// With a display, the kernel's messages go to its screen too. Before the main console, which
/// is the last one: that's the one init runs its shell on.
const SCREEN_CONSOLE: &str = "console=tty0";
const DISPLAY_WIDTH: u16 = 640;
const DISPLAY_HEIGHT: u16 = 400;
/// The x86 kernel's limit, with its NUL.
const MAX_CMDLINE: usize = 2048;
const DEFAULT_MEM_MIB: usize = 512;
const DEFAULT_CPUS: usize = 1;
/// `hyperlens run`'s guest: enough for a desktop program, and up to 4 vCPUs, as the host has.
const RUN_MEM_MIB: usize = 2048;
const RUN_CPUS: usize = 4;
const RUN_WIDTH: u16 = 1280;
const RUN_HEIGHT: u16 = 800;

/// What `hyperlens run` adds to `hyperlens linux`'s options.
#[derive(Default)]
struct HostRun {
    gui: bool,
    /// Host directories shared writable.
    writable: Vec<String>,
    command: Vec<String>,
}

struct LinuxArgs {
    /// With `hyperlens run`, what it runs.
    host: Option<HostRun>,
    kernel: String,
    initrd: Option<String>,
    append: Option<String>,
    mem_mib: usize,
    cpus: usize,
    dedicated_cpus: bool,
    gdb: Option<String>,
    gdb_wait: bool,
    run: Option<String>,
    trace: Option<String>,
    trace_process: Option<String>,
    trace_out: Option<String>,
    trace_summary: bool,
    inject: Vec<String>,
    trace_children: bool,
    trace_time: bool,
    trace_durations: bool,
    seal: bool,
    seal_enforce: bool,
    seal_out: Option<String>,
    virtio_console: bool,
    display: bool,
    display_socket: Option<String>,
    lens: Option<String>,
    screen: Option<Mode>,
    gpu: bool,
    virgl: bool,
    vulkan: bool,
    keymap: Option<String>,
    net: bool,
    disks: Vec<Disk>,
    shares: Vec<Share>,
}

/// A host directory the guest gets as a virtio file system (`--share`).
struct Share {
    dir: String,
    tag: String,
    read_only: bool,
}

impl Share {
    fn parse(spec: &str) -> Result<Self, String> {
        let (rest, read_only) = match spec.strip_suffix(":ro") {
            Some(rest) => (rest, true),
            None => (spec, false),
        };
        let bad = || format!("--share: DIR:TAG[:ro], not {spec}");
        let (dir, tag) = rest.rsplit_once(':').ok_or_else(bad)?;
        if dir.is_empty() || tag.is_empty() || tag.len() > hyperlens::virtio::fs::MAX_TAG {
            return Err(bad());
        }
        if !Path::new(dir).is_dir() {
            return Err(format!("--share {dir}: not a directory"));
        }
        Ok(Self { dir: dir.to_owned(), tag: tag.to_owned(), read_only })
    }
}

struct Disk {
    path: String,
    read_only: bool,
}

impl Disk {
    fn parse(spec: String) -> Self {
        match spec.strip_suffix(":ro") {
            Some(path) => Self { path: path.to_owned(), read_only: true },
            None => Self { path: spec, read_only: false },
        }
    }

    /// Opens the file, locked against another hyperlens writing it at the same time: shared
    /// if read-only, exclusive if not.
    fn open(&self) -> Result<std::fs::File, String> {
        let path = &self.path;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(!self.read_only)
            .open(path)
            .map_err(|e| format!("--disk {path}: {e}"))?;
        let locked = if self.read_only { file.try_lock_shared() } else { file.try_lock() };
        locked.map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => {
                format!("--disk {path}: another process is using it (it's locked)")
            }
            std::fs::TryLockError::Error(e) => format!("--disk {path}: {e}"),
        })?;
        Ok(file)
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("hello") if args.len() == 1 => run_hello(),
        Some("view") if args.len() == 2 => report(run_view(&args[1])),
        Some("browse") if matches!(args.len(), 2 | 3) => {
            let expr = args.get(2).map_or("tasks()", String::as_str);
            match hyperlens::browser::run(Path::new(&args[1]), expr) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("hyperlens: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("monitor") if args.len() >= 3 => run_monitor(&args[1], &args[2..].join(" ")),
        Some("linux") => match parse_linux_args(&args[1..], false) {
            Ok(opts) => {
                add_fence_layer(&opts);
                report(run_linux(opts))
            }
            Err(msg) => usage_error(&msg),
        },
        Some("run") => match parse_linux_args(&args[1..], true) {
            Ok(opts) => {
                add_fence_layer(&opts);
                run_host(opts)
            }
            Err(msg) => usage_error(&msg),
        },
        Some("-h" | "--help") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => usage_error(""),
    }
}

/// With `--vulkan`, has virglrenderer's render server load hyperlens's Vulkan layer, without
/// which the guest's Vulkan runs too, but each frame waits 10 ms more on NVIDIA.
fn add_fence_layer(opts: &LinuxArgs) {
    if !opts.vulkan {
        return;
    }
    // SAFETY: hyperlens has only parsed its arguments: it runs no other thread yet.
    if let Err(e) = unsafe { hyperlens::virtio::virgl::add_fence_layer() } {
        eprintln!(
            "hyperlens: no Vulkan layer for the render server ({e}); on NVIDIA each Vulkan frame \
             waits 10 ms longer"
        );
    }
}

fn usage_error(msg: &str) -> ExitCode {
    if !msg.is_empty() {
        eprintln!("hyperlens: {msg}");
    }
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

/// `hyperlens linux`'s options, or with `run`, `hyperlens run`'s: those and its own, then the
/// command, after `--` or the first argument that isn't an option.
fn parse_linux_args(args: &[String], run: bool) -> Result<LinuxArgs, String> {
    let mut kernel = None;
    let mut opts = LinuxArgs {
        host: run.then(HostRun::default),
        kernel: String::new(),
        initrd: None,
        append: None,
        mem_mib: DEFAULT_MEM_MIB,
        cpus: DEFAULT_CPUS,
        dedicated_cpus: false,
        gdb: None,
        gdb_wait: false,
        run: None,
        trace: None,
        trace_process: None,
        trace_out: None,
        trace_summary: false,
        inject: Vec::new(),
        trace_children: false,
        trace_time: false,
        trace_durations: false,
        seal: false,
        seal_enforce: false,
        seal_out: None,
        virtio_console: true,
        display: false,
        display_socket: None,
        lens: None,
        screen: None,
        gpu: false,
        virgl: false,
        vulkan: false,
        keymap: None,
        net: false,
        disks: Vec::new(),
        shares: Vec::new(),
    };
    if run {
        opts.mem_mib = RUN_MEM_MIB;
        let host_cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
        opts.cpus = host_cpus.clamp(1, RUN_CPUS);
    }
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = || it.next().cloned().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "--initrd" if !run => opts.initrd = Some(value()?),
            "--run" if run => return Err("--run: give the command after the options".into()),
            "--gui" if run => opts.host.as_mut().expect("run").gui = true,
            "--rw" if run => opts.host.as_mut().expect("run").writable.push(value()?),
            "--kernel" if run => kernel = Some(value()?),
            "--" if run => {
                opts.host.as_mut().expect("run").command = it.by_ref().cloned().collect();
            }
            command if run && !command.starts_with('-') => {
                let rest = std::iter::once(arg).chain(it.by_ref()).cloned().collect();
                opts.host.as_mut().expect("run").command = rest;
            }
            "--gdb" => opts.gdb = Some(value()?),
            "--gdb-wait" => opts.gdb_wait = true,
            "--append" => opts.append = Some(value()?),
            "--run" => opts.run = Some(value()?),
            "--trace" => opts.trace = Some(value()?),
            "--trace-process" => opts.trace_process = Some(value()?),
            "--trace-out" => opts.trace_out = Some(value()?),
            "--trace-summary" => opts.trace_summary = true,
            "--inject" => opts.inject.push(value()?),
            "--trace-children" => opts.trace_children = true,
            "--trace-time" => opts.trace_time = true,
            "--trace-durations" => opts.trace_durations = true,
            "--seal" => opts.seal = true,
            "--seal-enforce" => (opts.seal, opts.seal_enforce) = (true, true),
            "--seal-out" => (opts.seal, opts.seal_out) = (true, Some(value()?)),
            "--display" => opts.display = true,
            "--display-socket" => opts.display_socket = Some(value()?),
            "--lens" => opts.lens = Some(value()?),
            "--screen" => opts.screen = Some(parse_screen(&value()?)?),
            "--gpu" => opts.gpu = true,
            "--virgl" => (opts.gpu, opts.virgl) = (true, true),
            "--vulkan" => (opts.gpu, opts.virgl, opts.vulkan) = (true, true, true),
            "--keymap" => opts.keymap = Some(value()?),
            "--net" => opts.net = true,
            "--disk" => opts.disks.push(Disk::parse(value()?)),
            "--share" => opts.shares.push(Share::parse(&value()?)?),
            "--console" => {
                opts.virtio_console = match value()?.as_str() {
                    "virtio" => true,
                    "serial" => false,
                    other => return Err(format!("--console: virtio or serial, not {other}")),
                }
            }
            "--mem" => {
                let v = value()?;
                opts.mem_mib = v.parse().map_err(|_| format!("--mem: not a number of MiB: {v}"))?;
            }
            "--cpus" => {
                let v = value()?;
                opts.cpus = v.parse().map_err(|_| format!("--cpus: not a number: {v}"))?;
            }
            "--dedicated-cpus" => opts.dedicated_cpus = true,
            flag if flag.starts_with('-') => return Err(format!("unknown option {flag}")),
            path if kernel.is_none() => kernel = Some(path.to_owned()),
            extra => return Err(format!("unexpected argument {extra}")),
        }
    }
    if let Some(host) = &opts.host {
        if host.command.is_empty() {
            return Err("missing the command to run".into());
        }
        opts.kernel = match kernel.take() {
            Some(kernel) => kernel,
            None => hyperlens::hostrun::host_kernel()
                .map_err(|e| format!("{e}; --kernel names one"))?
                .display()
                .to_string(),
        };
        if host.gui {
            if opts.display_socket.is_none() {
                opts.display = true;
            }
            // 3D unless --gpu asked for the GPU without it.
            if !opts.gpu {
                (opts.gpu, opts.virgl) = (true, true);
            }
            if opts.screen.is_none() {
                opts.screen = Some(Mode::new(RUN_WIDTH, RUN_HEIGHT).expect("a valid mode"));
            }
        }
    }
    opts.kernel = match kernel {
        _ if opts.host.is_some() => opts.kernel,
        Some(kernel) => kernel,
        None => return Err("missing the bzImage to boot".into()),
    };
    if opts.gdb_wait && opts.gdb.is_none() {
        return Err("--gdb-wait needs --gdb".into());
    }
    if opts.trace_summary && opts.trace.is_none() {
        opts.trace = Some("all".into());
    }
    if opts.trace.is_none() && (opts.trace_out.is_some() || opts.trace_time || opts.trace_durations)
    {
        return Err("--trace-time, --trace-durations and --trace-out need --trace or \
             --trace-summary"
            .into());
    }
    if opts.trace.is_none()
        && opts.inject.is_empty()
        && (opts.trace_process.is_some() || opts.trace_children)
    {
        return Err("--trace-process and --trace-children need --trace, --trace-summary or \
             --inject"
            .into());
    }
    for spec in &opts.inject {
        if spec.split_whitespace().count() != 1 || !spec.contains(':') {
            return Err(format!("--inject: CALLS:error=ERRNO or CALLS:retval=N, not `{spec}`"));
        }
    }
    let one_word = |what: &str, v: &Option<String>| match v {
        Some(v) if v.split_whitespace().count() != 1 => Err(format!("{what}: one word, not `{v}`")),
        _ => Ok(()),
    };
    if opts.keymap.is_some() && !opts.display && opts.display_socket.is_none() {
        return Err("--keymap needs --display or --display-socket".into());
    }
    if opts.screen.is_some() && !opts.display && opts.display_socket.is_none() {
        return Err("--screen needs --display or --display-socket".into());
    }
    if opts.gpu && !opts.display && opts.display_socket.is_none() {
        let flag = match (opts.virgl, opts.vulkan) {
            (_, true) => "--vulkan",
            (true, false) => "--virgl",
            _ => "--gpu",
        };
        return Err(format!("{flag} needs --display or --display-socket"));
    }
    one_word("--keymap", &opts.keymap)?;
    one_word("--trace", &opts.trace)?;
    one_word("--trace-process", &opts.trace_process)?;
    Ok(opts)
}

/// `--screen`'s WIDTHxHEIGHT, and @HZ.
fn parse_screen(spec: &str) -> Result<Mode, String> {
    let bad = || {
        format!(
            "--screen: WIDTHxHEIGHT in pixels, and @HZ, such as 1920x1080 or 2560x1440@165, \
             not {spec}"
        )
    };
    let (size, refresh) = match spec.split_once('@') {
        Some((size, hz)) => (size, Some(hz.parse().map_err(|_| bad())?)),
        None => (spec, None),
    };
    let (width, height) = size.split_once('x').ok_or_else(bad)?;
    let (width, height) = (width.parse().map_err(|_| bad())?, height.parse().map_err(|_| bad())?);
    let mode = Mode::new(width, height).map_err(|e| format!("--screen: {e}"))?;
    match refresh {
        Some(hz) => mode.with_refresh(hz).map_err(|e| format!("--screen: {e}")),
        None => Ok(mode),
    }
}

/// `hyperlens run`: boots the host's kernel on the host's root (see `hyperlens::hostrun`),
/// runs the command, and ends with its exit status.
fn run_host(mut opts: LinuxArgs) -> ExitCode {
    use hyperlens::hostrun::{Plan, ROOT_TAG, RUN_TAG, RunDir};
    let host = std::mem::take(opts.host.as_mut().expect("run's options"));
    let mut writable = Vec::new();
    for (i, dir) in host.writable.iter().enumerate() {
        match std::fs::canonicalize(dir) {
            Ok(path) if path.is_dir() => writable.push((format!("hlrw{i}"), path)),
            Ok(_) => return usage_error(&format!("--rw {dir}: not a directory")),
            Err(e) => return usage_error(&format!("--rw {dir}: {e}")),
        }
    }
    let plan = Plan {
        command: host.command,
        gui: host.gui,
        accelerated: opts.virgl,
        net: opts.net,
        writable: writable.clone(),
        layout: host_xkb_layout(),
        screen: opts.screen.filter(|_| host.gui),
    };
    let dir = match RunDir::create(&plan) {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("hyperlens: the run's directory: {e}");
            return ExitCode::FAILURE;
        }
    };
    let share = |dir: &Path, tag: &str, read_only| Share {
        dir: dir.display().to_string(),
        tag: tag.to_owned(),
        read_only,
    };
    opts.shares.insert(0, share(Path::new("/"), ROOT_TAG, true));
    opts.shares.insert(1, share(dir.path(), RUN_TAG, false));
    for (tag, path) in &writable {
        opts.shares.push(share(path, tag, false));
    }
    opts.append = Some(match opts.append.take() {
        Some(extra) => format!("{} {extra}", dir.cmdline()),
        None => dir.cmdline(),
    });
    match run_linux(opts) {
        Ok(ExitReason::Shutdown) => {
            eprintln!("hyperlens: guest shut down (triple fault?)");
            ExitCode::FAILURE
        }
        Ok(_) => match dir.status() {
            Some(status) => ExitCode::from(status),
            None => {
                eprintln!("hyperlens: the guest ended before the command did");
                ExitCode::from(125)
            }
        },
        Err(e) => {
            eprintln!("hyperlens: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The host's X11 keyboard layout (`XkbLayout`, as `localectl set-x11-keymap` writes it).
fn host_xkb_layout() -> Option<String> {
    let conf = std::fs::read_to_string("/etc/X11/xorg.conf.d/00-keyboard.conf").ok()?;
    let line = conf.lines().find(|l| l.contains("\"XkbLayout\""))?;
    let value = line.split('"').nth(3)?;
    // One word of letters, commas and dashes, so it can't add to sway's configuration.
    let ok = !value.is_empty()
        && value.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ',' | '-' | '_'));
    ok.then(|| value.to_owned())
}

fn run_hello() -> ExitCode {
    report(guest::hello_vm(io::stdout()).and_then(|mut vm| vm.run()).map_err(|e| e.to_string()))
}

/// The host console's keymap, the `KEYMAP` in `/etc/vconsole.conf`, if it names one.
fn host_keymap() -> Option<String> {
    let conf = std::fs::read_to_string("/etc/vconsole.conf").ok()?;
    keymap_in(&conf)
}

fn keymap_in(conf: &str) -> Option<String> {
    let value = conf.lines().find_map(|line| line.trim().strip_prefix("KEYMAP="))?;
    let value = value.trim().trim_matches(|c| c == '"' || c == '\'');
    // One word, so it can't add arguments to the kernel's command line.
    let word = !value.is_empty() && value.split_whitespace().count() == 1;
    word.then(|| value.to_owned())
}

/// Presses or releases a key on the guest's keyboard, for the window.
fn press(keyboard: &KeyboardInput, code: u16, pressed: bool) {
    if let Err(e) = keyboard.key(code, pressed) {
        eprint!("hyperlens: keyboard: {e}\r\n");
    }
}

/// Moves the guest's mouse, for the window.
fn move_mouse(keyboard: &KeyboardInput, motion: Motion) {
    if let Err(e) = keyboard.mouse(motion) {
        eprint!("hyperlens: mouse: {e}\r\n");
    }
}

/// Runs one monitor command on another hyperlens's gdb server.
fn run_monitor(addr: &str, command: &str) -> ExitCode {
    match hyperlens::gdb::client::monitor(addr, command) {
        Ok(output) => {
            print!("{output}");
            if hyperlens::vmi::monitor::is_failure(&output) {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => {
            eprintln!("hyperlens: monitor: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Shows another hyperlens's screen until its window closes or that hyperlens ends.
fn run_view(path: &str) -> Result<ExitReason, String> {
    let connection = view::connect(Path::new(path)).map_err(|e| e.to_string())?;
    let sender = || connection.input_sender().map_err(|e| format!("{path}: {e}"));
    let (mut keys, mut mouse) = (sender()?, sender()?);
    // hyperlens has ended if these fail, and `wait_for_close` returns.
    let on_key = move |code, pressed| {
        let _ = keys.key(code, pressed);
    };
    let on_mouse = move |motion| {
        let _ = mouse.mouse(motion);
    };
    let framebuffer = connection.framebuffer.clone();
    let (overlay, buttons) = (Overlay::default(), display::Buttons::default());
    display::show(framebuffer, overlay, buttons, on_key, on_mouse, || std::process::exit(0))?;
    connection.wait_for_close();
    eprintln!("hyperlens: the guest has ended");
    Ok(ExitReason::Halted)
}

fn report(result: Result<ExitReason, String>) -> ExitCode {
    match result {
        Ok(ExitReason::Halted | ExitReason::Reset) => ExitCode::SUCCESS,
        Ok(ExitReason::Shutdown) => {
            eprintln!("hyperlens: guest shut down (triple fault?)");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("hyperlens: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_linux(opts: LinuxArgs) -> Result<ExitReason, String> {
    // `hyperlens run`'s guest resets when its command ends, which is no news.
    let announce_reset = opts.host.is_none();
    let read = |path: &str| std::fs::read(path).map_err(|e| format!("{path}: {e}"));
    let kernel = read(&opts.kernel)?;
    let initrd = opts.initrd.as_deref().map(read).transpose()?;
    let console = if opts.virtio_console { LINUX_CONSOLE } else { SERIAL_CONSOLE };
    let screen = opts.display || opts.display_socket.is_some();
    let mut cmdline = BASE_CMDLINE.to_owned();
    if screen {
        cmdline.push_str(&format!(" {SCREEN_CONSOLE}"));
        if let Some(keymap) = opts.keymap.clone().or_else(host_keymap) {
            cmdline.push_str(&format!(" hyperlens.keymap={keymap}"));
        }
    }
    cmdline.push_str(&format!(" {console} {LINUX_PROBE_RSA}"));
    if opts.net {
        cmdline.push(' ');
        cmdline.push_str(&passt::linux_option());
    }
    // Booting from the first disk unless there's an initramfs, or the user picked a root.
    let user_chose_root = opts.append.as_deref().is_some_and(|a| a.contains("root="));
    if let Some(first) = opts.disks.first().filter(|_| opts.initrd.is_none() && !user_chose_root) {
        cmdline.push_str(if first.read_only { " root=/dev/vda ro" } else { " root=/dev/vda rw" });
    }
    // gdb's symbols only match a kernel at its link address. An explicit kaslr choice wins.
    let user_chose_kaslr = opts.append.as_deref().is_some_and(|a| a.contains("kaslr"));
    if opts.gdb.is_some() && !user_chose_kaslr {
        cmdline.push_str(" nokaslr");
    }
    if let Some(extra) = &opts.append {
        cmdline.push(' ');
        cmdline.push_str(extra);
    }
    if let Some(command) = &opts.run {
        // Hex, so quotes, spaces and anything else get through the kernel's parsing.
        let hex: String = command.bytes().map(|b| format!("{b:02x}")).collect();
        cmdline.push_str(" hyperlens.run=");
        cmdline.push_str(&hex);
    }
    if cmdline.len() >= MAX_CMDLINE {
        return Err(format!(
            "the kernel command line would be {} bytes, more than the kernel's {MAX_CMDLINE}; \
             shorten --run (each byte takes two) or --append",
            cmdline.len()
        ));
    }
    let who = opts.trace_process.as_deref().unwrap_or_default();
    let follow = if opts.trace_children { "-f " } else { "" };
    let inject: Vec<String> = opts.inject.iter().map(|i| format!("{follow}{i} {who}")).collect();
    let trace = match &opts.trace {
        None if inject.is_empty() => None,
        calls => {
            let out = match &opts.trace_out {
                None => TraceOut::Terminal,
                Some(path) => TraceOut::File(io::LineWriter::new(
                    std::fs::File::create(path).map_err(|e| format!("--trace-out {path}: {e}"))?,
                )),
            };
            Some(Trace {
                spec: calls.as_ref().map(|calls| format!("{follow}{calls} {who}")),
                inject,
                out,
                summary: opts.trace_summary,
                time: [(opts.trace_time, "-tt"), (opts.trace_durations, "-T")]
                    .iter()
                    .filter_map(|&(on, flag)| on.then_some(flag))
                    .collect::<Vec<_>>()
                    .join(" "),
            })
        }
    };
    let enforce = opts.seal_enforce;
    let sealing = match (opts.seal, &opts.seal_out) {
        (false, _) => None,
        (true, None) => Some(Sealing { out: TraceOut::Terminal, enforce }),
        (true, Some(path)) => Some(Sealing {
            out: TraceOut::File(io::LineWriter::new(
                std::fs::File::create(path).map_err(|e| format!("--seal-out {path}: {e}"))?,
            )),
            enforce,
        }),
    };
    let disks = opts.disks.iter().map(Disk::open).collect::<Result<Vec<_>, _>>()?;
    let listener = opts.gdb.as_deref().map(listen).transpose()?;
    let mem_size = opts.mem_mib.checked_mul(1 << 20).ok_or("--mem is too large")?;

    // The virtio console passes the terminal's size on. Before any thread starts: see
    // `ResizeSignal`.
    let size = terminal_size(libc::STDOUT_FILENO).filter(|_| opts.virtio_console);
    let resizes = size.map(|_| ResizeSignal::block()).transpose().map_err(|e| e.to_string())?;

    let cpus = Cpus { count: opts.cpus, dedicated: opts.dedicated_cpus };
    // virtiofsd maps the guest's RAM.
    let shared = !opts.shares.is_empty();
    let mut vm =
        Vm::with_ram(Machine::Pc, mem_size, shared, cpus, io::stdout()).map_err(|e| match e {
            vm::Error::Cpus { .. } => format!("--cpus: {e}"),
            vm::Error::NoDedicatedCpus => format!("--dedicated-cpus: {e}"),
            e => e.to_string(),
        })?;
    if opts.virtio_console {
        vm.add_virtio_console().map_err(|e| e.to_string())?;
    }
    // Stopped when the guest ends; it would stop by itself once the cable closes, too.
    let _passt = if opts.net {
        let (passt, cable) = Passt::start("passt").map_err(|e| format!("--net: {e}"))?;
        vm.add_virtio_net(cable, DEFAULT_MAC).map_err(|e| e.to_string())?;
        Some(passt)
    } else {
        None
    };
    // Stopped when the guest ends.
    let mut _virtiofsds = Vec::new();
    for share in &opts.shares {
        let (daemon, socket) = Virtiofsd::start(Path::new(&share.dir), share.read_only)
            .map_err(|e| format!("--share {}: {e}", share.dir))?;
        _virtiofsds.push(daemon);
        vm.add_virtio_fs(socket, &share.tag).map_err(|e| format!("--share {}: {e}", share.dir))?;
    }
    for (file, disk) in disks.into_iter().zip(&opts.disks) {
        vm.add_virtio_blk(file, disk.read_only)
            .map_err(|e| format!("--disk {}: {e}", disk.path))?;
    }
    let (framebuffer, keyboard) = if screen {
        let mode = match opts.screen {
            Some(mode) => mode,
            None => Mode::new(DISPLAY_WIDTH, DISPLAY_HEIGHT).expect("the display's mode is valid"),
        };
        let acceleration = match (opts.virgl, opts.vulkan) {
            (_, true) => Acceleration::Vulkan,
            (true, false) => Acceleration::OpenGl,
            _ => Acceleration::None,
        };
        let framebuffer =
            if opts.gpu { vm.add_virtio_gpu(mode, acceleration) } else { vm.add_framebuffer(mode) };
        let framebuffer = framebuffer.map_err(|e| e.to_string())?;
        let keyboard = vm.add_keyboard().map_err(|e| e.to_string())?;
        (Some(framebuffer), Some(keyboard))
    } else {
        (None, None)
    };
    vm.load_linux(&kernel, initrd.as_deref(), &cmdline).map_err(|e| e.to_string())?;

    // Removes the socket file when the guest ends.
    let _server = match (&opts.display_socket, &framebuffer, &keyboard) {
        (Some(path), Some(framebuffer), Some(keyboard)) => {
            let (keys, mouse) = (keyboard.clone(), keyboard.clone());
            let on_key = move |code, pressed| press(&keys, code, pressed);
            let on_mouse = move |motion| move_mouse(&mouse, motion);
            let server = view::serve(Path::new(path), framebuffer.clone(), on_key, on_mouse)
                .map_err(|e| format!("--display-socket {e}"))?;
            eprintln!("hyperlens: screen on {path}; to see it: hyperlens view {path}");
            Some(server)
        }
        _ => None,
    };

    // What the lens's programs draw, over the window's picture, and the window's mouse buttons
    // they can see.
    let (overlay, buttons) = (Overlay::default(), display::Buttons::default());
    let lens = match &opts.lens {
        Some(path) => {
            let screen = framebuffer.as_ref().map(|f| f.mode());
            let (ram, overlay, buttons) = (vm.debug_ram(), overlay.clone(), buttons.clone());
            let server = lens::serve(Path::new(path), ram, screen, overlay, buttons)
                .map_err(|e| format!("--lens {e}"))?;
            eprintln!("hyperlens: lens on {path}");
            Some(server)
        }
        None => None,
    };

    let terminal =
        RawTerminal::enter(libc::STDIN_FILENO).map_err(|e| format!("terminal: {e}"))?.map(Arc::new);
    if let (Some(framebuffer), Some(keyboard), true) = (framebuffer, keyboard, opts.display) {
        let quit_terminal = terminal.clone();
        let mouse = keyboard.clone();
        let on_key = move |code, pressed| press(&keyboard, code, pressed);
        let on_mouse = move |motion| move_mouse(&mouse, motion);
        let on_close = move || quit(quit_terminal.as_deref(), "window closed");
        display::show(framebuffer, overlay, buttons, on_key, on_mouse, on_close)
            .map_err(|e| format!("--display: {e}"))?;
    }
    if terminal.is_some() {
        eprint!("{HELP}\r\n");
    }
    if let (Some((cols, rows)), Some(resizes)) = (size, resizes) {
        let input = vm.console_input();
        input.resize(cols, rows).map_err(|e| e.to_string())?;
        resizes.watch(move || {
            if let Some((cols, rows)) = terminal_size(libc::STDOUT_FILENO)
                && let Err(e) = input.resize(cols, rows)
            {
                eprint!("hyperlens: console size: {e}\r\n");
            }
        });
    }
    let input = vm.console_input();
    let quit_terminal = terminal.clone();
    std::thread::spawn(move || forward_stdin(&input, quit_terminal.as_deref()));

    let reason = match (listener, trace, sealing, &lens) {
        (None, None, None, None) => vm.run(),
        (listener, trace, sealing, lens) => {
            let start = if opts.gdb_wait { Start::WaitForGdb } else { Start::Running };
            // The lens finds the guest's kernel with the vCPU's registers, which the debugger's
            // loop can hand over while the guest runs.
            let attach = |probe| {
                if let Some(lens) = lens {
                    lens.attach(probe);
                }
            };
            debugger::run(&mut vm, listener, start, trace, sealing, attach).map(|outcome| {
                match outcome {
                    Outcome::Exited(reason) => reason,
                    // The guest is gone either way; a kill from gdb is a normal way to end.
                    Outcome::Killed => ExitReason::Reset,
                }
            })
        }
    }
    .map_err(|e| e.to_string());
    // Not drop: the stdin thread holds a clone, so the last one never goes until exit.
    if let Some(t) = &terminal {
        t.restore();
    }
    if let (Ok(ExitReason::Reset), true) = (&reason, announce_reset) {
        eprintln!("hyperlens: guest reset");
    }
    reason
}

/// Opens the gdb server socket. A bare port listens on localhost only: anyone who can connect
/// controls the guest.
fn listen(addr: &str) -> Result<std::net::TcpListener, String> {
    let addr = if addr.contains(':') { addr.to_owned() } else { format!("127.0.0.1:{addr}") };
    let listener = std::net::TcpListener::bind(&addr).map_err(|e| format!("--gdb {addr}: {e}"))?;
    let local = listener.local_addr().map_err(|e| e.to_string())?;
    eprintln!("hyperlens: gdb server on {local}; in gdb: target remote {local}");
    Ok(listener)
}

/// Copies keyboard input into the guest's console until stdin closes or the user quits.
fn forward_stdin<W: Write>(input: &ConsoleInput<W>, terminal: Option<&RawTerminal>) {
    let mut filter = EscapeFilter::default();
    let mut buf = [0u8; 256];
    let mut stdin = io::stdin().lock();
    loop {
        let n = match stdin.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return,
        };
        let (bytes, quit) = match filter.feed(&buf[..n]) {
            Input::Forward(bytes) => (bytes, false),
            Input::Quit(bytes) => (bytes, true),
        };
        if let Err(e) = send_all(input, &bytes) {
            eprint!("hyperlens: console input: {e}\r\n");
            return;
        }
        if quit {
            self::quit(terminal, "quit");
        }
    }
}

/// Ends hyperlens at the user's request, with the terminal back in its normal mode.
fn quit(terminal: Option<&RawTerminal>, why: &str) -> ! {
    if let Some(t) = terminal {
        t.restore();
    }
    eprintln!("\nhyperlens: {why}");
    std::process::exit(0);
}

/// Sends all of `data`, waiting for the guest to drain the console's buffer when it fills.
fn send_all<W: Write>(input: &ConsoleInput<W>, mut data: &[u8]) -> hyperlens::vm::Result<()> {
    while !data.is_empty() {
        match input.send(data)? {
            0 => std::thread::sleep(Duration::from_millis(5)),
            n => data = &data[n..],
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_screen_size() {
        assert_eq!(parse_screen("2560x1440"), Ok(Mode::new(2560, 1440).unwrap()));
        let fast = Mode::new(2560, 1440).unwrap().with_refresh(165).unwrap();
        assert_eq!(parse_screen("2560x1440@165"), Ok(fast));
        assert_eq!(parse_screen("2560x1440").unwrap().refresh, 60);
        for bad in [
            "2560",
            "2560x",
            "x1440",
            "2560X1440",
            "-1x5",
            "0x400",
            "16384x1",
            "2560x1440@",
            "2560x1440@0",
            "2560x1440@1001",
            "2560x1440@60Hz",
            "@60",
        ] {
            assert!(parse_screen(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reads_the_keymap_from_vconsole_conf() {
        assert_eq!(keymap_in("# comment\nKEYMAP=de\nXKBLAYOUT=de\n").as_deref(), Some("de"));
        assert_eq!(keymap_in("KEYMAP=\"de-latin1\"\n").as_deref(), Some("de-latin1"));
        assert_eq!(keymap_in("FONT=x\n"), None);
        assert_eq!(keymap_in("KEYMAP=\n"), None);
        assert_eq!(keymap_in("KEYMAP=de init=/bin/sh\n"), None);
    }
}
