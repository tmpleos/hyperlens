//! The lens socket: programs on the host read a guest process's memory while the guest runs,
//! browse the guest kernel's data structures, and draw over the guest's screen.
//!
//! hyperlens listens on a Unix socket (`--lens PATH`). Reads go through the process's own page
//! tables, found from the guest kernel's data structures as `monitor read` finds them, but
//! nothing stops the guest: guest RAM is the host's memory, and reading it takes no VM exit. So
//! a read can see a value the guest is halfway through changing, as another thread of the
//! process could. Finding the kernel the first time takes the vCPU's registers once, which the
//! vCPU loop hands over between two runs of the guest (see `debugger::CpuProbe`).
//!
//! Each connection has a layer of the overlay (see `overlay`), and replaces its shapes whenever
//! it likes; they stay on the screen until the next shapes, or until the connection closes. It
//! can also see which mouse buttons are held in the window while the window has the mouse,
//! side buttons included (see `display::Buttons`), to act on them.
//!
//! Every number is little-endian. On connecting, hyperlens sends a hello of 10 bytes: the magic
//! `HLLN`, the protocol version (u16), and the screen's width and height in pixels (u16 each),
//! the space shapes are in (both 0 with no screen). Then the program sends requests, one at a
//! time, each a letter and its fields, and hyperlens answers all but `D`, in order:
//!
//! - `P`, a length (u8) and that many bytes: the process to read, by PID or by name, which one
//!   process must have, as for `monitor read`. Answered with `P` and its PID (i32).
//! - `R`, an address (u64) and a length (u32, at most `MAX_READ`): read that many bytes of the
//!   process's memory. Answered with `R`, the length (u32) and the bytes. All of them must be
//!   mapped.
//! - `W`, an address (u64), a length (u32, at most `MAX_READ`) and that many bytes: write them
//!   there, all of them, or none if a page isn't mapped or the process can't write it itself
//!   (as for `monitor write`). Answered with `W`. Like reads, writes don't stop the guest, and
//!   gdb's watchpoints don't see them. As for gdb's, gdb's breakpoints stay out of the way: a
//!   read shows the bytes they cover, and a write goes under them.
//! - `K`, a length (u16) and an expression in UTF-8: the kernel browser's page for it (see
//!   `vmi::browse`), or with an empty one, the list of processes. Answered with `K` and the
//!   page: its title, what it shows, the number of lines (u32), and each line's name, type,
//!   value, link and the expression to watch it by (each empty for none). Each of those strings
//!   is a length (u16) and UTF-8. Like reads, it doesn't stop the guest, so the page is what the
//!   kernel's memory holds at that moment.
//! - `A`, a length (u16) and an expression: watch what it names in the kernel's memory, which
//!   it names from then on, wherever the expression would lead later. Answered with `A`, the
//!   watch's number (u32) and what it watches (a string). Every guest write to it is done, and
//!   noted with the task that made it and the code it came from: hyperlens seals its pages as
//!   `--seal` seals the kernel, so the guest runs on but every write to those pages, the
//!   watched bytes or not, takes a trip through hyperlens. A watch stays on that memory until
//!   `X` or the connection ends, even once the kernel frees it for something else.
//! - `X` and a watch's number (u32): end that watch. Answered with `X`.
//! - `H`: the writes to this connection's watches since the last `H`. Answered with `H`, how
//!   many writes were dropped since, because more than `MAX_HITS` came between two `H`s
//!   (u32), the number of writes (u32), and each one: its watch's number (u32), then as
//!   strings the member or element it changed (empty for the whole value), the value before
//!   and after, the task (`[bash 70]`), and the code it came from.
//! - `M`: the memory mappings of the process `P` chose, as `/proc/PID/maps` lists them.
//!   Answered with `M`, the number of mappings (u32), and each one's start, end and offset in
//!   its file (u64 each), its permissions (4 bytes, such as `r-xp`), and its file's path, a
//!   name like `[heap]`, or nothing for anonymous memory (a string, as `K`'s are).
//! - `I`: the mouse buttons held in the window. Answered with `I` and the buttons (u8): left,
//!   right and middle in bits 0 to 2, and the side buttons, back ("mouse 4") and forward ("mouse
//!   5"), in bits 3 and 4; none while the window doesn't have the mouse.
//! - `D` and a count (u32, at most `MAX_SHAPES`), then that many shapes: the shapes to show
//!   from now on, in place of this connection's last ones. Not answered. A shape is its kind
//!   (u8), its color (u32, `0xAARRGGBB`, alpha 0xff opaque) and its numbers (f32s): `L` a line
//!   from (x0, y0) to (x1, y1) and its width, `B` a box's outline at (x, y), w by h, and its
//!   width, `F` a filled box at (x, y), w by h, and `T` text at (x, y), size pixels high, then
//!   the text's length (u8) and the text in UTF-8.
//!
//! A request that fails is answered with `E`, a length (u16) and a message in UTF-8 instead.
//! hyperlens closes the connection on anything else, such as an unknown letter or shape.

use std::collections::HashMap;
use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

use thiserror::Error;

pub use crate::debugger::MAX_HITS;
use crate::debugger::{CpuProbe, Hit, Hits};
use crate::display::Buttons;
use crate::framebuffer::Mode;
use crate::memory::GuestMemory;
use crate::overlay::{Color, Overlay, Shape};
use crate::view::{self, ViewError};
use crate::vm::DebugRam;
use crate::vm::{Refuse, Seal};
use crate::vmi::Kernel;
use crate::vmi::browse::{self, Change, KernelEnv, Line, Page, Watched};
use crate::vmi::linux::{Mapping, Task};
use crate::vmi::paging::Paging;

const MAGIC: [u8; 4] = *b"HLLN";
const VERSION: u16 = 5;
const HELLO_LEN: usize = 10;
/// The most one `R` reads, or one `W` writes.
pub const MAX_READ: u32 = 1 << 20;
/// The most shapes one `D` draws.
pub const MAX_SHAPES: u32 = 1 << 16;
/// The most bytes one watch covers.
pub use browse::MAX_WATCH;

#[derive(Debug, Error)]
pub enum LensError {
    #[error("{path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error(transparent)]
    Socket(#[from] ViewError),
}

/// What every connection shares.
struct Shared {
    mem: GuestMemory,
    /// The same RAM, with the debugger's breakpoints out of the way, for a process's memory.
    ram: DebugRam,
    overlay: Overlay,
    buttons: Buttons,
    screen: Option<Mode>,
    probe: OnceLock<CpuProbe>,
    /// Found on the first `P`, and kept: the kernel doesn't move.
    kernel: Mutex<Option<Arc<Kernel>>>,
}

impl Shared {
    fn kernel(&self) -> Result<Arc<Kernel>, String> {
        let mut kernel = self.kernel.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(k) = &*kernel {
            return Ok(k.clone());
        }
        let probe = self.probe.get().ok_or("the guest isn't running yet")?;
        let cpu = probe.cpu().ok_or("the guest has ended")?;
        let found = Kernel::discover(&self.mem, &cpu)
            .map_err(|e| format!("can't find the guest's kernel (has it booted?): {e}"))?;
        Ok(kernel.insert(Arc::new(found)).clone())
    }
}

/// The listening socket. Dropping it removes the socket file; connections stay.
pub struct Server {
    path: PathBuf,
    shared: Arc<Shared>,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl Server {
    /// Lets connections find the guest's kernel, by asking `probe` for the vCPU's state.
    pub fn attach(&self, probe: CpuProbe) {
        let _ = self.shared.probe.set(probe);
    }
}

/// Listens on `path` and serves each program that connects from a thread of its own, reading
/// the guest's RAM `ram`, and drawing on `overlay` over a screen of `screen`'s size, if there's
/// one, whose window keeps `buttons`. Only this user can connect: the socket's mode is 0600.
pub fn serve(
    path: &Path,
    ram: DebugRam,
    screen: Option<Mode>,
    overlay: Overlay,
    buttons: Buttons,
) -> Result<Server, LensError> {
    let io_error = |source| LensError::Io { path: path.to_owned(), source };
    let listener = view::bind(path)?;
    let (probe, kernel) = (OnceLock::new(), Mutex::new(None));
    let mem = ram.memory().clone();
    let shared = Arc::new(Shared { mem, ram, overlay, buttons, screen, probe, kernel });
    let server = Server { path: path.to_owned(), shared: shared.clone() };
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(io_error)?;
    thread::Builder::new()
        .name("lens-server".into())
        .spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let shared = shared.clone();
                let _ = thread::Builder::new()
                    .name("lens".into())
                    .spawn(move || serve_connection(&stream, &shared));
            }
        })
        .map_err(io_error)?;
    Ok(server)
}

fn hello(screen: Option<Mode>) -> [u8; HELLO_LEN] {
    let (width, height) = screen.map_or((0, 0), |m| (m.width, m.height));
    let mut hello = [0; HELLO_LEN];
    hello[..4].copy_from_slice(&MAGIC);
    hello[4..6].copy_from_slice(&VERSION.to_le_bytes());
    hello[6..8].copy_from_slice(&width.to_le_bytes());
    hello[8..10].copy_from_slice(&height.to_le_bytes());
    hello
}

/// The process a connection reads.
struct Process {
    task: Task,
    paging: Paging,
}

/// A watch on the kernel's memory, by its number for the connection.
struct Watch {
    id: u32,
    tap: u64,
    watched: Watched,
}

/// A connection's watches, and the writes to them.
#[derive(Default)]
struct Watches {
    list: Vec<Watch>,
    hits: Hits,
    next: u32,
}

/// Answers one program's requests until it closes the connection or sends something wrong,
/// then ends its watches.
fn serve_connection(stream: &UnixStream, shared: &Shared) {
    let mut watches = Watches::default();
    serve_requests(stream, shared, &mut watches);
    if let Some(probe) = shared.probe.get() {
        for w in &watches.list {
            probe.untap(w.tap);
        }
    }
}

fn serve_requests(stream: &UnixStream, shared: &Shared, watches: &mut Watches) {
    let mut out = stream;
    if out.write_all(&hello(shared.screen)).is_err() {
        return;
    }
    // Taken off the screen when the connection ends.
    let layer = shared.overlay.layer();
    let mut input = BufReader::new(stream);
    let mut process = None;
    loop {
        let reply = match request(&mut input) {
            Ok(Some(Request::Process(which))) => {
                process = None;
                match open(shared, &which) {
                    Ok(p) => {
                        let reply = [&b"P"[..], &p.task.pid.to_le_bytes()].concat();
                        process = Some(p);
                        reply
                    }
                    Err(e) => error(&e),
                }
            }
            Ok(Some(Request::Read(addr, len))) => match &process {
                None => error("no process to read; send P first"),
                Some(p) => match read(shared, p, addr, len) {
                    Ok(data) => [&b"R"[..], &len.to_le_bytes(), &data].concat(),
                    Err(e) => error(&e),
                },
            },
            Ok(Some(Request::Write(addr, data))) => match &process {
                None => error("no process to write; send P first"),
                Some(p) => match write(shared, p, addr, &data) {
                    Ok(()) => b"W".to_vec(),
                    Err(e) => error(&e),
                },
            },
            Ok(Some(Request::Maps)) => match &process {
                None => error("no process to list; send P first"),
                Some(p) => match maps(shared, p) {
                    Ok(maps) => encode_maps(&maps),
                    Err(e) => error(&e),
                },
            },
            Ok(Some(Request::Buttons)) => vec![b'I', shared.buttons.held()],
            Ok(Some(Request::Kernel(expr))) => match kernel_page(shared, &expr) {
                Ok(page) => encode_page(&page),
                Err(e) => error(&e),
            },
            Ok(Some(Request::Watch(expr))) => match watch(shared, watches, &expr) {
                Ok((id, what)) => {
                    let mut reply = [&b"A"[..], &id.to_le_bytes()].concat();
                    put_str(&mut reply, &what);
                    reply
                }
                Err(e) => error(&e),
            },
            Ok(Some(Request::Unwatch(id))) => match watches.list.iter().position(|w| w.id == id) {
                Some(i) => {
                    let w = watches.list.remove(i);
                    if let Some(probe) = shared.probe.get() {
                        probe.untap(w.tap);
                    }
                    b"X".to_vec()
                }
                None => error(&format!("no watch {id}")),
            },
            Ok(Some(Request::Writes)) => match writes(shared, watches) {
                Ok(writes) => encode_writes(&writes),
                Err(e) => error(&e),
            },
            Ok(Some(Request::Draw(shapes))) => {
                layer.set(shapes);
                continue;
            }
            // Closed, or not this protocol.
            Ok(None) | Err(_) => return,
        };
        if out.write_all(&reply).is_err() {
            return;
        }
    }
}

#[derive(Debug, PartialEq)]
enum Request {
    Process(String),
    Read(u64, u32),
    Write(u64, Vec<u8>),
    Maps,
    Buttons,
    Kernel(String),
    Watch(String),
    Unwatch(u32),
    Writes,
    Draw(Vec<Shape>),
}

fn bytes<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut buf = [0; N];
    input.read_exact(&mut buf)?;
    Ok(buf)
}

fn some_bytes(input: &mut impl Read, n: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0; n];
    input.read_exact(&mut buf)?;
    Ok(buf)
}

/// An address (u64) and a length (u32).
fn span(input: &mut impl Read) -> io::Result<(u64, u32)> {
    Ok((u64::from_le_bytes(bytes(input)?), u32::from_le_bytes(bytes(input)?)))
}

/// The next request, or `None` for a closed connection or one that breaks the protocol.
fn request(input: &mut impl Read) -> io::Result<Option<Request>> {
    let mut kind = [0];
    if input.read(&mut kind)? == 0 {
        return Ok(None);
    }
    Ok(match kind[0] {
        b'P' => {
            let [len] = bytes(input)?;
            String::from_utf8(some_bytes(input, len.into())?).ok().map(Request::Process)
        }
        b'R' => {
            let (addr, len) = span(input)?;
            Some(Request::Read(addr, len))
        }
        b'W' => {
            let (addr, len) = span(input)?;
            if len > MAX_READ {
                return Ok(None);
            }
            Some(Request::Write(addr, some_bytes(input, len as usize)?))
        }
        b'M' => Some(Request::Maps),
        b'I' => Some(Request::Buttons),
        b'K' | b'A' => {
            let len = u16::from_le_bytes(bytes(input)?);
            let text = String::from_utf8(some_bytes(input, len.into())?).ok();
            text.map(if kind[0] == b'K' { Request::Kernel } else { Request::Watch })
        }
        b'X' => Some(Request::Unwatch(u32::from_le_bytes(bytes(input)?))),
        b'H' => Some(Request::Writes),
        b'D' => {
            let count = u32::from_le_bytes(bytes(input)?);
            if count > MAX_SHAPES {
                return Ok(None);
            }
            let mut shapes = Vec::with_capacity(count.min(1024) as usize);
            for _ in 0..count {
                match shape(input)? {
                    Some(s) => shapes.push(s),
                    None => return Ok(None),
                }
            }
            Some(Request::Draw(shapes))
        }
        _ => None,
    })
}

/// The next shape of a `D`, or `None` if it isn't one.
fn shape(input: &mut impl Read) -> io::Result<Option<Shape>> {
    let [kind] = bytes(input)?;
    let color = Color(u32::from_le_bytes(bytes(input)?));
    let mut numbers = |n: usize| -> io::Result<Vec<f32>> {
        let data = some_bytes(input, 4 * n)?;
        Ok(data.chunks_exact(4).map(|b| f32::from_le_bytes(b.try_into().expect("4"))).collect())
    };
    Ok(Some(match kind {
        b'L' => match numbers(5)?[..] {
            [x0, y0, x1, y1, width] => Shape::Line { x0, y0, x1, y1, width, color },
            _ => unreachable!("five numbers"),
        },
        b'B' => match numbers(5)?[..] {
            [x, y, w, h, width] => Shape::Box { x, y, w, h, width, color },
            _ => unreachable!("five numbers"),
        },
        b'F' => match numbers(4)?[..] {
            [x, y, w, h] => Shape::Fill { x, y, w, h, color },
            _ => unreachable!("four numbers"),
        },
        b'T' => {
            let [x, y, size] = numbers(3)?[..] else { unreachable!("three numbers") };
            let [len] = bytes(input)?;
            let Ok(text) = String::from_utf8(some_bytes(input, len.into())?) else {
                return Ok(None);
            };
            Shape::Text { x, y, size, color, text }
        }
        _ => return Ok(None),
    }))
}

fn kernel_page(shared: &Shared, expr: &str) -> Result<Page, String> {
    let kernel = shared.kernel()?;
    browse::page(&KernelEnv { kernel: &kernel, mem: &shared.mem }, expr)
}

/// Watches what `expr` names, for a connection: its number, and what it is.
fn watch(shared: &Shared, watches: &mut Watches, expr: &str) -> Result<(u32, String), String> {
    let kernel = shared.kernel()?;
    let watched = browse::watched(&KernelEnv { kernel: &kernel, mem: &shared.mem }, expr)?;
    let seals = kernel_pieces(&kernel, &shared.mem, watched.addr, watched.len)?;
    let probe = shared.probe.get().ok_or("the guest isn't running yet")?;
    let tap = probe.tap(seals, watches.hits.clone())?;
    let id = watches.next;
    watches.next += 1;
    let what = watched.what.clone();
    watches.list.push(Watch { id, tap, watched });
    Ok((id, what))
}

/// Where `len` bytes of kernel memory at `addr` are in guest RAM, as pieces contiguous there.
fn kernel_pieces(
    kernel: &Kernel,
    mem: &GuestMemory,
    addr: u64,
    len: u64,
) -> Result<Vec<Seal>, String> {
    if addr < KERNEL_HALF {
        return Err(format!("{addr:#x} isn't kernel memory; watch the kernel's"));
    }
    let mut pieces: Vec<Seal> = Vec::new();
    let end = addr.checked_add(len).ok_or("that range wraps around")?;
    let mut at = addr;
    while at < end {
        let t = kernel.paging.translate(mem, at).ok_or(format!("{at:#x} isn't mapped"))?;
        let n = (t.page_size - at % t.page_size).min(end - at);
        if !mem.contains(t.gpa, n) {
            return Err(format!("{at:#x} isn't in RAM"));
        }
        match pieces.last_mut() {
            Some(last) if last.gva + last.len == at && last.gpa + last.len == t.gpa => {
                last.len += n
            }
            _ => pieces.push(Seal { gva: at, gpa: t.gpa, len: n, refuse: Refuse::Never }),
        }
        at += n;
    }
    Ok(pieces)
}

/// Where the kernel's half of the address space starts.
const KERNEL_HALF: u64 = 0xffff_8000_0000_0000;

/// A write to a watch, as `H` answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchWrite {
    pub watch: u32,
    pub change: Change,
    pub who: String,
    pub from: String,
}

/// The writes to watches since the last `H`, and how many were dropped meanwhile.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Writes {
    pub dropped: u32,
    pub writes: Vec<WatchWrite>,
}

/// The writes to a connection's watches since it last asked.
fn writes(shared: &Shared, watches: &Watches) -> Result<Writes, String> {
    let (hits, dropped) = watches.hits.take();
    let mut out = Writes { dropped: dropped.min(u32::MAX.into()) as u32, writes: Vec::new() };
    if hits.is_empty() {
        return Ok(out);
    }
    let kernel = shared.kernel()?;
    let env = KernelEnv { kernel: &kernel, mem: &shared.mem };
    for hit in merge(hits) {
        // One for a watch that has ended since.
        let Some(w) = watches.list.iter().find(|w| w.tap == hit.tap) else { continue };
        let change = w.watched.change(&env, hit.gva, &hit.old, &hit.new);
        out.writes.push(WatchWrite { watch: w.id, change, who: hit.who, from: hit.from });
    }
    Ok(out)
}

/// Writes by the same task from the same code, each to the bytes right after the last one's,
/// as one: KVM hands hyperlens a `memcpy` a piece at a time, a byte at a time for `rep movsb`.
/// A write to bytes already written, such as a counter's next, stays a write of its own.
fn merge(hits: Vec<Hit>) -> Vec<Hit> {
    let mut out: Vec<Hit> = Vec::new();
    // Each tap's last write in `out`: one write hits every tap on its bytes, in turn.
    let mut last_of: HashMap<u64, usize> = HashMap::new();
    for hit in hits {
        if let Some(last) = last_of.get(&hit.tap).map(|&i| &mut out[i])
            && (&last.who, &last.from) == (&hit.who, &hit.from)
            && last.gva.checked_add(last.new.len() as u64) == Some(hit.gva)
        {
            last.old.extend_from_slice(&hit.old);
            last.new.extend_from_slice(&hit.new);
            continue;
        }
        last_of.insert(hit.tap, out.len());
        out.push(hit);
    }
    out
}

/// An `H` answer.
pub fn encode_writes(writes: &Writes) -> Vec<u8> {
    let mut out = vec![b'H'];
    out.extend_from_slice(&writes.dropped.to_le_bytes());
    out.extend_from_slice(&(writes.writes.len() as u32).to_le_bytes());
    for w in &writes.writes {
        out.extend_from_slice(&w.watch.to_le_bytes());
        let c = &w.change;
        for s in [&c.place, &c.old, &c.new, &w.who, &w.from] {
            put_str(&mut out, s);
        }
    }
    out
}

/// The rest of an `H` answer, after the `H`.
pub fn decode_writes(input: &mut impl Read) -> io::Result<Writes> {
    let dropped = u32::from_le_bytes(bytes(input)?);
    let count = u32::from_le_bytes(bytes(input)?);
    let mut writes = Vec::with_capacity(count.min(4096) as usize);
    for _ in 0..count {
        let watch = u32::from_le_bytes(bytes(input)?);
        let (place, old, new) = (get_str(input)?, get_str(input)?, get_str(input)?);
        let (who, from) = (get_str(input)?, get_str(input)?);
        writes.push(WatchWrite { watch, change: Change { place, old, new }, who, from });
    }
    Ok(Writes { dropped, writes })
}

/// At most `u16::MAX` bytes of `s`, cut at a character, after their length.
fn put_str(out: &mut Vec<u8>, s: &str) {
    let mut end = s.len().min(usize::from(u16::MAX));
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    out.extend_from_slice(&(end as u16).to_le_bytes());
    out.extend_from_slice(&s.as_bytes()[..end]);
}

/// A `K` answer.
pub fn encode_page(page: &Page) -> Vec<u8> {
    let mut out = vec![b'K'];
    put_str(&mut out, &page.title);
    put_str(&mut out, &page.what);
    out.extend_from_slice(&(page.lines.len() as u32).to_le_bytes());
    for line in &page.lines {
        let (link, watch) = (line.link.as_deref(), line.watch.as_deref());
        for s in [&line.name, &line.ty, &line.value, link.unwrap_or(""), watch.unwrap_or("")] {
            put_str(&mut out, s);
        }
    }
    out
}

fn get_str(input: &mut impl Read) -> io::Result<String> {
    let len = u16::from_le_bytes(bytes(input)?);
    String::from_utf8(some_bytes(input, len.into())?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// The rest of a `K` answer, after the `K`.
pub fn decode_page(input: &mut impl Read) -> io::Result<Page> {
    let (title, what) = (get_str(input)?, get_str(input)?);
    let count = u32::from_le_bytes(bytes(input)?);
    let mut lines = Vec::with_capacity(count.min(4096) as usize);
    for _ in 0..count {
        let (name, ty, value) = (get_str(input)?, get_str(input)?, get_str(input)?);
        let (link, watch) = (get_str(input)?, get_str(input)?);
        let some = |s: String| (!s.is_empty()).then_some(s);
        lines.push(Line { name, ty, value, link: some(link), watch: some(watch) });
    }
    Ok(Page { title, what, lines })
}

/// The message of an `E` answer, after the `E`.
pub fn decode_error(input: &mut impl Read) -> io::Result<String> {
    get_str(input)
}

pub use self::client::Client;

/// A program's end of the lens socket, for the requests `hyperlens browse` makes.
mod client {
    use super::*;

    pub struct Client {
        stream: BufReader<UnixStream>,
    }

    impl Client {
        pub fn connect(path: &Path) -> io::Result<Self> {
            let stream = UnixStream::connect(path)?;
            let mut stream = BufReader::new(stream);
            let hello: [u8; HELLO_LEN] = bytes(&mut stream)?;
            let version = u16::from_le_bytes([hello[4], hello[5]]);
            if hello[..4] != MAGIC || version < VERSION {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "not a lens socket, or one of an older hyperlens",
                ));
            }
            Ok(Self { stream })
        }

        /// Sends `request` and reads the answer, `answer` and what `decode` reads after it:
        /// `Ok(Err(message))` if hyperlens refused it.
        fn ask<T>(
            &mut self,
            request: &[u8],
            answer: u8,
            decode: impl FnOnce(&mut BufReader<UnixStream>) -> io::Result<T>,
        ) -> io::Result<Result<T, String>> {
            self.stream.get_mut().write_all(request)?;
            let [kind] = bytes(&mut self.stream)?;
            match kind {
                b'E' => Ok(Err(decode_error(&mut self.stream)?)),
                k if k == answer => Ok(Ok(decode(&mut self.stream)?)),
                _ => Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected answer")),
            }
        }

        /// The kernel browser's page for `expr`.
        pub fn page(&mut self, expr: &str) -> io::Result<Result<Page, String>> {
            let mut request = vec![b'K'];
            put_str(&mut request, expr);
            self.ask(&request, b'K', decode_page)
        }

        /// Watches what `expr` names: the watch's number, and what it watches.
        pub fn watch(&mut self, expr: &str) -> io::Result<Result<(u32, String), String>> {
            let mut request = vec![b'A'];
            put_str(&mut request, expr);
            self.ask(&request, b'A', |s| Ok((u32::from_le_bytes(bytes(s)?), get_str(s)?)))
        }

        pub fn unwatch(&mut self, id: u32) -> io::Result<Result<(), String>> {
            self.ask(&[&b"X"[..], &id.to_le_bytes()].concat(), b'X', |_| Ok(()))
        }

        /// The writes to the watches since the last call.
        pub fn writes(&mut self) -> io::Result<Result<Writes, String>> {
            self.ask(b"H", b'H', decode_writes)
        }
    }
}

fn error(message: &str) -> Vec<u8> {
    let message = &message.as_bytes()[..message.len().min(usize::from(u16::MAX))];
    [&b"E"[..], &(message.len() as u16).to_le_bytes(), message].concat()
}

/// The process `which` names, and its address space.
fn open(shared: &Shared, which: &str) -> Result<Process, String> {
    let kernel = shared.kernel()?;
    let tidy = |e: String| e.trim_start_matches("error: ").trim_end().to_owned();
    let task = crate::vmi::monitor::process(&kernel, &shared.mem, which).map_err(tidy)?;
    let paging = kernel.process_paging(&shared.mem, &task).map_err(|e| e.to_string())?;
    Ok(Process { task, paging })
}

/// Where `len` bytes at `addr` in the process's memory are in guest RAM, page by page, as
/// (physical address, length): every page the process's own, and for a write, writable by it,
/// since a page it can only read may be shared with other processes.
fn pieces(
    shared: &Shared,
    process: &Process,
    addr: u64,
    len: usize,
    write: bool,
) -> Result<Vec<(u64, usize)>, String> {
    let (mem, task) = (&shared.mem, &process.task);
    // Its task_struct and memory are freed when it ends, and may hold anything after.
    let kernel = shared.kernel()?;
    let alive = kernel.task_at(mem, task.addr).is_ok_and(|t| t.pid == task.pid && t.mm == task.mm);
    if !alive {
        return Err(format!("PID {} ({}) has ended", task.pid, task.comm));
    }
    let (mut pieces, mut done) = (Vec::new(), 0);
    while done < len {
        let at = addr.wrapping_add(done as u64);
        let t = process.paging.translate(mem, at).filter(|t| t.user);
        let Some(t) = t else {
            return Err(format!("{at:#x} isn't mapped in PID {}'s memory", task.pid));
        };
        if write && !t.writable {
            return Err(format!("{at:#x} is read-only in PID {}", task.pid));
        }
        let n = ((t.page_size - at % t.page_size) as usize).min(len - done);
        if !mem.contains(t.gpa, n as u64) {
            return Err(format!("{at:#x} in PID {} isn't RAM", task.pid));
        }
        pieces.push((t.gpa, n));
        done += n;
    }
    Ok(pieces)
}

/// `len` bytes at `addr` in the process's memory.
fn read(shared: &Shared, process: &Process, addr: u64, len: u32) -> Result<Vec<u8>, String> {
    if len > MAX_READ {
        return Err(format!("read at most {MAX_READ} bytes at a time"));
    }
    let mut data = vec![0; len as usize];
    let mut done = 0;
    for (gpa, n) in pieces(shared, process, addr, data.len(), false)? {
        shared.ram.read(gpa, &mut data[done..done + n]).map_err(|e| e.to_string())?;
        done += n;
    }
    Ok(data)
}

/// The process's memory mappings, if it's still running.
fn maps(shared: &Shared, process: &Process) -> Result<Vec<Mapping>, String> {
    let (mem, task) = (&shared.mem, &process.task);
    let kernel = shared.kernel()?;
    let alive = kernel.task_at(mem, task.addr).is_ok_and(|t| t.pid == task.pid && t.mm == task.mm);
    if !alive {
        return Err(format!("PID {} ({}) has ended", task.pid, task.comm));
    }
    kernel.maps(mem, task).map_err(|e| e.to_string())
}

/// An `M` answer.
fn encode_maps(maps: &[Mapping]) -> Vec<u8> {
    let mut out = vec![b'M'];
    out.extend_from_slice(&(maps.len() as u32).to_le_bytes());
    for m in maps {
        for n in [m.start, m.end, m.offset] {
            out.extend_from_slice(&n.to_le_bytes());
        }
        out.extend_from_slice(m.perms().as_bytes());
        put_str(&mut out, &m.name);
    }
    out
}

/// Writes `data` at `addr` in the process's memory: all of it, or nothing.
fn write(shared: &Shared, process: &Process, addr: u64, data: &[u8]) -> Result<(), String> {
    let mut ram = shared.ram.clone();
    let mut rest = data;
    for (gpa, n) in pieces(shared, process, addr, data.len(), true)? {
        let (now, later) = rest.split_at(n);
        ram.write(gpa, now).map_err(|e| e.to_string())?;
        rest = later;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use vmm_sys_util::tempdir::TempDir;

    use super::*;

    struct Test {
        _dir: TempDir,
        path: PathBuf,
        overlay: Overlay,
        buttons: Buttons,
        _server: Server,
    }

    fn start(screen: Option<Mode>) -> Test {
        let dir = TempDir::new().unwrap();
        let path = dir.as_path().join("lens");
        let (overlay, buttons) = (Overlay::default(), Buttons::default());
        let mem = GuestMemory::new(1 << 16).unwrap();
        let ram = DebugRam::plain(mem);
        let server = serve(&path, ram, screen, overlay.clone(), buttons.clone()).unwrap();
        Test { _dir: dir, path, overlay, buttons, _server: server }
    }

    fn connect(path: &Path) -> (UnixStream, [u8; HELLO_LEN]) {
        let mut stream = UnixStream::connect(path).unwrap();
        let mut hello = [0; HELLO_LEN];
        stream.read_exact(&mut hello).unwrap();
        (stream, hello)
    }

    fn shape(kind: u8, color: u32, numbers: &[f32]) -> Vec<u8> {
        let mut bytes = vec![kind];
        bytes.extend(color.to_le_bytes());
        numbers.iter().for_each(|n| bytes.extend(n.to_le_bytes()));
        bytes
    }

    fn draw(shapes: &[Vec<u8>]) -> Vec<u8> {
        [&b"D"[..], &(shapes.len() as u32).to_le_bytes(), &shapes.concat()].concat()
    }

    fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !done() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// The message of the `E` that answers `request`.
    fn refusal(stream: &mut UnixStream, request: &[u8]) -> String {
        stream.write_all(request).unwrap();
        let mut head = [0; 3];
        stream.read_exact(&mut head).unwrap();
        assert_eq!(head[0], b'E');
        let mut message = vec![0; u16::from_le_bytes([head[1], head[2]]).into()];
        stream.read_exact(&mut message).unwrap();
        String::from_utf8(message).unwrap()
    }

    #[test]
    fn says_hello_with_the_screens_size() {
        let test = start(Some(Mode::new(640, 400).unwrap()));
        assert_eq!(fs::metadata(&test.path).unwrap().permissions().mode() & 0o777, 0o600);
        let (_, hello) = connect(&test.path);
        assert_eq!(&hello[..4], b"HLLN");
        assert_eq!(hello[4..], [5, 0, 0x80, 2, 0x90, 1]);
    }

    #[test]
    fn shapes_stay_until_the_connection_closes() {
        let test = start(None);
        let (mut stream, _) = connect(&test.path);
        let before = test.overlay.version();
        let shapes = [
            shape(b'B', 0xffff_0000, &[1.0, 2.0, 3.0, 4.0, 1.0]),
            [shape(b'T', 0xffff_ffff, &[0.0, 0.0, 8.0]), vec![2], b"hi".to_vec()].concat(),
            shape(b'F', 0x80ff_ffff, &[0.0, 0.0, 8.0, 4.0]),
        ];
        stream.write_all(&draw(&shapes)).unwrap();
        wait_for("the shapes", || test.overlay.version() != before);
        let drawn = test.overlay.version();
        drop(stream);
        wait_for("the shapes to go", || test.overlay.version() != drawn);
    }

    #[test]
    fn tells_which_buttons_are_held() {
        let test = start(None);
        let (mut stream, _) = connect(&test.path);
        let mut ask = || {
            stream.write_all(b"I").unwrap();
            let mut answer = [0; 2];
            stream.read_exact(&mut answer).unwrap();
            answer
        };
        assert_eq!(ask(), [b'I', 0]);
        test.buttons.set_for_test(crate::display::BUTTON_FORWARD | 1);
        assert_eq!(ask(), [b'I', 0x11]);
    }

    #[test]
    fn reads_and_writes_need_a_process_and_a_kernel() {
        let test = start(None);
        let (mut stream, _) = connect(&test.path);
        let read = [&b"R"[..], &0x1000u64.to_le_bytes(), &4u32.to_le_bytes()].concat();
        let write = [&b"W"[..], &0x1000u64.to_le_bytes(), &2u32.to_le_bytes(), b"hi"].concat();
        assert!(refusal(&mut stream, &read).contains("send P first"));
        assert!(refusal(&mut stream, &write).contains("send P first"));
        assert!(refusal(&mut stream, b"M").contains("send P first"));
        // Not attached to a vCPU loop, so there's no kernel to find processes with.
        assert!(refusal(&mut stream, b"P\x03cat").contains("isn't running"));
        assert!(refusal(&mut stream, &read).contains("send P first"));
        assert!(refusal(&mut stream, b"K\x00\x00").contains("isn't running"));
    }

    #[test]
    fn encodes_maps() {
        let m = Mapping { start: 0x1000, end: 0x3000, flags: 0, offset: 0x2000, name: "/x".into() };
        let mut want = vec![b'M', 1, 0, 0, 0];
        for n in [0x1000u64, 0x3000, 0x2000] {
            want.extend_from_slice(&n.to_le_bytes());
        }
        want.extend_from_slice(b"---p\x02\x00/x");
        assert_eq!(encode_maps(&[m]), want);
    }

    #[test]
    fn merges_a_copy_made_a_byte_at_a_time() {
        let hit = |tap, gva, old: &[u8], new: &[u8], from: &str| Hit {
            tap,
            gva,
            old: old.to_vec(),
            new: new.to_vec(),
            who: "[sh 7]".into(),
            from: from.into(),
        };
        let merged = merge(vec![
            hit(1, 0x10, b"c", b"l", "memcpy"),
            hit(3, 0x10, b"c", b"l", "memcpy"),
            hit(1, 0x11, b"a", b"e", "memcpy"),
            hit(3, 0x11, b"a", b"e", "memcpy"),
            hit(1, 0x12, b"ch", b"ns", "memcpy"),
            // The same bytes again, another tap, other code: each a write of its own.
            hit(1, 0x12, b"ns", b"nt", "memcpy"),
            hit(2, 0x14, b"y", b"y", "memcpy"),
            hit(2, 0x15, b"o", b"\0", "strscpy"),
        ]);
        let summary: Vec<_> =
            merged.iter().map(|h| (h.tap, h.gva, h.old.clone(), h.new.clone())).collect();
        assert_eq!(
            summary,
            [
                (1, 0x10, b"cach".to_vec(), b"lens".to_vec()),
                (3, 0x10, b"ca".to_vec(), b"le".to_vec()),
                (1, 0x12, b"ns".to_vec(), b"nt".to_vec()),
                (2, 0x14, b"y".to_vec(), b"y".to_vec()),
                (2, 0x15, b"o".to_vec(), b"\0".to_vec()),
            ]
        );
    }

    #[test]
    fn writes_go_both_ways() {
        let change = Change { place: "usage.counter".into(), old: "1".into(), new: "2".into() };
        let writes = Writes {
            dropped: 3,
            writes: vec![WatchWrite {
                watch: 7,
                change,
                who: "[sh 70]".into(),
                from: "do_fork".into(),
            }],
        };
        let bytes = encode_writes(&writes);
        assert_eq!(bytes[0], b'H');
        assert_eq!(decode_writes(&mut &bytes[1..]).unwrap(), writes);
    }

    #[test]
    fn pages_go_both_ways() {
        let page = Page {
            title: "task(1)".into(),
            what: "struct task_struct at 0x1000".into(),
            lines: vec![
                Line {
                    name: "pid".into(),
                    ty: "int".into(),
                    value: "1".into(),
                    link: None,
                    watch: None,
                },
                Line {
                    name: "mm".into(),
                    ty: "struct mm_struct *".into(),
                    value: "0x2000".into(),
                    link: Some("task(1).mm".into()),
                    watch: Some("task(1).mm".into()),
                },
            ],
        };
        let bytes = encode_page(&page);
        assert_eq!(bytes[0], b'K');
        assert_eq!(decode_page(&mut &bytes[1..]).unwrap(), page);
        let long = "é".repeat(40000);
        let mut out = Vec::new();
        put_str(&mut out, &long);
        assert_eq!(get_str(&mut &out[..]).unwrap().len(), 65534, "cut at a character");
    }

    #[test]
    fn closes_a_connection_that_breaks_the_protocol() {
        let test = start(None);
        let not_utf8 = [shape(b'T', 0, &[0.0; 3]), vec![1, 0xff]].concat();
        let junk = [
            b"?".to_vec(),
            draw(&[shape(b'?', 0, &[0.0; 5])]),
            draw(&[not_utf8]),
            [&b"D"[..], &(MAX_SHAPES + 1).to_le_bytes()].concat(),
            [&b"W"[..], &0u64.to_le_bytes(), &(MAX_READ + 1).to_le_bytes()].concat(),
        ];
        for junk in junk {
            let (mut stream, _) = connect(&test.path);
            stream.write_all(&junk).unwrap();
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).unwrap();
            assert!(rest.is_empty());
        }
    }

    #[test]
    fn parses_requests() {
        let parse = |bytes: &[u8]| request(&mut &bytes[..]).unwrap();
        let color = Color(0xff00_ff00);
        let line = shape(b'L', color.0, &[1.0, 2.0, 3.0, 4.0, 5.0]);
        let fill = shape(b'F', color.0, &[1.0, 2.0, 3.0, 4.0]);
        let text = [shape(b'T', color.0, &[1.0, 2.0, 16.0]), vec![3], b"Bot".to_vec()].concat();
        let shapes = vec![
            Shape::Line { x0: 1.0, y0: 2.0, x1: 3.0, y1: 4.0, width: 5.0, color },
            Shape::Fill { x: 1.0, y: 2.0, w: 3.0, h: 4.0, color },
            Shape::Text { x: 1.0, y: 2.0, size: 16.0, color, text: "Bot".into() },
        ];
        assert_eq!(parse(&draw(&[line, fill, text])), Some(Request::Draw(shapes)));
        let write = [&b"W"[..], &7u64.to_le_bytes(), &2u32.to_le_bytes(), b"hi"].concat();
        assert_eq!(parse(&write), Some(Request::Write(7, b"hi".to_vec())));
        assert_eq!(parse(b"P\x0215"), Some(Request::Process("15".into())));
        assert_eq!(parse(b"I"), Some(Request::Buttons));
        assert_eq!(parse(b"M"), Some(Request::Maps));
        assert_eq!(parse(b"K\x07\x00task(1)"), Some(Request::Kernel("task(1)".into())));
        assert_eq!(parse(b"A\x07\x00jiffies"), Some(Request::Watch("jiffies".into())));
        assert_eq!(parse(b"X\x03\x00\x00\x00"), Some(Request::Unwatch(3)));
        assert_eq!(parse(b"H"), Some(Request::Writes));
        assert_eq!(parse(b""), None);
    }
}
