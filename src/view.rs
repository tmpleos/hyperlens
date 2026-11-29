//! Shares the guest's screen with `hyperlens view`, a viewer in another process, over a Unix
//! socket.
//!
//! hyperlens listens on the socket. Each viewer that connects gets one hello message, the
//! framebuffer's mode, with the framebuffer's memfd attached (`SCM_RIGHTS`). The viewer maps it
//! read-only and draws straight from it, so no pixels go through the socket. The memfd is sealed
//! (see `GuestMemory::shared`): a viewer can't write to the screen, or shrink it from under the
//! VM. The connection then stays open while both run, so a viewer sees hyperlens end when the
//! socket closes, and the viewer sends the keys pressed in its window, and what the mouse does
//! while the window has it, back on it.
//!
//! The hello message is 10 bytes, little-endian: the magic `HLFB`, the protocol version (u16),
//! and the width and height in pixels (u16 each). Pixels are 32-bit XRGB, rows `width * 4`
//! bytes apart. A key message is 4 bytes: `K`, 1 for a press (or a repeat) or 0 for a release,
//! and the key's Linux input code (u16, `KEY_A` is 30). A mouse message is 7: `M`, the buttons
//! held (left, right and middle in bits 0 to 2), the movement right and down (i16 each), and the
//! wheel's turn away from the user (i8), as `i8042::Motion` has them. hyperlens closes a
//! connection that sends anything else. Version 1 had no mouse messages.

use std::fs;
use std::io::{self, Read, Write};
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

use thiserror::Error;
use vmm_sys_util::sock_ctrl_msg::ScmSocket;

use crate::framebuffer::{Framebuffer, FramebufferError, Mode};
use crate::i8042::Motion;

const MAGIC: [u8; 4] = *b"HLFB";
const VERSION: u16 = 2;
const HELLO_LEN: usize = 10;
const KEY: u8 = b'K';
const KEY_LEN: usize = 4;
const MOUSE: u8 = b'M';
const MOUSE_LEN: usize = 7;

#[derive(Debug, Error)]
pub enum ViewError {
    #[error("{path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("{0}: another hyperlens is listening there")]
    InUse(PathBuf),
    #[error("{0}: there's a file there that isn't a socket")]
    NotASocket(PathBuf),
    #[error("{path}: {why}")]
    Protocol { path: PathBuf, why: String },
    #[error("{path}: {source}")]
    Framebuffer { path: PathBuf, source: FramebufferError },
}

/// The listening socket. Dropping it removes the socket file; viewers already connected keep
/// their connection.
pub struct Server {
    path: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Listens on `path` and hands `framebuffer` to each viewer that connects, from a thread of its
/// own, and calls `on_key` with the Linux input code of each key a viewer presses or releases,
/// and whether it's down, and `on_mouse` with what a viewer's mouse does. Only this user can
/// connect: the socket's mode is 0600.
pub fn serve(
    path: &Path,
    framebuffer: Framebuffer,
    on_key: impl Fn(u16, bool) + Send + Sync + 'static,
    on_mouse: impl Fn(Motion) + Send + Sync + 'static,
) -> Result<Server, ViewError> {
    let io_error = |source| ViewError::Io { path: path.to_owned(), source };
    let listener = bind(path)?;
    let server = Server { path: path.to_owned() };
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(io_error)?;
    let hello = hello(framebuffer.mode());
    let on_key = Arc::new(on_key);
    let on_mouse = Arc::new(on_mouse);
    thread::Builder::new()
        .name("view-server".into())
        .spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                if let Err(e) = stream.send_with_fd(&hello[..], framebuffer.fd().as_raw_fd()) {
                    eprint!("hyperlens: viewer: {e}\r\n");
                    continue;
                }
                // Holds the connection open until the viewer closes it.
                let (on_key, on_mouse) = (on_key.clone(), on_mouse.clone());
                let _ = thread::Builder::new()
                    .name("viewer".into())
                    .spawn(move || receive_input(&stream, &*on_key, &*on_mouse));
            }
        })
        .map_err(io_error)?;
    Ok(server)
}

/// Binds `path`, replacing a socket left behind by a hyperlens that has ended. A socket that
/// still has a listener, and anything that isn't a socket, are left alone. The socket is never
/// open to other users, even for a moment (see `listen_private`), but the umask may also have
/// taken the owner's bits, so callers still set its mode to 0600 afterwards.
pub(crate) fn bind(path: &Path) -> Result<UnixListener, ViewError> {
    let io_error = |source| ViewError::Io { path: path.to_owned(), source };
    match listen_private(path) {
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
            let is_socket = fs::symlink_metadata(path).map_err(io_error)?.file_type().is_socket();
            if !is_socket {
                return Err(ViewError::NotASocket(path.to_owned()));
            }
            match UnixStream::connect(path) {
                Ok(_) => Err(ViewError::InUse(path.to_owned())),
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(path).map_err(io_error)?;
                    listen_private(path).map_err(io_error)
                }
                Err(e) => Err(io_error(e)),
            }
        }
        result => result.map_err(io_error),
    }
}

/// Listens on a new socket at `path` whose file is created with no bits for the group or
/// others. Linux gives the file the socket's own mode, less the umask, so setting that mode
/// before `bind` leaves no moment in which another user could connect, as there would be
/// between `UnixListener::bind` and a `chmod`.
fn listen_private(path: &Path) -> io::Result<UnixListener> {
    // SAFETY: `sockaddr_un` is plain data, for which all zeroes is valid.
    let mut addr: libc::sockaddr_un = unsafe { mem::zeroed() };
    let bytes = path.as_os_str().as_bytes();
    // Room for the terminating NUL; an empty path, or one with a NUL, would name an abstract
    // socket or a different file.
    if bytes.is_empty() || bytes.len() >= addr.sun_path.len() || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a path a Unix socket can have (at most 107 bytes, with no NUL)",
        ));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (to, &from) in addr.sun_path.iter_mut().zip(bytes) {
        *to = from as libc::c_char;
    }
    let len = mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    let check = |result: libc::c_int| match result {
        0.. => Ok(result),
        _ => Err(io::Error::last_os_error()),
    };
    // SAFETY: plain syscalls; `addr` outlives the `bind`, and `len` is within it.
    unsafe {
        let fd = check(libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0))?;
        let fd = OwnedFd::from_raw_fd(fd);
        check(libc::fchmod(fd.as_raw_fd(), 0o600))?;
        let sockaddr = (&raw const addr).cast::<libc::sockaddr>();
        check(libc::bind(fd.as_raw_fd(), sockaddr, len as libc::socklen_t))?;
        check(libc::listen(fd.as_raw_fd(), libc::SOMAXCONN))?;
        Ok(UnixListener::from(fd))
    }
}

/// Passes on a viewer's key and mouse messages until it closes the connection or sends
/// something else.
fn receive_input(mut stream: &UnixStream, on_key: &impl Fn(u16, bool), on_mouse: &impl Fn(Motion)) {
    let mut kind = [0];
    while stream.read_exact(&mut kind).is_ok() {
        match kind[0] {
            KEY => {
                let mut message = [KEY; KEY_LEN];
                if stream.read_exact(&mut message[1..]).is_err() {
                    return;
                }
                let Some((code, pressed)) = parse_key(message) else { return };
                on_key(code, pressed);
            }
            MOUSE => {
                let mut message = [MOUSE; MOUSE_LEN];
                if stream.read_exact(&mut message[1..]).is_err() {
                    return;
                }
                let Some(motion) = parse_mouse(message) else { return };
                on_mouse(motion);
            }
            _ => return,
        }
    }
}

fn key_message(code: u16, pressed: bool) -> [u8; KEY_LEN] {
    let [lo, hi] = code.to_le_bytes();
    [KEY, u8::from(pressed), lo, hi]
}

fn parse_key(message: [u8; KEY_LEN]) -> Option<(u16, bool)> {
    match message {
        [KEY, state @ (0 | 1), lo, hi] => Some((u16::from_le_bytes([lo, hi]), state == 1)),
        _ => None,
    }
}

/// Movements longer than an i16 are cut short, and wheel turns longer than an i8: hyperlens
/// cuts them shorter still.
fn mouse_message(motion: Motion) -> [u8; MOUSE_LEN] {
    let clamp16 = |n: i32| n.clamp(i16::MIN.into(), i16::MAX.into()) as i16;
    let [x0, x1] = clamp16(motion.dx).to_le_bytes();
    let [y0, y1] = clamp16(motion.dy).to_le_bytes();
    let wheel = motion.wheel.clamp(i8::MIN.into(), i8::MAX.into()) as i8;
    [MOUSE, motion.buttons, x0, x1, y0, y1, wheel as u8]
}

fn parse_mouse(message: [u8; MOUSE_LEN]) -> Option<Motion> {
    match message {
        [MOUSE, buttons @ 0..=7, x0, x1, y0, y1, wheel] => Some(Motion {
            dx: i16::from_le_bytes([x0, x1]).into(),
            dy: i16::from_le_bytes([y0, y1]).into(),
            wheel: (wheel as i8).into(),
            buttons,
        }),
        _ => None,
    }
}

fn hello(mode: Mode) -> [u8; HELLO_LEN] {
    let mut hello = [0; HELLO_LEN];
    hello[..4].copy_from_slice(&MAGIC);
    hello[4..6].copy_from_slice(&VERSION.to_le_bytes());
    hello[6..8].copy_from_slice(&mode.width.to_le_bytes());
    hello[8..10].copy_from_slice(&mode.height.to_le_bytes());
    hello
}

/// A viewer's connection to hyperlens.
pub struct Connection {
    pub framebuffer: Framebuffer,
    stream: UnixStream,
}

impl Connection {
    /// Waits until hyperlens ends or closes the connection.
    pub fn wait_for_close(&self) {
        let _ = io::copy(&mut &self.stream, &mut io::sink());
    }

    /// Something to send keys and mouse movements with, from another thread.
    pub fn input_sender(&self) -> io::Result<InputSender> {
        Ok(InputSender(self.stream.try_clone()?))
    }
}

/// Sends the keys pressed in a viewer's window, and what its mouse does, to hyperlens.
pub struct InputSender(UnixStream);

impl InputSender {
    /// Presses (or repeats) or releases the key with Linux input code `code`.
    pub fn key(&mut self, code: u16, pressed: bool) -> io::Result<()> {
        self.0.write_all(&key_message(code, pressed))
    }

    /// Moves the mouse, turns its wheel or changes its buttons.
    pub fn mouse(&mut self, motion: Motion) -> io::Result<()> {
        self.0.write_all(&mouse_message(motion))
    }
}

/// Connects to the hyperlens listening on `path` and maps its framebuffer.
pub fn connect(path: &Path) -> Result<Connection, ViewError> {
    let protocol = |why: String| ViewError::Protocol { path: path.to_owned(), why };
    let stream = UnixStream::connect(path)
        .map_err(|source| ViewError::Io { path: path.to_owned(), source })?;
    let mut hello = [0; HELLO_LEN];
    let (len, fd) = stream
        .recv_with_fd(&mut hello)
        .map_err(|e| protocol(format!("receiving the screen: {e}")))?;
    let fd: Option<OwnedFd> = fd.map(Into::into);
    if len == 0 {
        return Err(protocol("hyperlens closed the connection".into()));
    }
    // The rest of a hello that arrived in pieces; the fd comes with the first one.
    (&stream)
        .read_exact(&mut hello[len..])
        .map_err(|e| protocol(format!("receiving the screen: {e}")))?;
    let mode = parse_hello(&hello).map_err(protocol)?;
    let fd = fd.ok_or_else(|| protocol("hyperlens sent no framebuffer".into()))?;
    let framebuffer = Framebuffer::from_shared(mode, fd)
        .map_err(|source| ViewError::Framebuffer { path: path.to_owned(), source })?;
    Ok(Connection { framebuffer, stream })
}

fn parse_hello(hello: &[u8; HELLO_LEN]) -> Result<Mode, String> {
    if hello[..4] != MAGIC {
        return Err("not a hyperlens screen socket".into());
    }
    let u16_at = |i: usize| u16::from_le_bytes([hello[i], hello[i + 1]]);
    let version = u16_at(4);
    if version != VERSION {
        return Err(format!("protocol version {version}; this viewer speaks {VERSION}"));
    }
    Mode::new(u16_at(6), u16_at(8)).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;

    use vmm_sys_util::tempdir::TempDir;

    use super::*;

    fn socket_path(dir: &TempDir) -> PathBuf {
        dir.as_path().join("screen")
    }

    #[test]
    fn a_viewer_sees_what_the_guest_draws() {
        let dir = TempDir::new().unwrap();
        let path = socket_path(&dir);
        let fb = Framebuffer::new(Mode::new(4, 2).unwrap()).unwrap();
        let _server = serve(&path, fb.clone(), |_, _| {}, |_| {}).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        let viewer = connect(&path).unwrap();
        assert_eq!(viewer.framebuffer.mode(), fb.mode());
        // Drawn after the viewer mapped it: they share the memory.
        fb.write_for_test(8, &[1, 2, 3, 4]);
        let mut px = [0; 4];
        viewer.framebuffer.read_at(8, &mut px).unwrap();
        assert_eq!(px, [1, 2, 3, 4]);
    }

    #[test]
    fn a_viewer_can_neither_write_nor_shrink_the_screen() {
        let dir = TempDir::new().unwrap();
        let path = socket_path(&dir);
        let fb = Framebuffer::new(Mode::new(4, 2).unwrap()).unwrap();
        let _server = serve(&path, fb, |_, _| {}, |_| {}).unwrap();
        let viewer = connect(&path).unwrap();
        let fd = viewer.framebuffer.fd().as_fd().as_raw_fd();
        // SAFETY: plain syscalls; a mapping that succeeds is unmapped right away.
        unsafe {
            let prot = libc::PROT_READ | libc::PROT_WRITE;
            let addr = libc::mmap(std::ptr::null_mut(), 4096, prot, libc::MAP_SHARED, fd, 0);
            assert_eq!(addr, libc::MAP_FAILED, "mapped the screen writable");
            assert!(libc::ftruncate(fd, 0) < 0, "shrank the screen");
            assert!(libc::write(fd, [0u8; 4].as_ptr().cast(), 4) < 0, "wrote to the screen");
        }
    }

    #[test]
    fn a_viewers_keys_and_mouse_reach_hyperlens() {
        #[derive(Debug, PartialEq)]
        enum Input {
            Key(u16, bool),
            Mouse(Motion),
        }
        let dir = TempDir::new().unwrap();
        let path = socket_path(&dir);
        let fb = Framebuffer::new(Mode::new(4, 2).unwrap()).unwrap();
        let (input, received) = std::sync::mpsc::channel();
        let mouse_input = input.clone();
        let _server = serve(
            &path,
            fb,
            move |code, pressed| input.send(Input::Key(code, pressed)).unwrap(),
            move |motion| mouse_input.send(Input::Mouse(motion)).unwrap(),
        )
        .unwrap();
        let viewer = connect(&path).unwrap();
        let mut sender = viewer.input_sender().unwrap();
        let motion = Motion { dx: -300, dy: 7, wheel: -1, buttons: 5 };
        sender.key(30, true).unwrap();
        sender.mouse(motion).unwrap();
        sender.key(0x1234, false).unwrap();
        let timeout = std::time::Duration::from_secs(5);
        assert_eq!(received.recv_timeout(timeout), Ok(Input::Key(30, true)));
        assert_eq!(received.recv_timeout(timeout), Ok(Input::Mouse(motion)));
        assert_eq!(received.recv_timeout(timeout), Ok(Input::Key(0x1234, false)));
        // Anything else ends the connection.
        (&viewer.stream).write_all(b"junk").unwrap();
        viewer.wait_for_close();
    }

    #[test]
    fn parses_key_messages() {
        assert_eq!(parse_key(key_message(103, true)), Some((103, true)));
        assert_eq!(parse_key(key_message(103, false)), Some((103, false)));
        assert_eq!(parse_key([KEY, 2, 0, 0]), None);
        assert_eq!(parse_key(*b"HLFB"), None);
    }

    #[test]
    fn parses_mouse_messages() {
        let motion = Motion { dx: 1, dy: -2, wheel: 3, buttons: 1 };
        assert_eq!(parse_mouse(mouse_message(motion)), Some(motion));
        // Too far for the message is as far as it goes.
        let far = Motion { dx: 100_000, dy: -100_000, wheel: 1000, buttons: 0 };
        let clamped = Motion { dx: 32767, dy: -32768, wheel: 127, buttons: 0 };
        assert_eq!(parse_mouse(mouse_message(far)), Some(clamped));
        assert_eq!(parse_mouse([MOUSE, 8, 0, 0, 0, 0, 0]), None, "no fourth button");
        assert_eq!(parse_mouse([KEY, 0, 0, 0, 0, 0, 0]), None);
    }

    #[test]
    fn a_viewer_sees_hyperlens_end() {
        let dir = TempDir::new().unwrap();
        let path = socket_path(&dir);
        let fb = Framebuffer::new(Mode::new(4, 2).unwrap()).unwrap();
        let listener = UnixListener::bind(&path).unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream.send_with_fd(&hello(fb.mode())[..], fb.fd().as_raw_fd()).unwrap();
        });
        let viewer = connect(&path).unwrap();
        server.join().unwrap();
        // The server's end has dropped, so this returns.
        viewer.wait_for_close();
    }

    #[test]
    fn the_socket_is_private_from_the_moment_it_exists() {
        let dir = TempDir::new().unwrap();
        let path = socket_path(&dir);
        // Before any chmod: the umask (0022 or so) alone would leave it 0755.
        let listener = bind(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "mode {mode:o}");
        assert!(UnixStream::connect(&path).is_ok());
        drop(listener);

        let long = dir.as_path().join("x".repeat(108));
        assert!(matches!(bind(&long), Err(ViewError::Io { .. })));
    }

    #[test]
    fn replaces_a_stale_socket_but_not_a_live_one_or_a_file() {
        let dir = TempDir::new().unwrap();
        let path = socket_path(&dir);
        let fb = Framebuffer::new(Mode::new(4, 2).unwrap()).unwrap();
        drop(UnixListener::bind(&path).unwrap());
        assert!(path.exists(), "a listener leaves its socket file behind");
        let server = serve(&path, fb.clone(), |_, _| {}, |_| {}).unwrap();
        assert!(matches!(serve(&path, fb.clone(), |_, _| {}, |_| {}), Err(ViewError::InUse(_))));
        drop(server);
        assert!(!path.exists());

        fs::write(&path, "not a socket").unwrap();
        assert!(matches!(serve(&path, fb, |_, _| {}, |_| {}), Err(ViewError::NotASocket(_))));
        assert_eq!(fs::read_to_string(&path).unwrap(), "not a socket");
    }

    #[test]
    fn rejects_a_bad_hello() {
        let mode = Mode::new(640, 400).unwrap();
        assert_eq!(parse_hello(&hello(mode)), Ok(mode));
        let mut bad = hello(mode);
        bad[0] = b'X';
        assert!(parse_hello(&bad).unwrap_err().contains("not a hyperlens"));
        let mut bad = hello(mode);
        bad[4] = 1;
        assert!(parse_hello(&bad).unwrap_err().contains("version 1"));
        let mut bad = hello(mode);
        bad[6..10].fill(0);
        assert!(parse_hello(&bad).is_err());
    }
}
