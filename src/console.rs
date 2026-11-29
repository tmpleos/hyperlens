//! The host side of the guest's console: raw terminal mode, the Ctrl-A escape, and the
//! terminal's size.
//!
//! In raw mode every key, Ctrl-C included, goes to the guest. Ctrl-A starts an escape sequence,
//! as in QEMU: Ctrl-A x quits, and Ctrl-A Ctrl-A sends one literal Ctrl-A.

use std::io;
use std::mem::MaybeUninit;
use std::sync::{Once, OnceLock};

pub const ESCAPE_KEY: u8 = 0x01; // Ctrl-A
pub const HELP: &str = "hyperlens: Ctrl-A x quits, Ctrl-A Ctrl-A sends Ctrl-A";

/// Puts a terminal in raw mode for as long as it lives, and restores it on drop.
pub struct RawTerminal {
    fd: i32,
    saved: libc::termios,
}

impl RawTerminal {
    /// Switches `fd` to raw mode. Returns `Ok(None)` if `fd` isn't a terminal.
    pub fn enter(fd: i32) -> io::Result<Option<Self>> {
        // SAFETY: isatty only inspects the descriptor.
        if unsafe { libc::isatty(fd) } != 1 {
            return Ok(None);
        }
        let mut saved = MaybeUninit::<libc::termios>::uninit();
        // SAFETY: tcgetattr fills the whole struct on success, checked before assume_init.
        if unsafe { libc::tcgetattr(fd, saved.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: initialized by the successful tcgetattr above.
        let saved = unsafe { saved.assume_init() };
        let mut raw = saved;
        // SAFETY: cfmakeraw only edits the struct it is given.
        unsafe { libc::cfmakeraw(&mut raw) };
        let _ = SAVED.set((fd, saved));
        restore_on_abnormal_exit();
        // SAFETY: `raw` is a valid termios.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Some(Self { fd, saved }))
    }

    /// Restores the original settings. Safe to call more than once, for exit paths that skip drop.
    pub fn restore(&self) {
        // SAFETY: `saved` came from tcgetattr on this descriptor. A failure leaves nothing to undo.
        unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved) };
    }
}

impl Drop for RawTerminal {
    fn drop(&mut self) {
        self.restore();
    }
}

/// The terminal and the settings the first `RawTerminal` found, for the panic hook and the
/// signal handler, which can't reach it.
static SAVED: OnceLock<(i32, libc::termios)> = OnceLock::new();

fn restore_saved() {
    if let Some((fd, saved)) = SAVED.get() {
        // SAFETY: `saved` came from tcgetattr on `fd`; tcsetattr is async-signal-safe.
        unsafe { libc::tcsetattr(*fd, libc::TCSANOW, saved) };
    }
}

extern "C" fn on_fatal_signal(signal: libc::c_int) {
    restore_saved();
    // SA_RESETHAND put the default action back, and the signal is blocked until this returns:
    // then it ends the process as it would have, with the same status.
    // SAFETY: raise is async-signal-safe.
    unsafe { libc::raise(signal) };
}

/// Restores the terminal when hyperlens panics or is killed (by `kill` or `timeout`, or when
/// its terminal closes), which skips `Drop` and would leave the shell in raw mode. A signal
/// someone set to be ignored, as `nohup` does, stays ignored.
fn restore_on_abnormal_exit() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let previous = std::panic::take_hook();
        // First, so the panic message prints with the terminal's own line endings.
        std::panic::set_hook(Box::new(move |info| {
            restore_saved();
            previous(info);
        }));
        for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM] {
            // SAFETY: a zeroed sigaction is a valid argument, and the handler only does
            // async-signal-safe work.
            unsafe {
                let mut old: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(signal, std::ptr::null(), &mut old) != 0
                    || old.sa_sigaction != libc::SIG_DFL
                {
                    continue;
                }
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction =
                    on_fatal_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
                action.sa_flags = libc::SA_RESETHAND;
                libc::sigemptyset(&mut action.sa_mask);
                libc::sigaction(signal, &action, std::ptr::null_mut());
            }
        }
    });
}

/// The size of the terminal `fd` is, as columns and rows, if it is one.
pub fn terminal_size(fd: i32) -> Option<(u16, u16)> {
    let mut ws = MaybeUninit::<libc::winsize>::uninit();
    // SAFETY: TIOCGWINSZ fills a winsize on success, checked before assume_init.
    if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, ws.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: initialized by the successful ioctl above.
    let ws = unsafe { ws.assume_init() };
    Some((ws.ws_col, ws.ws_row))
}

/// SIGWINCH, blocked so that only `ResizeSignal::watch`'s thread takes it. Delivered to any
/// other thread it would interrupt a system call, and an interrupted KVM_RUN reads as a stop.
pub struct ResizeSignal(libc::sigset_t);

impl ResizeSignal {
    /// Blocks SIGWINCH in the calling thread and in the threads it starts from now on. Call it
    /// before starting any, so that none can take the signal.
    pub fn block() -> io::Result<Self> {
        let mut set = MaybeUninit::<libc::sigset_t>::uninit();
        // SAFETY: sigemptyset initializes the set, which sigaddset and pthread_sigmask only read
        // and edit.
        let set = unsafe {
            libc::sigemptyset(set.as_mut_ptr());
            let mut set = set.assume_init();
            libc::sigaddset(&mut set, libc::SIGWINCH);
            let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
            if rc != 0 {
                return Err(io::Error::from_raw_os_error(rc));
            }
            set
        };
        Ok(Self(set))
    }

    /// Calls `on_resize` from a thread of its own each time the terminal changes size.
    pub fn watch(self, mut on_resize: impl FnMut() + Send + 'static) {
        std::thread::spawn(move || {
            loop {
                let mut signal = 0;
                // SAFETY: the set is initialized and `signal` is a valid place for the result.
                if unsafe { libc::sigwait(&self.0, &mut signal) } != 0 {
                    return;
                }
                on_resize();
            }
        });
    }
}

/// What the escape filter decided about a chunk of keyboard input.
#[derive(Debug, PartialEq, Eq)]
pub enum Input {
    /// Bytes to send to the guest (possibly none).
    Forward(Vec<u8>),
    /// The user asked to quit; bytes before the escape still go to the guest.
    Quit(Vec<u8>),
}

/// Splits keyboard input into guest bytes and escape commands. Keeps state across chunks, since
/// Ctrl-A and the following key can arrive in separate reads.
#[derive(Debug, Default)]
pub struct EscapeFilter {
    after_escape: bool,
}

impl EscapeFilter {
    pub fn feed(&mut self, input: &[u8]) -> Input {
        let mut out = Vec::with_capacity(input.len());
        for &byte in input {
            if !self.after_escape {
                if byte == ESCAPE_KEY {
                    self.after_escape = true;
                } else {
                    out.push(byte);
                }
                continue;
            }
            self.after_escape = false;
            match byte {
                b'x' | b'X' => return Input::Quit(out),
                ESCAPE_KEY => out.push(ESCAPE_KEY),
                // Not a command: pass both keys through rather than eat the user's input.
                other => out.extend([ESCAPE_KEY, other]),
            }
        }
        Input::Forward(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passes_ordinary_input_through() {
        let mut f = EscapeFilter::default();
        assert_eq!(f.feed(b"ls -l\r\x03"), Input::Forward(b"ls -l\r\x03".to_vec()));
    }

    #[test]
    fn ctrl_a_x_quits_after_forwarding_earlier_bytes() {
        let mut f = EscapeFilter::default();
        assert_eq!(f.feed(b"ab\x01xcd"), Input::Quit(b"ab".to_vec()));
    }

    #[test]
    fn escape_spans_reads() {
        let mut f = EscapeFilter::default();
        assert_eq!(f.feed(b"\x01"), Input::Forward(vec![]));
        assert_eq!(f.feed(b"X"), Input::Quit(vec![]));
    }

    #[test]
    fn double_ctrl_a_sends_one_and_unknown_keys_pass_through() {
        let mut f = EscapeFilter::default();
        assert_eq!(f.feed(b"\x01\x01"), Input::Forward(vec![ESCAPE_KEY]));
        assert_eq!(f.feed(b"\x01q"), Input::Forward(vec![ESCAPE_KEY, b'q']));
    }
}
