//! virtiofsd (https://gitlab.com/virtio-fs/virtiofsd), which serves a host directory to the
//! guest's virtio-fs (see `virtio::fs`), run as a child process. It needs no privileges: with
//! `--sandbox none` it reads and writes the directory as the user running hyperlens, and the
//! files keep their owners and modes, so the guest sees the host's own.
//!
//! It listens on a socket hyperlens makes and hands over as its stdin, in the user's runtime
//! directory, which only they can enter, and hyperlens connects to it before it's started: the
//! socket's name is gone again by the time virtiofsd runs, so no one else can connect.

use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

pub const PROGRAM: &str = "virtiofsd";

/// A running virtiofsd. Dropping it stops it, though it also ends by itself once its socket
/// closes, with the VM.
pub struct Virtiofsd {
    child: Child,
}

impl Virtiofsd {
    /// Starts virtiofsd on `dir`, read-only if `read_only`, and returns it with the socket a
    /// virtio-fs device talks to it on (`Vm::add_virtio_fs`).
    ///
    /// A read-only directory is cached in the guest for as long as it likes (`--cache always`):
    /// nothing changes it from the guest, and it's for programs and libraries that don't
    /// change while they run. Host mounts under it show as part of it (no submounts), so the
    /// guest can lay an overlay over all of it.
    pub fn start(dir: &Path, read_only: bool) -> io::Result<(Self, UnixStream)> {
        let path = socket_path()?;
        let listener = UnixListener::bind(&path)?;
        let connected = UnixStream::connect(&path);
        let _ = std::fs::remove_file(&path);
        let socket = connected?;
        let mut command = Command::new(PROGRAM);
        command
            .stdin(Stdio::from(OwnedFd::from(listener)))
            .stdout(Stdio::null())
            .arg("--fd=0")
            .arg("--shared-dir")
            .arg(dir)
            .args(["--sandbox=none", "--no-announce-submounts", "--log-level=error"])
            .arg(if read_only { "--cache=always" } else { "--cache=auto" });
        if read_only {
            command.arg("--readonly");
        }
        let child =
            command.spawn().map_err(|e| io::Error::new(e.kind(), format!("{PROGRAM}: {e}")))?;
        // The listener's last copy here goes with `command`, so if virtiofsd ends before it
        // takes the connection, the connection fails instead of waiting.
        drop(command);
        Ok((Self { child }, socket))
    }
}

impl Drop for Virtiofsd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A new name for a socket, in the user's own directory (`runtime_dir`).
fn socket_path() -> io::Result<PathBuf> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let name = format!(
        "hyperlens-{}-{}.virtiofsd",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    Ok(runtime_dir()?.join(name))
}

/// A directory only the user can enter, for hyperlens's sockets and files: `$XDG_RUNTIME_DIR`,
/// or one of hyperlens's own in the temporary directory.
pub fn runtime_dir() -> io::Result<PathBuf> {
    match std::env::var_os("XDG_RUNTIME_DIR") {
        Some(dir) if Path::new(&dir).is_dir() => Ok(PathBuf::from(dir)),
        _ => {
            use std::os::unix::fs::{DirBuilderExt, MetadataExt};
            let dir = std::env::temp_dir().join(format!("hyperlens-{}", std::process::id()));
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    // Someone else's, made to catch the socket, won't do.
                    let meta = std::fs::symlink_metadata(&dir)?;
                    // SAFETY: plain syscall with no arguments.
                    let ours = meta.uid() == unsafe { libc::geteuid() };
                    if !meta.is_dir() || !ours || meta.mode() & 0o077 != 0 {
                        let msg = format!("{} isn't a private directory of ours", dir.display());
                        return Err(io::Error::new(io::ErrorKind::PermissionDenied, msg));
                    }
                }
                Err(e) => return Err(e),
            }
            Ok(dir)
        }
    }
}
