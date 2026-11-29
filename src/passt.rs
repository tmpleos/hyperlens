//! The guest's way out to the network: passt (https://passt.top), a user-mode network stack,
//! run as a child process on one end of a socket pair, with the virtio network card on the
//! other. It needs no privileges: the guest's TCP, UDP and ICMP become ordinary sockets of
//! passt's on the host, so the guest reaches whatever the host can.
//!
//! The guest's addresses are fixed, QEMU's user networking's: it is `GUEST_ADDR`, its gateway
//! is `GATEWAY`, which also stands for the host's own loopback (a server on the host's
//! 127.0.0.1:8000 is the guest's 10.0.2.2:8000), and `DNS` forwards to the host's first
//! resolver. IPv4 only.

use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};

pub const GUEST_ADDR: &str = "10.0.2.15";
pub const PREFIX_LEN: u8 = 24;
pub const GATEWAY: &str = "10.0.2.2";
pub const DNS: &str = "10.0.2.3";

/// The command line option that has the initramfs from `scripts/mkinitramfs.py` set up `eth0`
/// with these addresses: `hyperlens.net=ADDR/PREFIX,GATEWAY,DNS`.
pub fn linux_option() -> String {
    format!("hyperlens.net={GUEST_ADDR}/{PREFIX_LEN},{GATEWAY},{DNS}")
}

/// A running passt. Dropping it stops it, though it also ends by itself once the guest's end of
/// the cable closes.
pub struct Passt {
    child: Child,
}

impl Passt {
    /// Starts passt (`program`, normally `passt` from PATH) and returns it with the guest's end
    /// of the cable.
    pub fn start(program: &str) -> io::Result<(Self, UnixStream)> {
        let (ours, theirs) = UnixStream::pair()?;
        let child = Command::new(program)
            // passt's end as its stdin, which is how it gets it without inheriting other fds.
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null())
            .args(["--fd", "0", "--foreground", "--quiet", "--ipv4-only"])
            .args(["--address", &format!("{GUEST_ADDR}/{PREFIX_LEN}"), "--gateway", GATEWAY])
            .args(["--dns-forward", DNS, "--mtu", "1500"])
            .spawn()
            .map_err(|e| io::Error::new(e.kind(), format!("{program}: {e}")))?;
        Ok((Self { child }, ours))
    }
}

impl Drop for Passt {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
