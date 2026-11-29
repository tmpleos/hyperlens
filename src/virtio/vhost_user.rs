//! The front end of the vhost-user protocol, which hands a virtio device's queues to another
//! process, the back end, over a Unix socket: the guest's RAM (a memfd it maps), where each
//! queue's rings are, an eventfd the driver's notifications signal (kick) and one the back end
//! signals to interrupt the driver (call). The back end then pops and pushes the chains itself,
//! straight in guest memory, and hyperlens only passes the interrupts on.
//!
//! The protocol: https://qemu-project.gitlab.io/qemu/interop/vhost-user.html. Each message is a
//! 12-byte header (request, flags, payload size) and a payload of little-endian fields, with
//! file descriptors alongside (`SCM_RIGHTS`). The front end sends one message at a time and
//! waits for a reply where there is one: always for a `GET_`, and for the others once the back
//! end has agreed to acknowledge them (`REPLY_ACK`), which is how a failure comes back.

use std::io::{self, Read};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;

use vmm_sys_util::sock_ctrl_msg::ScmSocket;

/// The feature bit a back end sets to say it speaks protocol features. It isn't a virtio
/// feature: the driver never sees it.
pub const F_PROTOCOL_FEATURES: u64 = 1 << 30;

const VERSION: u32 = 1;
const FLAG_REPLY: u32 = 1 << 2;
const FLAG_NEED_REPLY: u32 = 1 << 3;
const HEADER: usize = 12;

const GET_FEATURES: u32 = 1;
const SET_FEATURES: u32 = 2;
const SET_OWNER: u32 = 3;
const SET_MEM_TABLE: u32 = 5;
const SET_VRING_NUM: u32 = 8;
const SET_VRING_ADDR: u32 = 9;
const SET_VRING_BASE: u32 = 10;
const GET_VRING_BASE: u32 = 11;
const SET_VRING_KICK: u32 = 12;
const SET_VRING_CALL: u32 = 13;
const GET_PROTOCOL_FEATURES: u32 = 15;
const SET_PROTOCOL_FEATURES: u32 = 16;
const SET_VRING_ENABLE: u32 = 18;

/// The protocol features the front end can use: acknowledgements, so errors come back.
const PROTOCOL_F_REPLY_ACK: u64 = 1 << 3;

/// A region of guest memory, as `SET_MEM_TABLE` describes it.
#[derive(Clone, Copy, Debug)]
pub struct MemRegion {
    pub gpa: u64,
    pub size: u64,
    /// Where the front end maps it, which the ring addresses are given in.
    pub host: u64,
    /// The region's offset in its file.
    pub offset: u64,
}

/// Where a queue's rings are, as addresses in the front end's mapping of guest memory.
#[derive(Clone, Copy, Debug)]
pub struct Rings {
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
}

/// The front end's end of the socket.
pub struct Frontend {
    socket: UnixStream,
    /// Whether the back end acknowledges every message (`REPLY_ACK`).
    acks: bool,
}

impl Frontend {
    pub fn new(socket: UnixStream) -> Self {
        Self { socket, acks: false }
    }

    /// Takes ownership of the back end: the first message of a session.
    pub fn set_owner(&mut self) -> io::Result<()> {
        self.set(SET_OWNER, &[], &[])
    }

    /// The virtio features the back end offers, with `F_PROTOCOL_FEATURES` among them if it
    /// speaks those.
    pub fn features(&mut self) -> io::Result<u64> {
        self.get_u64(GET_FEATURES, &[])
    }

    /// Agrees on protocol features, if the back end offered `F_PROTOCOL_FEATURES`: the ones
    /// both ends know. Has to come before the queues are set up.
    pub fn negotiate_protocol(&mut self) -> io::Result<()> {
        let offered = self.get_u64(GET_PROTOCOL_FEATURES, &[])?;
        let agreed = offered & PROTOCOL_F_REPLY_ACK;
        self.send(SET_PROTOCOL_FEATURES, false, &agreed.to_le_bytes(), &[])?;
        self.acks = agreed & PROTOCOL_F_REPLY_ACK != 0;
        Ok(())
    }

    /// The features the driver took, and `F_PROTOCOL_FEATURES` if they were negotiated.
    pub fn set_features(&mut self, features: u64) -> io::Result<()> {
        self.set(SET_FEATURES, &features.to_le_bytes(), &[])
    }

    /// Hands over guest memory: each region with the file it's in, mapped from `offset`.
    pub fn set_mem_table(&mut self, regions: &[(MemRegion, RawFd)]) -> io::Result<()> {
        let mut payload = Vec::with_capacity(8 + 32 * regions.len());
        payload.extend_from_slice(&(regions.len() as u32).to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        for (r, _) in regions {
            for field in [r.gpa, r.size, r.host, r.offset] {
                payload.extend_from_slice(&field.to_le_bytes());
            }
        }
        let fds: Vec<RawFd> = regions.iter().map(|&(_, fd)| fd).collect();
        self.set(SET_MEM_TABLE, &payload, &fds)
    }

    /// Sets up queue `index`: its size, rings, the index it starts from, and its eventfds.
    pub fn set_vring(
        &mut self,
        index: u32,
        size: u16,
        rings: Rings,
        kick: &impl AsRawFd,
        call: &impl AsRawFd,
    ) -> io::Result<()> {
        self.set(SET_VRING_NUM, &state(index, size.into()), &[])?;
        let mut addr = Vec::with_capacity(40);
        addr.extend_from_slice(&index.to_le_bytes());
        addr.extend_from_slice(&0u32.to_le_bytes()); // No logging.
        for field in [rings.desc, rings.used, rings.avail, 0] {
            addr.extend_from_slice(&field.to_le_bytes());
        }
        self.set(SET_VRING_ADDR, &addr, &[])?;
        self.set(SET_VRING_BASE, &state(index, 0), &[])?;
        self.set(SET_VRING_KICK, &u64::from(index).to_le_bytes(), &[kick.as_raw_fd()])?;
        self.set(SET_VRING_CALL, &u64::from(index).to_le_bytes(), &[call.as_raw_fd()])
    }

    /// Starts or stops the back end processing queue `index`. With protocol features, queues
    /// start out disabled.
    pub fn enable_vring(&mut self, index: u32, on: bool) -> io::Result<()> {
        self.set(SET_VRING_ENABLE, &state(index, on.into()), &[])
    }

    /// Stops queue `index` and returns the next available index it would have read.
    pub fn stop_vring(&mut self, index: u32) -> io::Result<u32> {
        let reply = self.get(GET_VRING_BASE, &state(index, 0))?;
        let value = reply.get(4..8).ok_or_else(|| bad("GET_VRING_BASE's reply is short"))?;
        Ok(u32::from_le_bytes(value.try_into().expect("four bytes")))
    }

    /// Sends a message that has no reply of its own, and waits for its acknowledgement if the
    /// back end gives them.
    fn set(&mut self, request: u32, payload: &[u8], fds: &[RawFd]) -> io::Result<()> {
        self.send(request, self.acks, payload, fds)?;
        if self.acks {
            let reply = self.reply(request)?;
            let status = reply.get(..8).ok_or_else(|| bad("an acknowledgement is short"))?;
            let status = u64::from_le_bytes(status.try_into().expect("eight bytes"));
            if status != 0 {
                return Err(bad(&format!("the back end refused request {request} ({status})")));
            }
        }
        Ok(())
    }

    fn get(&mut self, request: u32, payload: &[u8]) -> io::Result<Vec<u8>> {
        self.send(request, false, payload, &[])?;
        self.reply(request)
    }

    fn get_u64(&mut self, request: u32, payload: &[u8]) -> io::Result<u64> {
        let reply = self.get(request, payload)?;
        let value = reply.get(..8).ok_or_else(|| bad("a reply is short"))?;
        Ok(u64::from_le_bytes(value.try_into().expect("eight bytes")))
    }

    fn send(&mut self, request: u32, ack: bool, payload: &[u8], fds: &[RawFd]) -> io::Result<()> {
        let flags = VERSION | if ack { FLAG_NEED_REPLY } else { 0 };
        let message = message(request, flags, payload);
        let sent = self
            .socket
            .send_with_fds(&[&message[..]], fds)
            .map_err(|e| io::Error::from_raw_os_error(e.errno()))?;
        if sent != message.len() {
            return Err(bad("the back end took part of a message"));
        }
        Ok(())
    }

    /// Reads the reply to `request`.
    fn reply(&mut self, request: u32) -> io::Result<Vec<u8>> {
        let mut header = [0u8; HEADER];
        self.socket.read_exact(&mut header)?;
        let field = |i: usize| u32::from_le_bytes(header[i..i + 4].try_into().expect("four bytes"));
        let (got, flags, size) = (field(0), field(4), field(8));
        if got != request || flags & FLAG_REPLY == 0 || flags & 3 != VERSION || size > 4096 {
            return Err(bad(&format!("a bad reply to request {request}: {header:02x?}")));
        }
        let mut payload = vec![0; size as usize];
        self.socket.read_exact(&mut payload)?;
        Ok(payload)
    }
}

fn message(request: u32, flags: u32, payload: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(HEADER + payload.len());
    message.extend_from_slice(&request.to_le_bytes());
    message.extend_from_slice(&flags.to_le_bytes());
    message.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    message.extend_from_slice(payload);
    message
}

/// A `struct vhost_vring_state`: a queue's index and a number.
fn state(index: u32, num: u32) -> [u8; 8] {
    let mut s = [0; 8];
    s[..4].copy_from_slice(&index.to_le_bytes());
    s[4..].copy_from_slice(&num.to_le_bytes());
    s
}

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("vhost-user: {what}"))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Write;
    use std::os::fd::OwnedFd;
    use std::thread::JoinHandle;

    use vmm_sys_util::eventfd::EventFd;

    use super::*;

    /// One message a front end sent: request, flags, payload, and how many fds came with it.
    pub type Sent = (u32, u32, Vec<u8>, usize);

    /// A back end that answers like virtiofsd, offering `features` and acknowledging every
    /// message once `REPLY_ACK` is on; returns what it got when the front end hangs up.
    pub fn backend(socket: UnixStream, features: u64) -> JoinHandle<Vec<Sent>> {
        std::thread::spawn(move || {
            let mut got = Vec::new();
            let mut acks = false;
            loop {
                let mut header = [0u8; HEADER];
                let mut fds = [0; 8];
                let mut iov =
                    [libc::iovec { iov_base: header.as_mut_ptr().cast(), iov_len: HEADER }];
                // SAFETY: the iovec covers `header`, which outlives the call.
                let (n, nfds) = match unsafe { socket.recv_with_fds(&mut iov, &mut fds) } {
                    Ok((0, _)) | Err(_) => return got,
                    Ok(r) => r,
                };
                assert_eq!(n, HEADER);
                for &fd in &fds[..nfds] {
                    // SAFETY: an fd the message carried, which nothing else owns.
                    drop(unsafe { <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) });
                }
                let field = |i: usize| u32::from_le_bytes(header[i..i + 4].try_into().unwrap());
                let (request, flags, size) = (field(0), field(4), field(8));
                let mut payload = vec![0; size as usize];
                (&socket).read_exact(&mut payload).unwrap();
                let reply: Option<Vec<u8>> = match request {
                    GET_FEATURES => Some(features.to_le_bytes().to_vec()),
                    GET_PROTOCOL_FEATURES => Some((PROTOCOL_F_REPLY_ACK | 1).to_le_bytes().into()),
                    GET_VRING_BASE => {
                        let index = u32::from_le_bytes(payload[..4].try_into().unwrap());
                        Some(state(index, 3).to_vec())
                    }
                    _ => None,
                };
                if request == SET_PROTOCOL_FEATURES {
                    acks = payload[..8] == PROTOCOL_F_REPLY_ACK.to_le_bytes();
                }
                got.push((request, flags, payload, nfds));
                let reply = match reply {
                    Some(reply) => Some(reply),
                    None if acks && flags & FLAG_NEED_REPLY != 0 => Some(vec![0; 8]),
                    None => None,
                };
                if let Some(reply) = reply {
                    (&socket).write_all(&message(request, VERSION | FLAG_REPLY, &reply)).unwrap();
                }
            }
        })
    }

    #[test]
    fn sets_up_a_queue_with_acknowledgements() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let backend = backend(theirs, F_PROTOCOL_FEATURES | 1 << 32);
        let mut front = Frontend::new(ours);
        front.set_owner().unwrap();
        assert_eq!(front.features().unwrap(), F_PROTOCOL_FEATURES | 1 << 32);
        front.negotiate_protocol().unwrap();
        front.set_features(1 << 32 | F_PROTOCOL_FEATURES).unwrap();
        let memfd = EventFd::new(0).unwrap(); // Any fd will do.
        let region = MemRegion { gpa: 0, size: 0x1000, host: 0x7000_0000, offset: 0 };
        front.set_mem_table(&[(region, memfd.as_raw_fd())]).unwrap();
        let (kick, call) = (EventFd::new(0).unwrap(), EventFd::new(0).unwrap());
        let rings = Rings { desc: 0x7000_0000, avail: 0x7000_1000, used: 0x7000_2000 };
        front.set_vring(1, 128, rings, &kick, &call).unwrap();
        front.enable_vring(1, true).unwrap();
        assert_eq!(front.stop_vring(1).unwrap(), 3);
        drop(front);
        let got = backend.join().unwrap();
        let requests: Vec<u32> = got.iter().map(|m| m.0).collect();
        assert_eq!(requests, [3, 1, 15, 16, 2, 5, 8, 9, 10, 12, 13, 18, 11]);
        // Acknowledgements are asked for once they're agreed on, and never with a GET.
        let acked: Vec<bool> = got.iter().map(|m| m.1 & FLAG_NEED_REPLY != 0).collect();
        let want = [false, false, false, false, true, true, true, true, true, true, true, true];
        assert_eq!(&acked[..12], want);
        assert!(!acked[12]);
        let table = &got[5];
        assert_eq!(table.3, 1);
        assert_eq!(&table.2[..8], &[1, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&table.2[24..32], &0x7000_0000u64.to_le_bytes());
        let addr = &got[7].2;
        assert_eq!(&addr[8..16], &0x7000_0000u64.to_le_bytes());
        assert_eq!(&addr[16..24], &0x7000_2000u64.to_le_bytes(), "used comes before avail");
        assert_eq!(&addr[24..32], &0x7000_1000u64.to_le_bytes());
        assert_eq!((got[9].3, got[10].3), (1, 1), "the kick and call fds");
        assert_eq!(got[3].2, (PROTOCOL_F_REPLY_ACK).to_le_bytes(), "only what it knows");
    }
}
