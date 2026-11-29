//! A virtio network card (device type 1) with one receive and one transmit queue, which Linux
//! makes `eth0`. Its cable is a stream of Ethernet frames, each preceded by its length as a
//! 32-bit big-endian number: what QEMU's `-netdev stream` and passt speak.
//!
//! No offloads are offered, so every packet is a plain frame behind a 12-byte header that is all
//! zeros but for `num_buffers`, and the driver posts receive buffers of 1518 bytes plus that
//! header (Linux's "small" buffers). A frame that doesn't fit, or arrives while the driver has
//! no buffers and `PENDING_FRAMES` are already waiting, is dropped, as a real card would.
//!
//! Linux builds `virtio_net` as a module, so a guest kernel built that way needs it (and
//! `failover` and `net_failover`, which it uses) loaded from the initramfs.

use std::collections::VecDeque;
use std::io::{self, Read, Write};

use super::{Queues, VirtioDevice};

const RX: usize = 0;
const TX: usize = 1;
/// The configuration's `mac` is valid.
const F_MAC: u64 = 1 << 5;
/// `struct virtio_net_hdr_v1`: flags, gso_type, hdr_len, gso_size, csum_start, csum_offset,
/// num_buffers.
pub const HEADER_LEN: usize = 12;
const NUM_BUFFERS: usize = 10;
/// The largest frame accepted from either side: a 1500-byte MTU, the Ethernet header and a
/// VLAN tag, which is what fits in Linux's receive buffers.
pub const MAX_FRAME: usize = 1518;
/// Frames that may wait for receive buffers.
const PENDING_FRAMES: usize = 256;
/// A locally administered address, QEMU's default.
pub const DEFAULT_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

pub struct Net<W: Write> {
    /// Where transmitted frames go, length-prefixed.
    out: W,
    mac: [u8; 6],
    pending: VecDeque<Vec<u8>>,
    dropped: u64,
}

impl<W: Write> Net<W> {
    pub fn new(out: W, mac: [u8; 6]) -> Self {
        Self { out, mac, pending: VecDeque::new(), dropped: 0 }
    }

    pub fn output(&self) -> &W {
        &self.out
    }

    /// Frames dropped so far, received or transmitted.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Takes frames from the cable and hands them to the driver now if it's `ready` and has
    /// buffers, with one interrupt for them all, or keeps them until it does. Returns how many
    /// were kept.
    pub fn receive(
        &mut self,
        frames: impl IntoIterator<Item = Vec<u8>>,
        queues: &mut Queues,
        ready: bool,
    ) -> io::Result<usize> {
        let mut kept = 0;
        for frame in frames {
            if frame.len() > MAX_FRAME || self.pending.len() >= PENDING_FRAMES {
                self.dropped += 1;
            } else {
                self.pending.push_back(frame);
                kept += 1;
            }
        }
        if ready {
            self.deliver(queues)?;
        }
        Ok(kept)
    }

    fn deliver(&mut self, queues: &mut Queues) -> io::Result<()> {
        let mut used = false;
        while let Some(frame) = self.pending.front() {
            let Some(chain) = queues.pop(RX) else { break };
            let mut packet = vec![0u8; HEADER_LEN + frame.len()];
            packet[NUM_BUFFERS..NUM_BUFFERS + 2].copy_from_slice(&1u16.to_le_bytes());
            packet[HEADER_LEN..].copy_from_slice(frame);
            let room: usize =
                chain.buffers.iter().filter(|b| b.writable).map(|b| b.len as usize).sum();
            // A buffer too small, or outside RAM, costs the frame; the chain goes back empty.
            let written = if room >= packet.len() {
                chain.write_all(queues.memory(), &packet).unwrap_or(0)
            } else {
                0
            };
            if written == 0 {
                self.dropped += 1;
            }
            self.pending.pop_front();
            queues.push(RX, chain.head, written as u32);
            used = true;
        }
        if used { queues.interrupt(RX) } else { Ok(()) }
    }

    /// Sends the driver's packets down the cable and gives the buffers back. The first error
    /// writing is returned after they're all back.
    fn transmit(&mut self, queues: &mut Queues) -> io::Result<()> {
        let mut used = false;
        let mut result = Ok(());
        while let Some(chain) = queues.pop(TX) {
            match chain.read_all(queues.memory()) {
                Ok(packet)
                    if packet.len() > HEADER_LEN && packet.len() - HEADER_LEN <= MAX_FRAME =>
                {
                    if result.is_ok() {
                        result = write_frame(&mut self.out, &packet[HEADER_LEN..]);
                    }
                }
                // Nothing but a header, too big, or outside RAM: the driver's bug.
                _ => self.dropped += 1,
            }
            queues.push(TX, chain.head, 0);
            used = true;
        }
        if !used {
            return result;
        }
        result = result.and_then(|()| self.out.flush());
        queues.interrupt(TX).and(result)
    }
}

/// Writes `frame` with its length in front, in one write so a stream socket gets it whole.
pub fn write_frame(out: &mut impl Write, frame: &[u8]) -> io::Result<()> {
    let mut buf = Vec::with_capacity(4 + frame.len());
    buf.extend_from_slice(&(frame.len() as u32).to_be_bytes());
    buf.extend_from_slice(frame);
    out.write_all(&buf)
}

/// Whether `buffered`, the start of a stream, holds a whole length-prefixed frame, so reading it
/// won't wait.
pub fn has_frame(buffered: &[u8]) -> bool {
    let Some(len) = buffered.first_chunk::<4>() else { return false };
    buffered.len() - 4 >= u32::from_be_bytes(*len) as usize
}

/// Reads the next length-prefixed frame into `buf`. Returns `Ok(false)` at a clean end of the
/// stream. A frame longer than `max` is read and thrown away, and leaves `buf` empty.
pub fn read_frame(input: &mut impl Read, buf: &mut Vec<u8>, max: usize) -> io::Result<bool> {
    let mut len = [0u8; 4];
    match input.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len) as usize;
    buf.clear();
    if len > max {
        io::copy(&mut input.take(len as u64), &mut io::sink())?;
        return Ok(true);
    }
    buf.resize(len, 0);
    input.read_exact(buf)?;
    Ok(true)
}

impl<W: Write> VirtioDevice for Net<W> {
    const TYPE: u16 = 1;
    /// Network controller, Ethernet.
    const CLASS: u32 = 0x02_00_00;
    const QUEUES: usize = 2;

    fn features(&self) -> u64 {
        F_MAC
    }

    /// The MAC address, then fields (status, max_virtqueue_pairs, mtu...) whose features
    /// aren't offered and that stay zero.
    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let mut config = [0u8; 8];
        config[..6].copy_from_slice(&self.mac);
        for (i, b) in data.iter_mut().enumerate() {
            *b = usize::try_from(offset).ok().and_then(|o| config.get(o + i)).copied().unwrap_or(0);
        }
    }

    fn notify(&mut self, index: usize, queues: &mut Queues) -> io::Result<()> {
        match index {
            TX => self.transmit(queues),
            // New receive buffers: frames may be waiting for them.
            RX => self.deliver(queues),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::queue::tests::Driver;
    use super::super::tests::{bring_up, read, recorder, write};
    use super::super::{COMMON, DEVICE_CONFIG, NOTIFY, VirtioPci};
    use super::*;
    use crate::memory::GuestMemory;

    fn net() -> (VirtioPci<Net<Vec<u8>>>, super::super::tests::Sent) {
        let (send, sent) = recorder();
        let device = Net::new(Vec::new(), DEFAULT_MAC);
        let mut dev = VirtioPci::new(device, GuestMemory::new(0x20000).unwrap(), send);
        bring_up(&mut dev);
        (dev, sent)
    }

    #[test]
    fn offers_its_mac_address() {
        let (mut dev, _) = net();
        assert_eq!(read(&mut dev, COMMON + 4, 4), F_MAC);
        let mac: Vec<u8> = (0..6).map(|i| read(&mut dev, DEVICE_CONFIG + i, 1) as u8).collect();
        assert_eq!(mac, DEFAULT_MAC);
        assert_eq!(read(&mut dev, DEVICE_CONFIG + 6, 2), 0);
    }

    #[test]
    fn transmits_frames_without_the_header() {
        let (mut dev, sent) = net();
        let mut tx = Driver::at(4, 0x10000);
        let mem = dev.queues.memory();
        // The header and frame in separate buffers, as Linux may send them, then one whole.
        mem.write(0x18000, &[0; HEADER_LEN]).unwrap();
        mem.write(0x18100, b"frame one").unwrap();
        let mut whole = vec![0; HEADER_LEN];
        whole.extend_from_slice(b"two");
        mem.write(0x18200, &whole).unwrap();
        tx.offer(mem, &[(0x18000, HEADER_LEN as u32, false), (0x18100, 9, false)]);
        tx.offer(mem, &[(0x18200, whole.len() as u32, false)]);
        write(&mut dev, NOTIFY + 4, 1, 2);
        let mut expected = Vec::new();
        write_frame(&mut expected, b"frame one").unwrap();
        write_frame(&mut expected, b"two").unwrap();
        assert_eq!(dev.device().output(), &expected);
        assert_eq!(tx.used(&dev.queues.mem).0, 2);
        assert_eq!(*sent.lock().unwrap(), vec![(0xfee0_0000, 0x42)]);
    }

    #[test]
    fn received_frames_wait_for_buffers() {
        let (mut dev, sent) = net();
        let kept = dev.with_queues(|n, q, ready| n.receive([b"hello".to_vec()], q, ready)).unwrap();
        assert_eq!(kept, 1);
        assert!(sent.lock().unwrap().is_empty());
        let mut rx = Driver::new(4);
        let head =
            rx.offer(dev.queues.memory(), &[(0x8000, (HEADER_LEN + MAX_FRAME) as u32, true)]);
        write(&mut dev, NOTIFY, 0, 2);
        let mut packet = [0u8; HEADER_LEN + 5];
        dev.queues.memory().read(0x8000, &mut packet).unwrap();
        let mut expected = [0u8; HEADER_LEN + 5];
        expected[NUM_BUFFERS] = 1;
        expected[HEADER_LEN..].copy_from_slice(b"hello");
        assert_eq!(packet, expected);
        assert_eq!(rx.used(&dev.queues.mem).1, vec![(u32::from(head), packet.len() as u32)]);
        assert_eq!(*sent.lock().unwrap(), vec![(0xfee0_0000, 0x41)]);
    }

    #[test]
    fn drops_frames_that_dont_fit() {
        let (mut dev, _) = net();
        let big = vec![0u8; MAX_FRAME + 1];
        assert_eq!(dev.with_queues(|n, q, r| n.receive([big], q, r)).unwrap(), 0);
        let mut rx = Driver::new(4);
        let head = rx.offer(dev.queues.memory(), &[(0x8000, 16, true)]);
        let short = b"too long for 16".to_vec();
        assert_eq!(dev.with_queues(|n, q, r| n.receive([short], q, r)).unwrap(), 1);
        assert_eq!(rx.used(&dev.queues.mem).1, vec![(u32::from(head), 0)]);
        assert_eq!(dev.device().dropped(), 2);
        let many = vec![b"x".to_vec(); PENDING_FRAMES + 1];
        let kept = dev.with_queues(|n, q, r| n.receive(many, q, r)).unwrap();
        assert_eq!(kept, PENDING_FRAMES, "pending is bounded");
    }

    #[test]
    fn a_batch_of_frames_gets_one_interrupt() {
        let (mut dev, sent) = net();
        let mut rx = Driver::new(4);
        for i in 0..3 {
            let buf = (0x8000 + i * 0x800, (HEADER_LEN + MAX_FRAME) as u32, true);
            rx.offer(dev.queues.memory(), &[buf]);
        }
        let frames = [b"one".to_vec(), b"two".to_vec(), b"three".to_vec()];
        assert_eq!(dev.with_queues(|n, q, r| n.receive(frames, q, r)).unwrap(), 3);
        assert_eq!(rx.used(&dev.queues.mem).0, 3);
        assert_eq!(*sent.lock().unwrap(), vec![(0xfee0_0000, 0x41)]);
    }

    #[test]
    fn knows_when_a_whole_frame_is_buffered() {
        let mut stream = Vec::new();
        write_frame(&mut stream, b"abc").unwrap();
        assert!(has_frame(&stream));
        assert!(!has_frame(&stream[..6]));
        assert!(!has_frame(&stream[..3]));
        assert!(has_frame(&[0, 0, 0, 0]), "an empty frame");
    }

    #[test]
    fn frames_round_trip_through_a_stream() {
        let mut stream = Vec::new();
        write_frame(&mut stream, b"abc").unwrap();
        write_frame(&mut stream, &[7; 40]).unwrap();
        write_frame(&mut stream, b"after").unwrap();
        let mut input = &stream[..];
        let mut buf = Vec::new();
        assert!(read_frame(&mut input, &mut buf, 16).unwrap());
        assert_eq!(buf, b"abc");
        assert!(read_frame(&mut input, &mut buf, 16).unwrap());
        assert!(buf.is_empty(), "too long: skipped");
        assert!(read_frame(&mut input, &mut buf, 16).unwrap());
        assert_eq!(buf, b"after");
        assert!(!read_frame(&mut input, &mut buf, 16).unwrap());
    }
}
