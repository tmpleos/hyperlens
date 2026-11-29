//! A virtio block device (device type 2) backed by a host file, which Linux makes `/dev/vda`
//! (then `vdb`, ...). It reads and writes the file with `preadv` and `pwritev` straight from and
//! into guest memory as the driver's requests arrive. It has `QUEUES` queues, which Linux gives
//! a CPU or more each; each queue's notifications have a thread of their own, so the requests of
//! different queues are carried out at the same time (or one after another, by a vCPU's thread,
//! without the notification threads).
//!
//! A request is a 16-byte header the device reads (type, reserved, sector), the data, and a
//! status byte the device writes last. Reads, writes, flushes and the device ID are handled;
//! anything else is answered "unsupported". A flush is `fdatasync`, so data the guest flushed
//! survives the host crashing. Sectors are 512 bytes, and a file whose size isn't a multiple of
//! that has its tail left out.
//!
//! Linux has `virtio_blk` built in on most distribution kernels, so no module is needed.

use std::fs::File;
use std::io::{self, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::sync::Arc;

use super::queue::{Buffer, Chain, MAX_SIZE};
use super::{Job, Queues, VirtioDevice};
use crate::memory::GuestMemory;

pub const SECTOR: u64 = 512;
/// The configuration's `seg_max` is valid.
const F_SEG_MAX: u64 = 1 << 2;
/// The device is read-only.
const F_RO: u64 = 1 << 5;
/// The device takes flush requests, so the driver can treat it as a write-back cache.
const F_FLUSH: u64 = 1 << 9;
/// The configuration's `num_queues` is valid: the device has more than one request queue.
const F_MQ: u64 = 1 << 12;
/// Request queues. Linux uses as many as it has CPUs, up to this; past it, CPUs share them.
pub const QUEUES: usize = 8;
/// Data buffers per request: the queue's size, less the header's and the status's.
const SEG_MAX: u32 = MAX_SIZE as u32 - 2;
const HEADER_LEN: usize = 16;
const ID_LEN: usize = 20;
/// The most iovecs one `preadv` takes; more than a request can have, as `SEG_MAX` is less.
const IOV_MAX: usize = 1024;

const T_IN: u32 = 0;
const T_OUT: u32 = 1;
const T_FLUSH: u32 = 4;
const T_GET_ID: u32 = 8;

const S_OK: u8 = 0;
const S_IOERR: u8 = 1;
const S_UNSUPP: u8 = 2;

/// Guest memory a request covers, as (address, length) pieces in order.
type Spans = Vec<(u64, usize)>;

pub struct Blk {
    disk: Arc<Disk>,
}

/// What a request needs, which jobs on several threads share.
struct Disk {
    file: File,
    read_only: bool,
    sectors: u64,
    /// The serial number, `/sys/block/vda/serial` in Linux.
    id: [u8; ID_LEN],
}

impl Blk {
    /// A disk with `file`'s contents. Writes fail if it's `read_only`, which the driver is told.
    pub fn new(mut file: File, read_only: bool, id: &str) -> io::Result<Self> {
        // Seeking finds the size of a block device too, which `metadata` reports as 0.
        let size = file.seek(SeekFrom::End(0))?;
        let mut serial = [0u8; ID_LEN];
        let n = id.len().min(ID_LEN);
        serial[..n].copy_from_slice(&id.as_bytes()[..n]);
        let disk = Disk { file, read_only, sectors: size / SECTOR, id: serial };
        Ok(Self { disk: Arc::new(disk) })
    }

    /// The size in sectors.
    pub fn sectors(&self) -> u64 {
        self.disk.sectors
    }
}

impl Disk {
    /// Carries out one request; returns how many bytes it wrote to the driver's buffers, the
    /// status included.
    fn handle(&self, chain: &Chain, mem: &mut GuestMemory) -> u32 {
        let mut readable = spans(chain.buffers.iter().filter(|b| !b.writable));
        let mut writable = spans(chain.buffers.iter().filter(|b| b.writable));
        // Without a byte for the status the driver can't be told anything: its bug.
        let Some(status) = take_back(&mut writable, 1) else { return 0 };
        let (status_value, written) = match take_front(&mut readable, HEADER_LEN) {
            Some(header) => self.request(&header, &readable, &writable, mem),
            None => (S_IOERR, 0),
        };
        let status_addr = status[0].0;
        if mem.write(status_addr, &[status_value]).is_err() {
            return 0;
        }
        (written + 1) as u32
    }

    /// Returns the status and the data bytes written to guest memory.
    fn request(
        &self,
        header: &Spans,
        readable: &Spans,
        writable: &Spans,
        mem: &mut GuestMemory,
    ) -> (u8, usize) {
        let mut bytes = [0u8; HEADER_LEN];
        if gather(header, mem, &mut bytes).is_err() {
            return (S_IOERR, 0);
        }
        let kind = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        let sector = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        match kind {
            T_IN => match self.check_range(sector, writable) {
                Some(offset) => self.read(offset, writable, mem),
                None => (S_IOERR, 0),
            },
            T_OUT if self.read_only => (S_IOERR, 0),
            T_OUT => match self.check_range(sector, readable) {
                Some(offset) => (self.write(offset, readable, mem), 0),
                None => (S_IOERR, 0),
            },
            T_FLUSH => (if self.file.sync_data().is_ok() { S_OK } else { S_IOERR }, 0),
            T_GET_ID => {
                let n = scatter(writable, mem, &self.id);
                (if n.is_ok() { S_OK } else { S_IOERR }, n.unwrap_or(0))
            }
            _ => (S_UNSUPP, 0),
        }
    }

    /// The byte offset of `sector`, if the request's data is whole sectors and stays on the disk.
    fn check_range(&self, sector: u64, data: &Spans) -> Option<u64> {
        let len: u64 = data.iter().map(|&(_, n)| n as u64).sum();
        let end = sector.checked_mul(SECTOR)?.checked_add(len)?;
        (len.is_multiple_of(SECTOR) && end <= self.sectors * SECTOR).then_some(sector * SECTOR)
    }

    fn read(&self, offset: u64, data: &Spans, mem: &GuestMemory) -> (u8, usize) {
        match transfer(&self.file, offset, data, mem, Direction::IntoGuest) {
            Ok(n) => (S_OK, n),
            Err(n) => (S_IOERR, n),
        }
    }

    fn write(&self, offset: u64, data: &Spans, mem: &GuestMemory) -> u8 {
        match transfer(&self.file, offset, data, mem, Direction::OutOfGuest) {
            Ok(_) => S_OK,
            Err(_) => S_IOERR,
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Direction {
    /// From the file into guest memory: a read request.
    IntoGuest,
    /// From guest memory to the file: a write request.
    OutOfGuest,
}

/// Moves the bytes of `data` between guest memory and `file` at `offset`, with no copy in
/// between. Returns how many bytes were moved: all of them, or (as an error) those moved before
/// something failed, such as the file turning out shorter than the disk.
fn transfer(
    file: &File,
    mut offset: u64,
    data: &Spans,
    mem: &GuestMemory,
    direction: Direction,
) -> Result<usize, usize> {
    let into_guest = direction == Direction::IntoGuest;
    let mut iovecs = Vec::with_capacity(data.len());
    for &(addr, len) in data {
        let base = mem.host_ptr(addr, len, into_guest).map_err(|_| 0usize)?;
        iovecs.push(libc::iovec { iov_base: base.cast(), iov_len: len });
    }
    let fd = file.as_raw_fd();
    let mut done = 0;
    // The first iovec not yet done; a short transfer leaves it partly done.
    let mut at = 0;
    while at < iovecs.len() {
        let rest = &iovecs[at..];
        let count = rest.len().min(IOV_MAX) as libc::c_int;
        let Ok(pos) = libc::off_t::try_from(offset) else { return Err(done) };
        // SAFETY: every iovec lies in guest memory (`host_ptr` checked it, writable for a
        // read), which `mem` keeps mapped. The guest may touch it meanwhile, as it may any
        // buffer it gave the device; that only garbles its own data.
        let n = unsafe {
            if into_guest {
                libc::preadv(fd, rest.as_ptr(), count, pos)
            } else {
                libc::pwritev(fd, rest.as_ptr(), count, pos)
            }
        };
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        // 0 is the end of the file: it shrank since the disk's size was taken.
        if n <= 0 {
            return Err(done);
        }
        let mut n = n as usize;
        done += n;
        offset += n as u64;
        while n > 0 {
            let iov = &mut iovecs[at];
            if n >= iov.iov_len {
                n -= iov.iov_len;
                at += 1;
            } else {
                // SAFETY: still inside the iovec, so inside guest memory.
                iov.iov_base = unsafe { iov.iov_base.cast::<u8>().add(n) }.cast();
                iov.iov_len -= n;
                n = 0;
            }
        }
    }
    Ok(done)
}

fn spans<'a>(buffers: impl Iterator<Item = &'a Buffer>) -> Spans {
    buffers.filter(|b| b.len > 0).map(|b| (b.addr, b.len as usize)).collect()
}

/// Removes the first `n` bytes from `spans` and returns them, if there are that many.
fn take_front(spans: &mut Spans, n: usize) -> Option<Spans> {
    let mut taken = Vec::new();
    let mut left = n;
    while left > 0 {
        let (addr, len) = *spans.first()?;
        let k = len.min(left);
        taken.push((addr, k));
        if k == len {
            spans.remove(0);
        } else {
            spans[0] = (addr + k as u64, len - k);
        }
        left -= k;
    }
    Some(taken)
}

/// Removes the last `n` bytes from `spans` and returns them, if there are that many.
fn take_back(spans: &mut Spans, n: usize) -> Option<Spans> {
    let mut taken = Vec::new();
    let mut left = n;
    while left > 0 {
        let (addr, len) = *spans.last()?;
        let k = len.min(left);
        taken.insert(0, (addr + (len - k) as u64, k));
        if k == len {
            spans.pop();
        } else {
            *spans.last_mut().unwrap() = (addr, len - k);
        }
        left -= k;
    }
    Some(taken)
}

/// Fills `out` from `spans`, which cover exactly as many bytes.
fn gather(
    spans: &Spans,
    mem: &GuestMemory,
    out: &mut [u8],
) -> Result<(), crate::memory::MemoryError> {
    let mut at = 0;
    for &(addr, len) in spans {
        mem.read(addr, &mut out[at..at + len])?;
        at += len;
    }
    Ok(())
}

/// Writes as much of `data` as `spans` hold; returns how much that was.
fn scatter(
    spans: &Spans,
    mem: &mut GuestMemory,
    mut data: &[u8],
) -> Result<usize, crate::memory::MemoryError> {
    let mut written = 0;
    for &(addr, len) in spans {
        let n = len.min(data.len());
        mem.write(addr, &data[..n])?;
        written += n;
        data = &data[n..];
    }
    Ok(written)
}

impl VirtioDevice for Blk {
    const TYPE: u16 = 2;
    /// Mass storage controller, SCSI (as QEMU's virtio-blk-pci).
    const CLASS: u32 = 0x01_00_00;
    const QUEUES: usize = QUEUES;
    const PARALLEL: bool = true;

    fn features(&self) -> u64 {
        F_SEG_MAX | F_FLUSH | F_MQ | if self.disk.read_only { F_RO } else { 0 }
    }

    /// `capacity` in sectors, `size_max` (not offered, so 0), `seg_max` and, at 34,
    /// `num_queues`; the fields between belong to features that aren't offered and stay zero.
    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let mut config = [0u8; 36];
        config[0..8].copy_from_slice(&self.disk.sectors.to_le_bytes());
        config[12..16].copy_from_slice(&SEG_MAX.to_le_bytes());
        config[34..36].copy_from_slice(&(QUEUES as u16).to_le_bytes());
        for (i, b) in data.iter_mut().enumerate() {
            *b = usize::try_from(offset).ok().and_then(|o| config.get(o + i)).copied().unwrap_or(0);
        }
    }

    fn notify(&mut self, index: usize, queues: &mut Queues) -> io::Result<()> {
        match self.job(index, queues) {
            Some(job) => job()(queues),
            None => Ok(()),
        }
    }

    /// The requests waiting in queue `index`, carried out one after another.
    fn job(&mut self, index: usize, queues: &mut Queues) -> Option<Job> {
        let chains: Vec<Chain> = std::iter::from_fn(|| queues.pop(index)).collect();
        if chains.is_empty() {
            return None;
        }
        let disk = self.disk.clone();
        let mut mem = queues.memory().clone();
        Some(Box::new(move || {
            let done: Vec<(u16, u32)> =
                chains.iter().map(|chain| (chain.head, disk.handle(chain, &mut mem))).collect();
            Box::new(move |queues: &mut Queues| {
                for (head, len) in done {
                    queues.push(index, head, len);
                }
                queues.interrupt(index)
            })
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::fs::FileExt;

    use super::super::queue::tests::Driver;
    use super::super::tests::{Sent, bring_up, read, recorder, write};
    use super::super::{COMMON, DEVICE_CONFIG, NOTIFY, VirtioPci};
    use super::*;

    const HEADER: u64 = 0x8000;
    const DATA: u64 = 0x9000;
    const STATUS: u64 = 0xf000;
    /// Room for every queue where `bring_up` puts it, 64 KiB apart.
    const MEM_SIZE: usize = 0x10000 * QUEUES;

    /// A file in memory with `sectors` sectors, each filled with its own number.
    fn disk(sectors: u64) -> File {
        // SAFETY: a NUL-terminated name; the result is checked below.
        let fd = unsafe { libc::memfd_create(c"disk".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0, "memfd_create: {}", io::Error::last_os_error());
        // SAFETY: a new descriptor nothing else owns.
        let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        for s in 0..sectors {
            file.write_all_at(&[s as u8; SECTOR as usize], s * SECTOR).unwrap();
        }
        file
    }

    fn blk(file: File, read_only: bool) -> (VirtioPci<Blk>, Sent, Driver) {
        let (send, sent) = recorder();
        let device = Blk::new(file, read_only, "hyperlens-test-serial-too-long").unwrap();
        let mut dev = VirtioPci::new(device, GuestMemory::new(MEM_SIZE).unwrap(), send);
        bring_up(&mut dev);
        (dev, sent, Driver::new(4))
    }

    /// Sends one request with `data` buffers (address, length, device-writable) between the
    /// header and the status; returns the status and the length the device reported.
    fn request(
        dev: &mut VirtioPci<Blk>,
        driver: &mut Driver,
        kind: u32,
        sector: u64,
        data: &[(u64, u32, bool)],
    ) -> (u8, u32) {
        request_on(dev, 0, driver, kind, sector, data)
    }

    /// `request` on queue `queue`, which `driver` has to drive.
    fn request_on(
        dev: &mut VirtioPci<Blk>,
        queue: u64,
        driver: &mut Driver,
        kind: u32,
        sector: u64,
        data: &[(u64, u32, bool)],
    ) -> (u8, u32) {
        offer(dev, driver, kind, sector, data);
        write(dev, NOTIFY + 4 * queue, queue, 2);
        let mut status = [0u8];
        dev.queues.memory().read(STATUS, &mut status).unwrap();
        let used = driver.used(&dev.queues.mem).1;
        (status[0], used.last().unwrap().1)
    }

    /// Makes a request available to the device, without notifying it.
    fn offer(
        dev: &mut VirtioPci<Blk>,
        driver: &mut Driver,
        kind: u32,
        sector: u64,
        data: &[(u64, u32, bool)],
    ) {
        let mem = dev.queues.memory();
        let mut header = [0u8; HEADER_LEN];
        header[0..4].copy_from_slice(&kind.to_le_bytes());
        header[8..16].copy_from_slice(&sector.to_le_bytes());
        mem.write(HEADER, &header).unwrap();
        mem.write(STATUS, &[0xff]).unwrap();
        let mut chain = vec![(HEADER, HEADER_LEN as u32, false)];
        chain.extend_from_slice(data);
        chain.push((STATUS, 1, true));
        driver.offer(mem, &chain);
    }

    #[test]
    fn offers_its_capacity_and_flush() {
        let (mut dev, _, _) = blk(disk(8), false);
        assert_eq!(read(&mut dev, COMMON + 4, 4), F_SEG_MAX | F_FLUSH | F_MQ);
        assert_eq!(read(&mut dev, DEVICE_CONFIG, 8), 8);
        assert_eq!(read(&mut dev, DEVICE_CONFIG + 12, 4), u64::from(SEG_MAX));
        assert_eq!(read(&mut dev, DEVICE_CONFIG + 34, 2), QUEUES as u64);
        assert_eq!(read(&mut dev, COMMON + 0x12, 2), QUEUES as u64);
        let (mut ro, _, _) = blk(disk(1), true);
        assert_eq!(read(&mut ro, COMMON + 4, 4), F_SEG_MAX | F_FLUSH | F_MQ | F_RO);
    }

    #[test]
    fn answers_each_queue_on_its_own() {
        let (mut dev, sent, _) = blk(disk(4), false);
        let mut second = Driver::at(4, 0x10000);
        let data = [(DATA, 512, true)];
        assert_eq!(request_on(&mut dev, 1, &mut second, T_IN, 3, &data), (S_OK, 513));
        let mut buf = [0u8; 512];
        dev.queues.memory().read(DATA, &mut buf).unwrap();
        assert_eq!(buf, [3; 512]);
        // Queue 1's vector, which `bring_up` gave data 0x42.
        assert_eq!(*sent.lock().unwrap(), vec![(0xfee0_0000, 0x42)]);
        assert_eq!(Driver::new(4).used(&dev.queues.mem).0, 0, "queue 0 untouched");
    }

    #[test]
    fn a_reset_waits_for_running_jobs_and_drops_what_they_finish() {
        let (mut dev, sent, mut driver) = blk(disk(4), false);
        offer(&mut dev, &mut driver, T_IN, 2, &[(DATA, 512, true)]);
        let taken = dev.take_job(0).expect("a request was waiting");
        assert!(dev.take_job(0).is_none(), "taken twice");
        let thread = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            taken.run()
        });
        write(&mut dev, COMMON + 0x14, 0, 1);
        let mut buf = [0u8; 512];
        dev.queues.memory().read(DATA, &mut buf).unwrap();
        assert_eq!(buf, [2; 512], "the reset returned before the read");
        let done = thread.join().unwrap();
        dev.finish(done);
        assert_eq!(driver.used(&dev.queues.mem).0, 0, "finished after the reset");
        assert!(sent.lock().unwrap().is_empty());
    }

    #[test]
    fn reads_sectors_into_scattered_buffers() {
        let (mut dev, sent, mut driver) = blk(disk(8), false);
        // Sectors 2 and 3, split across their boundary.
        let data = [(DATA, 256, true), (DATA + 0x1000, 768, true)];
        assert_eq!(request(&mut dev, &mut driver, T_IN, 2, &data), (S_OK, 1025));
        let mem = dev.queues.memory();
        let mut buf = [0u8; 1024];
        mem.read(DATA, &mut buf[..256]).unwrap();
        mem.read(DATA + 0x1000, &mut buf[256..]).unwrap();
        assert_eq!(buf[..512], [2; 512]);
        assert_eq!(buf[512..], [3; 512]);
        assert_eq!(*sent.lock().unwrap(), vec![(0xfee0_0000, 0x41)]);
    }

    #[test]
    fn writes_sectors_and_flushes() {
        let (mut dev, _, mut driver) = blk(disk(4), false);
        dev.queues.memory().write(DATA, &[0xab; 1024]).unwrap();
        let data = [(DATA, 1024, false)];
        assert_eq!(request(&mut dev, &mut driver, T_OUT, 1, &data), (S_OK, 1));
        assert_eq!(request(&mut dev, &mut driver, T_FLUSH, 0, &[]), (S_OK, 1));
        let mut back = [0u8; 2048];
        dev.device().disk.file.read_exact_at(&mut back, 0).unwrap();
        assert_eq!(back[..512], [0; 512]);
        assert_eq!(back[512..1536], [0xab; 1024]);
        assert_eq!(back[1536..], [3; 512]);
    }

    #[test]
    fn refuses_what_it_cant_do() {
        let (mut dev, _, mut driver) = blk(disk(4), true);
        let data = [(DATA, 512, false)];
        assert_eq!(request(&mut dev, &mut driver, T_OUT, 0, &data).0, S_IOERR, "read-only");
        let past_the_end = [(DATA, 1024, true)];
        assert_eq!(request(&mut dev, &mut driver, T_IN, 3, &past_the_end).0, S_IOERR);
        let half_a_sector = [(DATA, 256, true)];
        assert_eq!(request(&mut dev, &mut driver, T_IN, 0, &half_a_sector).0, S_IOERR);
        assert_eq!(request(&mut dev, &mut driver, T_IN, u64::MAX, &data).0, S_IOERR);
        assert_eq!(request(&mut dev, &mut driver, 11, 0, &[]).0, S_UNSUPP, "discard");
    }

    #[test]
    fn fails_buffers_outside_guest_memory_and_a_file_that_shrank() {
        let file = disk(4);
        let (mut dev, _, mut driver) = blk(file.try_clone().unwrap(), false);
        let outside = [(DATA, 512, true), (MEM_SIZE as u64 - 256, 512, true)];
        assert_eq!(request(&mut dev, &mut driver, T_IN, 0, &outside), (S_IOERR, 1));
        let mut first = [0u8; 512];
        dev.queues.memory().read(DATA, &mut first).unwrap();
        assert_eq!(first, [0; 512], "read some of a request it then failed");

        file.set_len(SECTOR * 3 / 2).unwrap();
        let data = [(DATA, 1024, true)];
        assert_eq!(request(&mut dev, &mut driver, T_IN, 0, &data), (S_IOERR, 769));
        assert_eq!(request(&mut dev, &mut driver, T_IN, 2, &data).0, S_IOERR);
    }

    #[test]
    fn tells_its_serial_number() {
        let (mut dev, _, mut driver) = blk(disk(1), false);
        let data = [(DATA, ID_LEN as u32, true)];
        assert_eq!(request(&mut dev, &mut driver, T_GET_ID, 0, &data), (S_OK, ID_LEN as u32 + 1));
        let mut id = [0u8; ID_LEN];
        dev.queues.memory().read(DATA, &mut id).unwrap();
        assert_eq!(&id, b"hyperlens-test-seria");
    }

    #[test]
    fn spans_split_at_any_byte() {
        let mut s: Spans = vec![(0x100, 10), (0x200, 4), (0x300, 6)];
        assert_eq!(take_front(&mut s, 12), Some(vec![(0x100, 10), (0x200, 2)]));
        assert_eq!(take_back(&mut s, 7), Some(vec![(0x203, 1), (0x300, 6)]));
        assert_eq!(s, vec![(0x202, 1)]);
        assert_eq!(take_back(&mut s, 2), None);
    }
}
