//! A virtio file system, virtio-fs (virtio 1.2, section 5.11): a directory of the host's that
//! the guest mounts by its tag (`mount -t virtiofs TAG /mnt`), or boots from
//! (`root=TAG rootfstype=virtiofs`).
//!
//! The requests are FUSE's, and hyperlens doesn't answer them: virtiofsd does, a process of its
//! own (see `crate::virtiofsd`), through vhost-user (see `vhost_user`). Once the driver has set
//! the queues up, the device hands them to virtiofsd with the guest's RAM, which it maps, so it
//! reads requests and writes replies straight in guest memory. KVM signals virtiofsd's kick
//! eventfds when the driver notifies a queue, without an exit; virtiofsd signals a call eventfd
//! when it has used buffers, and a thread of hyperlens's turns that into the queue's MSI-X
//! interrupt (`CallWorker`).
//!
//! There are two queues: the high-priority one, which Linux sends FORGET and INTERRUPT on, and
//! one request queue, which is what virtiofsd serves (it has a pool of threads behind it).

use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use vmm_sys_util::eventfd::{EFD_NONBLOCK, EventFd};

use super::vhost_user::{F_PROTOCOL_FEATURES, Frontend, MemRegion, Rings};
use super::{F_VERSION_1, Queues, VirtioDevice, VirtioPci};
use crate::memory::GuestMemory;

/// The longest tag the configuration holds; a shorter one ends with a NUL.
pub const MAX_TAG: usize = 36;
const REQUEST_QUEUES: u32 = 1;

pub struct Fs {
    tag: [u8; MAX_TAG],
    backend: Frontend,
    /// The virtio features the back end offers.
    offered: u64,
    /// Whether the back end speaks protocol features, so queues start disabled.
    protocol: bool,
    /// What KVM signals when the driver notifies a queue, and the back end waits on.
    kicks: Vec<EventFd>,
    /// What the back end signals when it used buffers of a queue.
    calls: Vec<EventFd>,
    mem: GuestMemory,
    /// Whether the back end has the queues.
    started: bool,
}

impl Fs {
    /// A file system called `tag` served by the vhost-user back end on `socket`, over guest
    /// memory `mem`, which has to be a memfd (`GuestMemory::shared_ram`).
    pub fn new(socket: UnixStream, tag: &str, mem: GuestMemory) -> io::Result<Self> {
        let invalid = |what: String| io::Error::new(io::ErrorKind::InvalidInput, what);
        if tag.is_empty() || tag.len() > MAX_TAG || tag.bytes().any(|b| b == 0) {
            return Err(invalid(format!("the tag {tag:?} isn't 1 to {MAX_TAG} bytes")));
        }
        if mem.fd().is_none() {
            return Err(invalid("guest RAM isn't shared memory, which virtio-fs needs".into()));
        }
        let mut tag_bytes = [0; MAX_TAG];
        tag_bytes[..tag.len()].copy_from_slice(tag.as_bytes());
        let mut backend = Frontend::new(socket);
        backend.set_owner()?;
        let features = backend.features()?;
        let protocol = features & F_PROTOCOL_FEATURES != 0;
        if protocol {
            backend.negotiate_protocol()?;
        }
        let fds =
            || (0..Self::QUEUES).map(|_| EventFd::new(EFD_NONBLOCK)).collect::<io::Result<_>>();
        Ok(Self {
            tag: tag_bytes,
            backend,
            offered: features & !F_PROTOCOL_FEATURES,
            protocol,
            kicks: fds()?,
            calls: fds()?,
            mem,
            started: false,
        })
    }

    /// The kick eventfds, for KVM to signal on the queues' notifications (`kick_through`).
    pub fn kicks(&self) -> io::Result<Vec<EventFd>> {
        self.kicks.iter().map(EventFd::try_clone).collect()
    }

    /// The call eventfds, for `CallWorker` to wait on.
    pub fn calls(&self) -> io::Result<Vec<EventFd>> {
        self.calls.iter().map(EventFd::try_clone).collect()
    }

    fn start(&mut self, features: u64, queues: &Queues) -> io::Result<()> {
        let protocol = if self.protocol { F_PROTOCOL_FEATURES } else { 0 };
        self.backend.set_features(features | protocol)?;
        // Each piece of RAM, below and above the hole under 4 GiB, from the same memfd.
        let fd = self.mem.fd().expect("checked in new").as_raw_fd();
        let host = self.mem.host_addr();
        let regions: Vec<(MemRegion, _)> = (self.mem.ranges().iter())
            .map(|r| {
                let region =
                    MemRegion { gpa: r.gpa, size: r.len, host: host + r.offset, offset: r.offset };
                (region, fd)
            })
            .collect();
        self.backend.set_mem_table(&regions)?;
        for (index, queue) in queues.queues.iter().enumerate().filter(|(_, q)| q.ready) {
            let n = usize::from(queue.size);
            let host = |gpa: u64, len: usize| -> io::Result<u64> {
                let at = self.mem.host_ptr(gpa, len, true).map_err(io::Error::other)?;
                Ok(at as u64)
            };
            let rings = Rings {
                desc: host(queue.desc, 16 * n)?,
                avail: host(queue.avail, 6 + 2 * n)?,
                used: host(queue.used, 6 + 8 * n)?,
            };
            let (kick, call) = (&self.kicks[index], &self.calls[index]);
            self.backend.set_vring(index as u32, queue.size, rings, kick, call)?;
            if self.protocol {
                self.backend.enable_vring(index as u32, true)?;
            }
        }
        self.started = true;
        Ok(())
    }
}

impl VirtioDevice for Fs {
    const TYPE: u16 = 26;
    /// Mass storage, other.
    const CLASS: u32 = 0x01_80_00;
    const QUEUES: usize = 1 + REQUEST_QUEUES as usize;

    fn features(&self) -> u64 {
        // The transport offers version 1 itself; the ring features are the back end's to give.
        self.offered & !F_VERSION_1
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        // tag[36], num_request_queues, notify_buf_size (no notification queue).
        let mut config = [0u8; MAX_TAG + 8];
        config[..MAX_TAG].copy_from_slice(&self.tag);
        config[MAX_TAG..MAX_TAG + 4].copy_from_slice(&REQUEST_QUEUES.to_le_bytes());
        for (i, byte) in data.iter_mut().enumerate() {
            *byte = config.get(offset as usize + i).copied().unwrap_or(0);
        }
    }

    /// Without ioeventfds the notification exits: pass it on.
    fn notify(&mut self, index: usize, _queues: &mut Queues) -> io::Result<()> {
        match self.kicks.get(index) {
            Some(kick) => kick.write(1),
            None => Ok(()),
        }
    }

    fn driver_ok(&mut self, features: u64, queues: &Queues) -> io::Result<()> {
        self.start(features, queues)
            .map_err(|e| io::Error::new(e.kind(), format!("virtio-fs: {e}")))
    }

    fn reset(&mut self) {
        if !std::mem::take(&mut self.started) {
            return;
        }
        // The back end lets go of the rings, which the driver may reuse once this returns.
        for index in 0..Self::QUEUES as u32 {
            if let Err(e) = self.backend.stop_vring(index) {
                eprint!("hyperlens: virtio-fs: stopping queue {index}: {e}\r\n");
            }
        }
    }
}

/// The thread turning the back end's calls into interrupts. Dropping it stops it.
pub struct CallWorker {
    stop: EventFd,
    thread: Option<JoinHandle<()>>,
}

impl CallWorker {
    pub fn start(device: Arc<Mutex<VirtioPci<Fs>>>) -> io::Result<Self> {
        let calls = lock(&device).device().calls()?;
        let stop = EventFd::new(EFD_NONBLOCK)?;
        let stopped = stop.try_clone()?;
        let thread = std::thread::Builder::new()
            .name("virtio-fs-call".into())
            .spawn(move || wait(&device, &stopped, &calls))?;
        Ok(Self { stop, thread: Some(thread) })
    }
}

impl Drop for CallWorker {
    fn drop(&mut self) {
        let _ = self.stop.write(1);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn lock(device: &Mutex<VirtioPci<Fs>>) -> std::sync::MutexGuard<'_, VirtioPci<Fs>> {
    device.lock().unwrap_or_else(|e| e.into_inner())
}

fn wait(device: &Mutex<VirtioPci<Fs>>, stop: &EventFd, calls: &[EventFd]) {
    let mut polls: Vec<libc::pollfd> = std::iter::once(stop)
        .chain(calls)
        .map(|fd| libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 })
        .collect();
    loop {
        // SAFETY: `polls` is an array of `polls.len()` initialized pollfds.
        let n = unsafe { libc::poll(polls.as_mut_ptr(), polls.len() as libc::nfds_t, -1) };
        if n < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        if polls[0].revents != 0 {
            return;
        }
        for (index, call) in calls.iter().enumerate() {
            if polls[index + 1].revents & libc::POLLIN == 0 || call.read().is_err() {
                continue;
            }
            let result = lock(device)
                .with_queues(|_, queues, ready| if ready { queues.signal(index) } else { Ok(()) });
            if let Err(e) = result {
                eprint!("hyperlens: virtio-fs: interrupt: {e}\r\n");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{bring_up, read, recorder};
    use super::super::vhost_user::tests::backend;
    use super::super::{DEVICE_CONFIG, NOTIFY};
    use super::*;

    fn fs() -> (VirtioPci<Fs>, std::thread::JoinHandle<Vec<super::super::vhost_user::tests::Sent>>)
    {
        let (ours, theirs) = UnixStream::pair().unwrap();
        // Version 1, indirect descriptors and event indexes, and protocol features.
        let backend = backend(theirs, F_VERSION_1 | 3 << 28 | F_PROTOCOL_FEATURES);
        let mem = GuestMemory::shared_ram(0x40000, c"test-fs").unwrap();
        let fs = Fs::new(ours, "hostroot", mem.clone()).unwrap();
        let (send, _) = recorder();
        (VirtioPci::new(fs, mem, send), backend)
    }

    #[test]
    fn offers_the_tag_and_the_back_ends_ring_features() {
        let (mut dev, _) = fs();
        let tag: Vec<u8> =
            (0..MAX_TAG as u64).map(|i| read(&mut dev, DEVICE_CONFIG + i, 1) as u8).collect();
        assert_eq!(&tag[..9], b"hostroot\0");
        assert_eq!(read(&mut dev, DEVICE_CONFIG + MAX_TAG as u64, 4), 1, "one request queue");
        assert_eq!(dev.device().features(), 3 << 28);
        assert!(
            Fs::new(UnixStream::pair().unwrap().0, "x", GuestMemory::new(0x1000).unwrap())
                .is_err_and(|e| e.to_string().contains("shared memory"))
        );
    }

    /// DRIVER_OK hands the queues to the back end, a notification that exits kicks it, and a
    /// reset takes them back.
    #[test]
    fn hands_the_queues_over_at_driver_ok() {
        let (mut dev, backend) = fs();
        let kick = dev.device().kicks().unwrap().remove(1);
        bring_up(&mut dev);
        super::super::tests::write(&mut dev, NOTIFY + 4, 1, 2);
        assert_eq!(kick.read().unwrap(), 1);
        super::super::tests::write(&mut dev, super::super::COMMON + 0x14, 0, 1);
        drop(dev);
        let requests: Vec<u32> = backend.join().unwrap().iter().map(|m| m.0).collect();
        // SET_OWNER, the features, the memory, two queues set up and enabled, then stopped.
        let queue = [8, 9, 10, 12, 13, 18];
        let want: Vec<u32> =
            [3, 1, 15, 16, 2, 5].into_iter().chain(queue).chain(queue).chain([11, 11]).collect();
        assert_eq!(requests, want);
    }
}
