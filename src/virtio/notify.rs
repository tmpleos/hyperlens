//! Queue notifications without VM exits: KVM signals an eventfd when the driver writes a queue's
//! notify address (an ioeventfd), and a thread of the device's own handles it.
//!
//! The guest goes on running as soon as its write lands, instead of waiting for a round trip
//! through the vCPU loop. The console's driver still waits for every buffer to come back, but
//! the thread hands it back sooner than the exit did, and halves the time 2 MB of text takes.
//!
//! A `PARALLEL` device gets a thread per queue, which runs the queue's jobs without the device's
//! lock: a disk then reads for several queues at once.

use std::io;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use vmm_sys_util::eventfd::{EFD_NONBLOCK, EventFd};

use super::{NOTIFY, NOTIFY_MULTIPLIER, VirtioDevice, VirtioPci};

/// Has KVM signal `fd` on a guest write of any width to `gpa` instead of exiting (`true`), or
/// stops it (`false`).
pub type IoEventSetter = Box<dyn FnMut(&EventFd, u64, bool) -> io::Result<()> + Send>;

/// One eventfd per queue, registered at the queue's notify address while the guest decodes the
/// BAR, and moved when it moves the BAR.
pub(super) struct Notifiers {
    fds: Vec<EventFd>,
    set: IoEventSetter,
    /// The BAR address they're registered under, if they are.
    at: Option<u64>,
}

impl Notifiers {
    pub(super) fn new(queues: usize, set: IoEventSetter) -> io::Result<Self> {
        let fds = (0..queues).map(|_| EventFd::new(EFD_NONBLOCK)).collect::<io::Result<_>>()?;
        Ok(Self { fds, set, at: None })
    }

    /// Registers `fds`, made elsewhere, one per queue.
    pub(super) fn with(fds: Vec<EventFd>, set: IoEventSetter) -> Self {
        Self { fds, set, at: None }
    }

    /// Clones of the eventfds, for the thread that waits on them.
    pub(super) fn fds(&self) -> io::Result<Vec<EventFd>> {
        self.fds.iter().map(EventFd::try_clone).collect()
    }

    /// Registers the eventfds under `bar`, the BAR's address if the guest decodes it.
    pub(super) fn move_to(&mut self, bar: Option<u64>) -> io::Result<()> {
        if bar == self.at {
            return Ok(());
        }
        if let Some(base) = self.at.take() {
            self.each(base, false)?;
        }
        if let Some(base) = bar {
            self.each(base, true)?;
            self.at = bar;
        }
        Ok(())
    }

    fn each(&mut self, base: u64, on: bool) -> io::Result<()> {
        for (index, fd) in self.fds.iter().enumerate() {
            let gpa = base + NOTIFY + index as u64 * u64::from(NOTIFY_MULTIPLIER);
            (self.set)(fd, gpa, on)?;
        }
        Ok(())
    }
}

/// The threads handling a device's notifications. Dropping it stops them.
pub struct NotifyWorker {
    stop: EventFd,
    threads: Vec<JoinHandle<()>>,
}

impl NotifyWorker {
    /// Has KVM deliver `device`'s queue notifications through eventfds, and starts the thread
    /// that handles them.
    pub fn start<D>(device: Arc<Mutex<VirtioPci<D>>>, set: IoEventSetter) -> io::Result<Self>
    where
        D: VirtioDevice + Send + 'static,
    {
        let fds = lock(&device).notify_through(set)?;
        let stop = EventFd::new(EFD_NONBLOCK)?;
        let mut worker = Self { stop, threads: Vec::new() };
        // Each thread waits on some of the queues: one each if the device is `PARALLEL`.
        let groups: Vec<Vec<(usize, EventFd)>> = if D::PARALLEL {
            fds.into_iter().enumerate().map(|q| vec![q]).collect()
        } else {
            vec![fds.into_iter().enumerate().collect()]
        };
        for queues in groups {
            let device = device.clone();
            let stopped = worker.stop.try_clone()?;
            let thread = std::thread::Builder::new()
                .name("virtio-notify".into())
                .spawn(move || wait(&device, &stopped, &queues))?;
            // On an error, dropping `worker` stops the threads already started.
            worker.threads.push(thread);
        }
        Ok(worker)
    }
}

impl Drop for NotifyWorker {
    fn drop(&mut self) {
        // Can only fail if the counter would overflow, which one write can't do.
        let _ = self.stop.write(1);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

fn lock<D>(device: &Mutex<VirtioPci<D>>) -> std::sync::MutexGuard<'_, VirtioPci<D>> {
    // As on the PCI bus: a panic mid-access leaves at worst a half-done register access.
    device.lock().unwrap_or_else(|e| e.into_inner())
}

/// Handles the notifications of `queues`, each a queue's index and eventfd, until `stop`.
fn wait<D: VirtioDevice>(
    device: &Mutex<VirtioPci<D>>,
    stop: &EventFd,
    queues: &[(usize, EventFd)],
) {
    let mut polls: Vec<libc::pollfd> = std::iter::once(stop)
        .chain(queues.iter().map(|(_, fd)| fd))
        .map(|fd| libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 })
        .collect();
    loop {
        // SAFETY: `polls` is an array of `polls.len()` initialized pollfds.
        let n = unsafe { libc::poll(polls.as_mut_ptr(), polls.len() as libc::nfds_t, -1) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            eprint!("hyperlens: virtio notifications: {e}\r\n");
            return;
        }
        if polls[0].revents != 0 {
            return;
        }
        for (poll, &(index, ref fd)) in polls[1..].iter().zip(queues) {
            // Reading resets the count: notifications that came in since are all handled now.
            if poll.revents == 0 || fd.read().is_err() {
                continue;
            }
            if D::PARALLEL {
                // The job runs with the lock released, so other queues' threads can run theirs.
                let taken = lock(device).take_job(index);
                if let Some(taken) = taken {
                    let done = taken.run();
                    lock(device).finish(done);
                }
            } else {
                lock(device).notified(index);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::super::console::Console;
    use super::super::queue::tests::Driver;
    use super::super::tests::{Sent, bring_up, recorder};
    use super::*;
    use crate::memory::GuestMemory;
    use crate::pci::{BAR0, COMMAND, COMMAND_MEMORY, PciDevice};

    type Log = Arc<Mutex<Vec<(u64, bool)>>>;

    fn setter() -> (IoEventSetter, Log) {
        let log = Log::default();
        let seen = log.clone();
        let set = move |_: &EventFd, gpa, on| {
            seen.lock().unwrap().push((gpa, on));
            Ok(())
        };
        (Box::new(set), log)
    }

    fn console<W: io::Write>(out: W) -> (VirtioPci<Console<W>>, Sent) {
        let (send, sent) = recorder();
        let mut dev = VirtioPci::new(Console::new(out), GuestMemory::new(0x20000).unwrap(), send);
        dev.config_mut().set_bar_address(0, 0xe000_0000);
        bring_up(&mut dev);
        (dev, sent)
    }

    fn set_command(dev: &mut impl PciDevice, value: u16) {
        dev.config_write(COMMAND, &value.to_le_bytes()).unwrap();
    }

    /// Offers "hi\n" on the transmit queue, where `bring_up` put it.
    fn offer_output<D: VirtioDevice>(dev: &mut VirtioPci<D>) -> Driver {
        let mut tx = Driver::at(4, 0x10000);
        let mem = dev.queues.memory();
        mem.write(0x18000, b"hi\n").unwrap();
        tx.offer(mem, &[(0x18000, 3, false)]);
        tx
    }

    #[test]
    fn eventfds_follow_the_bar_while_it_is_decoded() {
        let (mut dev, _) = console(Vec::new());
        let (set, log) = setter();
        set_command(&mut dev, 0);
        dev.notify_through(set).unwrap();
        assert!(log.lock().unwrap().is_empty(), "registered while not decoded");

        set_command(&mut dev, COMMAND_MEMORY);
        dev.config_write(BAR0, &0xe001_0000u32.to_le_bytes()).unwrap();
        set_command(&mut dev, 0);
        assert_eq!(
            *log.lock().unwrap(),
            vec![
                (0xe000_3000, true),
                (0xe000_3004, true),
                (0xe000_3000, false),
                (0xe000_3004, false),
                (0xe001_3000, true),
                (0xe001_3004, true),
                (0xe001_3000, false),
                (0xe001_3004, false),
            ]
        );
    }

    #[test]
    fn the_worker_transmits_when_signalled_and_stops_when_dropped() {
        let (mut dev, sent) = console(Vec::new());
        let (set, _) = setter();
        let tx = offer_output(&mut dev);
        let device = Arc::new(Mutex::new(dev));
        let worker = NotifyWorker::start(device.clone(), set).unwrap();
        let signal = lock(&device).notifiers.as_ref().unwrap().fds[1].try_clone().unwrap();
        signal.write(1).unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while lock(&device).device().output().is_empty() {
            assert!(Instant::now() < deadline, "the worker didn't transmit");
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(worker);
        let dev = lock(&device);
        assert_eq!(dev.device().output(), b"hi\n");
        assert_eq!(tx.used(&dev.queues.mem).0, 1);
        assert_eq!(*sent.lock().unwrap(), vec![(0xfee0_0000, 0x42)]);
    }

    struct Broken;

    impl io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn an_error_waits_for_the_next_notification_that_exits() {
        let (mut dev, _) = console(Broken);
        let (set, log) = setter();
        set_command(&mut dev, COMMAND_MEMORY);
        dev.notify_through(set).unwrap();
        let mut tx = offer_output(&mut dev);

        dev.notified(1);
        // The buffer came back, so the driver isn't left waiting for it.
        assert_eq!(tx.used(&dev.queues.mem).0, 1);
        assert_eq!(log.lock().unwrap().last(), Some(&(0xe000_3004, false)), "still registered");
        // A notification signalled before the eventfds stopped still gives buffers back.
        let mem = dev.queues.memory();
        tx.offer(mem, &[(0x18000, 3, false)]);
        dev.notified(1);
        assert_eq!(tx.used(&dev.queues.mem).0, 2);
        let e = dev.bar_write(0, NOTIFY + 4, &1u16.to_le_bytes()).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
    }
}
