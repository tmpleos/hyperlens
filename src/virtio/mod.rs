//! Virtio 1.x devices on PCI ("modern" virtio-pci, section 4.1 of the virtio spec).
//!
//! `VirtioPci` is the transport: a PCI function with one memory BAR holding the common
//! configuration, the notification area, the device-specific configuration and an MSI-X table,
//! each found through a vendor capability. A `VirtioDevice` supplies the rest: its type, features,
//! configuration bytes, and what happens when the driver notifies one of its queues.
//!
//! Interrupts are MSI-X only, as there's no ACPI or MP table to route a legacy INTx line. Linux
//! asks for one vector per queue plus one for configuration changes, and gets them.
//!
//! Notifications exit to the vCPU loop unless `NotifyWorker` takes them over (see `notify`).
//! Everything about a device happens under its lock, except the jobs of a `PARALLEL` device
//! (such as a disk's reads), which its queues' threads run side by side.

pub mod blk;
pub mod console;
mod edid;
pub mod fs;
pub mod gpu;
pub mod gpu3d;
pub mod net;
mod notify;
pub mod queue;
pub mod vhost_user;
pub mod virgl;

use std::io;
use std::sync::{Arc, Condvar, Mutex};

use vmm_sys_util::eventfd::EventFd;

use crate::memory::GuestMemory;
use crate::pci::{ConfigSpace, PciDevice};
use notify::Notifiers;
pub use notify::{IoEventSetter, NotifyWorker};
use queue::{Chain, Queue, QueueError};

pub const VENDOR_ID: u16 = 0x1af4;
/// Modern devices are 0x1040 plus the virtio device type.
const DEVICE_ID_BASE: u16 = 0x1040;
const REVISION_MODERN: u8 = 1;
pub const NO_VECTOR: u16 = 0xffff;
pub const F_VERSION_1: u64 = 1 << 32;

const STATUS_DRIVER_OK: u8 = 4;
const STATUS_FEATURES_OK: u8 = 8;
const STATUS_NEEDS_RESET: u8 = 0x40;

/// The BAR and where each structure sits in it, each on its own page.
const BAR: usize = 0;
const BAR_SIZE: u64 = 0x8000;
const COMMON: u64 = 0x0000;
const COMMON_LEN: u32 = 0x38;
const ISR: u64 = 0x1000;
const DEVICE_CONFIG: u64 = 0x2000;
const NOTIFY: u64 = 0x3000;
/// Queue `n` is notified at `NOTIFY + n * NOTIFY_MULTIPLIER`.
const NOTIFY_MULTIPLIER: u32 = 4;
const MSIX_TABLE: u64 = 0x4000;
const MSIX_PBA: u64 = 0x5000;
const REGION_LEN: u32 = 0x1000;

const CAP_VENDOR: u8 = 0x09;
const CAP_MSIX: u8 = 0x11;
const CFG_COMMON: u8 = 1;
const CFG_NOTIFY: u8 = 2;
const CFG_ISR: u8 = 3;
const CFG_DEVICE: u8 = 4;
const CFG_SHARED_MEMORY: u8 = 8;
/// The BAR (64-bit, so with the next) holding a device's shared memory region, if it has one.
const SHM_BAR: usize = 2;
const MSIX_ENABLE: u16 = 1 << 15;
const MSIX_FUNCTION_MASK: u16 = 1 << 14;
const MSIX_ENTRY_SIZE: u64 = 16;
const MSIX_VECTOR_MASKED: u32 = 1;

/// Sends one MSI: the message address and data the driver programmed.
pub type MsiSender = Box<dyn Fn(u64, u32) -> io::Result<()> + Send>;

/// A device's work that runs without the device's lock, so that its queues are handled in
/// parallel: it returns what finishes it under the lock, such as giving the chains back.
pub type Job = Box<dyn FnOnce() -> Finish + Send>;
/// See `Job`.
pub type Finish = Box<dyn FnOnce(&mut Queues) -> io::Result<()> + Send>;

/// What a device type adds to the transport.
pub trait VirtioDevice {
    /// The virtio device type: 3 for a console.
    const TYPE: u16;
    /// The PCI class code (base class, subclass, programming interface).
    const CLASS: u32;
    const QUEUES: usize;

    /// Device-specific feature bits; the transport adds `F_VERSION_1`.
    fn features(&self) -> u64;

    /// Reads the device-specific configuration structure.
    fn read_config(&self, offset: u64, data: &mut [u8]);

    /// The device hands its work off through `job`, so its queues' notifications get a thread
    /// each, which runs the jobs without the device's lock.
    const PARALLEL: bool = false;

    /// The driver made buffers available in queue `index`.
    fn notify(&mut self, index: usize, queues: &mut Queues) -> io::Result<()>;

    /// Takes the work waiting in queue `index`, if any, for a `PARALLEL` device's thread to run.
    /// A notification that exits to the vCPU loop goes to `notify` instead.
    fn job(&mut self, _index: usize, _queues: &mut Queues) -> Option<Job> {
        None
    }

    /// The driver reset the device: it forgets what the driver set up, such as a GPU's images.
    fn reset(&mut self) {}

    /// A shared memory region (section 2.10 of the spec), its id and size: a BAR of its own
    /// whose pages the device maps to host memory as it goes, such as a GPU's window onto
    /// buffers on the host's GPU. Where nothing is mapped, it reads as zeros.
    fn shared_memory(&self) -> Option<(u8, u64)> {
        None
    }

    /// The driver set DRIVER_OK, having taken `features` and set up `queues`: a device whose
    /// queues another process serves hands them over here. An error ends the run.
    fn driver_ok(&mut self, _features: u64, _queues: &Queues) -> io::Result<()> {
        Ok(())
    }
}

/// Counts the jobs running without the device's lock, so a reset can wait for them: once the
/// driver has reset the device, it may reuse the buffers they read into.
#[derive(Default)]
struct Running {
    count: Mutex<usize>,
    done: Condvar,
}

impl Running {
    fn wait(&self) {
        let mut count = self.count.lock().unwrap_or_else(|e| e.into_inner());
        while *count > 0 {
            count = self.done.wait(count).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// A job taken from a device, which counts as running until it's dropped.
struct Taken {
    job: Option<Job>,
    /// The device's resets when it was taken; it's finished only if there were no more since.
    resets: u64,
    running: Arc<Running>,
}

impl Taken {
    /// Runs the job, which then no longer counts as running; returns what finishes it.
    fn run(mut self) -> (Finish, u64) {
        let finish = (self.job.take().expect("a job runs once"))();
        (finish, self.resets)
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        let mut count = self.running.count.lock().unwrap_or_else(|e| e.into_inner());
        *count -= 1;
        if *count == 0 {
            self.running.done.notify_all();
        }
    }
}

/// The device's access to its queues while it handles them: popping and pushing chains, and
/// interrupting the driver.
pub struct Queues {
    queues: Vec<Queue>,
    mem: GuestMemory,
    msix: Msix,
    /// Set when a queue turns out to be malformed; the driver has to reset the device.
    broken: bool,
}

impl Queues {
    pub fn memory(&mut self) -> &mut GuestMemory {
        &mut self.mem
    }

    /// The next chain in queue `index`, if any. A malformed queue marks the device as needing a
    /// reset and looks empty from then on.
    pub fn pop(&mut self, index: usize) -> Option<Chain> {
        if self.broken {
            return None;
        }
        match self.queues[index].pop(&self.mem) {
            Ok(chain) => chain,
            Err(e) => {
                self.fail(index, e);
                None
            }
        }
    }

    pub fn push(&mut self, index: usize, head: u16, len: u32) {
        if let Err(e) = self.queues[index].push(&mut self.mem, head, len) {
            self.fail(index, e);
        }
    }

    /// Interrupts the driver about queue `index`, unless it asked not to be.
    pub fn interrupt(&mut self, index: usize) -> io::Result<()> {
        let queue = &self.queues[index];
        match queue.wants_interrupt(&self.mem) {
            Ok(true) => self.msix.signal(queue.vector),
            Ok(false) => Ok(()),
            Err(e) => {
                self.fail(index, e);
                Ok(())
            }
        }
    }

    /// Interrupts the driver about queue `index`, for a back end in another process, which
    /// decided itself that the driver wants it.
    pub fn signal(&mut self, index: usize) -> io::Result<()> {
        match self.queues.get(index) {
            Some(queue) => self.msix.signal(queue.vector),
            None => Ok(()),
        }
    }

    fn fail(&mut self, index: usize, error: QueueError) {
        eprint!("hyperlens: virtio queue {index}: {error}; the device needs a reset\r\n");
        self.broken = true;
    }
}

/// The MSI-X table and pending bits. The enable and function-mask bits live in config space.
struct Msix {
    /// Each entry: message address low, high, data, vector control.
    table: Vec<[u32; 4]>,
    pending: Vec<bool>,
    enabled: bool,
    function_masked: bool,
    send: MsiSender,
}

impl Msix {
    fn new(vectors: usize, send: MsiSender) -> Self {
        Self {
            table: vec![[0, 0, 0, MSIX_VECTOR_MASKED]; vectors],
            pending: vec![false; vectors],
            enabled: false,
            function_masked: false,
            send,
        }
    }

    fn signal(&mut self, vector: u16) -> io::Result<()> {
        let v = usize::from(vector);
        if !self.enabled || v >= self.table.len() {
            return Ok(()); // No vector, and no INTx to fall back on.
        }
        if self.function_masked || self.table[v][3] & MSIX_VECTOR_MASKED != 0 {
            self.pending[v] = true;
            return Ok(());
        }
        let [lo, hi, data, _] = self.table[v];
        (self.send)(u64::from(hi) << 32 | u64::from(lo), data)
    }

    /// Delivers what was held back by masks that are now off.
    fn deliver_pending(&mut self) -> io::Result<()> {
        for v in 0..self.table.len() {
            if self.pending[v]
                && self.enabled
                && !self.function_masked
                && self.table[v][3] & MSIX_VECTOR_MASKED == 0
            {
                self.pending[v] = false;
                self.signal(v as u16)?;
            }
        }
        Ok(())
    }

    fn read(&self, offset: u64, data: &mut [u8]) {
        for (i, byte) in data.iter_mut().enumerate() {
            let at = offset + i as u64;
            let (entry, word) =
                ((at / MSIX_ENTRY_SIZE) as usize, (at % MSIX_ENTRY_SIZE / 4) as usize);
            *byte = self.table.get(entry).map_or(0, |e| e[word].to_le_bytes()[(at % 4) as usize]);
        }
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        for (i, &byte) in data.iter().enumerate() {
            let at = offset + i as u64;
            let (entry, word) =
                ((at / MSIX_ENTRY_SIZE) as usize, (at % MSIX_ENTRY_SIZE / 4) as usize);
            let Some(e) = self.table.get_mut(entry) else { continue };
            let mut bytes = e[word].to_le_bytes();
            bytes[(at % 4) as usize] = byte;
            e[word] = u32::from_le_bytes(bytes);
            if word == 3 {
                e[3] &= MSIX_VECTOR_MASKED; // Other control bits are reserved.
            }
        }
        self.deliver_pending()
    }

    fn read_pba(&self, offset: u64, data: &mut [u8]) {
        for (i, byte) in data.iter_mut().enumerate() {
            let first = (offset as usize + i) * 8;
            *byte =
                (0..8).filter(|b| self.pending.get(first + b) == Some(&true)).map(|b| 1 << b).sum();
        }
    }
}

/// A virtio device on PCI.
pub struct VirtioPci<D> {
    config: ConfigSpace,
    msix_cap: usize,
    device: D,
    queues: Queues,
    device_feature_select: u32,
    driver_feature_select: u32,
    driver_features: u64,
    config_vector: u16,
    /// Changes whenever the device configuration does, so the driver can tell a torn read.
    config_generation: u8,
    queue_select: u16,
    status: u8,
    /// The eventfds KVM signals in place of notification exits, once `notify_through` set them up.
    notifiers: Option<Notifiers>,
    /// An error handling a notification that came through an eventfd, for the next one that
    /// exits to report.
    deferred: Option<io::Error>,
    /// How many times the driver reset the device.
    resets: u64,
    running: Arc<Running>,
}

impl<D: VirtioDevice> VirtioPci<D> {
    pub fn new(device: D, mem: GuestMemory, send: MsiSender) -> Self {
        let mut config =
            ConfigSpace::new(VENDOR_ID, DEVICE_ID_BASE + D::TYPE, D::CLASS, REVISION_MODERN);
        config.set_u16(crate::pci::SUBSYSTEM_VENDOR_ID, VENDOR_ID);
        config.set_u16(crate::pci::SUBSYSTEM_ID, DEVICE_ID_BASE + D::TYPE);
        config.add_memory_bar(BAR, BAR_SIZE);
        let region = |cfg_type: u8, offset: u64, len: u32, extra: &[u8]| {
            let mut body = vec![(2 + 14 + extra.len()) as u8, cfg_type, BAR as u8, 0, 0, 0];
            body.extend_from_slice(&(offset as u32).to_le_bytes());
            body.extend_from_slice(&len.to_le_bytes());
            body.extend_from_slice(extra);
            body
        };
        for body in [
            region(CFG_COMMON, COMMON, COMMON_LEN, &[]),
            region(CFG_NOTIFY, NOTIFY, REGION_LEN, &NOTIFY_MULTIPLIER.to_le_bytes()),
            region(CFG_ISR, ISR, 1, &[]),
            region(CFG_DEVICE, DEVICE_CONFIG, REGION_LEN, &[]),
        ] {
            config.add_capability(CAP_VENDOR, &body, &vec![0; body.len()]);
        }
        // One vector per queue, and one for configuration changes.
        let vectors = D::QUEUES + 1;
        let mut msix = Vec::new();
        msix.extend_from_slice(&(vectors as u16 - 1).to_le_bytes());
        msix.extend_from_slice(&(MSIX_TABLE as u32 | BAR as u32).to_le_bytes());
        msix.extend_from_slice(&(MSIX_PBA as u32 | BAR as u32).to_le_bytes());
        let mut writable = vec![0; msix.len()];
        writable[1] = ((MSIX_ENABLE | MSIX_FUNCTION_MASK) >> 8) as u8;
        let msix_cap = config.add_capability(CAP_MSIX, &msix, &writable);
        if let Some((id, size)) = device.shared_memory() {
            config.add_memory_bar64(SHM_BAR, size);
            // `struct virtio_pci_cap64`: the region starts the BAR, 64-bit length.
            let mut body = vec![2 + 22, CFG_SHARED_MEMORY, SHM_BAR as u8, id, 0, 0];
            for word in [0, size as u32, 0, (size >> 32) as u32] {
                body.extend_from_slice(&word.to_le_bytes());
            }
            config.add_capability(CAP_VENDOR, &body, &vec![0; body.len()]);
        }
        Self {
            config,
            msix_cap,
            device,
            queues: Queues {
                queues: vec![Queue::default(); D::QUEUES],
                mem,
                msix: Msix::new(vectors, send),
                broken: false,
            },
            device_feature_select: 0,
            driver_feature_select: 0,
            driver_features: 0,
            config_vector: NO_VECTOR,
            config_generation: 0,
            queue_select: 0,
            status: 0,
            notifiers: None,
            deferred: None,
            resets: 0,
            running: Arc::default(),
        }
    }

    /// Where the device's shared memory region is in guest memory, while the guest has memory
    /// decoding on; None if it has none.
    pub fn shared_memory_address(&self) -> Option<u64> {
        self.config.bar_address(SHM_BAR)
    }

    /// Has KVM signal an eventfd per queue, through `set`, when the driver notifies it, instead
    /// of exiting. Returns the eventfds; whoever waits on them calls `notified`.
    fn notify_through(&mut self, set: IoEventSetter) -> io::Result<Vec<EventFd>> {
        let notifiers = self.notifiers.insert(Notifiers::new(D::QUEUES, set)?);
        notifiers.move_to(self.config.bar_address(BAR))?;
        notifiers.fds()
    }

    /// Has KVM signal `fds`, one per queue, when the driver notifies them, instead of exiting:
    /// eventfds another process waits on, such as a vhost-user back end's kicks.
    pub fn kick_through(&mut self, set: IoEventSetter, fds: Vec<EventFd>) -> io::Result<()> {
        let notifiers = self.notifiers.insert(Notifiers::with(fds, set));
        notifiers.move_to(self.config.bar_address(BAR))
    }

    /// Handles a notification of queue `index` that came through its eventfd. An error can't
    /// reach the vCPU loop from here, so the eventfds stop, and the next notification that
    /// exits reports it: the run ends at the driver's next buffer, about where it would without
    /// them. Notifications signalled before they stopped are still handled, so the driver,
    /// which waits for each buffer, gets them back and can send that next one.
    fn notified(&mut self, index: usize) {
        if let Err(e) = self.notify_queue(index) {
            self.defer(e);
        }
    }

    fn defer(&mut self, e: io::Error) {
        if self.deferred.is_none() {
            if let Some(mut notifiers) = self.notifiers.take()
                && let Err(e) = notifiers.move_to(None)
            {
                eprint!("hyperlens: virtio notifications: {e}\r\n");
            }
            self.deferred = Some(e);
        }
    }

    /// For a `PARALLEL` device's thread: takes the work waiting in queue `index`, to run without
    /// the lock and hand back to `finish`.
    fn take_job(&mut self, index: usize) -> Option<Taken> {
        let ready = self.queues.queues.get(index).is_some_and(|q| q.ready);
        if !ready || self.status & STATUS_DRIVER_OK == 0 {
            return None;
        }
        let job = self.device.job(index, &mut self.queues)?;
        *self.running.count.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        Some(Taken { job: Some(job), resets: self.resets, running: self.running.clone() })
    }

    /// Finishes a job `take_job` took and `Taken::run` ran, unless the device was reset since:
    /// its chains belong to queues that are gone. An error is handled as in `notified`.
    fn finish(&mut self, (finish, resets): (Finish, u64)) {
        if resets == self.resets
            && let Err(e) = finish(&mut self.queues)
        {
            self.defer(e);
        }
    }

    pub fn device(&self) -> &D {
        &self.device
    }

    /// Runs `f` on the device and its queues, for work that starts outside the guest, such as
    /// input arriving. Before the driver is ready the queues are empty.
    pub fn with_queues<R>(&mut self, f: impl FnOnce(&mut D, &mut Queues, bool) -> R) -> R {
        let ready = self.status & STATUS_DRIVER_OK != 0;
        f(&mut self.device, &mut self.queues, ready)
    }

    /// Runs `f` on the device to change its configuration, such as the console's size. If `f`
    /// says it changed, the driver gets a configuration change interrupt, once it's ready.
    pub fn change_config(&mut self, f: impl FnOnce(&mut D) -> bool) -> io::Result<()> {
        if !f(&mut self.device) {
            return Ok(());
        }
        self.config_generation = self.config_generation.wrapping_add(1);
        if self.status & STATUS_DRIVER_OK == 0 {
            return Ok(()); // It reads the configuration when it gets there.
        }
        self.queues.msix.signal(self.config_vector)
    }

    fn offered_features(&self) -> u64 {
        self.device.features() | F_VERSION_1
    }

    fn reset(&mut self) {
        // The driver may reuse the buffers jobs are reading into as soon as this returns.
        self.running.wait();
        self.resets += 1;
        self.device.reset();
        let q = &mut self.queues;
        q.queues.iter_mut().for_each(|queue| *queue = Queue::default());
        q.broken = false;
        q.msix.pending.iter_mut().for_each(|p| *p = false);
        self.device_feature_select = 0;
        self.driver_feature_select = 0;
        self.driver_features = 0;
        self.config_vector = NO_VECTOR;
        self.queue_select = 0;
        self.status = 0;
    }

    fn selected_queue(&mut self) -> Option<&mut Queue> {
        self.queues.queues.get_mut(usize::from(self.queue_select))
    }

    fn accept_vector(&self, vector: u16) -> u16 {
        if usize::from(vector) < self.queues.msix.table.len() { vector } else { NO_VECTOR }
    }

    fn status(&self) -> u8 {
        self.status | if self.queues.broken { STATUS_NEEDS_RESET } else { 0 }
    }

    /// The value of the common configuration field starting at `start`.
    fn common_field(&self, start: u64) -> u64 {
        let queue = self.queues.queues.get(usize::from(self.queue_select));
        let q = |f: fn(&Queue) -> u64| queue.map_or(0, f);
        match start {
            0x00 => self.device_feature_select.into(),
            0x04 => match self.device_feature_select {
                0 => self.offered_features() & 0xffff_ffff,
                1 => self.offered_features() >> 32,
                _ => 0,
            },
            0x08 => self.driver_feature_select.into(),
            0x0c => match self.driver_feature_select {
                0 => self.driver_features & 0xffff_ffff,
                1 => self.driver_features >> 32,
                _ => 0,
            },
            0x10 => self.config_vector.into(),
            0x12 => D::QUEUES as u64,
            0x14 => self.status().into(),
            0x15 => self.config_generation.into(),
            0x16 => self.queue_select.into(),
            0x18 => q(|q| q.size.into()),
            0x1a => queue.map_or(NO_VECTOR, |q| q.vector).into(),
            0x1c => q(|q| q.ready.into()),
            0x1e => self.queue_select.into(), // queue_notify_off
            0x20 => q(|q| q.desc),
            0x28 => q(|q| q.avail),
            0x30 => q(|q| q.used),
            _ => 0,
        }
    }

    fn set_common_field(&mut self, start: u64, value: u64) -> io::Result<()> {
        match start {
            0x00 => self.device_feature_select = value as u32,
            0x08 => self.driver_feature_select = value as u32,
            0x0c => match self.driver_feature_select {
                0 => self.driver_features = self.driver_features & !0xffff_ffff | value,
                1 => self.driver_features = self.driver_features & 0xffff_ffff | value << 32,
                _ => {}
            },
            0x10 => self.config_vector = self.accept_vector(value as u16),
            0x14 => return self.set_status(value as u8),
            0x16 => self.queue_select = value as u16,
            0x18 => {
                let size = value as u16;
                if let Some(q) = self.selected_queue()
                    && size.is_power_of_two()
                    && size <= queue::MAX_SIZE
                {
                    q.size = size;
                }
            }
            0x1a => {
                let vector = self.accept_vector(value as u16);
                if let Some(q) = self.selected_queue() {
                    q.vector = vector;
                }
            }
            0x1c => {
                if let Some(q) = self.selected_queue() {
                    q.ready = value & 1 != 0;
                }
            }
            0x20 | 0x28 | 0x30 => {
                if let Some(q) = self.selected_queue() {
                    *match start {
                        0x20 => &mut q.desc,
                        0x28 => &mut q.avail,
                        _ => &mut q.used,
                    } = value;
                }
            }
            _ => {} // Read-only.
        }
        Ok(())
    }

    fn set_status(&mut self, status: u8) -> io::Result<()> {
        if status == 0 {
            self.reset();
            return Ok(());
        }
        let mut status = status;
        // FEATURES_OK sticks only if the driver took nothing we didn't offer, and took version 1.
        let features_ok = self.driver_features & !self.offered_features() == 0
            && self.driver_features & F_VERSION_1 != 0;
        if status & STATUS_FEATURES_OK != 0 && !features_ok {
            status &= !STATUS_FEATURES_OK;
        }
        let was_ok = self.status & STATUS_DRIVER_OK != 0;
        self.status = status & !STATUS_NEEDS_RESET;
        if status & STATUS_DRIVER_OK != 0 && !was_ok {
            self.device.driver_ok(self.driver_features, &self.queues)?;
        }
        Ok(())
    }

    fn common_read(&self, offset: u64, data: &mut [u8]) {
        let Some((start, width)) = common_field_at(offset) else {
            data.fill(0);
            return;
        };
        let bytes = self.common_field(start).to_le_bytes();
        for (i, b) in data.iter_mut().enumerate() {
            let at = (offset - start) as usize + i;
            *b = if at < width { bytes[at] } else { 0 };
        }
    }

    fn common_write(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        let Some((start, width)) = common_field_at(offset) else { return Ok(()) };
        let mut bytes = self.common_field(start).to_le_bytes();
        for (i, &b) in data.iter().enumerate() {
            let at = (offset - start) as usize + i;
            if at < width {
                bytes[at] = b;
            }
        }
        self.set_common_field(start, u64::from_le_bytes(bytes))
    }

    fn notify(&mut self, offset: u64) -> io::Result<()> {
        if let Some(e) = self.deferred.take() {
            return Err(e);
        }
        self.notify_queue((offset / u64::from(NOTIFY_MULTIPLIER)) as usize)
    }

    fn notify_queue(&mut self, index: usize) -> io::Result<()> {
        let ready = self.queues.queues.get(index).is_some_and(|q| q.ready);
        if !ready || self.status & STATUS_DRIVER_OK == 0 {
            return Ok(());
        }
        self.device.notify(index, &mut self.queues)
    }
}

/// The start and width of the common configuration field covering `offset`.
fn common_field_at(offset: u64) -> Option<(u64, usize)> {
    const FIELDS: [(u64, usize); 16] = [
        (0x00, 4),
        (0x04, 4),
        (0x08, 4),
        (0x0c, 4),
        (0x10, 2),
        (0x12, 2),
        (0x14, 1),
        (0x15, 1),
        (0x16, 2),
        (0x18, 2),
        (0x1a, 2),
        (0x1c, 2),
        (0x1e, 2),
        (0x20, 8),
        (0x28, 8),
        (0x30, 8),
    ];
    FIELDS.into_iter().find(|&(start, width)| (start..start + width as u64).contains(&offset))
}

impl<D: VirtioDevice> PciDevice for VirtioPci<D> {
    fn config(&self) -> &ConfigSpace {
        &self.config
    }

    fn config_mut(&mut self) -> &mut ConfigSpace {
        &mut self.config
    }

    fn config_write(&mut self, offset: usize, data: &[u8]) -> io::Result<()> {
        self.config.write(offset, data);
        // The guest may have moved the BAR, or turned decoding on or off.
        if let Some(notifiers) = &mut self.notifiers {
            notifiers.move_to(self.config.bar_address(BAR))?;
        }
        let control = self.config.u16_at(self.msix_cap + 2);
        let msix = &mut self.queues.msix;
        msix.enabled = control & MSIX_ENABLE != 0;
        msix.function_masked = control & MSIX_FUNCTION_MASK != 0;
        msix.deliver_pending()
    }

    fn bar_read(&mut self, bar: usize, offset: u64, data: &mut [u8]) {
        if bar != BAR {
            data.fill(0); // Shared memory with nothing mapped there.
            return;
        }
        match offset & !0xfff {
            COMMON => self.common_read(offset - COMMON, data),
            // ISR status: only used with INTx, which we don't have.
            ISR => data.fill(0),
            DEVICE_CONFIG => self.device.read_config(offset - DEVICE_CONFIG, data),
            MSIX_TABLE => self.queues.msix.read(offset - MSIX_TABLE, data),
            MSIX_PBA => self.queues.msix.read_pba(offset - MSIX_PBA, data),
            _ => data.fill(0),
        }
    }

    fn bar_write(&mut self, bar: usize, offset: u64, data: &[u8]) -> io::Result<()> {
        if bar != BAR {
            return Ok(());
        }
        match offset & !0xfff {
            COMMON => return self.common_write(offset - COMMON, data),
            NOTIFY => return self.notify(offset - NOTIFY),
            MSIX_TABLE => return self.queues.msix.write(offset - MSIX_TABLE, data),
            _ => {} // The device configuration is read-only for the devices we have.
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    pub type Sent = Arc<Mutex<Vec<(u64, u32)>>>;

    pub fn recorder() -> (MsiSender, Sent) {
        let sent = Sent::default();
        let log = sent.clone();
        let send = move |addr, data| {
            log.lock().unwrap().push((addr, data));
            Ok(())
        };
        (Box::new(send), sent)
    }

    struct Null;

    impl VirtioDevice for Null {
        const TYPE: u16 = 3;
        const CLASS: u32 = 0x07_80_00;
        const QUEUES: usize = 2;
        fn features(&self) -> u64 {
            1
        }
        fn read_config(&self, offset: u64, data: &mut [u8]) {
            data.fill(offset as u8);
        }
        fn notify(&mut self, index: usize, queues: &mut Queues) -> io::Result<()> {
            while let Some(chain) = queues.pop(index) {
                queues.push(index, chain.head, 0);
            }
            queues.interrupt(index)
        }
    }

    pub fn write(dev: &mut impl PciDevice, offset: u64, value: u64, width: usize) {
        dev.bar_write(BAR, offset, &value.to_le_bytes()[..width]).unwrap();
    }

    pub fn read(dev: &mut impl PciDevice, offset: u64, width: usize) -> u64 {
        let mut b = [0u8; 8];
        dev.bar_read(BAR, offset, &mut b[..width]);
        u64::from_le_bytes(b)
    }

    /// Does what Linux's virtio_pci_modern does to bring a device up, with the queues at the
    /// addresses `queue::tests` uses for queue 0.
    pub fn bring_up<D: VirtioDevice>(dev: &mut VirtioPci<D>) {
        dev.config_write(dev.msix_cap + 2, &(MSIX_ENABLE | MSIX_FUNCTION_MASK).to_le_bytes())
            .unwrap();
        for v in 0..dev.queues.msix.table.len() as u64 {
            write(dev, MSIX_TABLE + 16 * v, 0xfee0_0000, 4);
            write(dev, MSIX_TABLE + 16 * v + 8, 0x40 + v, 4);
            write(dev, MSIX_TABLE + 16 * v + 12, 0, 4);
        }
        dev.config_write(dev.msix_cap + 2, &MSIX_ENABLE.to_le_bytes()).unwrap();
        write(dev, COMMON + 0x14, 0, 1);
        write(dev, COMMON + 0x14, 1 | 2, 1);
        write(dev, COMMON + 0x08, 1, 4);
        write(dev, COMMON + 0x0c, 1, 4);
        write(dev, COMMON + 0x08, 0, 4);
        write(dev, COMMON + 0x0c, dev.device.features() & 0xffff_ffff, 4);
        write(dev, COMMON + 0x14, 1 | 2 | 8, 1);
        assert_eq!(read(dev, COMMON + 0x14, 1), 1 | 2 | 8);
        write(dev, COMMON + 0x10, 0, 2);
        for q in 0..D::QUEUES as u64 {
            let base = 0x10000 * q;
            write(dev, COMMON + 0x16, q, 2);
            write(dev, COMMON + 0x18, 4, 2);
            write(dev, COMMON + 0x1a, q + 1, 2);
            assert_eq!(read(dev, COMMON + 0x1a, 2), q + 1);
            for (field, addr) in [
                (0x20, queue::tests::DESC),
                (0x28, queue::tests::AVAIL),
                (0x30, queue::tests::USED),
            ] {
                write(dev, COMMON + field, (base + addr) & 0xffff_ffff, 4);
                write(dev, COMMON + field + 4, (base + addr) >> 32, 4);
            }
            write(dev, COMMON + 0x1c, 1, 2);
        }
        write(dev, COMMON + 0x14, 1 | 2 | 8 | 4, 1);
    }

    fn null() -> (VirtioPci<Null>, Sent) {
        let (send, sent) = recorder();
        (VirtioPci::new(Null, GuestMemory::new(0x20000).unwrap(), send), sent)
    }

    #[test]
    fn has_the_capabilities_linux_looks_for() {
        let (dev, _) = null();
        let c = &dev.config;
        assert_eq!((c.u16_at(0), c.u16_at(2)), (0x1af4, 0x1043));
        let mut at = usize::from(c.u16_at(crate::pci::CAPABILITIES) as u8);
        let mut found = Vec::new();
        while at != 0 {
            let mut cap = [0u8; 4];
            c.read(at, &mut cap);
            found.push(if cap[0] == CAP_VENDOR { cap[3] } else { cap[0] });
            at = usize::from(cap[1]);
        }
        assert_eq!(found, [CFG_COMMON, CFG_NOTIFY, CFG_ISR, CFG_DEVICE, CAP_MSIX]);
    }

    /// A device with a shared memory region, which is all it has.
    struct Shared;

    impl VirtioDevice for Shared {
        const TYPE: u16 = 16;
        const CLASS: u32 = 0x03_80_00;
        const QUEUES: usize = 1;
        fn features(&self) -> u64 {
            0
        }
        fn read_config(&self, _offset: u64, data: &mut [u8]) {
            data.fill(0);
        }
        fn notify(&mut self, _index: usize, _queues: &mut Queues) -> io::Result<()> {
            Ok(())
        }
        fn shared_memory(&self) -> Option<(u8, u64)> {
            Some((1, 8 << 30))
        }
    }

    #[test]
    fn offers_a_shared_memory_region_in_a_64_bit_bar() {
        let (send, _) = recorder();
        let mut dev = VirtioPci::new(Shared, GuestMemory::new(0x20000).unwrap(), send);
        let c = &dev.config;
        let mut at = usize::from(c.u16_at(crate::pci::CAPABILITIES) as u8);
        let mut cap = [0u8; 24];
        while at != 0 {
            c.read(at, &mut cap);
            if cap[0] == CAP_VENDOR && cap[3] == CFG_SHARED_MEMORY {
                break;
            }
            at = usize::from(cap[1]);
        }
        assert_ne!(at, 0, "no shared memory capability");
        // Length 24, BAR 2, shared memory id 1, offset 0, length 8 GiB in two halves.
        assert_eq!((cap[2], cap[4], cap[5]), (24, SHM_BAR as u8, 1));
        let words: Vec<u32> =
            cap[8..24].chunks(4).map(|w| u32::from_le_bytes(w.try_into().unwrap())).collect();
        assert_eq!(words, [0, 0, 0, 2]);
        assert!(c.bar_is_64(SHM_BAR));
        dev.config.set_bar_address(SHM_BAR, crate::pci::HIGH_MMIO_BASE);
        dev.config_write(crate::pci::COMMAND, &[crate::pci::COMMAND_MEMORY as u8]).unwrap();
        assert_eq!(dev.shared_memory_address(), Some(crate::pci::HIGH_MMIO_BASE));
        // Nothing mapped: zeros, and writes go nowhere; the first BAR is unaffected.
        let mut b = [0xaa; 4];
        dev.bar_read(SHM_BAR, 0, &mut b);
        assert_eq!(b, [0; 4]);
        dev.bar_write(SHM_BAR, COMMON, &[0xff]).unwrap();
        assert_eq!(read(&mut dev, COMMON + 0x14, 1), 0, "status untouched");
    }

    #[test]
    fn negotiates_features_and_rejects_unknown_ones() {
        let (mut dev, _) = null();
        write(&mut dev, COMMON, 1, 4);
        assert_eq!(read(&mut dev, COMMON + 4, 4), 1); // F_VERSION_1 is bit 32.
        write(&mut dev, COMMON, 0, 4);
        assert_eq!(read(&mut dev, COMMON + 4, 4), 1);
        write(&mut dev, COMMON + 0x0c, 0b11, 4); // Bit 1 was never offered.
        write(&mut dev, COMMON + 0x08, 1, 4);
        write(&mut dev, COMMON + 0x0c, 1, 4);
        write(&mut dev, COMMON + 0x14, 8, 1);
        assert_eq!(read(&mut dev, COMMON + 0x14, 1), 0);
        write(&mut dev, COMMON + 0x08, 0, 4);
        write(&mut dev, COMMON + 0x0c, 1, 4);
        write(&mut dev, COMMON + 0x14, 8, 1);
        assert_eq!(read(&mut dev, COMMON + 0x14, 1), 8);
    }

    #[test]
    fn queue_registers_follow_queue_select() {
        let (mut dev, _) = null();
        assert_eq!(read(&mut dev, COMMON + 0x12, 2), 2);
        write(&mut dev, COMMON + 0x16, 1, 2);
        assert_eq!(read(&mut dev, COMMON + 0x18, 2), 256);
        write(&mut dev, COMMON + 0x18, 100, 2); // Not a power of two.
        assert_eq!(read(&mut dev, COMMON + 0x18, 2), 256);
        write(&mut dev, COMMON + 0x18, 64, 2);
        write(&mut dev, COMMON + 0x20, 0x1234_5678, 4);
        write(&mut dev, COMMON + 0x24, 0x9, 4);
        assert_eq!(read(&mut dev, COMMON + 0x20, 8), 0x9_1234_5678);
        assert_eq!(read(&mut dev, COMMON + 0x1e, 2), 1);
        write(&mut dev, COMMON + 0x1a, 7, 2); // Beyond the table.
        assert_eq!(read(&mut dev, COMMON + 0x1a, 2), u64::from(NO_VECTOR));
        write(&mut dev, COMMON + 0x16, 2, 2); // No such queue.
        assert_eq!(read(&mut dev, COMMON + 0x18, 2), 0);
        write(&mut dev, COMMON + 0x16, 0, 2);
        assert_eq!(read(&mut dev, COMMON + 0x18, 2), 256);
        write(&mut dev, COMMON + 0x14, 0, 1);
        write(&mut dev, COMMON + 0x16, 1, 2);
        assert_eq!(read(&mut dev, COMMON + 0x18, 2), 256, "reset restores the queue");
    }

    #[test]
    fn notify_uses_buffers_and_interrupts_through_msix() {
        let (mut dev, sent) = null();
        bring_up(&mut dev);
        let mut driver = queue::tests::Driver::new(4);
        let head = driver.offer(dev.queues.memory(), &[(0x8000, 4, false)]);
        write(&mut dev, NOTIFY, 0, 2);
        assert_eq!(driver.used(&dev.queues.mem), (1, vec![(u32::from(head), 0)]));
        assert_eq!(*sent.lock().unwrap(), vec![(0xfee0_0000, 0x41)]);
    }

    #[test]
    fn masked_vectors_stay_pending_until_unmasked() {
        let (mut dev, sent) = null();
        bring_up(&mut dev);
        write(&mut dev, MSIX_TABLE + 16 + 12, 1, 4);
        let mut driver = queue::tests::Driver::new(4);
        driver.offer(dev.queues.memory(), &[(0x8000, 4, false)]);
        write(&mut dev, NOTIFY, 0, 2);
        assert!(sent.lock().unwrap().is_empty());
        assert_eq!(read(&mut dev, MSIX_PBA, 1), 0b10);
        write(&mut dev, MSIX_TABLE + 16 + 12, 0, 4);
        assert_eq!(*sent.lock().unwrap(), vec![(0xfee0_0000, 0x41)]);
        assert_eq!(read(&mut dev, MSIX_PBA, 1), 0);
    }

    #[test]
    fn a_bad_queue_asks_for_a_reset() {
        let (mut dev, _) = null();
        bring_up(&mut dev);
        dev.queues.memory().write(queue::tests::AVAIL + 2, &9u16.to_le_bytes()).unwrap();
        write(&mut dev, NOTIFY, 0, 2);
        assert_eq!(read(&mut dev, COMMON + 0x14, 1) as u8 & STATUS_NEEDS_RESET, STATUS_NEEDS_RESET);
        write(&mut dev, COMMON + 0x14, 0, 1);
        assert_eq!(read(&mut dev, COMMON + 0x14, 1), 0);
    }
}
