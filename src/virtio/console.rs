//! A virtio console (device type 3) with one port, which Linux makes `hvc0`.
//!
//! Output costs one notification per buffer the driver queues, which for a tty write is up to a
//! page (a line, in practice, as the tty layer writes each newline on its own), where a UART
//! costs a VM exit for every byte (or every few bytes, with KVM's help). The driver spins until
//! each buffer comes back before it sends the next, with interrupts off.
//!
//! Input arrives from another thread and is copied into receive buffers as soon as the driver
//! has some; until then it waits here, up to a limit.
//!
//! The terminal's size is in the configuration (`F_SIZE`). Linux reads it at the end of probe
//! and again on each configuration change interrupt, and passes it on to the tty, which tells
//! the foreground program with SIGWINCH.

use std::collections::VecDeque;
use std::io::{self, Write};

use super::{Queues, VirtioDevice};

const RX: usize = 0;
const TX: usize = 1;
/// Input that may wait for receive buffers, as much as the UART's FIFO holds.
const PENDING_CAPACITY: usize = 4096;
/// The configuration's `cols` and `rows` are valid.
const F_SIZE: u64 = 1 << 0;

/// The kernel options that make the virtio console Linux's console. Boot messages from before
/// the PCI bus is up go to COM1 through `earlycon`, which stops once `hvc0` takes over.
pub const LINUX_CONSOLE: &str = "earlycon=uart8250,io,0x3f8 console=hvc0";

pub struct Console<W: Write> {
    out: W,
    pending: VecDeque<u8>,
    /// Columns and rows; zero when unknown, which Linux takes as "no size".
    size: (u16, u16),
}

impl<W: Write> Console<W> {
    pub fn new(out: W) -> Self {
        Self { out, pending: VecDeque::new(), size: (0, 0) }
    }

    pub fn output(&self) -> &W {
        &self.out
    }

    /// Sets the terminal size, in columns and rows. Returns whether it changed, in which case
    /// the driver needs a configuration change interrupt.
    pub fn set_size(&mut self, cols: u16, rows: u16) -> bool {
        let changed = self.size != (cols, rows);
        self.size = (cols, rows);
        changed
    }

    /// Queues input for the guest and returns how much fit; copies what it can into receive
    /// buffers now if the driver is `ready`.
    pub fn receive(&mut self, data: &[u8], queues: &mut Queues, ready: bool) -> io::Result<usize> {
        let n = data.len().min(PENDING_CAPACITY - self.pending.len());
        self.pending.extend(&data[..n]);
        if ready {
            self.deliver(queues)?;
        }
        Ok(n)
    }

    fn deliver(&mut self, queues: &mut Queues) -> io::Result<()> {
        let mut used = false;
        while !self.pending.is_empty() {
            let Some(chain) = queues.pop(RX) else { break };
            let (a, b) = self.pending.as_slices();
            let data = if a.is_empty() { b } else { a };
            let written = chain.write_all(queues.memory(), data).unwrap_or(0);
            self.pending.drain(..written);
            queues.push(RX, chain.head, written as u32);
            used = true;
        }
        if used { queues.interrupt(RX) } else { Ok(()) }
    }

    /// Writes out the driver's buffers and gives them back, even if the output fails: the driver
    /// waits for each one, with interrupts off. The first error is returned after.
    fn transmit(&mut self, queues: &mut Queues) -> io::Result<()> {
        let mut used = false;
        let mut result = Ok(());
        while let Some(chain) = queues.pop(TX) {
            // A buffer outside RAM is the driver's bug; drop it, but give the chain back.
            if let (Ok(()), Ok(data)) = (&result, chain.read_all(queues.memory())) {
                result = self.out.write_all(&data);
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

impl<W: Write> VirtioDevice for Console<W> {
    const TYPE: u16 = 3;
    /// Simple communication controller, other.
    const CLASS: u32 = 0x07_80_00;
    const QUEUES: usize = 2;

    fn features(&self) -> u64 {
        F_SIZE
    }

    /// cols and rows (u16 each), then max_nr_ports and emerg_wr (u32 each), which stay zero as
    /// the features that give them meaning aren't offered.
    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let mut config = [0u8; 12];
        config[0..2].copy_from_slice(&self.size.0.to_le_bytes());
        config[2..4].copy_from_slice(&self.size.1.to_le_bytes());
        for (i, b) in data.iter_mut().enumerate() {
            *b = usize::try_from(offset).ok().and_then(|o| config.get(o + i)).copied().unwrap_or(0);
        }
    }

    fn notify(&mut self, index: usize, queues: &mut Queues) -> io::Result<()> {
        match index {
            TX => self.transmit(queues),
            // New receive buffers: input may be waiting for them.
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

    fn console() -> (VirtioPci<Console<Vec<u8>>>, super::super::tests::Sent) {
        let (send, sent) = recorder();
        let mut dev =
            VirtioPci::new(Console::new(Vec::new()), GuestMemory::new(0x20000).unwrap(), send);
        bring_up(&mut dev);
        (dev, sent)
    }

    #[test]
    fn transmits_buffers_to_the_output() {
        let (mut dev, sent) = console();
        // `bring_up` put queue 1's rings 64 KiB above queue 0's.
        let mut tx = Driver::at(4, 0x10000);
        let mem = dev.queues.memory();
        mem.write(0x18000, b"hello, ").unwrap();
        mem.write(0x18100, b"world\n").unwrap();
        tx.offer(mem, &[(0x18000, 7, false), (0x18100, 6, false)]);
        write(&mut dev, NOTIFY + 4, 1, 2);
        assert_eq!(dev.device().output(), b"hello, world\n");
        assert_eq!(tx.used(&dev.queues.mem).0, 1);
        assert_eq!(*sent.lock().unwrap(), vec![(0xfee0_0000, 0x42)]);
    }

    #[test]
    fn input_waits_for_receive_buffers() {
        let (mut dev, sent) = console();
        let n = dev.with_queues(|c, q, ready| c.receive(b"ls\r", q, ready)).unwrap();
        assert_eq!(n, 3);
        assert!(sent.lock().unwrap().is_empty());
        let mut rx = Driver::new(4);
        let head = rx.offer(dev.queues.memory(), &[(0x8000, 2, true)]);
        rx.offer(dev.queues.memory(), &[(0x8100, 64, true)]);
        write(&mut dev, NOTIFY, 0, 2);
        let mut buf = [0u8; 3];
        dev.queues.memory().read(0x8000, &mut buf[..2]).unwrap();
        dev.queues.memory().read(0x8100, &mut buf[2..]).unwrap();
        assert_eq!(&buf, b"ls\r");
        assert_eq!(
            rx.used(&dev.queues.mem).1,
            vec![(u32::from(head), 2), (u32::from(head) + 1, 1)]
        );
        assert_eq!(*sent.lock().unwrap(), vec![(0xfee0_0000, 0x41)]);
    }

    #[test]
    fn reports_the_size_and_interrupts_when_it_changes() {
        let (send, sent) = recorder();
        let mut dev =
            VirtioPci::new(Console::new(Vec::new()), GuestMemory::new(0x20000).unwrap(), send);
        // Before the driver is ready the size is just there for it to read.
        dev.change_config(|c| c.set_size(100, 30)).unwrap();
        assert!(sent.lock().unwrap().is_empty());
        bring_up(&mut dev);
        assert_eq!(read(&mut dev, COMMON + 4, 4) & 1, 1, "F_SIZE is offered");
        let config = |dev: &mut VirtioPci<_>| {
            (
                read(dev, DEVICE_CONFIG, 2),
                read(dev, DEVICE_CONFIG + 2, 2),
                read(dev, DEVICE_CONFIG + 4, 8),
            )
        };
        assert_eq!(config(&mut dev), (100, 30, 0));
        let generation = read(&mut dev, COMMON + 0x15, 1);

        dev.change_config(|c| c.set_size(77, 22)).unwrap();
        assert_eq!(config(&mut dev), (77, 22, 0));
        assert_ne!(read(&mut dev, COMMON + 0x15, 1), generation);
        // Vector 0, the one `bring_up` gave configuration changes.
        assert_eq!(*sent.lock().unwrap(), vec![(0xfee0_0000, 0x40)]);
        dev.change_config(|c| c.set_size(77, 22)).unwrap();
        assert_eq!(sent.lock().unwrap().len(), 1, "no interrupt without a change");
    }

    #[test]
    fn pending_input_is_bounded() {
        let (mut dev, _) = console();
        let big = vec![b'x'; PENDING_CAPACITY + 10];
        assert_eq!(dev.with_queues(|c, q, r| c.receive(&big, q, r)).unwrap(), PENDING_CAPACITY);
        assert_eq!(dev.with_queues(|c, q, r| c.receive(b"y", q, r)).unwrap(), 0);
    }
}
