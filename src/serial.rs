//! A 16550A UART on COM1, good enough for the Linux kernel console and an interactive shell.
//!
//! Transmitted bytes go straight to the output, so the transmitter is always empty. Received bytes
//! wait in a FIFO. The device only computes its interrupt line level (`irq_level`); the VM wires
//! that to IRQ 4.
//!
//! Eight ports below the UART sit the registers of an RSA board, which adds a 2048-byte FIFO. A
//! 16550A's driver sends at most 16 bytes per "transmitter empty" interrupt, and each interrupt
//! costs three status reads, each a VM exit; told to look for RSA (`8250_base.probe_rsa=0x3f8`),
//! Linux finds it and sends up to 2048. Only the registers Linux uses do anything: turning the
//! FIFO on and off, resetting it, and the status register. The FIFO's own interrupts are left
//! out, as Linux never enables them.

use std::collections::VecDeque;
use std::io::{self, Write};

pub const COM1: u16 = 0x3f8;
pub const COM1_IRQ: u32 = 4;
pub const PORT_COUNT: u16 = 8;
/// The RSA registers: mode select, interrupt enable, status / FIFO reset, timer interval, timer
/// control. Linux finds them at the UART's base minus 8.
pub const RSA_BASE: u16 = COM1 - 8;
/// The kernel option that has Linux probe COM1 for RSA. Kernels without RSA support ignore it.
pub const LINUX_PROBE_RSA: &str = "8250_base.probe_rsa=0x3f8";

const IER_RX: u8 = 0x01;
const IER_THR_EMPTY: u8 = 0x02;
const IIR_NONE: u8 = 0x01;
const IIR_THR_EMPTY: u8 = 0x02;
const IIR_RX: u8 = 0x04;
const IIR_FIFOS_ON: u8 = 0xc0;
const FCR_ENABLE: u8 = 0x01;
const FCR_CLEAR_RX: u8 = 0x02;
const LCR_DLAB: u8 = 0x80;
const MCR_OUT2: u8 = 0x08;
const MCR_LOOPBACK: u8 = 0x10;
const LSR_DATA_READY: u8 = 0x01;
/// Transmit holding register empty and transmitter empty: always ready to send.
const LSR_IDLE: u8 = 0x60;
/// DCD, DSR and CTS asserted, as if a terminal were attached.
const MSR_CONNECTED: u8 = 0xb0;
/// Far more than a real 16550's 16 bytes, so pasted input survives while the guest catches up.
const RX_CAPACITY: usize = 4096;
const RSA_MSR: u16 = 0;
const RSA_SRR_FRR: u16 = 2;
/// Mode select: the bits a board has (swap, FIFO, flow control, interrupt type).
const RSA_MSR_BITS: u8 = 0x1d;
/// Status: the transmit FIFO is empty, so neither half full nor full.
const RSA_SRR_TX_IDLE: u8 = 0x06;
const RSA_SRR_RX_NOT_EMPTY: u8 = 0x08;
const RSA_SRR_RX_NOT_HALF_FULL: u8 = 0x10;
const RSA_SRR_RX_NOT_FULL: u8 = 0x20;

pub struct Serial<W: Write> {
    out: W,
    rx: VecDeque<u8>,
    ier: u8,
    lcr: u8,
    mcr: u8,
    scr: u8,
    divisor: [u8; 2],
    fifos: bool,
    /// The RSA mode select register.
    rsa_mode: u8,
    /// The "transmitter empty" interrupt condition: set when the holding register empties (at once,
    /// here), cleared by reading IIR while it is the reported source.
    thr_empty: bool,
    /// Output written since the last flush.
    unflushed: bool,
}

impl<W: Write> Serial<W> {
    pub fn new(out: W) -> Self {
        Self {
            out,
            rx: VecDeque::new(),
            ier: 0,
            lcr: 0,
            mcr: 0,
            scr: 0,
            divisor: [0x0c, 0],
            fifos: false,
            rsa_mode: 0,
            thr_empty: false,
            unflushed: false,
        }
    }

    pub fn covers(port: u16) -> bool {
        (RSA_BASE..COM1 + PORT_COUNT).contains(&port)
    }

    pub fn output(&self) -> &W {
        &self.out
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.unflushed = false;
        self.out.flush()
    }

    fn dlab(&self) -> bool {
        self.lcr & LCR_DLAB != 0
    }

    fn loopback(&self) -> bool {
        self.mcr & MCR_LOOPBACK != 0
    }

    /// Queues bytes from the outside world and returns how many fit.
    pub fn receive(&mut self, data: &[u8]) -> usize {
        // In loopback mode the receiver is cut off from the outside.
        if self.loopback() {
            return 0;
        }
        let n = data.len().min(RX_CAPACITY - self.rx.len());
        self.rx.extend(&data[..n]);
        n
    }

    /// Whether the UART is asserting its interrupt line. On a PC, OUT2 gates the line.
    pub fn irq_level(&self) -> bool {
        self.pending() != IIR_NONE && self.mcr & MCR_OUT2 != 0
    }

    /// The highest-priority pending interrupt, as IIR reports it.
    fn pending(&self) -> u8 {
        if self.ier & IER_RX != 0 && !self.rx.is_empty() {
            IIR_RX
        } else if self.ier & IER_THR_EMPTY != 0 && self.thr_empty {
            IIR_THR_EMPTY
        } else {
            IIR_NONE
        }
    }

    pub fn write(&mut self, port: u16, value: u8) -> io::Result<()> {
        if port < COM1 {
            self.write_rsa(port - RSA_BASE, value);
            return Ok(());
        }
        match port - COM1 {
            0 if self.dlab() => self.divisor[0] = value,
            0 => {
                if self.loopback() {
                    if self.rx.len() < RX_CAPACITY {
                        self.rx.push_back(value);
                    }
                } else {
                    self.out.write_all(&[value])?;
                    self.unflushed = true;
                }
                self.thr_empty = true;
            }
            1 if self.dlab() => self.divisor[1] = value,
            1 => {
                // A prompt has no newline to flush it. Linux writes IER when its transmit queue
                // runs dry (clearing THRI) and after each console message, so flush then: once
                // per burst, not per byte.
                if self.unflushed {
                    self.flush()?;
                }
                // Enabling the interrupt while the transmitter is already empty raises it.
                if value & IER_THR_EMPTY != 0 && self.ier & IER_THR_EMPTY == 0 {
                    self.thr_empty = true;
                }
                self.ier = value & 0x0f;
            }
            2 => {
                self.fifos = value & FCR_ENABLE != 0;
                if value & FCR_CLEAR_RX != 0 {
                    self.rx.clear();
                }
            }
            3 => self.lcr = value,
            4 => self.mcr = value & 0x1f,
            7 => self.scr = value,
            _ => {} // The read-only LSR and MSR.
        }
        Ok(())
    }

    pub fn read(&mut self, port: u16) -> u8 {
        if port < COM1 {
            return self.read_rsa(port - RSA_BASE);
        }
        match port - COM1 {
            0 if self.dlab() => self.divisor[0],
            0 => self.rx.pop_front().unwrap_or(0),
            1 if self.dlab() => self.divisor[1],
            1 => self.ier,
            2 => {
                let iir = self.pending();
                if iir == IIR_THR_EMPTY {
                    self.thr_empty = false;
                }
                if self.fifos { iir | IIR_FIFOS_ON } else { iir }
            }
            3 => self.lcr,
            4 => self.mcr,
            5 => LSR_IDLE | if self.rx.is_empty() { 0 } else { LSR_DATA_READY },
            6 if self.loopback() => self.loopback_msr(),
            6 => MSR_CONNECTED,
            7 => self.scr,
            _ => 0xff,
        }
    }

    fn write_rsa(&mut self, offset: u16, value: u8) {
        match offset {
            RSA_MSR => self.rsa_mode = value & RSA_MSR_BITS,
            // Linux writes 0 here to reset the FIFO; the transmit side is always empty already.
            RSA_SRR_FRR => self.rx.clear(),
            _ => {} // The interrupt enable and timer registers, for interrupts we never raise.
        }
    }

    fn read_rsa(&self, offset: u16) -> u8 {
        match offset {
            RSA_MSR => self.rsa_mode,
            RSA_SRR_FRR => {
                let rx = self.rx.len();
                let mut srr = RSA_SRR_TX_IDLE;
                if rx > 0 {
                    srr |= RSA_SRR_RX_NOT_EMPTY;
                }
                if rx < RX_CAPACITY / 2 {
                    srr |= RSA_SRR_RX_NOT_HALF_FULL;
                }
                if rx < RX_CAPACITY {
                    srr |= RSA_SRR_RX_NOT_FULL;
                }
                srr
            }
            _ => 0,
        }
    }

    /// In loopback mode the modem outputs (DTR, RTS, OUT1, OUT2) feed the modem inputs.
    fn loopback_msr(&self) -> u8 {
        let m = self.mcr;
        ((m & 0x01) << 5) | ((m & 0x02) << 3) | ((m & 0x04) << 4) | ((m & 0x08) << 4)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mode select: the external FIFO is on.
    const RSA_MSR_FIFO: u8 = 0x04;

    fn uart() -> Serial<Vec<u8>> {
        Serial::new(Vec::new())
    }

    #[test]
    fn transmits_bytes() {
        let mut s = uart();
        for b in b"ok\n" {
            s.write(COM1, *b).unwrap();
        }
        assert_eq!(s.output(), b"ok\n");
        assert_eq!(s.read(COM1 + 5), LSR_IDLE);
    }

    /// Counts flushes, so tests can see when output reaches the terminal.
    #[derive(Default)]
    struct Flushes(usize);

    impl Write for Flushes {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0 += 1;
            Ok(())
        }
    }

    #[test]
    fn flushes_once_the_driver_stops_transmitting() {
        let mut s = Serial::new(Flushes::default());
        s.write(COM1 + 1, IER_THR_EMPTY).unwrap();
        for b in b"$ " {
            s.write(COM1, *b).unwrap();
        }
        assert_eq!(s.output().0, 0, "bytes of one burst are not flushed one by one");
        s.write(COM1 + 1, 0).unwrap();
        assert_eq!(s.output().0, 1, "clearing THRI flushes the prompt");
        s.write(COM1 + 1, IER_THR_EMPTY).unwrap();
        assert_eq!(s.output().0, 1, "nothing new to flush");
    }

    #[test]
    fn dlab_switches_to_divisor() {
        let mut s = uart();
        s.write(COM1 + 3, LCR_DLAB).unwrap();
        s.write(COM1, 0x01).unwrap();
        s.write(COM1 + 1, 0x02).unwrap();
        assert_eq!((s.read(COM1), s.read(COM1 + 1)), (0x01, 0x02));
        s.write(COM1 + 3, 0x03).unwrap();
        assert!(s.output().is_empty());
        assert_eq!(s.read(COM1 + 1), 0);
    }

    #[test]
    fn passes_linux_probes() {
        let mut s = uart();
        s.write(COM1 + 7, 0xa5).unwrap();
        assert_eq!(s.read(COM1 + 7), 0xa5);
        s.write(COM1 + 1, 0xff).unwrap();
        assert_eq!(s.read(COM1 + 1), 0x0f);
        // FIFO detection: enabling FIFOs must show up in IIR's top bits, as on a 16550A.
        s.write(COM1 + 2, FCR_ENABLE).unwrap();
        assert_eq!(s.read(COM1 + 2) & 0xc0, 0xc0);
        // Loopback test from the 8250 driver: RTS|OUT2 in, CTS|DCD expected out.
        s.write(COM1 + 4, MCR_LOOPBACK | 0x0a).unwrap();
        assert_eq!(s.read(COM1 + 6) & 0xf0, 0x90);
        s.write(COM1, b'x').unwrap();
        assert!(s.output().is_empty());
        assert_eq!(s.read(COM1), b'x');
    }

    #[test]
    fn thr_empty_interrupt_follows_linux_startup_test() {
        // serial8250_do_startup enables THRI twice and expects IIR to report it both times;
        // otherwise it flags the port as UART_BUG_THRE and falls back to a polling timer.
        let mut s = uart();
        s.write(COM1 + 4, MCR_OUT2).unwrap();
        s.write(COM1 + 1, IER_THR_EMPTY).unwrap();
        assert!(s.irq_level());
        assert_eq!(s.read(COM1 + 2), IIR_THR_EMPTY);
        assert!(!s.irq_level(), "reading IIR clears the THRE condition");
        s.write(COM1 + 1, 0).unwrap();
        s.write(COM1 + 1, IER_THR_EMPTY).unwrap();
        assert_eq!(s.read(COM1 + 2), IIR_THR_EMPTY);
        // Each transmitted byte empties the holding register again.
        s.write(COM1, b'a').unwrap();
        assert!(s.irq_level());
    }

    #[test]
    fn received_bytes_raise_rx_interrupt_until_drained() {
        let mut s = uart();
        s.write(COM1 + 1, IER_RX).unwrap();
        assert_eq!(s.receive(b"hi"), 2);
        assert!(!s.irq_level(), "OUT2 gates the interrupt line");
        s.write(COM1 + 4, MCR_OUT2).unwrap();
        assert!(s.irq_level());
        assert_eq!(s.read(COM1 + 2), IIR_RX);
        assert_eq!(s.read(COM1 + 5) & LSR_DATA_READY, LSR_DATA_READY);
        assert_eq!((s.read(COM1), s.read(COM1)), (b'h', b'i'));
        assert_eq!(s.read(COM1 + 5) & LSR_DATA_READY, 0);
        assert!(!s.irq_level());
        assert_eq!(s.read(COM1 + 2), IIR_NONE);
    }

    #[test]
    fn rx_interrupt_outranks_thr_empty() {
        let mut s = uart();
        s.write(COM1 + 4, MCR_OUT2).unwrap();
        s.write(COM1 + 1, IER_RX | IER_THR_EMPTY).unwrap();
        s.receive(b"k");
        assert_eq!(s.read(COM1 + 2), IIR_RX);
        s.read(COM1);
        assert_eq!(s.read(COM1 + 2), IIR_THR_EMPTY);
    }

    #[test]
    fn rx_fifo_is_bounded_and_clearable() {
        let mut s = uart();
        assert_eq!(s.receive(&vec![0; RX_CAPACITY + 10]), RX_CAPACITY);
        assert_eq!(s.receive(b"x"), 0);
        s.write(COM1 + 2, FCR_ENABLE | FCR_CLEAR_RX).unwrap();
        assert_eq!(s.read(COM1 + 5) & LSR_DATA_READY, 0);
    }

    #[test]
    fn rsa_fifo_turns_on_as_linux_enables_it() {
        // __rsa_enable: read the mode, set the FIFO bit, and read it back to see it stuck.
        let mut s = uart();
        let mode = s.read(RSA_BASE);
        assert_eq!(mode & RSA_MSR_FIFO, 0);
        s.write(RSA_BASE, mode | RSA_MSR_FIFO).unwrap();
        assert_eq!(s.read(RSA_BASE) & RSA_MSR_FIFO, RSA_MSR_FIFO);
        s.write(RSA_BASE, 0xff).unwrap();
        assert_eq!(s.read(RSA_BASE), RSA_MSR_BITS, "only the board's mode bits latch");
        assert!(s.output().is_empty(), "RSA registers are not the UART's");
    }

    #[test]
    fn rsa_status_and_reset_follow_the_receive_fifo() {
        let mut s = uart();
        assert_eq!(s.read(RSA_BASE + 2), 0x36, "everything empty");
        s.receive(b"ab");
        assert_eq!(s.read(RSA_BASE + 2) & RSA_SRR_RX_NOT_EMPTY, RSA_SRR_RX_NOT_EMPTY);
        s.write(RSA_BASE + 2, 0).unwrap();
        assert_eq!(s.read(COM1 + 5) & LSR_DATA_READY, 0, "resetting the FIFO drops input");
    }

    #[test]
    fn covers_com1_and_its_rsa_registers() {
        assert!(Serial::<Vec<u8>>::covers(0x3f0));
        assert!(Serial::<Vec<u8>>::covers(0x3f8));
        assert!(Serial::<Vec<u8>>::covers(0x3ff));
        assert!(!Serial::<Vec<u8>>::covers(0x3ef));
        assert!(!Serial::<Vec<u8>>::covers(0x400));
        assert!(!Serial::<Vec<u8>>::covers(0x2f8));
    }
}
