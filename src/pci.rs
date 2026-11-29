//! A PCI bus with configuration mechanism #1 (ports 0xcf8 and 0xcfc) and the firmware's one job:
//! giving each device's memory BARs an address, a 32-bit BAR in the hole below 4 GiB, a 64-bit
//! one far above RAM, where there's room for gigabytes (a GPU's window onto host memory).
//!
//! There is one bus, number 0, and each device is function 0 of its own slot. Slot 0 is a host
//! bridge: Linux looks for one before it trusts mechanism #1. Devices see BAR accesses through
//! `PciDevice`, already decoded to a BAR number and offset, and only while the guest has memory
//! decoding on in the command register.

use std::io;
use std::sync::{Arc, Mutex};

pub const CONFIG_ADDRESS: u16 = 0xcf8;
pub const CONFIG_DATA: u16 = 0xcfc;
/// Where BARs go: above the RAM below 4 GiB (`memory::LOW_RAM_END`), below the IOAPIC.
pub const MMIO_BASE: u64 = 0xe000_0000;
pub const MMIO_END: u64 = 0xfec0_0000;
/// Where 64-bit BARs go: above all the RAM a guest can have, below 1 TiB, which a guest's
/// physical addresses reach (any x86-64 CPU KVM runs on has at least 40 bits of them).
pub const HIGH_MMIO_BASE: u64 = 1 << 39;
pub const HIGH_MMIO_END: u64 = 1 << 40;
pub const CONFIG_SIZE: usize = 256;

pub const VENDOR_ID: usize = 0x00;
pub const DEVICE_ID: usize = 0x02;
pub const COMMAND: usize = 0x04;
pub const STATUS: usize = 0x06;
pub const REVISION: usize = 0x08;
pub const CLASS_PROG_IF: usize = 0x09;
pub const HEADER_TYPE: usize = 0x0e;
pub const BAR0: usize = 0x10;
pub const SUBSYSTEM_VENDOR_ID: usize = 0x2c;
pub const SUBSYSTEM_ID: usize = 0x2e;
pub const CAPABILITIES: usize = 0x34;
pub const INTERRUPT_LINE: usize = 0x3c;
pub const BAR_COUNT: usize = 6;
pub const COMMAND_MEMORY: u16 = 1 << 1;
const COMMAND_WRITABLE: u16 = 0x0547; // I/O, memory, bus master, parity, SERR, INTx disable.
const STATUS_CAPABILITIES: u16 = 1 << 4;
/// A memory BAR's low bits: 64 bits wide (the next BAR holds the high half), prefetchable.
const BAR_64: u32 = 0b10 << 1;
const BAR_PREFETCHABLE: u32 = 1 << 3;
const BAR_FLAGS: u32 = 0xf;
const FIRST_CAPABILITY: usize = 0x40;
const CONFIG_ENABLE: u32 = 1 << 31;
const SLOTS: usize = 32;

/// The Intel ID other VMMs give their host bridge, with no quirks attached in Linux.
const HOST_BRIDGE_VENDOR: u16 = 0x8086;
const HOST_BRIDGE_DEVICE: u16 = 0x0d57;
const CLASS_HOST_BRIDGE: u32 = 0x06_00_00;

/// One function's 256-byte configuration space: its bytes, and which bits the guest may change.
pub struct ConfigSpace {
    bytes: [u8; CONFIG_SIZE],
    writable: [u8; CONFIG_SIZE],
    bar_sizes: [u64; BAR_COUNT],
    /// Which BARs are 64-bit, each taking the BAR after it for its high half.
    wide: [bool; BAR_COUNT],
    next_capability: usize,
}

impl ConfigSpace {
    /// A type 0 header for `vendor:device` of `class` (base class, subclass, programming interface).
    pub fn new(vendor: u16, device: u16, class: u32, revision: u8) -> Self {
        let mut config = Self {
            bytes: [0; CONFIG_SIZE],
            writable: [0; CONFIG_SIZE],
            bar_sizes: [0; BAR_COUNT],
            wide: [false; BAR_COUNT],
            next_capability: FIRST_CAPABILITY,
        };
        config.set_u16(VENDOR_ID, vendor);
        config.set_u16(DEVICE_ID, device);
        config.bytes[REVISION] = revision;
        config.bytes[CLASS_PROG_IF..CLASS_PROG_IF + 3].copy_from_slice(&class.to_le_bytes()[..3]);
        config.set_u16(COMMAND, 0);
        config.writable[COMMAND..COMMAND + 2].copy_from_slice(&COMMAND_WRITABLE.to_le_bytes());
        // No legacy interrupt: devices here signal with MSI-X.
        config.bytes[INTERRUPT_LINE] = 0xff;
        config.writable[INTERRUPT_LINE] = 0xff;
        config
    }

    pub fn set_u16(&mut self, offset: usize, value: u16) {
        self.bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    pub fn u16_at(&self, offset: usize) -> u16 {
        u16::from_le_bytes([self.bytes[offset], self.bytes[offset + 1]])
    }

    pub fn u32_at(&self, offset: usize) -> u32 {
        u32::from_le_bytes(self.bytes[offset..offset + 4].try_into().expect("4 bytes"))
    }

    /// Declares BAR `bar` as 32-bit, non-prefetchable memory of `size` bytes, a power of two of
    /// at least 4 KiB (so it never shares a page with another BAR).
    pub fn add_memory_bar(&mut self, bar: usize, size: u64) {
        assert!(size.is_power_of_two() && (0x1000..=1 << 31).contains(&size), "BAR size {size:#x}");
        self.bar_sizes[bar] = size;
        let mask = !(size as u32 - 1);
        let at = BAR0 + 4 * bar;
        self.writable[at..at + 4].copy_from_slice(&mask.to_le_bytes());
    }

    /// Declares BARs `bar` and `bar + 1` as one 64-bit, prefetchable memory BAR of `size`
    /// bytes, a power of two of at least 4 KiB, which the bus places above RAM.
    pub fn add_memory_bar64(&mut self, bar: usize, size: u64) {
        assert!(bar + 1 < BAR_COUNT, "a 64-bit BAR takes two");
        assert!(size.is_power_of_two() && size >= 0x1000, "BAR size {size:#x}");
        self.bar_sizes[bar] = size;
        self.wide[bar] = true;
        let mask = !(size - 1);
        let at = BAR0 + 4 * bar;
        let low = (BAR_64 | BAR_PREFETCHABLE).to_le_bytes();
        self.bytes[at..at + 4].copy_from_slice(&low);
        self.writable[at..at + 4].copy_from_slice(&(mask as u32 & !BAR_FLAGS).to_le_bytes());
        self.writable[at + 4..at + 8].copy_from_slice(&((mask >> 32) as u32).to_le_bytes());
    }

    /// Whether BAR `bar` is 64-bit.
    pub fn bar_is_64(&self, bar: usize) -> bool {
        self.wide[bar]
    }

    /// Appends a capability with ID `id` and `body` (the bytes after ID and next pointer), and
    /// returns its offset. `writable` marks which bits of `body` the guest may change.
    pub fn add_capability(&mut self, id: u8, body: &[u8], writable: &[u8]) -> usize {
        assert_eq!(body.len(), writable.len());
        let at = self.next_capability;
        let len = 2 + body.len();
        assert!(at + len <= CONFIG_SIZE, "capabilities overflow config space");
        // Link from the header, or from the previous capability's next pointer.
        let link = if at == FIRST_CAPABILITY { CAPABILITIES } else { self.last_capability() + 1 };
        self.bytes[link] = at as u8;
        self.bytes[at] = id;
        self.bytes[at + 2..at + len].copy_from_slice(body);
        self.writable[at + 2..at + len].copy_from_slice(writable);
        let status = self.u16_at(STATUS) | STATUS_CAPABILITIES;
        self.set_u16(STATUS, status);
        self.next_capability = (at + len).next_multiple_of(4);
        at
    }

    fn last_capability(&self) -> usize {
        let mut at = usize::from(self.bytes[CAPABILITIES]);
        while self.bytes[at + 1] != 0 {
            at = usize::from(self.bytes[at + 1]);
        }
        at
    }

    pub fn read(&self, offset: usize, data: &mut [u8]) {
        for (i, byte) in data.iter_mut().enumerate() {
            *byte = self.bytes.get(offset + i).copied().unwrap_or(0xff);
        }
    }

    /// Applies a guest write, changing only the writable bits.
    pub fn write(&mut self, offset: usize, data: &[u8]) {
        for (i, &value) in data.iter().enumerate() {
            let Some(mask) = self.writable.get(offset + i).copied() else { break };
            let byte = &mut self.bytes[offset + i];
            *byte = (*byte & !mask) | (value & mask);
        }
    }

    pub fn bar_size(&self, bar: usize) -> u64 {
        self.bar_sizes[bar]
    }

    /// Sets a BAR's address, as firmware does before the OS starts.
    pub fn set_bar_address(&mut self, bar: usize, addr: u64) {
        let at = BAR0 + 4 * bar;
        let flags = self.u32_at(at) & BAR_FLAGS;
        if self.wide[bar] {
            self.bytes[at + 4..at + 8].copy_from_slice(&((addr >> 32) as u32).to_le_bytes());
        } else {
            assert!(addr >> 32 == 0, "a 32-bit BAR at {addr:#x}");
        }
        let low = (addr as u32 & !BAR_FLAGS) | flags;
        self.bytes[at..at + 4].copy_from_slice(&low.to_le_bytes());
    }

    /// Where memory BAR `bar` is, if the BAR exists and memory decoding is on.
    pub fn bar_address(&self, bar: usize) -> Option<u64> {
        let decoding = self.u16_at(COMMAND) & COMMAND_MEMORY != 0;
        let at = BAR0 + 4 * bar;
        let high = if self.wide[bar] { u64::from(self.u32_at(at + 4)) << 32 } else { 0 };
        (decoding && self.bar_sizes[bar] != 0)
            .then(|| high | u64::from(self.u32_at(at) & !BAR_FLAGS))
    }

    /// The BAR covering `gpa` and the offset into it, if memory decoding is on.
    pub fn decode(&self, gpa: u64) -> Option<(usize, u64)> {
        (0..BAR_COUNT).find_map(|bar| {
            let base = self.bar_address(bar)?;
            (base..base + self.bar_sizes[bar]).contains(&gpa).then(|| (bar, gpa - base))
        })
    }
}

/// A PCI function on the bus.
pub trait PciDevice {
    fn config(&self) -> &ConfigSpace;

    fn config_mut(&mut self) -> &mut ConfigSpace;

    /// A guest write to configuration space. Devices with capabilities that act on writes (MSI-X
    /// enable, say) override this, apply it with `ConfigSpace::write`, then react.
    fn config_write(&mut self, offset: usize, data: &[u8]) -> io::Result<()> {
        self.config_mut().write(offset, data);
        Ok(())
    }

    fn bar_read(&mut self, _bar: usize, _offset: u64, data: &mut [u8]) {
        data.fill(0xff);
    }

    fn bar_write(&mut self, _bar: usize, _offset: u64, _data: &[u8]) -> io::Result<()> {
        Ok(())
    }
}

struct HostBridge(ConfigSpace);

impl PciDevice for HostBridge {
    fn config(&self) -> &ConfigSpace {
        &self.0
    }

    fn config_mut(&mut self) -> &mut ConfigSpace {
        &mut self.0
    }
}

pub type SharedDevice = Arc<Mutex<dyn PciDevice + Send>>;

pub struct PciBus {
    /// The last value written to CONFIG_ADDRESS.
    address: u32,
    /// By slot number.
    devices: Vec<SharedDevice>,
    /// Where the next 32-bit BAR may start.
    next_mmio: u64,
    /// Where the next 64-bit BAR may start.
    next_high_mmio: u64,
}

impl Default for PciBus {
    fn default() -> Self {
        let bridge = HostBridge(ConfigSpace::new(
            HOST_BRIDGE_VENDOR,
            HOST_BRIDGE_DEVICE,
            CLASS_HOST_BRIDGE,
            0,
        ));
        Self {
            address: 0,
            devices: vec![Arc::new(Mutex::new(bridge))],
            next_mmio: MMIO_BASE,
            next_high_mmio: HIGH_MMIO_BASE,
        }
    }
}

fn lock(device: &SharedDevice) -> std::sync::MutexGuard<'_, dyn PciDevice + Send + 'static> {
    // A panic while holding the lock leaves at worst a half-done register access.
    device.lock().unwrap_or_else(|e| e.into_inner())
}

impl PciBus {
    /// Whether an access of `len` bytes at `port` is the bus's. CONFIG_ADDRESS only answers
    /// 32-bit accesses: byte accesses in its range reach other registers, such as the reset
    /// control at 0xcf9, or nothing.
    pub fn covers(port: u16, len: usize) -> bool {
        (port == CONFIG_ADDRESS && len == 4) || (CONFIG_DATA..CONFIG_DATA + 4).contains(&port)
    }

    /// Plugs `device` into the next free slot and places its BARs, as firmware would.
    pub fn add(&mut self, device: SharedDevice) {
        assert!(self.devices.len() < SLOTS, "the PCI bus is full");
        let mut guard = lock(&device);
        let config = guard.config_mut();
        for bar in 0..BAR_COUNT {
            let size = config.bar_size(bar);
            if size == 0 {
                continue;
            }
            let (next, end) = if config.bar_is_64(bar) {
                (&mut self.next_high_mmio, HIGH_MMIO_END)
            } else {
                (&mut self.next_mmio, MMIO_END)
            };
            let addr = next.next_multiple_of(size);
            assert!(addr + size <= end, "out of PCI memory space");
            config.set_bar_address(bar, addr);
            *next = addr + size;
        }
        drop(guard);
        self.devices.push(device);
    }

    /// The device CONFIG_ADDRESS selects and the register offset, if it selects one that exists.
    fn selected(&self, port: u16) -> Option<(&SharedDevice, usize)> {
        let a = self.address;
        let (bus, slot, function) = ((a >> 16) & 0xff, (a >> 11) & 0x1f, (a >> 8) & 0x7);
        if a & CONFIG_ENABLE == 0 || bus != 0 || function != 0 {
            return None;
        }
        let offset = (a & 0xfc) as usize + usize::from(port - CONFIG_DATA);
        Some((self.devices.get(slot as usize)?, offset))
    }

    /// Handles an access `covers` claims.
    pub fn io_write(&mut self, port: u16, data: &[u8]) -> io::Result<()> {
        if port == CONFIG_ADDRESS {
            self.address = u32::from_le_bytes(data.try_into().expect("a 32-bit access"));
            return Ok(());
        }
        match self.selected(port) {
            Some((device, offset)) => lock(device).config_write(offset, data),
            None => Ok(()),
        }
    }

    /// Handles an access `covers` claims.
    pub fn io_read(&self, port: u16, data: &mut [u8]) {
        if port == CONFIG_ADDRESS {
            data.copy_from_slice(&self.address.to_le_bytes());
            return;
        }
        match self.selected(port) {
            Some((device, offset)) => lock(device).config().read(offset, data),
            // No device answers: the read floats high, which Linux takes as an empty slot.
            _ => data.fill(0xff),
        }
    }

    /// Handles a read of `gpa` if a BAR covers it.
    pub fn mmio_read(&self, gpa: u64, data: &mut [u8]) -> bool {
        for device in &self.devices {
            let mut device = lock(device);
            if let Some((bar, offset)) = device.config().decode(gpa) {
                device.bar_read(bar, offset, data);
                return true;
            }
        }
        false
    }

    /// Handles a write to `gpa` if a BAR covers it.
    pub fn mmio_write(&self, gpa: u64, data: &[u8]) -> io::Result<bool> {
        for device in &self.devices {
            let mut device = lock(device);
            if let Some((bar, offset)) = device.config().decode(gpa) {
                device.bar_write(bar, offset, data)?;
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read32(bus: &mut PciBus, slot: u32, offset: u32) -> u32 {
        bus.io_write(CONFIG_ADDRESS, &(CONFIG_ENABLE | slot << 11 | offset).to_le_bytes()).unwrap();
        let mut data = [0; 4];
        bus.io_read(CONFIG_DATA, &mut data);
        u32::from_le_bytes(data)
    }

    fn write32(bus: &mut PciBus, slot: u32, offset: u32, value: u32) {
        bus.io_write(CONFIG_ADDRESS, &(CONFIG_ENABLE | slot << 11 | offset).to_le_bytes()).unwrap();
        bus.io_write(CONFIG_DATA, &value.to_le_bytes()).unwrap();
    }

    struct Probe(ConfigSpace, Vec<(usize, u64, Vec<u8>)>);

    impl PciDevice for Probe {
        fn config(&self) -> &ConfigSpace {
            &self.0
        }
        fn config_mut(&mut self) -> &mut ConfigSpace {
            &mut self.0
        }
        fn bar_read(&mut self, bar: usize, offset: u64, data: &mut [u8]) {
            data.fill(bar as u8 + offset as u8);
        }
        fn bar_write(&mut self, bar: usize, offset: u64, data: &[u8]) -> io::Result<()> {
            self.1.push((bar, offset, data.to_vec()));
            Ok(())
        }
    }

    fn bus_with_probe() -> (PciBus, Arc<Mutex<Probe>>) {
        let mut bus = PciBus::default();
        let mut config = ConfigSpace::new(0x1af4, 0x1043, 0x07_80_00, 1);
        config.add_memory_bar(1, 0x4000);
        let probe = Arc::new(Mutex::new(Probe(config, Vec::new())));
        bus.add(probe.clone());
        (bus, probe)
    }

    #[test]
    fn passes_linux_mechanism_1_probe() {
        let mut bus = PciBus::default();
        // pci_check_type1 first writes a byte to 0xcfb, which isn't the bus's; nor is 0xcf9.
        assert!(!PciBus::covers(0xcfb, 1) && !PciBus::covers(0xcf9, 1));
        assert!(PciBus::covers(CONFIG_ADDRESS, 4) && PciBus::covers(CONFIG_DATA + 3, 1));
        bus.io_write(CONFIG_ADDRESS, &CONFIG_ENABLE.to_le_bytes()).unwrap();
        let mut data = [0; 4];
        bus.io_read(CONFIG_ADDRESS, &mut data);
        assert_eq!(u32::from_le_bytes(data), CONFIG_ENABLE);
        // pci_sanity_check looks for a host bridge.
        assert_eq!(read32(&mut bus, 0, 0x08) >> 8, CLASS_HOST_BRIDGE);
        assert_eq!(read32(&mut bus, 0, 0), 0x0d57_8086);
    }

    #[test]
    fn empty_slots_and_functions_read_all_ones() {
        let (mut bus, _) = bus_with_probe();
        assert_eq!(read32(&mut bus, 2, 0), 0xffff_ffff);
        bus.io_write(CONFIG_ADDRESS, &(CONFIG_ENABLE | 1 << 11 | 1 << 8).to_le_bytes()).unwrap();
        let mut data = [0; 2];
        bus.io_read(CONFIG_DATA, &mut data);
        assert_eq!(data, [0xff, 0xff]);
    }

    #[test]
    fn sub_dword_reads_take_the_offset_from_the_port() {
        let (mut bus, _) = bus_with_probe();
        bus.io_write(CONFIG_ADDRESS, &(CONFIG_ENABLE | 1 << 11).to_le_bytes()).unwrap();
        let mut data = [0; 2];
        bus.io_read(CONFIG_DATA + 2, &mut data);
        assert_eq!(u16::from_le_bytes(data), 0x1043);
    }

    #[test]
    fn bars_are_placed_sized_and_decoded() {
        let (mut bus, probe) = bus_with_probe();
        let bar1 = read32(&mut bus, 1, 0x14);
        assert_eq!(u64::from(bar1), MMIO_BASE);
        // Sizing, as Linux does it: all ones, read back, restore.
        write32(&mut bus, 1, 0x14, 0xffff_ffff);
        assert_eq!(read32(&mut bus, 1, 0x14), !(0x4000 - 1));
        write32(&mut bus, 1, 0x14, bar1);
        // Not decoded until the guest turns on memory decoding.
        assert!(!bus.mmio_read(MMIO_BASE + 0x10, &mut [0]));
        write32(&mut bus, 1, 0x04, u32::from(COMMAND_MEMORY));
        let mut data = [0; 1];
        assert!(bus.mmio_read(MMIO_BASE + 0x10, &mut data));
        assert_eq!(data, [0x11]);
        assert!(bus.mmio_write(MMIO_BASE + 0x3ffc, &[7]).unwrap());
        assert!(!bus.mmio_write(MMIO_BASE + 0x4000, &[7]).unwrap());
        assert_eq!(probe.lock().unwrap().1, vec![(1, 0x3ffc, vec![7])]);
    }

    #[test]
    fn wide_bars_go_above_ram_and_size_in_both_halves() {
        let mut bus = PciBus::default();
        let mut config = ConfigSpace::new(0x1af4, 0x1050, 0x03_80_00, 1);
        config.add_memory_bar(0, 0x8000);
        config.add_memory_bar64(2, 8 << 30);
        let probe = Arc::new(Mutex::new(Probe(config, Vec::new())));
        bus.add(probe.clone());
        assert_eq!(read32(&mut bus, 1, 0x10), MMIO_BASE as u32);
        // 64-bit, prefetchable, and at the high window's start, which a size this big fits.
        assert_eq!(read32(&mut bus, 1, 0x18), 0xc);
        assert_eq!(u64::from(read32(&mut bus, 1, 0x1c)) << 32, HIGH_MMIO_BASE);
        // Sizing: the low half has no address bits for 8 GiB, the high half all but its lowest.
        write32(&mut bus, 1, 0x18, 0xffff_ffff);
        write32(&mut bus, 1, 0x1c, 0xffff_ffff);
        assert_eq!(read32(&mut bus, 1, 0x18), 0xc);
        assert_eq!(read32(&mut bus, 1, 0x1c), !1);
        write32(&mut bus, 1, 0x18, 0);
        write32(&mut bus, 1, 0x1c, (HIGH_MMIO_BASE >> 32) as u32);
        write32(&mut bus, 1, 0x04, u32::from(COMMAND_MEMORY));
        let config = probe.lock().unwrap();
        assert_eq!(config.0.bar_address(2), Some(HIGH_MMIO_BASE));
        assert_eq!(config.0.bar_address(3), None, "the high half isn't a BAR of its own");
        assert_eq!(config.0.decode(HIGH_MMIO_BASE + 5), Some((2, 5)));
    }

    #[test]
    fn capabilities_chain_from_the_header() {
        let mut config = ConfigSpace::new(1, 2, 0, 0);
        let first = config.add_capability(0x09, &[1, 2], &[0, 0]);
        let second = config.add_capability(0x11, &[0; 10], &[0, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!((first, second), (0x40, 0x44));
        assert_eq!(config.u16_at(STATUS) & STATUS_CAPABILITIES, STATUS_CAPABILITIES);
        let mut b = [0; 1];
        config.read(CAPABILITIES, &mut b);
        assert_eq!(b, [0x40]);
        config.read(0x41, &mut b);
        assert_eq!(b, [0x44]);
        config.write(0x44 + 2, &[0xff, 0xff]);
        assert_eq!(config.u16_at(0x46), 0xc000);
    }
}
