//! The Intel MultiProcessor table, which tells the guest how many CPUs it has and where its
//! interrupt controllers are. Linux looks for it when it finds no ACPI tables.
//!
//! The table lists each CPU's local APIC, the IOAPIC, and how the 16 ISA interrupts reach the
//! IOAPIC: pin for pin, the way KVM's in-kernel IOAPIC routes them by default. The guest then
//! starts the other CPUs itself, with INIT and SIPI interrupts that KVM's local APICs handle.
//!
//! Layout follows the MultiProcessor Specification 1.4: a 16-byte floating pointer, found by
//! scanning the BIOS area, pointing at the configuration table right after it.

use crate::memory::{GuestMemory, MemoryError};

/// Where the floating pointer goes: the start of the BIOS area, which Linux scans.
pub const ADDR: u64 = 0xf_0000;
/// The most CPUs the table can hold: APIC IDs are a byte, 0xff is the broadcast ID, and the
/// IOAPIC takes the ID after the last CPU's.
pub const MAX_CPUS: usize = 254;

pub const LOCAL_APIC_ADDR: u32 = 0xfee0_0000;
pub const IOAPIC_ADDR: u32 = 0xfec0_0000;
/// What KVM's local APIC and IOAPIC report in their version registers.
const LOCAL_APIC_VERSION: u8 = 0x14;
const IOAPIC_VERSION: u8 = 0x11;
const ISA_IRQS: u8 = 16;

const SPEC_REVISION: u8 = 4;
const FLOATING_LEN: usize = 16;
const HEADER_LEN: usize = 44;

const ENTRY_PROCESSOR: u8 = 0;
const ENTRY_BUS: u8 = 1;
const ENTRY_IOAPIC: u8 = 2;
const ENTRY_IO_INTERRUPT: u8 = 3;
const ENTRY_LOCAL_INTERRUPT: u8 = 4;

const CPU_ENABLED: u8 = 1;
const CPU_BOOTSTRAP: u8 = 2;
const IOAPIC_ENABLED: u8 = 1;
const INTERRUPT_INT: u8 = 0;
const INTERRUPT_NMI: u8 = 1;
const INTERRUPT_EXTINT: u8 = 3;
/// Polarity and trigger mode as the bus defines them: edge-triggered, active high for ISA.
const CONFORMS_TO_BUS: u16 = 0;
const ISA_BUS: u8 = 0;
const ALL_LOCAL_APICS: u8 = 0xff;

/// The table for `cpus` CPUs with APIC IDs 0 to `cpus - 1`, CPU 0 booting the others, with
/// the floating pointer for address `addr` first. `signature` and `features` are CPUID 1's EAX
/// and EDX. Panics unless `cpus` is 1 to `MAX_CPUS`.
pub fn build(addr: u64, cpus: usize, signature: u32, features: u32) -> Vec<u8> {
    assert!((1..=MAX_CPUS).contains(&cpus), "{cpus} CPUs don't fit in an MP table");
    let ioapic_id = cpus as u8;
    let mut entries = Vec::new();
    for id in 0..cpus as u8 {
        let flags = CPU_ENABLED | if id == 0 { CPU_BOOTSTRAP } else { 0 };
        entries.extend([ENTRY_PROCESSOR, id, LOCAL_APIC_VERSION, flags]);
        entries.extend(signature.to_le_bytes());
        entries.extend(features.to_le_bytes());
        entries.extend([0; 8]);
    }
    entries.extend([ENTRY_BUS, ISA_BUS]);
    entries.extend(*b"ISA   ");
    entries.extend([ENTRY_IOAPIC, ioapic_id, IOAPIC_VERSION, IOAPIC_ENABLED]);
    entries.extend(IOAPIC_ADDR.to_le_bytes());
    for irq in 0..ISA_IRQS {
        entries.extend([ENTRY_IO_INTERRUPT, INTERRUPT_INT]);
        entries.extend(CONFORMS_TO_BUS.to_le_bytes());
        entries.extend([ISA_BUS, irq, ioapic_id, irq]);
    }
    // The legacy PIC on every local APIC's LINT0 (virtual wire mode), NMIs on LINT1.
    for (kind, lint) in [(INTERRUPT_EXTINT, 0), (INTERRUPT_NMI, 1)] {
        entries.extend([ENTRY_LOCAL_INTERRUPT, kind]);
        entries.extend(CONFORMS_TO_BUS.to_le_bytes());
        entries.extend([ISA_BUS, 0, ALL_LOCAL_APICS, lint]);
    }
    let count = cpus + 1 + 1 + usize::from(ISA_IRQS) + 2;

    let table_addr = addr + FLOATING_LEN as u64;
    let mut table = Vec::with_capacity(FLOATING_LEN + HEADER_LEN + entries.len());
    table.extend(*b"_MP_");
    table.extend((table_addr as u32).to_le_bytes());
    // Length in 16-byte units, revision, checksum, then feature bytes: all zero means the
    // configuration table is there and the PIC starts in virtual wire mode.
    table.extend([1, SPEC_REVISION, 0, 0, 0, 0, 0, 0]);
    table[10] = checksum(&table);

    let header = table.len();
    table.extend(*b"PCMP");
    table.extend(((HEADER_LEN + entries.len()) as u16).to_le_bytes());
    table.extend([SPEC_REVISION, 0]);
    table.extend(*b"HYPRLENS");
    table.extend(*b"hyperlens   ");
    table.extend([0; 4]); // No OEM table.
    table.extend([0; 2]);
    table.extend((count as u16).to_le_bytes());
    table.extend(LOCAL_APIC_ADDR.to_le_bytes());
    table.extend([0; 4]); // No extended entries.
    table.extend(entries);
    table[header + 7] = checksum(&table[header..]);
    table
}

/// Writes the table for `cpus` CPUs at `ADDR`; see `build`.
pub fn write(
    mem: &mut GuestMemory,
    cpus: usize,
    signature: u32,
    features: u32,
) -> Result<(), MemoryError> {
    mem.write(ADDR, &build(ADDR, cpus, signature, features))
}

/// The byte that makes `bytes` sum to zero, counting a zero in its place.
fn checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |sum, b| sum.wrapping_sub(*b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sums_to_zero(bytes: &[u8]) -> bool {
        bytes.iter().fold(0u8, |sum, b| sum.wrapping_add(*b)) == 0
    }

    fn u16_at(t: &[u8], at: usize) -> usize {
        u16::from_le_bytes([t[at], t[at + 1]]).into()
    }

    #[test]
    fn floating_pointer_finds_a_valid_table() {
        let t = build(ADDR, 4, 0x00a2_0f12, 0x178b_fbff);
        assert_eq!(&t[..4], b"_MP_");
        assert!(sums_to_zero(&t[..FLOATING_LEN]));
        let table = u32::from_le_bytes(t[4..8].try_into().unwrap()) as u64;
        assert_eq!(table, ADDR + FLOATING_LEN as u64);

        let mpc = &t[FLOATING_LEN..];
        assert_eq!(&mpc[..4], b"PCMP");
        assert_eq!(u16_at(mpc, 4), mpc.len(), "the length covers the header and every entry");
        assert!(sums_to_zero(mpc));
        assert_eq!(u32::from_le_bytes(mpc[36..40].try_into().unwrap()), LOCAL_APIC_ADDR);
    }

    #[test]
    fn lists_each_cpu_then_the_ioapic_and_interrupts() {
        let t = build(ADDR, 3, 0x1234, 0x5678);
        let mpc = &t[FLOATING_LEN..];
        let mut at = HEADER_LEN;
        let mut kinds = Vec::new();
        for _ in 0..u16_at(mpc, 34) {
            let kind = mpc[at];
            kinds.push(kind);
            match kind {
                ENTRY_PROCESSOR => {
                    let id = mpc[at + 1];
                    let flags = if id == 0 { CPU_ENABLED | CPU_BOOTSTRAP } else { CPU_ENABLED };
                    assert_eq!(mpc[at + 3], flags, "CPU {id}");
                    assert_eq!(&mpc[at + 4..at + 12], &[0x34, 0x12, 0, 0, 0x78, 0x56, 0, 0]);
                    at += 20;
                }
                ENTRY_IOAPIC => {
                    assert_eq!(mpc[at + 1], 3, "the IOAPIC's ID comes after the CPUs'");
                    at += 8;
                }
                ENTRY_IO_INTERRUPT => {
                    let irq = mpc[at + 5];
                    assert_eq!((mpc[at + 6], mpc[at + 7]), (3, irq), "IRQ {irq} to its own pin");
                    at += 8;
                }
                _ => at += 8,
            }
        }
        assert_eq!(at, mpc.len());
        let ids: Vec<u8> = kinds.iter().copied().take(3).collect();
        assert_eq!(ids, [ENTRY_PROCESSOR; 3]);
        assert_eq!(kinds.iter().filter(|&&k| k == ENTRY_IO_INTERRUPT).count(), 16);
        assert_eq!(kinds.iter().filter(|&&k| k == ENTRY_LOCAL_INTERRUPT).count(), 2);
    }

    #[test]
    fn fits_in_the_bios_area_with_the_most_cpus() {
        let t = build(ADDR, MAX_CPUS, 0, 0);
        assert!(ADDR + t.len() as u64 <= 0x10_0000);
    }

    #[test]
    #[should_panic(expected = "don't fit")]
    fn refuses_zero_cpus() {
        build(ADDR, 0, 0, 0);
    }
}
