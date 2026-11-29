//! x86-64 long-mode setup: GDT, identity-mapped page tables and control registers.
//!
//! The guest starts directly in 64-bit mode, the same way the Linux 64-bit boot protocol expects.

use kvm_bindings::{kvm_segment, kvm_sregs};

use crate::memory::{GuestMemory, MemoryError};

pub const GDT_ADDR: u64 = 0x500;
pub const PML4_ADDR: u64 = 0x9000;
pub const PDPT_ADDR: u64 = 0xa000;
pub const PD_ADDR: u64 = 0xb000;

const CR0_PE: u64 = 1 << 0;
const CR0_ET: u64 = 1 << 4;
const CR0_PG: u64 = 1 << 31;
const CR4_PAE: u64 = 1 << 5;
const EFER_LME: u64 = 1 << 8;
const EFER_LMA: u64 = 1 << 10;

const PTE_PRESENT: u64 = 1 << 0;
const PTE_WRITABLE: u64 = 1 << 1;
const PTE_HUGE: u64 = 1 << 7;

/// Access byte in bits 0..8, flags nibble (G, D/B, L, AVL) in bits 12..16.
const GDT_CODE64: u16 = 0xa09b;
const GDT_DATA: u16 = 0xc093;
const GDT_TSS: u16 = 0x808b;

/// GDT layout: null, unused, code, data, TSS. Selectors are index * 8. The Linux 64-bit boot
/// protocol requires code at 0x10 (`__BOOT_CS`) and data at 0x18 (`__BOOT_DS`).
const GDT: [(u16, u32, u32); 5] =
    [(0, 0, 0), (0, 0, 0), (GDT_CODE64, 0, 0xfffff), (GDT_DATA, 0, 0xfffff), (GDT_TSS, 0, 0xfffff)];
const CODE: u16 = 2;
const DATA: u16 = 3;
const TSS: u16 = 4;

/// Encodes one 8-byte segment descriptor.
pub fn gdt_entry(flags: u16, base: u32, limit: u32) -> u64 {
    let (flags, base, limit) = (u64::from(flags), u64::from(base), u64::from(limit));
    ((base & 0xff00_0000) << 32)
        | ((flags & 0xf0ff) << 40)
        | ((limit & 0x000f_0000) << 32)
        | ((base & 0x00ff_ffff) << 16)
        | (limit & 0x0000_ffff)
}

/// Decodes a descriptor into the form KVM wants, which mirrors the hidden segment cache.
pub fn segment_from_gdt(entry: u64, index: u16) -> kvm_segment {
    let bit = |n: u32| ((entry >> n) & 1) as u8;
    let granular = bit(55) == 1;
    let raw_limit = ((entry & 0xffff) | ((entry >> 32) & 0x000f_0000)) as u32;
    let present = bit(47);
    kvm_segment {
        base: ((entry >> 16) & 0x00ff_ffff) | ((entry >> 32) & 0xff00_0000),
        limit: if granular { (raw_limit << 12) | 0xfff } else { raw_limit },
        selector: index * 8,
        type_: ((entry >> 40) & 0xf) as u8,
        present,
        dpl: ((entry >> 45) & 3) as u8,
        db: bit(54),
        s: bit(44),
        l: bit(53),
        g: bit(55),
        avl: bit(52),
        unusable: u8::from(present == 0),
        padding: 0,
    }
}

/// Identity-maps the first 1 GiB of guest physical memory with 2 MiB pages.
fn write_page_tables(mem: &mut GuestMemory) -> Result<(), MemoryError> {
    mem.write_u64(PML4_ADDR, PDPT_ADDR | PTE_PRESENT | PTE_WRITABLE)?;
    mem.write_u64(PDPT_ADDR, PD_ADDR | PTE_PRESENT | PTE_WRITABLE)?;
    for i in 0..512u64 {
        mem.write_u64(PD_ADDR + i * 8, (i << 21) | PTE_PRESENT | PTE_WRITABLE | PTE_HUGE)?;
    }
    Ok(())
}

/// Writes the GDT and page tables into guest memory and points `sregs` at them in long mode.
pub fn setup_long_mode(mem: &mut GuestMemory, sregs: &mut kvm_sregs) -> Result<(), MemoryError> {
    for (i, &(flags, base, limit)) in GDT.iter().enumerate() {
        mem.write_u64(GDT_ADDR + i as u64 * 8, gdt_entry(flags, base, limit))?;
    }
    write_page_tables(mem)?;

    let segment = |index: u16| {
        let (flags, base, limit) = GDT[usize::from(index)];
        segment_from_gdt(gdt_entry(flags, base, limit), index)
    };
    let (code, data, tss) = (segment(CODE), segment(DATA), segment(TSS));

    sregs.gdt.base = GDT_ADDR;
    sregs.gdt.limit = (GDT.len() * 8 - 1) as u16;
    sregs.cs = code;
    sregs.ds = data;
    sregs.es = data;
    sregs.fs = data;
    sregs.gs = data;
    sregs.ss = data;
    sregs.tr = tss;

    sregs.cr3 = PML4_ADDR;
    sregs.cr4 |= CR4_PAE;
    // Also clears CD/NW from the reset value, so the guest runs with caching enabled.
    sregs.cr0 = CR0_PE | CR0_ET | CR0_PG;
    sregs.efer |= EFER_LME | EFER_LMA;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::PAGE_SIZE;

    #[test]
    fn encodes_known_descriptors() {
        assert_eq!(gdt_entry(GDT_CODE64, 0, 0xfffff), 0x00af_9b00_0000_ffff);
        assert_eq!(gdt_entry(GDT_DATA, 0, 0xfffff), 0x00cf_9300_0000_ffff);
        assert_eq!(gdt_entry(0, 0x1234_5678, 0), 0x1200_0034_5678_0000);
    }

    #[test]
    fn decodes_code_segment_as_64_bit() {
        let cs = segment_from_gdt(gdt_entry(GDT_CODE64, 0, 0xfffff), 1);
        assert_eq!((cs.selector, cs.type_, cs.l, cs.db, cs.g, cs.s), (8, 0xb, 1, 0, 1, 1));
        assert_eq!((cs.present, cs.unusable, cs.limit, cs.base), (1, 0, 0xffff_ffff, 0));
    }

    #[test]
    fn decodes_tss_as_system_segment() {
        let tr = segment_from_gdt(gdt_entry(GDT_TSS, 0, 0xfffff), 3);
        assert_eq!((tr.selector, tr.type_, tr.s, tr.present), (0x18, 0xb, 0, 1));
    }

    #[test]
    fn base_round_trips() {
        let seg = segment_from_gdt(gdt_entry(GDT_DATA, 0xfedc_ba98, 0x12345), 2);
        assert_eq!(seg.base, 0xfedc_ba98);
        assert_eq!(seg.limit, 0x1234_5fff);
    }

    #[test]
    fn sets_up_identity_map_and_long_mode() {
        let mut mem = GuestMemory::new(64 * PAGE_SIZE).unwrap();
        let mut sregs = kvm_sregs::default();
        setup_long_mode(&mut mem, &mut sregs).unwrap();

        assert_eq!(mem.read_u64(PML4_ADDR).unwrap(), PDPT_ADDR | 3);
        assert_eq!(mem.read_u64(PDPT_ADDR).unwrap(), PD_ADDR | 3);
        assert_eq!(mem.read_u64(PD_ADDR).unwrap(), 0x83);
        assert_eq!(mem.read_u64(PD_ADDR + 511 * 8).unwrap(), (511 << 21) | 0x83);
        assert_eq!(mem.read_u64(GDT_ADDR + 0x10).unwrap(), 0x00af_9b00_0000_ffff);
        assert_eq!(mem.read_u64(GDT_ADDR + 0x18).unwrap(), 0x00cf_9300_0000_ffff);

        assert_eq!(sregs.cr3, PML4_ADDR);
        assert_ne!(sregs.cr0 & CR0_PG, 0);
        assert_ne!(sregs.cr4 & CR4_PAE, 0);
        assert_eq!(sregs.efer & (EFER_LME | EFER_LMA), EFER_LME | EFER_LMA);
        assert_eq!((sregs.cs.selector, sregs.cs.l), (0x10, 1));
        assert_eq!((sregs.ds.selector, sregs.ss.selector, sregs.tr.selector), (0x18, 0x18, 0x20));
        assert_eq!(sregs.gdt.limit, 39);
    }
}
