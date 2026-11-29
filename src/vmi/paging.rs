//! An x86-64 page-table walker that takes the top-level table explicitly, so it can translate
//! through any address space: the kernel's while the vCPU is in a user process (whose page tables
//! hide the kernel under KPTI), or another process's.

use crate::memory::GuestMemory;

const PRESENT: u64 = 1 << 0;
const WRITABLE: u64 = 1 << 1;
const USER: u64 = 1 << 2;
/// Set in a PDPT or PD entry that maps a 1 GiB or 2 MiB page instead of pointing to a table.
const HUGE: u64 = 1 << 7;
const NO_EXECUTE: u64 = 1 << 63;
/// Physical address bits 12 to 51 of an entry or of CR3.
const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;
const CR4_LA57: u64 = 1 << 12;
const ENTRIES_PER_TABLE: u64 = 512;

/// One address space: the physical address of its top-level table, and 4 or 5 levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Paging {
    root: u64,
    levels: u8,
}

/// Where a virtual address lands, with the permissions that all levels together grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Translation {
    pub gpa: u64,
    /// 4 KiB, 2 MiB or 1 GiB.
    pub page_size: u64,
    pub writable: bool,
    pub user: bool,
    pub executable: bool,
}

/// One table entry visited by a walk: its level (1 is the page table), where it is and its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    pub level: u8,
    pub entry_gpa: u64,
    pub entry: u64,
}

/// Every step of a walk, and the translation if it reached a page.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Walk {
    pub steps: Vec<Step>,
    pub translation: Option<Translation>,
}

impl Paging {
    /// The address space CR3 points to, with 5 levels if CR4.LA57 is set. The low 12 bits of CR3
    /// (PCID or cache flags) and bit 63 (no-flush) are ignored.
    pub fn from_registers(cr3: u64, cr4: u64) -> Self {
        Self { root: cr3 & ADDR_MASK, levels: if cr4 & CR4_LA57 != 0 { 5 } else { 4 } }
    }

    /// The same paging mode with another top-level table, such as a process's `mm->pgd`.
    pub fn with_root(self, root: u64) -> Self {
        Self { root: root & ADDR_MASK, ..self }
    }

    pub fn root(&self) -> u64 {
        self.root
    }

    pub fn levels(&self) -> u8 {
        self.levels
    }

    /// Whether `gva` is canonical: its top bits copy the highest implemented one.
    pub fn is_canonical(&self, gva: u64) -> bool {
        let unused = 64 - (12 + 9 * u32::from(self.levels));
        ((gva << unused) as i64 >> unused) as u64 == gva
    }

    /// Where the kernel maps all of RAM in one piece from physical address 0, Linux's direct
    /// map (at `page_offset_base`, which KASLR moves in 1 GiB steps): the lowest 1 GiB-aligned
    /// kernel address that maps physical 0, and `known`, another address in RAM, at the same
    /// offset. The kernel reads and writes page tables through it.
    pub fn find_direct_map(&self, mem: &GuestMemory, known: u64) -> Option<u64> {
        let mut candidates = Vec::new();
        self.gib_mappings(mem, self.root, self.levels, 0, &mut candidates);
        let maps = |gva: u64, gpa: u64| self.translate(mem, gva).is_some_and(|t| t.gpa == gpa);
        candidates.into_iter().find(|&base| maps(base, 0) && maps(base.wrapping_add(known), known))
    }

    /// Adds the kernel-half addresses under `table` (at `level`, mapping from `prefix` on)
    /// that have a present level-3 entry, in ascending order: each 1 GiB that maps something.
    fn gib_mappings(
        &self,
        mem: &GuestMemory,
        table: u64,
        level: u8,
        prefix: u64,
        out: &mut Vec<u64>,
    ) {
        let first = if level == self.levels { ENTRIES_PER_TABLE / 2 } else { 0 };
        for index in first..ENTRIES_PER_TABLE {
            let Ok(entry) = mem.read_u64(table + index * 8) else { return };
            if entry & PRESENT == 0 {
                continue;
            }
            let gva = prefix | index << (12 + 9 * u32::from(level - 1));
            if level == 3 {
                let unused = 64 - (12 + 9 * u32::from(self.levels));
                out.push(((gva << unused) as i64 >> unused) as u64);
            } else if entry & HUGE == 0 {
                self.gib_mappings(mem, entry & ADDR_MASK, level - 1, gva, out);
            }
        }
    }

    pub fn translate(&self, mem: &GuestMemory, gva: u64) -> Option<Translation> {
        self.walk(mem, gva).translation
    }

    /// Walks the tables for `gva`, recording each entry. Stops at a non-present entry, at a
    /// table outside guest RAM or at a reserved huge-page encoding.
    pub fn walk(&self, mem: &GuestMemory, gva: u64) -> Walk {
        let mut walk = Walk::default();
        if !self.is_canonical(gva) {
            return walk;
        }
        let mut table = self.root;
        let (mut writable, mut user, mut executable) = (true, true, true);
        for level in (1..=self.levels).rev() {
            let shift = 12 + 9 * u32::from(level - 1);
            let index = (gva >> shift) % ENTRIES_PER_TABLE;
            let entry_gpa = table + index * 8;
            let Ok(entry) = mem.read_u64(entry_gpa) else { return walk };
            walk.steps.push(Step { level, entry_gpa, entry });
            if entry & PRESENT == 0 {
                return walk;
            }
            writable &= entry & WRITABLE != 0;
            user &= entry & USER != 0;
            executable &= entry & NO_EXECUTE == 0;
            let huge = entry & HUGE != 0;
            if huge && level > 3 {
                return walk; // PS is reserved in PML5 and PML4 entries.
            }
            if level == 1 || huge {
                let page_size = 1u64 << shift;
                // For huge pages this also drops bit 12, which is the PAT bit there.
                let base = entry & ADDR_MASK & !(page_size - 1);
                walk.translation = Some(Translation {
                    gpa: base | (gva & (page_size - 1)),
                    page_size,
                    writable,
                    user,
                    executable,
                });
                return walk;
            }
            table = entry & ADDR_MASK;
        }
        unreachable!("level 1 always ends the walk")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::PAGE_SIZE;

    const TABLE: u64 = PRESENT | WRITABLE | USER;

    /// Builds tables in a small guest: the root at 0x1000, further tables from 0x2000 up.
    struct Builder {
        mem: GuestMemory,
        next: u64,
        levels: u8,
    }

    impl Builder {
        fn new(levels: u8) -> Self {
            Self { mem: GuestMemory::new(64 * PAGE_SIZE).unwrap(), next: 0x2000, levels }
        }

        fn paging(&self) -> Paging {
            let cr4 = if self.levels == 5 { CR4_LA57 } else { 0 };
            Paging::from_registers(0x1000 | 0x5 /* a PCID */, cr4)
        }

        /// Maps `gva` with a leaf entry at `leaf_level` (1, 2 or 3) whose value is `leaf`.
        fn map(&mut self, gva: u64, leaf_level: u8, leaf: u64) {
            let mut table = 0x1000;
            for level in (leaf_level + 1..=self.levels).rev() {
                let slot = table + ((gva >> (12 + 9 * u32::from(level - 1))) % 512) * 8;
                let mut entry = self.mem.read_u64(slot).unwrap();
                if entry & PRESENT == 0 {
                    entry = self.next | TABLE;
                    self.next += 0x1000;
                    self.mem.write_u64(slot, entry).unwrap();
                }
                table = entry & ADDR_MASK;
            }
            let slot = table + ((gva >> (12 + 9 * u32::from(leaf_level - 1))) % 512) * 8;
            self.mem.write_u64(slot, leaf).unwrap();
        }
    }

    #[test]
    fn translates_4k_2m_and_1g_pages() {
        let mut b = Builder::new(4);
        b.map(0x40_0000, 1, 0x7000 | PRESENT | USER);
        b.map(0xffff_8880_0020_0000, 2, 0x20_0000 | HUGE | PRESENT | WRITABLE | NO_EXECUTE);
        // Bit 12 here is PAT, not an address bit.
        b.map(0xffff_ffff_8000_0000, 3, 0x4000_0000 | 1 << 12 | HUGE | PRESENT);
        let p = b.paging();

        let t = p.translate(&b.mem, 0x40_0123).unwrap();
        assert_eq!(
            t,
            Translation {
                gpa: 0x7123,
                page_size: 0x1000,
                writable: false,
                user: true,
                executable: true
            }
        );
        let t = p.translate(&b.mem, 0xffff_8880_002f_fff8).unwrap();
        assert_eq!((t.gpa, t.page_size), (0x2f_fff8, 2 << 20));
        assert!(t.writable && !t.user && !t.executable);
        let t = p.translate(&b.mem, 0xffff_ffff_8123_4567).unwrap();
        assert_eq!((t.gpa, t.page_size), (0x4123_4567, 1 << 30));

        assert_eq!(p.translate(&b.mem, 0x40_1000), None, "not mapped");
        assert_eq!(p.translate(&b.mem, 0x8000_0000_0000), None, "not canonical");
        let walk = p.walk(&b.mem, 0x40_0000);
        assert_eq!(walk.steps.iter().map(|s| s.level).collect::<Vec<_>>(), [4, 3, 2, 1]);
        assert_eq!(walk.steps[0].entry_gpa, 0x1000);
    }

    #[test]
    fn walks_five_levels() {
        let mut b = Builder::new(5);
        let gva = 0xff11_0000_0000_1000; // Canonical only with 57-bit addresses.
        b.map(gva, 1, 0x9000 | PRESENT);
        let p = b.paging();
        assert_eq!(p.levels(), 5);
        assert_eq!(p.translate(&b.mem, gva).map(|t| t.gpa), Some(0x9000));
        assert!(!Paging::from_registers(0x1000, 0).is_canonical(gva));
    }

    #[test]
    fn finds_the_direct_map() {
        let mut b = Builder::new(4);
        let direct = 0xffff_8880_0000_0000;
        // Lower down, something else maps physical 0, but not the rest of RAM along with it.
        b.map(0xffff_8000_0000_0000, 1, PRESENT);
        b.map(direct, 1, PRESENT | WRITABLE);
        b.map(direct + 0x3_0000, 1, 0x3_0000 | PRESENT | WRITABLE);
        b.map(0xffff_ffff_8000_0000, 2, 0x20_0000 | HUGE | PRESENT);
        let p = b.paging();
        assert_eq!(p.find_direct_map(&b.mem, 0x3_0000), Some(direct));
        assert_eq!(p.find_direct_map(&b.mem, 0x3_1000), None, "not mapped there");
    }

    #[test]
    fn rejects_bad_tables() {
        let mut b = Builder::new(4);
        b.map(0x1000, 1, 0x1_0000_0000 | PRESENT); // Beyond RAM: still a translation.
        b.map(0x20_0000, 2, 0x3_0000 | PRESENT); // A table away from the builder's own.
        b.mem.write_u64(0x3_0000, 0xdead_0000_0000 | PRESENT).unwrap();
        let p = b.paging();
        assert_eq!(p.translate(&b.mem, 0x1000).map(|t| t.gpa), Some(0x1_0000_0000));
        assert_eq!(p.translate(&b.mem, 0x20_0000).map(|t| t.gpa), Some(0xdead_0000_0000));
        assert_eq!(p.translate(&b.mem, 0x40_0000), None);
        // A table pointer past the end of RAM ends the walk without panicking.
        b.map(0x8000_0000, 2, 0x10_0000_0000 | TABLE);
        assert_eq!(p.translate(&b.mem, 0x8000_0000), None);
        // PS in a PML4 entry is reserved.
        b.mem.write_u64(0x1000 + 8 * 200, 0x3000 | HUGE | PRESENT).unwrap();
        assert_eq!(p.translate(&b.mem, 200 << 39), None);
    }
}
