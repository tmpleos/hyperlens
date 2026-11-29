//! Write watches that the four debug registers can't hold: longer or misaligned ranges, or a
//! fifth watch. The guest pages under them are mapped read-only to the guest (a read-only KVM
//! memory slot), so every write to those pages exits to us; we do the write ourselves and stop
//! if it touched a watched byte.
//!
//! A watch on process memory (the lower half of the address space) follows that memory when
//! the guest moves it to other pages: copy-on-write, swapping, a fresh page after
//! `MADV_DONTNEED`, migration. Each page of it gets tripwires: write watches in debug registers
//! on the last page-table entry its walk reaches and on the one above, at the addresses the
//! kernel writes them through (its direct map of RAM). The CPU's own page walks don't trip
//! them, only the kernel's changes. When one trips, the watch is resolved again through the
//! same address space, and the protection and tripwires move with it. Page tables themselves
//! can't be write-protected instead: the CPU treats every walk through a guest page table as a
//! write (AMD's nested paging, and Intel's with EPT accessed and dirty bits), so a read-only
//! table faults on every use, in a way KVM can't emulate.
//!
//! When the top-level entry over a followed watch is cleared, its process is gone (Linux clears
//! them as an address space goes away, and only then for one with memory still in use under
//! it), and the watch ends.
//!
//! A locked instruction whose operand crosses from a protected page onto one that isn't, KVM
//! does as a plain write, and the part on the other page it writes itself, where another vCPU
//! may write in between without our knowing (see `locked`). So the pages just before and after
//! a watch, in the address space it was set in, are protected too, as its neighbours, for as
//! long as it lasts and wherever it follows the memory to: an operand across the watch's edge
//! goes through us whole from the first. Other crossings (through another mapping of the page,
//! or from a neighbour onto the page past it) are found as they happen: the first time one
//! does, that page is protected too, as a guard, and from then on the instruction's whole
//! write goes through us. A guard lasts as long as the page it guards is protected. The
//! watched pages come first for memory slots, then the neighbours, then the guards.
//!
//! This module is only the bookkeeping, independent of KVM: which physical bytes each watch
//! covers, which watch a write hits, which entries to put tripwires on, which pages neighbour
//! or guard others, and the memory slot layout that protects exactly those pages.

use std::collections::{BTreeMap, BTreeSet};

use crate::memory::{GuestMemory, PAGE_SIZE, RamRange};
use crate::vmi::paging::Paging;

const PAGE: u64 = PAGE_SIZE as u64;
/// The longest range one watch may cover. Every page of it may need a memory slot of its own.
pub const MAX_WATCH_LEN: u64 = 1 << 20;

/// The part of a watch inside one guest page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Piece {
    pub gva: u64,
    pub gpa: u64,
    pub len: u64,
}

/// Where a range of virtual memory is right now, by one address space's page tables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resolved {
    /// The mapped parts, in RAM.
    pub pieces: Vec<Piece>,
    /// The pages of RAM just before the range and just after it, where those and the range's
    /// own first and last page are mapped.
    pub neighbours: Vec<u64>,
    /// For each virtual page, the physical addresses of the table entries the walk to it read,
    /// from the top level down to the one that maps the page or the first that isn't present.
    paths: Vec<Vec<u64>>,
}

impl Resolved {
    /// Walks `paging`'s tables for `len` bytes at `gva`.
    pub fn walk(paging: &Paging, mem: &GuestMemory, gva: u64, len: u64) -> Self {
        let mut resolved = Self::default();
        let end = gva.saturating_add(len);
        let mut addr = gva;
        while addr < end {
            let n = ((addr | (PAGE - 1)) + 1).min(end) - addr;
            let walk = paging.walk(mem, addr);
            resolved.paths.push(walk.steps.iter().map(|s| s.entry_gpa).collect());
            if let Some(t) = walk.translation
                && mem.contains(t.gpa, n)
            {
                resolved.pieces.push(Piece { gva: addr, gpa: t.gpa, len: n });
            }
            addr += n;
        }
        if let (Some(first), Some(last)) = (resolved.pieces.first(), resolved.pieces.last()) {
            let page = |gva: u64| paging.translate(mem, gva).map(|t| t.gpa & !(PAGE - 1));
            let in_ram = |gpa| mem.contains(gpa, PAGE);
            resolved.neighbours = neighbours(gva, len, first.gva, last.gva, page, in_ram);
        }
        resolved
    }

    /// The first byte from `gva` on that isn't mapped to RAM, or the end of the range.
    pub fn mapped_up_to(&self, gva: u64) -> u64 {
        let mut at = gva;
        for p in &self.pieces {
            if p.gva != at {
                break;
            }
            at += p.len;
        }
        at
    }

    /// Whether a top-level entry over the range isn't present, or the walk found no table.
    fn top_cleared(&self) -> bool {
        self.paths.iter().any(|path| path.len() <= 1)
    }

    /// The physical addresses of the table entries to put tripwires on: for each page, the
    /// last entry its walk read and the one above.
    fn wired_entries(&self) -> impl Iterator<Item = u64> + '_ {
        self.paths.iter().flat_map(|path| path.iter().rev().take(2).copied())
    }
}

/// The pages of RAM just before and just after `len` bytes at `gva`, the first and last page of
/// which `first` and `last` are in (if mapped), by `page`, which gives the page of RAM a
/// virtual address is on, those that `in_ram` says are RAM.
pub fn neighbours(
    gva: u64,
    len: u64,
    first: u64,
    last: u64,
    page: impl Fn(u64) -> Option<u64>,
    in_ram: impl Fn(u64) -> bool,
) -> Vec<u64> {
    let start = gva & !(PAGE - 1);
    let end = (gva + len - 1) & !(PAGE - 1);
    let before = (first & !(PAGE - 1) == start).then(|| start.checked_sub(PAGE)).flatten();
    let after = (last & !(PAGE - 1) == end).then(|| end.checked_add(PAGE)).flatten();
    before.into_iter().chain(after).filter_map(page).filter(|&p| in_ram(p)).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    /// On the physical pages under the range when it was set.
    Fixed,
    /// Following the range through `paging`, whose tables the kernel writes through the
    /// direct map at `direct_map`.
    Followed { paging: Paging, direct_map: u64, paths: Vec<Vec<u64>> },
    /// The process it followed is gone: it watches nothing.
    Gone,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PageWatch {
    gva: u64,
    len: u64,
    pieces: Vec<Piece>,
    /// The pages of RAM just before and after it (see `Resolved::neighbours`).
    neighbours: Vec<u64>,
    kind: Kind,
}

#[derive(Debug, Default)]
pub struct PageWatches {
    watches: Vec<PageWatch>,
    /// Followed watches gdb removed while the guest was stopped, which it puts back before the
    /// guest runs on unless the user deleted them. They keep their address space then,
    /// whichever one the vCPU is in by that time, and their tripwires meanwhile.
    parked: Vec<PageWatch>,
}

impl PageWatches {
    /// Adds a watch on `len` bytes at `gva`, which live at the physical `pieces`, with the pages
    /// of RAM `neighbours` just before and after it. Adding the same one twice is fine.
    pub fn insert(&mut self, gva: u64, len: u64, pieces: Vec<Piece>, neighbours: Vec<u64>) {
        if !self.contains(gva, len) {
            self.watches.push(PageWatch { gva, len, pieces, neighbours, kind: Kind::Fixed });
        }
    }

    /// Adds a watch on `len` bytes at `gva` that follows them through `paging`, where they are
    /// `resolved` now; the kernel writes that address space's tables through `direct_map`.
    pub fn insert_followed(
        &mut self,
        gva: u64,
        len: u64,
        paging: Paging,
        direct_map: u64,
        resolved: Resolved,
    ) {
        if !self.contains(gva, len) {
            let Resolved { pieces, neighbours, paths } = resolved;
            let kind = Kind::Followed { paging, direct_map, paths };
            self.watches.push(PageWatch { gva, len, pieces, neighbours, kind });
        }
    }

    pub fn contains(&self, gva: u64, len: u64) -> bool {
        self.watches.iter().any(|w| w.gva == gva && w.len == len)
    }

    /// Returns whether there was such a watch. A followed one is kept aside for `unpark`, with
    /// its tripwires, until `forget_parked`.
    pub fn remove(&mut self, gva: u64, len: u64) -> bool {
        let Some(i) = self.watches.iter().position(|w| w.gva == gva && w.len == len) else {
            return false;
        };
        let watch = self.watches.remove(i);
        if watch.kind != Kind::Fixed {
            self.parked.push(watch);
        }
        true
    }

    /// Puts back a followed watch removed since the guest last ran. Returns whether there was
    /// one.
    pub fn unpark(&mut self, gva: u64, len: u64) -> bool {
        let Some(i) = self.parked.iter().position(|w| w.gva == gva && w.len == len) else {
            return false;
        };
        let watch = self.parked.remove(i);
        self.watches.push(watch);
        true
    }

    /// Drops the watches gdb removed and didn't put back: the user deleted them.
    pub fn forget_parked(&mut self) {
        self.parked.clear();
    }

    pub fn clear(&mut self) {
        self.watches.clear();
        self.parked.clear();
    }

    /// The physical pages to protect, by address.
    pub fn pages(&self) -> BTreeSet<u64> {
        let pieces = self.watches.iter().flat_map(|w| &w.pieces);
        pieces
            .flat_map(|p| (p.gpa / PAGE..(p.gpa + p.len).div_ceil(PAGE)).map(|n| n * PAGE))
            .collect()
    }

    /// The pages of RAM just before and after the watches, to protect as well.
    pub fn neighbours(&self) -> BTreeSet<u64> {
        self.watches.iter().flat_map(|w| w.neighbours.iter().copied()).collect()
    }

    /// The guest-virtual address of the first watched byte that a write of `len` bytes at `gpa`
    /// changes, if any. A watched byte may be reached through more than one virtual address;
    /// this is the one gdb set the watch on.
    pub fn hit(&self, gpa: u64, len: u64) -> Option<u64> {
        let end = gpa.saturating_add(len);
        self.watches
            .iter()
            .flat_map(|w| &w.pieces)
            .filter(|p| p.gpa < end && gpa < p.gpa + p.len)
            .min_by_key(|p| p.gpa.max(gpa))
            .map(|p| p.gva + (gpa.max(p.gpa) - p.gpa))
    }

    /// The kernel addresses to put tripwires on, for the followed watches and the parked ones,
    /// each once.
    pub fn wires(&self) -> Vec<u64> {
        let all = self.watches.iter().chain(&self.parked);
        let wires: BTreeSet<u64> = all
            .filter_map(|w| match &w.kind {
                Kind::Followed { direct_map, paths, .. } => Some((direct_map, paths)),
                _ => None,
            })
            .flat_map(|(&direct_map, paths)| {
                let resolved =
                    Resolved { pieces: Vec::new(), neighbours: Vec::new(), paths: paths.clone() };
                resolved
                    .wired_entries()
                    .map(move |e| direct_map.wrapping_add(e))
                    .collect::<Vec<_>>()
            })
            .collect();
        wires.into_iter().collect()
    }

    /// Resolves the followed watches again, after a tripwire. Returns the addresses of those
    /// whose process is gone: they watch nothing from now on.
    pub fn refresh(&mut self, mem: &GuestMemory) -> Vec<u64> {
        let mut gone = Vec::new();
        for w in &mut self.watches {
            let Kind::Followed { paging, paths, .. } = &mut w.kind else { continue };
            let now = Resolved::walk(paging, mem, w.gva, w.len);
            if now.top_cleared() {
                w.kind = Kind::Gone;
                w.pieces.clear();
                w.neighbours.clear();
                gone.push(w.gva);
                continue;
            }
            w.pieces = now.pieces;
            w.neighbours = now.neighbours;
            *paths = now.paths;
        }
        gone
    }

    /// Stops following: the followed watches stay on the pages they're on now. Returns their
    /// addresses.
    pub fn stop_following(&mut self) -> Vec<u64> {
        let mut stopped = Vec::new();
        for w in &mut self.watches {
            if matches!(w.kind, Kind::Followed { .. }) {
                w.kind = Kind::Fixed;
                stopped.push(w.gva);
            }
        }
        stopped
    }

    /// Ends the followed watches: they watch nothing from now on. Returns their addresses.
    pub fn end_following(&mut self) -> Vec<u64> {
        let mut ended = Vec::new();
        for w in &mut self.watches {
            if matches!(w.kind, Kind::Followed { .. }) {
                w.kind = Kind::Gone;
                w.pieces.clear();
                w.neighbours.clear();
                ended.push(w.gva);
            }
        }
        ended
    }

    /// Ends the watch at `gva` (one just inserted, say): removes it for good.
    pub fn discard(&mut self, gva: u64, len: u64) {
        self.watches.retain(|w| !(w.gva == gva && w.len == len));
    }
}

/// A physically contiguous range of kernel memory under a seal: every guest write to it is
/// recorded, and the guest runs on, with the write done or, if `refuse` says so, not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seal {
    pub gva: u64,
    pub gpa: u64,
    pub len: u64,
    pub refuse: Refuse,
}

/// Which guest writes to a seal hyperlens refuses to do. The guest runs on as if a refused
/// write had been done, but the memory keeps what it held: the instruction completes, and
/// nothing faults.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Refuse {
    /// None: every write is done, and recorded.
    #[default]
    Never,
    /// Every one.
    Always,
    /// Every one but those made in the address space whose top-level page table is at this
    /// guest-physical address, which is where Linux's `text_poke` patches the kernel's code
    /// from (`text_poke_mm`).
    OutsideAddressSpace(u64),
}

/// The bits of CR3 that hold the top-level page table's address: below them are the PCID and
/// the cache bits, above them LAM's bits and the no-flush bit.
const CR3_TABLE: u64 = 0x000f_ffff_ffff_f000;

impl Refuse {
    /// Whether a write from a vCPU whose CR3 `cr3` gives (`None` when it can't be read) is
    /// refused.
    fn refuses(self, cr3: &dyn Fn() -> Option<u64>) -> bool {
        match self {
            Refuse::Never => false,
            Refuse::Always => true,
            Refuse::OutsideAddressSpace(table) => cr3().is_none_or(|cr3| cr3 & CR3_TABLE != table),
        }
    }
}

/// The sealed ranges (see `Vm::seal`). Unlike watches they're set once, don't stop the guest,
/// have no neighbours (nothing should write next to them either), and can be as long as the
/// kernel's code: their pages are contiguous, so they take few memory slots.
#[derive(Debug, Default)]
pub struct Seals {
    seals: Vec<Seal>,
}

impl Seals {
    pub fn set(&mut self, seals: Vec<Seal>) {
        self.seals = seals;
    }

    /// The physical pages to protect, by address.
    pub fn pages(&self) -> BTreeSet<u64> {
        let pages = |s: &Seal| (s.gpa / PAGE..(s.gpa + s.len).div_ceil(PAGE)).map(|n| n * PAGE);
        self.seals.iter().flat_map(pages).collect()
    }

    /// The guest-virtual address of the first byte of a write of `len` bytes at `gpa`, by the
    /// sealed range's own mapping, if the write touches a sealed byte.
    pub fn hit(&self, gpa: u64, len: u64) -> Option<u64> {
        let end = gpa.saturating_add(len);
        let seal = self.seals.iter().find(|s| s.gpa < end && gpa < s.gpa + s.len)?;
        Some(gpa.wrapping_add(seal.gva.wrapping_sub(seal.gpa)))
    }

    /// Whether a write of `len` bytes at `gpa`, from a vCPU whose CR3 `cr3` gives, is refused:
    /// whether a seal it touches refuses it. CR3 is only read for a seal that needs it.
    pub fn refuses(&self, gpa: u64, len: u64, cr3: &dyn Fn() -> Option<u64>) -> bool {
        let end = gpa.saturating_add(len);
        self.seals
            .iter()
            .filter(|s| s.gpa < end && gpa < s.gpa + s.len)
            .any(|s| s.refuse.refuses(cr3))
    }
}

/// One KVM memory slot's worth of guest RAM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    pub gpa: u64,
    pub size: u64,
    pub read_only: bool,
}

/// Splits the pieces of RAM `ram` into regions, read-only exactly over the `protected` pages.
/// A region never spans two pieces.
pub fn layout(ram: &[RamRange], protected: &BTreeSet<u64>) -> Vec<Region> {
    let mut regions: Vec<Region> = Vec::new();
    for range in ram {
        let first = regions.len();
        let mut push = |gpa, size, read_only| {
            let ours = regions.len() > first;
            match regions.last_mut() {
                Some(last)
                    if ours && last.read_only == read_only && last.gpa + last.size == gpa =>
                {
                    last.size += size;
                }
                _ => regions.push(Region { gpa, size, read_only }),
            }
        };
        let end = range.gpa + range.len;
        let mut next = range.gpa;
        for &page in protected.range(range.gpa..end) {
            if page > next {
                push(next, page - next, false);
            }
            push(page, PAGE, true);
            next = page + PAGE;
        }
        if next < end {
            push(next, end - next, false);
        }
    }
    regions
}

/// Adds each of the `extra` pages to `pages` that still fits in memory slots, as `fits` says.
pub fn add_fitting(
    pages: &mut BTreeSet<u64>,
    extra: impl IntoIterator<Item = u64>,
    fits: impl Fn(&BTreeSet<u64>) -> bool,
) {
    for page in extra {
        let mut with = pages.clone();
        if with.insert(page) && fits(&with) {
            *pages = with;
        }
    }
}

/// The guard pages, which are protected only because a locked instruction's operand crossed
/// onto them from a protected page.
#[derive(Debug, Default)]
pub struct Guards {
    /// Each guard, by address, with the protected page whose operand crossed onto it.
    from: BTreeMap<u64, u64>,
    /// Whether one was added since `settle`.
    fresh: bool,
}

impl Guards {
    /// Makes `page` guard `from`. Returns false if it's a guard already, or was refused one
    /// for lack of memory slots while `from` stays protected.
    pub fn add(&mut self, page: u64, from: u64) -> bool {
        if self.from.contains_key(&page) {
            return false;
        }
        self.from.insert(page, from);
        self.fresh = true;
        true
    }

    /// Whether guards were added since `settle`, which the memory slots don't protect yet.
    pub fn fresh(&self) -> bool {
        self.fresh
    }

    /// Adds the guards to the watched `pages`, as long as `fits` says the pages still fit in
    /// memory slots, and forgets those whose page they guard isn't protected any more. A guard
    /// that doesn't fit stays refused until the next call.
    pub fn settle(&mut self, pages: &mut BTreeSet<u64>, fits: impl Fn(&BTreeSet<u64>) -> bool) {
        self.fresh = false;
        let mut kept = BTreeMap::new();
        // A guard may guard another guard, which comes after it here as often as before.
        loop {
            let before = kept.len();
            for (&page, &from) in &self.from {
                if kept.contains_key(&page) || !pages.contains(&from) {
                    continue;
                }
                kept.insert(page, from);
                add_fitting(pages, [page], &fits);
            }
            if kept.len() == before {
                break;
            }
        }
        self.from = kept;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn piece(gva: u64, gpa: u64, len: u64) -> Piece {
        Piece { gva, gpa, len }
    }

    #[test]
    fn finds_the_first_watched_byte_a_write_changes() {
        let mut w = PageWatches::default();
        // 0x20 bytes at 0xffff_1ff0, across a page boundary onto two unrelated physical pages.
        let pieces = vec![piece(0xffff_1ff0, 0x5ff0, 0x10), piece(0xffff_2000, 0x9000, 0x10)];
        w.insert(0xffff_1ff0, 0x20, pieces.clone(), Vec::new());
        w.insert(0xffff_1ff0, 0x20, pieces, Vec::new());
        assert_eq!(w.pages(), BTreeSet::from([0x5000, 0x9000]));

        assert_eq!(w.hit(0x5fe8, 8), None, "just below the watch");
        assert_eq!(w.hit(0x5fec, 8), Some(0xffff_1ff0), "overlaps its start");
        assert_eq!(w.hit(0x5ff8, 4), Some(0xffff_1ff8));
        assert_eq!(w.hit(0x9008, 0x100), Some(0xffff_2008));
        assert_eq!(w.hit(0x9010, 8), None, "just past its end");
        assert_eq!(w.hit(0x5000, 8), None, "same page, outside the watch");

        assert!(w.remove(0xffff_1ff0, 0x20));
        assert!(!w.remove(0xffff_1ff0, 0x20));
        assert!(w.pages().is_empty());
    }

    #[test]
    fn overlapping_watches_report_the_lowest_byte_written() {
        let mut w = PageWatches::default();
        w.insert(0x1100, 8, vec![piece(0x1100, 0x3100, 8)], Vec::new());
        w.insert(0x1000, 0x200, vec![piece(0x1000, 0x3000, 0x200)], Vec::new());
        assert_eq!(w.hit(0x3104, 2), Some(0x1104));
        assert!(w.remove(0x1000, 0x200));
        assert_eq!(w.hit(0x3000, 0x100), None);
        assert_eq!(w.pages(), BTreeSet::from([0x3000]));
    }

    /// Four levels of tables at 0x1000 to 0x4000 mapping 0x40_1000 to the page at `page`.
    fn mapped_buffer(page: u64) -> (GuestMemory, Paging) {
        let mut mem = GuestMemory::new(16 * PAGE_SIZE).unwrap();
        let table = 0x7; // Present, writable, user.
        mem.write_u64(0x1000, 0x2000 | table).unwrap();
        mem.write_u64(0x2000, 0x3000 | table).unwrap();
        mem.write_u64(0x3000 + 2 * 8, 0x4000 | table).unwrap();
        mem.write_u64(0x4000 + 8, page | table).unwrap();
        (mem, Paging::from_registers(0x1000, 0))
    }

    #[test]
    fn followed_watches_move_with_the_page_tables() {
        const DIRECT: u64 = 0xffff_8880_0000_0000;
        let (mut mem, paging) = mapped_buffer(0x8000);
        let resolved = Resolved::walk(&paging, &mem, 0x40_1000, 0x20);
        assert_eq!(resolved.pieces, [piece(0x40_1000, 0x8000, 0x20)]);
        assert_eq!(resolved.mapped_up_to(0x40_1000), 0x40_1020);
        let mut w = PageWatches::default();
        w.insert_followed(0x40_1000, 0x20, paging, DIRECT, resolved);
        // The page-table entry, and the one pointing to its table.
        assert_eq!(w.wires(), [DIRECT + 0x3010, DIRECT + 0x4008]);

        // Copy-on-write: the entry points to another page.
        mem.write_u64(0x4008, 0x9000 | 0x7).unwrap();
        assert!(w.refresh(&mem).is_empty());
        assert_eq!(w.pages(), BTreeSet::from([0x9000]));
        assert_eq!(w.hit(0x9001, 1), Some(0x40_1001));
        assert_eq!(w.hit(0x8001, 1), None, "the old page isn't watched");

        // Unmapped, then its table freed: the tripwires climb up.
        mem.write_u64(0x4008, 0).unwrap();
        assert!(w.refresh(&mem).is_empty());
        assert!(w.pages().is_empty());
        assert_eq!(w.wires(), [DIRECT + 0x3010, DIRECT + 0x4008]);
        mem.write_u64(0x3010, 0).unwrap();
        w.refresh(&mem);
        assert_eq!(w.wires(), [DIRECT + 0x2000, DIRECT + 0x3010]);

        // The top-level entry goes with the address space: the watch ends, but stays removable.
        mem.write_u64(0x1000, 0).unwrap();
        mem.write_u64(0x2000, 0).unwrap();
        assert_eq!(w.refresh(&mem), [0x40_1000]);
        assert!(w.wires().is_empty() && w.pages().is_empty());
        assert!(w.remove(0x40_1000, 0x20));
    }

    #[test]
    fn the_pages_next_to_a_watch_follow_it() {
        let (mut mem, paging) = mapped_buffer(0x8000);
        mem.write_u64(0x4000, 0xa000 | 0x7).unwrap();
        mem.write_u64(0x4000 + 2 * 8, 0xb000 | 0x7).unwrap();
        // Over the end of 0x40_1000 onto 0x40_2000; 0x40_3000 isn't mapped.
        let resolved = Resolved::walk(&paging, &mem, 0x40_1ff0, 0x20);
        assert_eq!(resolved.neighbours, [0xa000]);
        let mut w = PageWatches::default();
        w.insert_followed(0x40_1ff0, 0x20, paging, 0xffff_8880_0000_0000, resolved);
        assert_eq!(w.pages(), BTreeSet::from([0x8000, 0xb000]));

        // The page before moves, and one after appears.
        mem.write_u64(0x4000, 0xc000 | 0x7).unwrap();
        mem.write_u64(0x4000 + 3 * 8, 0xd000 | 0x7).unwrap();
        assert!(w.refresh(&mem).is_empty());
        assert_eq!(w.neighbours(), BTreeSet::from([0xc000, 0xd000]));

        // Without its last page, the page after that isn't next to it any more.
        mem.write_u64(0x4000 + 2 * 8, 0).unwrap();
        assert!(w.refresh(&mem).is_empty());
        assert_eq!(w.neighbours(), BTreeSet::from([0xc000]));
        assert!(w.remove(0x40_1ff0, 0x20) && w.neighbours().is_empty());
    }

    #[test]
    fn neighbours_take_the_slots_watches_leave_and_guards_the_rest() {
        let mut pages = BTreeSet::from([0x4000]);
        let fits = |pages: &BTreeSet<u64>| pages.len() <= 3;
        add_fitting(&mut pages, [0x3000, 0x5000, 0x9000], fits);
        assert_eq!(pages, BTreeSet::from([0x3000, 0x4000, 0x5000]));
        let mut g = Guards::default();
        assert!(g.add(0x6000, 0x5000));
        g.settle(&mut pages, fits);
        assert_eq!(pages.len(), 3, "no slot left for the guard");
    }

    #[test]
    fn gdbs_remove_and_insert_at_a_stop_keeps_a_followed_watch() {
        const DIRECT: u64 = 0xffff_8880_0000_0000;
        let (mem, paging) = mapped_buffer(0x8000);
        let mut w = PageWatches::default();
        let resolved = Resolved::walk(&paging, &mem, 0x40_1000, 0x20);
        w.insert_followed(0x40_1000, 0x20, paging, DIRECT, resolved);
        let wires = w.wires();

        assert!(w.remove(0x40_1000, 0x20));
        assert!(!w.contains(0x40_1000, 0x20) && w.hit(0x8000, 1).is_none());
        assert_eq!(w.wires(), wires, "parked, its tripwires stay");
        assert!(w.unpark(0x40_1000, 0x20));
        assert_eq!(w.hit(0x8000, 1), Some(0x40_1000));
        assert!(!w.unpark(0x40_1000, 0x20));

        // Removed and not put back by the time the guest runs: deleted.
        assert!(w.remove(0x40_1000, 0x20));
        w.forget_parked();
        assert!(!w.unpark(0x40_1000, 0x20));
        assert!(w.wires().is_empty());

        // Fixed watches aren't parked: gdb's insert sets them up anew.
        w.insert(0x1000, 8, vec![piece(0x1000, 0x5000, 8)], Vec::new());
        assert!(w.remove(0x1000, 8));
        assert!(!w.unpark(0x1000, 8));
    }

    #[test]
    fn guards_last_as_long_as_the_pages_they_guard() {
        let mut g = Guards::default();
        assert!(g.add(0x5000, 0x4000) && g.add(0x6000, 0x5000) && g.add(0x9000, 0x8000));
        assert!(!g.add(0x5000, 0x4000) && g.fresh());
        // 0x6000 guards a guard; 0x9000 guards a page that isn't protected.
        let mut pages = BTreeSet::from([0x4000]);
        g.settle(&mut pages, |_| true);
        assert_eq!(pages, BTreeSet::from([0x4000, 0x5000, 0x6000]));
        assert!(!g.fresh());
        assert!(g.add(0x9000, 0x8000), "forgotten with what it guarded");

        // Without the page they guard, the guards go too.
        let mut pages = BTreeSet::from([0x8000]);
        g.settle(&mut pages, |_| true);
        assert_eq!(pages, BTreeSet::from([0x8000, 0x9000]));
        assert!(g.add(0x5000, 0x4000));
    }

    #[test]
    fn guards_take_only_the_memory_slots_left() {
        let mut g = Guards::default();
        assert!(g.add(0x5000, 0x4000) && g.add(0x3000, 0x4000));
        let mut pages = BTreeSet::from([0x4000]);
        g.settle(&mut pages, |pages| pages.len() <= 2);
        assert_eq!(pages, BTreeSet::from([0x3000, 0x4000]));
        // Refused, but kept: adding it again doesn't ask for the slots once more.
        assert!(!g.add(0x5000, 0x4000) && !g.fresh());
        let mut pages = BTreeSet::from([0x4000]);
        g.settle(&mut pages, |_| true);
        assert_eq!(pages, BTreeSet::from([0x3000, 0x4000, 0x5000]));
    }

    #[test]
    fn seals_cover_whole_ranges_and_find_writes_into_them() {
        let mut s = Seals::default();
        // Kernel text: three and a half pages, mapped linearly; and a one-page IDT elsewhere.
        let refuse = Refuse::Never;
        let text = Seal { gva: 0xffff_ffff_8100_0000, gpa: 0x100_0000, len: 0x3800, refuse };
        let idt = Seal { gva: 0xffff_ffff_8300_0000, gpa: 0x300_0000, len: 0x1000, refuse };
        s.set(vec![text, idt]);
        let pages: Vec<u64> = s.pages().into_iter().collect();
        assert_eq!(pages, [0x100_0000, 0x100_1000, 0x100_2000, 0x100_3000, 0x300_0000]);

        assert_eq!(s.hit(0x100_2ffe, 4), Some(0xffff_ffff_8100_2ffe));
        assert_eq!(s.hit(0x300_0ff8, 8), Some(0xffff_ffff_8300_0ff8));
        // A write that starts below a range but reaches into it: its own first byte.
        assert_eq!(s.hit(0xff_fffc, 8), Some(0xffff_ffff_80ff_fffc));
        assert_eq!(s.hit(0x100_3800, 8), None, "past the end, on its last page");
        assert_eq!(s.hit(0x200_0000, 8), None);
        assert!(!s.refuses(0x100_2ffe, 4, &|| panic!("CR3 isn't needed")));
    }

    #[test]
    fn refuses_writes_by_seal_and_address_space() {
        let mut s = Seals::default();
        // Text that only text_poke's address space (its tables at 0x5000) may write, read-only
        // data nothing may, and a tap that only watches.
        let poke = Refuse::OutsideAddressSpace(0x5000);
        let text = Seal { gva: 0xffff_ffff_8100_0000, gpa: 0x100_0000, len: 0x2000, refuse: poke };
        let rodata = Seal {
            gva: 0xffff_ffff_8200_0000,
            gpa: 0x200_0000,
            len: 0x1000,
            refuse: Refuse::Always,
        };
        let tap =
            Seal { gva: 0xffff_8880_0300_0000, gpa: 0x300_0000, len: 0x10, refuse: Refuse::Never };
        s.set(vec![text, rodata, tap]);
        let cr3 = |value: u64| move || Some(value);
        // text_poke's tables, with a PCID and the no-flush bit set.
        assert!(!s.refuses(0x100_0010, 8, &cr3(1 << 63 | 0x5000 | 0x3)));
        // Any other address space, and a CR3 that can't be read.
        assert!(s.refuses(0x100_0010, 8, &cr3(0x7000)));
        assert!(s.refuses(0x100_0010, 8, &|| None));
        // Read-only data from any address space, text_poke's too.
        assert!(s.refuses(0x200_0ff8, 8, &cr3(0x5000)));
        // The text's last bytes; and a write that starts below read-only data and reaches into it.
        assert!(!s.refuses(0x100_1ff8, 8, &cr3(0x5000)));
        assert!(s.refuses(0x1ff_fffc, 8, &cr3(0x5000)));
        assert!(!s.refuses(0x300_0000, 8, &|| panic!("CR3 isn't needed for a tap")));
        assert!(!s.refuses(0x400_0000, 8, &|| panic!("nothing sealed there")));
    }

    #[test]
    fn lays_out_read_only_regions_over_protected_pages() {
        let region = |gpa, size, read_only| Region { gpa, size, read_only };
        let mem = 0x10_0000;
        let ram = |len| [RamRange { gpa: 0, len, offset: 0 }];
        assert_eq!(layout(&ram(mem), &BTreeSet::new()), [region(0, mem, false)]);
        assert_eq!(
            layout(&ram(mem), &BTreeSet::from([0x3000, 0x4000, 0x8000])),
            [
                region(0, 0x3000, false),
                region(0x3000, 0x2000, true),
                region(0x5000, 0x3000, false),
                region(0x8000, 0x1000, true),
                region(0x9000, mem - 0x9000, false),
            ]
        );
        assert_eq!(
            layout(&ram(mem), &BTreeSet::from([0, mem - PAGE])),
            [
                region(0, PAGE, true),
                region(PAGE, mem - 2 * PAGE, false),
                region(mem - PAGE, PAGE, true)
            ]
        );
        // RAM on both sides of the hole below 4 GiB: regions stop at its edges, even where
        // both sides are writable or both protected.
        let high = 1 << 32;
        let split = [
            RamRange { gpa: 0, len: 0x4000, offset: 0 },
            RamRange { gpa: high, len: 0x4000, offset: 0x4000 },
        ];
        assert_eq!(
            layout(&split, &BTreeSet::from([0x3000, high, high + 0x2000])),
            [
                region(0, 0x3000, false),
                region(0x3000, PAGE, true),
                region(high, PAGE, true),
                region(high + PAGE, PAGE, false),
                region(high + 0x2000, PAGE, true),
                region(high + 0x3000, PAGE, false),
            ]
        );
    }
}
