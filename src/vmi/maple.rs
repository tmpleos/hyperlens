//! Walks a kernel maple tree (`lib/maple_tree.c`), the structure that holds a process's memory
//! areas since Linux 6.1, and collects the entries in its leaves.
//!
//! Node pointers are tagged in their low byte, as nodes are 256-byte aligned: bits 3 to 6 give
//! the node type. The root pointer also has bit 1 set (an "internal entry" to the XArray-style
//! API); pointers to children in an internal node have bit 2 set instead. Range nodes have `pivots` upper
//! bounds and one more slot than pivots; slot `i` covers up to `pivot[i]`, and the last slot up
//! to the node's own maximum. Node layouts come from BTF.

use super::linux::{Reader, Result};

const NODE_MASK: u64 = 0xff;
const TYPE_SHIFT: u64 = 3;
const TYPE_MASK: u64 = 0xf;
/// Internal entries below this are special values (retry, zero), not node pointers.
const RESERVED_RANGE: u64 = 4096;
const LEAF_64: u64 = 1;
const RANGE_64: u64 = 2;
const ARANGE_64: u64 = 3;
/// A maple tree of 64-bit ranges is at most this deep, with room to spare.
const MAX_DEPTH: usize = 32;

/// Where the pivots and slots of one node type are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeLayout {
    pub pivot: u64,
    pub pivots: usize,
    pub slot: u64,
    pub slots: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// `maple_range_64`, also used by leaves (`maple_leaf_64`).
    pub range64: NodeLayout,
    /// `maple_arange_64`, the internal nodes of trees that track gaps, such as the VMA tree.
    pub arange64: NodeLayout,
}

fn is_node(entry: u64) -> bool {
    entry & 3 == 2 && entry > RESERVED_RANGE
}

/// The non-empty leaf entries of the tree whose `ma_root` is `root`, in index order.
pub fn entries(r: &Reader<'_>, layout: &Layout, root: u64) -> Result<Vec<u64>> {
    let mut out = Vec::new();
    if is_node(root) {
        walk(r, layout, root, 0, u64::MAX, 0, &mut out)?;
    } else if root != 0 && root & 3 == 0 {
        out.push(root); // A tree holding a single entry stores it in place of a node.
    }
    Ok(out)
}

fn read_words(r: &Reader<'_>, at: u64, n: usize) -> Result<Vec<u64>> {
    let mut bytes = vec![0; 8 * n];
    r.read(at, &mut bytes)?;
    Ok(bytes.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect())
}

fn walk(
    r: &Reader<'_>,
    layout: &Layout,
    entry: u64,
    min: u64,
    max: u64,
    depth: usize,
    out: &mut Vec<u64>,
) -> Result<()> {
    if depth > MAX_DEPTH {
        return Ok(());
    }
    let node = entry & !NODE_MASK;
    let (nl, leaf) = match (entry >> TYPE_SHIFT) & TYPE_MASK {
        LEAF_64 => (&layout.range64, true),
        RANGE_64 => (&layout.range64, false),
        ARANGE_64 => (&layout.arange64, false),
        _ => return Ok(()), // Dense nodes don't occur in range trees.
    };
    let pivots = read_words(r, node + nl.pivot, nl.pivots)?;
    let slots = read_words(r, node + nl.slot, nl.slots)?;
    let mut lo = min;
    for (i, &slot) in slots.iter().enumerate() {
        // Past the last pivot, or at an unused (zero) one, a slot reaches the node's maximum.
        let hi = pivots.get(i).copied().filter(|&p| p != 0 || i == 0).unwrap_or(max);
        if hi < lo {
            break;
        }
        if leaf {
            if slot != 0 && slot & 3 == 0 {
                out.push(slot);
            }
        } else if slot != 0 {
            walk(r, layout, slot, lo, hi, depth + 1, out)?;
        }
        if hi >= max {
            break;
        }
        lo = hi + 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::{GuestMemory, PAGE_SIZE};
    use crate::vmi::paging::Paging;

    // Small made-up layouts: 3 pivots / 4 slots for leaves, 2 pivots / 3 slots for internals.
    const LAYOUT: Layout = Layout {
        range64: NodeLayout { pivot: 8, pivots: 3, slot: 32, slots: 4 },
        arange64: NodeLayout { pivot: 8, pivots: 2, slot: 24, slots: 3 },
    };

    /// Identity-mapped guest memory with 1 GiB pages, so node addresses are physical ones.
    fn memory() -> (GuestMemory, Paging) {
        let mut mem = GuestMemory::new(32 * PAGE_SIZE).unwrap();
        mem.write_u64(0x1000, 0x2000 | 0x3).unwrap(); // PML4[0] -> PDPT
        mem.write_u64(0x2000, 0x83).unwrap(); // PDPT[0]: 1 GiB at 0
        (mem, Paging::from_registers(0x1000, 0))
    }

    fn node(mem: &mut GuestMemory, at: u64, nl: &NodeLayout, pivots: &[u64], slots: &[u64]) {
        for (i, p) in pivots.iter().enumerate() {
            mem.write_u64(at + nl.pivot + 8 * i as u64, *p).unwrap();
        }
        for (i, s) in slots.iter().enumerate() {
            mem.write_u64(at + nl.slot + 8 * i as u64, *s).unwrap();
        }
    }

    /// A root pointer, as `ma_root` holds it.
    fn root(addr: u64, ty: u64) -> u64 {
        addr | ty << TYPE_SHIFT | 2
    }

    /// A child pointer, as an internal node's slot holds it.
    fn child(addr: u64, ty: u64) -> u64 {
        addr | ty << TYPE_SHIFT | 4
    }

    #[test]
    fn collects_leaf_entries_in_order() {
        let (mut mem, paging) = memory();
        // Root (arange) splits at 0x5fff and 0xffff into two leaves and a gap.
        node(
            &mut mem,
            0x4000,
            &LAYOUT.arange64,
            &[0x5fff, 0xffff],
            &[child(0x4100, LEAF_64), child(0x4200, LEAF_64), 0],
        );
        // Leaf 1: gap, A (0x1000-0x1fff), gap, B up to the node's maximum.
        node(&mut mem, 0x4100, &LAYOUT.range64, &[0xfff, 0x1fff, 0x2fff], &[0, 0xa000, 0, 0xb000]);
        // Leaf 2 isn't full: C, then an unused (zero) pivot whose slot reaches the maximum.
        node(&mut mem, 0x4200, &LAYOUT.range64, &[0x7fff, 0, 0], &[0xc000, 0xd000, 0xe000, 0]);
        let r = Reader { mem: &mem, paging };
        let got = entries(&r, &LAYOUT, root(0x4000, ARANGE_64)).unwrap();
        // 0xe000 sits past the end of leaf 2 (slot 1 already reached its maximum).
        assert_eq!(got, [0xa000, 0xb000, 0xc000, 0xd000]);
    }

    #[test]
    fn handles_tiny_and_empty_trees() {
        let (mem, paging) = memory();
        let r = Reader { mem: &mem, paging };
        assert_eq!(entries(&r, &LAYOUT, 0).unwrap(), Vec::<u64>::new());
        assert_eq!(entries(&r, &LAYOUT, 0x9000).unwrap(), [0x9000]);
        assert_eq!(entries(&r, &LAYOUT, 0x2 | 4 << 2).unwrap(), Vec::<u64>::new(), "retry entry");
        // A node outside guest memory is an error, not a panic.
        assert!(entries(&r, &LAYOUT, root(0x4000_0000, LEAF_64)).is_err());
    }
}
