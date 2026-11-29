//! Finds the kernel's own symbol table (kallsyms) in guest RAM and decodes it, so introspection
//! knows where `init_task` and friends are without a `System.map` or debug info.
//!
//! `scripts/kallsyms.c` emits these tables into `.rodata`, in this order:
//!
//! - `kallsyms_num_syms`: a u32 count.
//! - `kallsyms_names`: per symbol a length (one byte, or two when the first has bit 7 set) and
//!   that many token numbers. The expanded name starts with the `nm` type letter.
//! - `kallsyms_markers`: a u32 offset into `names` for every 256th symbol.
//! - `kallsyms_token_table`: 256 NUL-terminated tokens. Characters that occur in symbol names
//!   stand for themselves, so tokens `0x30..=0x39` are the digits: that run is what we search for.
//! - `kallsyms_token_index`: 256 u16 offsets into the token table.
//! - `kallsyms_offsets`: a u32 per symbol, sorted by address. Up to Linux 6.18 these are relative
//!   to `kallsyms_relative_base`, a pointer right after them. Newer kernels drop that pointer and
//!   make each (signed) offset relative to its own position in the table.
//!
//! Each label is aligned, so there may be padding between them. The tables are found in physical
//! memory; turning offsets into virtual addresses takes one anchor: the stored base, or else
//! LSTAR, which holds the address of `entry_SYSCALL_64`.

use thiserror::Error;

use crate::memory::GuestMemory;

const DIGITS: &[u8; 20] = b"0\x001\x002\x003\x004\x005\x006\x007\x008\x009\x00";
const TOKENS: usize = 256;
const SYMBOLS_PER_MARKER: usize = 256;
/// Bounds that keep a corrupt candidate from making us read or allocate wildly.
const MAX_TOKEN_TABLE: usize = 4096;
const MAX_MARKERS: usize = 1 << 16;
/// How far past the last marker `kallsyms_names` may go: 255 more names.
const MAX_NAMES_TAIL: usize = 1 << 20;
const SCAN_CHUNK: usize = 4 << 20;
/// Where x86-64 kernels load by default; scanning starts here, since it is usually the place.
const DEFAULT_LOAD_ADDR: u64 = 0x100_0000;
/// The kernel image's virtual base when it isn't relocated: `__START_KERNEL_map`.
const START_KERNEL_MAP: u64 = 0xffff_ffff_8000_0000;
const KERNEL_HALF: u64 = 0xffff_8000_0000_0000;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum KallsymsError {
    #[error(
        "no kallsyms tables in guest memory (has the kernel booted, and was it built with \
         CONFIG_KALLSYMS?)"
    )]
    NotFound,
    #[error("found kallsyms tables, but their layout isn't one this version of hyperlens knows")]
    UnknownLayout,
    #[error("kallsyms has no `{0}` symbol")]
    MissingSymbol(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    pub addr: u64,
    /// The `nm` type letter: `T` global text, `t` local text, `D`/`d` data, `R`/`r` read-only...
    pub kind: char,
    pub name: Box<str>,
}

/// How `kallsyms_offsets` turns into addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// `kallsyms_relative_base + offset` (Linux up to 6.18).
    BaseRelative { base: u64 },
    /// `&kallsyms_offsets[i] + offset[i]` (Linux 6.19 and later).
    PcRelative,
}

/// Where the tables were found, for `monitor kernel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Location {
    pub token_table_gpa: u64,
    pub offsets_gpa: u64,
    pub format: Format,
    /// Kernel image virtual address minus physical address, when kallsyms lists its own tables.
    pub image_offset: Option<u64>,
}

pub struct Symbols {
    /// Sorted by address.
    syms: Vec<Symbol>,
    /// Indices into `syms`, sorted by name.
    by_name: Vec<u32>,
    pub location: Location,
}

impl Symbols {
    fn new(mut syms: Vec<Symbol>, location: Location) -> Self {
        syms.sort_by_key(|s| s.addr);
        let mut by_name: Vec<u32> = (0..syms.len() as u32).collect();
        by_name.sort_by(|&a, &b| syms[a as usize].name.cmp(&syms[b as usize].name));
        Self { syms, by_name, location }
    }

    pub fn len(&self) -> usize {
        self.syms.len()
    }

    pub fn is_empty(&self) -> bool {
        self.syms.is_empty()
    }

    /// The address of `name`. Several local symbols can share a name; a global one wins.
    pub fn lookup(&self, name: &str) -> Option<u64> {
        let start = self.by_name.partition_point(|&i| &*self.syms[i as usize].name < name);
        let mut first = None;
        for s in self.by_name[start..].iter().map(|&i| &self.syms[i as usize]) {
            if &*s.name != name {
                break;
            }
            if s.kind.is_ascii_uppercase() {
                return Some(s.addr);
            }
            first.get_or_insert(s.addr);
        }
        first
    }

    pub fn require(&self, name: &'static str) -> Result<u64, KallsymsError> {
        self.lookup(name).ok_or(KallsymsError::MissingSymbol(name))
    }

    /// The symbol at or below `addr`, and how far past it `addr` is. Of several symbols at the
    /// same address, a global one wins.
    /// Every symbol at exactly `addr`.
    pub fn at(&self, addr: u64) -> &[Symbol] {
        let start = self.syms.partition_point(|s| s.addr < addr);
        let end = self.syms.partition_point(|s| s.addr <= addr);
        &self.syms[start..end]
    }

    pub fn symbolize(&self, addr: u64) -> Option<(&Symbol, u64)> {
        let end = self.syms.partition_point(|s| s.addr <= addr);
        let last = self.syms.get(end.checked_sub(1)?)?;
        let start = self.syms[..end].partition_point(|s| s.addr < last.addr);
        let aliases = &self.syms[start..end];
        let sym = aliases.iter().rev().find(|s| s.kind.is_ascii_uppercase()).unwrap_or(last);
        Some((sym, addr - sym.addr))
    }
}

fn read_vec(mem: &GuestMemory, gpa: u64, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0; len];
    mem.read(gpa, &mut buf).ok()?;
    Some(buf)
}

fn read_u32(mem: &GuestMemory, gpa: u64) -> Option<u32> {
    let mut b = [0; 4];
    mem.read(gpa, &mut b).ok()?;
    Some(u32::from_le_bytes(b))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn align_up(v: u64, to: u64) -> u64 {
    v.div_ceil(to) * to
}

/// The tables around one token table, before addresses are known.
struct Tables {
    tokens: Vec<Vec<u8>>,
    token_table_gpa: u64,
    /// `kallsyms_names`, exactly `num_syms` entries.
    names: Vec<u8>,
    num_syms: usize,
    /// Possible positions and formats of `kallsyms_offsets`; `decode` keeps the one that checks
    /// out.
    offsets: Vec<(u64, Format)>,
}

/// Searches guest RAM for the tables and decodes every symbol. `lstar` is the guest's LSTAR MSR
/// (0 if unset), which anchors the addresses of newer kernels.
pub fn find(mem: &GuestMemory, lstar: u64) -> Result<Symbols, KallsymsError> {
    let mut saw_tables = false;
    for hit in digit_runs(mem) {
        let Some(tables) = tables_at(mem, hit) else { continue };
        saw_tables = true;
        if let Some(symbols) = decode(mem, &tables, lstar) {
            return Ok(symbols);
        }
    }
    Err(if saw_tables { KallsymsError::UnknownLayout } else { KallsymsError::NotFound })
}

/// Physical addresses of every `"0\01\0...9\0"` run, starting at the default load address,
/// through all of RAM.
fn digit_runs(mem: &GuestMemory) -> impl Iterator<Item = u64> + '_ {
    let ram = mem.ranges();
    let low_end = ram[0].len;
    let start = DEFAULT_LOAD_ADDR.min(low_end);
    let mut ranges = vec![(start, low_end)];
    ranges.extend(ram[1..].iter().map(|r| (r.gpa, r.gpa + r.len)));
    ranges.push((0, (start + DIGITS.len() as u64).min(low_end)));
    ranges.into_iter().flat_map(move |(from, to)| {
        let mut hits = Vec::new();
        let mut at = from;
        while at < to {
            let len = (SCAN_CHUNK + DIGITS.len()).min((to - at) as usize);
            if let Some(chunk) = read_vec(mem, at, len) {
                let mut i = 0;
                while let Some(p) = chunk[i..].iter().position(|&b| b == b'0') {
                    let pos = i + p;
                    // A run in the overlap belongs to the next chunk.
                    if pos < SCAN_CHUNK && chunk[pos..].starts_with(DIGITS) {
                        hits.push(at + pos as u64);
                    }
                    i = pos + 1;
                }
            }
            at += SCAN_CHUNK as u64;
        }
        hits
    })
}

/// The end of the piece of RAM `gpa` is in.
fn range_end(mem: &GuestMemory, gpa: u64) -> u64 {
    let ranges = mem.ranges();
    let range = ranges.iter().find(|r| (r.gpa..r.gpa + r.len).contains(&gpa));
    range.map_or(gpa, |r| r.gpa + r.len)
}

/// If the digit run at `hit` sits in a token table, finds the tables around it.
fn tables_at(mem: &GuestMemory, hit: u64) -> Option<Tables> {
    // Walk back over the 0x30 tokens before "0" to the start of the table.
    let back = hit.min(MAX_TOKEN_TABLE as u64);
    let window = read_vec(mem, hit - back, back as usize + MAX_TOKEN_TABLE)
        .or_else(|| read_vec(mem, hit - back, (range_end(mem, hit) - (hit - back)) as usize))?;
    let mut start = back as usize;
    for _ in 0..usize::from(b'0') {
        if start < 2 || window[start - 1] != 0 || window[start - 2] == 0 {
            return None; // Tokens are never empty.
        }
        start = window[..start - 1].iter().rposition(|&b| b == 0).map_or(0, |p| p + 1);
    }
    let token_table_gpa = hit - back + start as u64;
    let mut tokens = Vec::with_capacity(TOKENS);
    let mut index = Vec::with_capacity(2 * TOKENS);
    let mut pos = start;
    for _ in 0..TOKENS {
        let len = window.get(pos..)?.iter().position(|&b| b == 0)?;
        if len == 0 {
            return None;
        }
        index.extend_from_slice(&u16::try_from(pos - start).ok()?.to_le_bytes());
        tokens.push(window[pos..pos + len].to_vec());
        pos += len + 1;
    }
    // kallsyms_token_index follows, aligned, and must say exactly where each token starts.
    let table_end = token_table_gpa + (pos - start) as u64;
    let index_gpa = [2, 4, 8]
        .into_iter()
        .map(|a| align_up(table_end, a))
        .find(|&gpa| read_vec(mem, gpa, index.len()).is_some_and(|b| b == index))?;

    let (markers_gpa, markers) = markers_before(mem, token_table_gpa)?;
    let (num_syms, names) = names_before(mem, markers_gpa, &markers)?;

    let after_index = index_gpa + index.len() as u64;
    let mut offsets = Vec::new();
    for gpa in [align_up(after_index, 4), align_up(after_index, 8)] {
        if offsets.iter().any(|&(g, _)| g == gpa) {
            continue;
        }
        let Some(table) = read_vec(mem, gpa, 4 * num_syms) else { continue };
        // Older kernels store kallsyms_relative_base, a kernel pointer, right after the table.
        let base_gpa = align_up(gpa + table.len() as u64, 8);
        let base =
            read_vec(mem, base_gpa, 8).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()));
        if base >= KERNEL_HALF && base_relative_sorted(&table) {
            offsets.push((gpa, Format::BaseRelative { base }));
        }
        offsets.push((gpa, Format::PcRelative));
    }
    Some(Tables { tokens, token_table_gpa, names, num_syms, offsets })
}

/// Reads `kallsyms_markers`, which ends right before the token table, perhaps after padding:
/// increasing u32 offsets, the first of which is 0. Returns where they start, and them.
fn markers_before(mem: &GuestMemory, token_table_gpa: u64) -> Option<(u64, Vec<u32>)> {
    let end = token_table_gpa & !3;
    'padding: for pad in [0, 4, 8] {
        let mut at = end.checked_sub(pad)?;
        let mut markers: Vec<u32> = Vec::new();
        while markers.len() < MAX_MARKERS {
            at = at.checked_sub(4)?;
            let v = read_u32(mem, at)?;
            if markers.last().is_some_and(|&next| v >= next) {
                continue 'padding;
            }
            markers.push(v);
            if v == 0 {
                if markers.len() < 2 {
                    continue 'padding;
                }
                markers.reverse();
                return Some((at, markers));
            }
        }
    }
    None
}

/// Length of the `kallsyms_names` entry at `at`, header included.
fn entry_len(names: &[u8], at: usize) -> Option<usize> {
    let first = *names.get(at)? as usize;
    if first & 0x80 == 0 {
        Some(1 + first)
    } else {
        Some(2 + ((first & 0x7f) | (*names.get(at + 1)? as usize) << 7))
    }
}

/// Finds `kallsyms_num_syms` and `kallsyms_names` before the markers: the count must need exactly
/// that many markers, and walking that many entries must pass every marker and end at them.
fn names_before(mem: &GuestMemory, markers_gpa: u64, markers: &[u32]) -> Option<(usize, Vec<u8>)> {
    let last_marker = *markers.last()? as u64;
    // Names span at least up to the last marker; read enough before it for the rest.
    let latest_start = markers_gpa.checked_sub(last_marker)?;
    let window_start = latest_start.saturating_sub(MAX_NAMES_TAIL as u64 + 8);
    let window = read_vec(mem, window_start, (markers_gpa - window_start) as usize)?;
    // The names start on a 4-byte boundary, right after the count or after 4 bytes of padding.
    let mut start_gpa = latest_start & !3;
    while start_gpa >= window_start + 8 {
        let start = (start_gpa - window_start) as usize;
        for count_at in [start - 4, start - 8] {
            let n = u32_at(&window, count_at)? as usize;
            if n.div_ceil(SYMBOLS_PER_MARKER) == markers.len()
                && walks_to_markers(&window[start..], n, markers)
            {
                return Some((n, window[start..].to_vec()));
            }
        }
        start_gpa -= 4;
    }
    None
}

/// Whether `n` entries of `names` start at each marker and end within the final padding.
fn walks_to_markers(names: &[u8], n: usize, markers: &[u32]) -> bool {
    let mut at = 0;
    for i in 0..n {
        if i % SYMBOLS_PER_MARKER == 0 && markers[i / SYMBOLS_PER_MARKER] as usize != at {
            return false;
        }
        match entry_len(names, at) {
            Some(len) if at + len <= names.len() => at += len,
            _ => return false,
        }
    }
    names.len() - at < 8
}

fn base_relative_sorted(table: &[u8]) -> bool {
    let mut prev = 0u32;
    for chunk in table.chunks_exact(4) {
        let v = u32::from_le_bytes(chunk.try_into().unwrap());
        if (v as i32) < 0 {
            continue; // An absolute per-CPU symbol, in kernels before 6.15.
        }
        if v < prev {
            return false;
        }
        prev = v;
    }
    true
}

/// Expands every name, then tries each offsets reading until one is consistent.
fn decode(mem: &GuestMemory, tables: &Tables, lstar: u64) -> Option<Symbols> {
    let mut names = Vec::with_capacity(tables.num_syms);
    let mut at = 0;
    for _ in 0..tables.num_syms {
        let len = entry_len(&tables.names, at)?;
        let header = if tables.names[at] & 0x80 == 0 { 1 } else { 2 };
        let mut name = Vec::new();
        for &t in &tables.names[at + header..at + len] {
            name.extend_from_slice(&tables.tokens[usize::from(t)]);
        }
        at += len;
        let (&kind, rest) = name.split_first()?;
        names.push((kind as char, String::from_utf8_lossy(rest).into_owned()));
    }
    let index_of = |wanted: &str| names.iter().position(|(_, n)| n == wanted);

    for &(offsets_gpa, format) in &tables.offsets {
        let table = read_vec(mem, offsets_gpa, 4 * tables.num_syms)?;
        let raw = |i: usize| u32_at(&table, 4 * i).unwrap();
        let addrs: Vec<u64> = match format {
            Format::BaseRelative { base } => (0..tables.num_syms)
                .map(|i| match raw(i) as i32 {
                    off if off >= 0 => base.wrapping_add(off as u64),
                    off => (-1 - i64::from(off)) as u64,
                })
                .collect(),
            Format::PcRelative => {
                let rel = |i: usize| (4 * i as i64).wrapping_add(i64::from(raw(i) as i32));
                let table_virt = match index_of("entry_SYSCALL_64") {
                    Some(k) if lstar >= KERNEL_HALF => lstar.wrapping_add_signed(-rel(k)),
                    _ => offsets_gpa.wrapping_add(START_KERNEL_MAP),
                };
                (0..tables.num_syms).map(|i| table_virt.wrapping_add_signed(rel(i))).collect()
            }
        };
        // Where kallsyms lists its own tables, their distance must match what we found.
        let addr_of = |name: &str| index_of(name).map(|i| addrs[i]);
        let image_offset = addr_of("kallsyms_token_table")
            .map(|v| v.wrapping_sub(tables.token_table_gpa))
            .or_else(|| addr_of("kallsyms_offsets").map(|v| v.wrapping_sub(offsets_gpa)));
        if let (Some(tt), Some(off)) =
            (addr_of("kallsyms_token_table"), addr_of("kallsyms_offsets"))
            && off.wrapping_sub(tt) != offsets_gpa.wrapping_sub(tables.token_table_gpa)
        {
            continue;
        }
        if let (Some(k), true) = (index_of("entry_SYSCALL_64"), lstar >= KERNEL_HALF)
            && addrs[k] != lstar
        {
            continue;
        }
        let syms = names
            .iter()
            .zip(&addrs)
            .map(|((kind, name), &addr)| Symbol { addr, kind: *kind, name: name.as_str().into() })
            .collect();
        let location =
            Location { token_table_gpa: tables.token_table_gpa, offsets_gpa, format, image_offset };
        return Some(Symbols::new(syms, location));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::PAGE_SIZE;

    /// Lays out kallsyms tables the way `scripts/kallsyms.c` does, with each name compressed to
    /// one byte per character (every byte its own token) except for one two-character token.
    struct Image {
        bytes: Vec<u8>,
        token_table: usize,
        offsets: usize,
    }

    fn token(i: usize) -> Vec<u8> {
        match i {
            0 => b"zz".to_vec(),
            1 => b"ys".to_vec(),
            _ => vec![i as u8],
        }
    }

    fn pad_to(bytes: &mut Vec<u8>, align: usize) {
        while !bytes.len().is_multiple_of(align) {
            bytes.push(0);
        }
    }

    /// `syms` are (type letter + name, address) sorted by address; addresses are relative to
    /// `text` for the base-relative format, and absolute for the PC-relative one, where `virt`
    /// is the virtual address the image's byte 0 has.
    fn image(syms: &[(&str, u64)], format: Format, virt: u64) -> Image {
        let mut b = vec![0xaa; 4]; // Something before num_syms.
        b.extend_from_slice(&(syms.len() as u32).to_le_bytes());
        pad_to(&mut b, 8);
        let names_start = b.len();
        let mut markers = Vec::new();
        for (i, (name, _)) in syms.iter().enumerate() {
            if i % SYMBOLS_PER_MARKER == 0 {
                markers.push((b.len() - names_start) as u32);
            }
            let compressed = name.replace("ys", "\x01").into_bytes();
            if compressed.len() < 0x80 {
                b.push(compressed.len() as u8);
            } else {
                b.push(0x80 | (compressed.len() & 0x7f) as u8);
                b.push((compressed.len() >> 7) as u8);
            }
            b.extend_from_slice(&compressed);
        }
        pad_to(&mut b, 8);
        for m in markers {
            b.extend_from_slice(&m.to_le_bytes());
        }
        pad_to(&mut b, 8);
        let token_table = b.len();
        let mut index = Vec::new();
        for i in 0..TOKENS {
            index.push((b.len() - token_table) as u16);
            b.extend_from_slice(&token(i));
            b.push(0);
        }
        pad_to(&mut b, 8);
        for v in index {
            b.extend_from_slice(&v.to_le_bytes());
        }
        pad_to(&mut b, 8);
        let offsets = b.len();
        for (i, &(_, addr)) in syms.iter().enumerate() {
            let v = match format {
                Format::BaseRelative { base } => (addr - base) as u32,
                Format::PcRelative => {
                    (addr as i64 - (virt + (offsets + 4 * i) as u64) as i64) as i32 as u32
                }
            };
            b.extend_from_slice(&v.to_le_bytes());
        }
        if let Format::BaseRelative { base } = format {
            pad_to(&mut b, 8);
            b.extend_from_slice(&base.to_le_bytes());
        }
        b.extend_from_slice(&[0x55; 16]);
        Image { bytes: b, token_table, offsets }
    }

    fn many_symbols(text: u64) -> Vec<(String, u64)> {
        // Enough for a few markers, with a long name for two-byte lengths, aliases at the same
        // address (which a PC-relative table encodes as decreasing offsets) and a duplicate.
        let mut syms = vec![("T_text".to_owned(), text), ("T_stext".to_owned(), text)];
        syms.push(("Tentry_SYSCALL_64".to_owned(), text + 0x80));
        for i in 0..700u64 {
            syms.push((format!("tfunc_{i}"), text + 0x1000 + 16 * i));
        }
        syms.push(("tfunc_alias".to_owned(), text + 0x1000));
        syms.push(("tdup".to_owned(), text + 0x9000));
        syms.push(("Tdup".to_owned(), text + 0x9010));
        syms.push((format!("T{}", "long_".repeat(40)), text + 0x9020));
        syms.push(("Dsys_call_table_ys".to_owned(), text + 0xa000));
        syms.sort_by_key(|&(_, addr)| addr); // Stable: func_alias stays after func_0.
        syms
    }

    fn place(img: &Image, at: u64) -> GuestMemory {
        let mut mem =
            GuestMemory::new(64 * PAGE_SIZE + img.bytes.len().next_multiple_of(PAGE_SIZE)).unwrap();
        mem.write(at, &img.bytes).unwrap();
        mem
    }

    fn check(symbols: &Symbols, text: u64) {
        assert_eq!(symbols.len(), 708);
        assert_eq!(symbols.lookup("_text"), Some(text));
        assert_eq!(symbols.lookup("func_699"), Some(text + 0x1000 + 16 * 699));
        assert_eq!(symbols.lookup("dup"), Some(text + 0x9010), "the global one");
        assert_eq!(symbols.lookup(&"long_".repeat(40)), Some(text + 0x9020));
        assert_eq!(symbols.lookup("sys_call_table_ys"), Some(text + 0xa000));
        assert_eq!(symbols.lookup("nope"), None);
        let (sym, off) = symbols.symbolize(text + 0x1000 + 16 * 3 + 5).unwrap();
        assert_eq!((&*sym.name, sym.kind, off), ("func_3", 't', 5));
        assert!(symbols.symbolize(text - 1).is_none());
        let (sym, _) = symbols.symbolize(text + 0x1000).unwrap();
        assert_eq!(&*sym.name, "func_alias", "local aliases: the later one");
        let (sym, _) = symbols.symbolize(text + 4).unwrap();
        assert_eq!(&*sym.name, "_stext", "of the aliases at _text, the last global one");
    }

    #[test]
    fn decodes_base_relative_tables() {
        let text = 0xffff_ffff_8100_0000;
        let syms = many_symbols(text);
        let syms: Vec<(&str, u64)> = syms.iter().map(|(n, a)| (n.as_str(), *a)).collect();
        let img = image(&syms, Format::BaseRelative { base: text }, 0);
        let at = 0x5000;
        let mem = place(&img, at);
        let symbols = find(&mem, 0).unwrap();
        assert_eq!(find(&mem, text + 0x80).unwrap().lookup("_text"), Some(text));
        check(&symbols, text);
        assert_eq!(symbols.location.token_table_gpa, at + img.token_table as u64);
        assert_eq!(symbols.location.offsets_gpa, at + img.offsets as u64);
        assert_eq!(symbols.location.format, Format::BaseRelative { base: text });
    }

    #[test]
    fn decodes_pc_relative_tables_anchored_by_lstar() {
        let text = 0xffff_ffff_9e00_0000; // Relocated, as with KASLR.
        let syms = many_symbols(text);
        let syms: Vec<(&str, u64)> = syms.iter().map(|(n, a)| (n.as_str(), *a)).collect();
        let virt = text + 0x80_0000;
        let img = image(&syms, Format::PcRelative, virt);
        let mem = place(&img, 0x3000);
        let symbols = find(&mem, text + 0x80).unwrap();
        check(&symbols, text);
        assert_eq!(symbols.location.format, Format::PcRelative);
        // Without the anchor the default mapping is assumed, which is wrong here.
        let unanchored = find(&mem, 0).unwrap();
        assert_ne!(unanchored.lookup("_text"), Some(text));
        assert_eq!(
            unanchored.lookup("func_1").unwrap() - unanchored.lookup("func_0").unwrap(),
            16,
            "but distances are right"
        );
    }

    #[test]
    fn reports_missing_tables() {
        let mut mem = GuestMemory::new(16 * PAGE_SIZE).unwrap();
        assert_eq!(find(&mem, 0).err(), Some(KallsymsError::NotFound));
        mem.write(0x2000, DIGITS).unwrap(); // A digit run with nothing around it.
        assert_eq!(find(&mem, 0).err(), Some(KallsymsError::NotFound));
    }
}
