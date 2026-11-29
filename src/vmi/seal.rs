//! Sealing the kernel: which of its memory nothing should write once it runs its first program,
//! and what to say about the writes that come anyway.
//!
//! Three areas: the kernel's code (`_stext` to `_etext`), its read-only data (`__start_rodata`
//! to `__end_rodata`, which holds the system call tables and everything `__ro_after_init`), and
//! the interrupt descriptor table. Linux maps them read-only itself, but code running in its
//! kernel can clear CR0.WP, or map the pages again, and write them anyway; hyperlens protects
//! them in the memory slots under the guest's page tables, where nothing in the guest reaches.
//!
//! Linux does write its own code while it runs, through `text_poke`: static keys and jump
//! labels, ftrace, kprobes, static calls, BPF trampolines. Those writes show too, from the
//! `text_poke` functions, by the task that asked for them.
//!
//! A write is reported with the place it changed (a symbol), the bytes before and after, the
//! task that made it and the code it came from: a kernel function, a module by name, or code
//! in neither, which is what a module that took itself off the module list looks like. KVM
//! hands hyperlens a write in pieces of at most 8 bytes, and Linux patches an instruction in
//! steps, so the writes a task makes from the same code in a burst are put together and
//! reported once it ends, byte by byte as they ended up.
//!
//! Enforced, the seal refuses the writes instead of doing them: all of them to read-only data
//! and the IDT, which Linux itself leaves alone once it runs, and those to its code that don't
//! come from `text_poke`'s own address space (`text_poke_mm`), where Linux maps the page it
//! patches. A rootkit's write through the kernel's usual mapping, with CR0.WP cleared, or
//! through a mapping of its own, is made in another, and is refused.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::linux::{Cpu, Kernel, Result, VmiError};
use super::monitor::tag;
use crate::memory::GuestMemory;

/// `SYSTEM_RUNNING` in `enum system_states`, since Linux 5.8 put `SYSTEM_FREEING_INITMEM`
/// before it: the kernel has made its code and read-only data read-only, and won't change its
/// read-only data again.
const SYSTEM_RUNNING: u32 = 3;
/// 256 gates of 16 bytes.
const IDT_LEN: u64 = 256 * 16;
/// A burst of writes ends when the same task and code haven't written for this long.
pub const QUIET: Duration = Duration::from_millis(100);
/// The most modules looked through, in case the list is broken.
const MAX_MODULES: usize = 4096;
/// The most bytes of one place shown.
const MAX_SHOWN: usize = 32;

/// The name of the kernel's code among the areas.
pub const TEXT: &str = "kernel text";

/// A sealed area of kernel memory, contiguous in RAM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Area {
    pub name: &'static str,
    pub gva: u64,
    pub gpa: u64,
    pub len: u64,
}

/// Whether the kernel has finished booting: from then on, nothing writes its read-only data.
pub fn system_running(kernel: &Kernel, mem: &GuestMemory) -> bool {
    let Some(state) = kernel.symbol("system_state") else { return false };
    kernel.reader(mem).u32(state).is_ok_and(|s| s == SYSTEM_RUNNING)
}

/// The areas to seal, each split where its pages stop being contiguous in RAM.
pub fn areas(kernel: &Kernel, mem: &GuestMemory) -> Result<Vec<Area>> {
    let range = |name: &'static str, start: &'static str, end: &'static str| -> Result<_> {
        let (s, e) = (kernel.symbols.require(start)?, kernel.symbols.require(end)?);
        Ok((name, s, e.saturating_sub(s)))
    };
    let idt = kernel.symbols.require("idt_table")?;
    let wanted = [
        range(TEXT, "_stext", "_etext")?,
        range("read-only data", "__start_rodata", "__end_rodata")?,
        ("the IDT", idt, IDT_LEN),
    ];
    let mut areas = Vec::new();
    for (name, gva, len) in wanted {
        let mut addr = gva;
        let end = gva + len;
        while addr < end {
            let gpa = kernel.paging.translate(mem, addr).ok_or(VmiError::Unmapped(addr))?.gpa;
            let n = ((addr | 0xfff) + 1).min(end) - addr;
            match areas.last_mut() {
                Some(Area { name: last, gva, gpa: start, len })
                    if *last == name && *gva + *len == addr && *start + *len == gpa =>
                {
                    *len += n;
                }
                _ => areas.push(Area { name, gva: addr, gpa, len: n }),
            }
            addr += n;
        }
    }
    Ok(areas)
}

/// The guest-physical address of the top-level page table of the address space `text_poke`
/// patches the kernel's code in: `text_poke_mm->pgd` (`poking_mm` before Linux 6.15).
pub fn text_poke_tables(kernel: &Kernel, mem: &GuestMemory) -> Option<u64> {
    let var = kernel.symbol("text_poke_mm").or_else(|| kernel.symbol("poking_mm"))?;
    let mm_struct = kernel.btf.composite("mm_struct")?;
    let pgd = kernel.btf.field(mm_struct, "pgd")?.offset;
    let r = kernel.reader(mem);
    let mm = r.u64(var).ok().filter(|&mm| mm != 0)?;
    let table = r.u64(mm + pgd).ok()?;
    Some(kernel.paging.translate(mem, table)?.gpa & !0xfff)
}

/// A loaded module's name, from its place in the module list, and where its memory is.
struct Module {
    name: String,
    ranges: Vec<(u64, u64)>,
}

/// The modules on the kernel's module list. Since Linux 6.4 a module's memory is
/// `mem[MOD_MEM_NUM_TYPES]`, before that `core_layout` and `init_layout`.
fn modules(kernel: &Kernel, mem: &GuestMemory) -> Option<Vec<Module>> {
    let btf = &kernel.btf;
    let module = btf.composite("module")?;
    let list = btf.field(module, "list")?.offset;
    let name = btf.field(module, "name")?.offset;
    let name_len = btf.array(btf.field(module, "name")?.ty).map_or(56, |(_, n)| n as usize);
    let mut layouts = Vec::new();
    if let Some(field) = btf.field(module, "mem") {
        let (elem, count) = btf.array(field.ty)?;
        let size = btf.size_of(elem)?;
        let memory = btf.composite("module_memory")?;
        let base = btf.field(memory, "base")?.offset;
        let len = btf.field(memory, "size")?.offset;
        layouts.extend(
            (0..u64::from(count)).map(|i| field.offset + i * size).map(|at| (at + base, at + len)),
        );
    } else {
        let layout = btf.composite("module_layout")?;
        let base = btf.field(layout, "base")?.offset;
        let len = btf.field(layout, "size")?.offset;
        for which in ["core_layout", "init_layout"] {
            let at = btf.field(module, which)?.offset;
            layouts.push((at + base, at + len));
        }
    }
    let r = kernel.reader(mem);
    let head = kernel.symbol("modules")?;
    let mut found = Vec::new();
    let mut link = r.u64(head).ok()?;
    while link != head && found.len() < MAX_MODULES {
        let m = link.wrapping_sub(list);
        let ranges = layouts
            .iter()
            .filter_map(|&(base, len)| {
                let base = r.u64(m + base).ok()?;
                let len = u64::from(r.u32(m + len).ok()?);
                (base != 0 && len != 0).then_some((base, base + len))
            })
            .collect();
        let name = r.cstr(m + name, name_len).unwrap_or_default();
        found.push(Module { name, ranges });
        link = r.u64(link).ok()?;
    }
    Some(found)
}

/// The module whose memory `addr` is in.
fn module_at(kernel: &Kernel, mem: &GuestMemory, addr: u64) -> Option<String> {
    let modules = modules(kernel, mem)?;
    modules
        .into_iter()
        .find(|m| m.ranges.iter().any(|r| (r.0..r.1).contains(&addr)))
        .map(|m| m.name)
}

/// Where code at `addr` is: a kernel function, a module, or neither.
fn code_at(kernel: &Kernel, mem: &GuestMemory, addr: u64) -> String {
    if kernel.in_text(addr)
        && let Some((sym, _)) = kernel.symbols.symbolize(addr)
    {
        return sym.name.to_string();
    }
    match module_at(kernel, mem, addr) {
        Some(name) => format!("module {name}"),
        None => format!("code at {addr:#x} outside the kernel and its listed modules"),
    }
}

/// What a pointer written into sealed memory points to, if it's code.
fn pointee(kernel: &Kernel, mem: &GuestMemory, addr: u64) -> Option<String> {
    if kernel.in_text(addr) {
        let (sym, off) = kernel.symbols.symbolize(addr)?;
        return Some(if off == 0 {
            sym.name.to_string()
        } else {
            format!("{}+{off:#x}", sym.name)
        });
    }
    module_at(kernel, mem, addr).map(|name| format!("module {name}"))
}

/// Who made a write that left the vCPU in state `cpu` at `rip`: the task (`[bash 70]`), and
/// the code it came from.
pub fn writer(kernel: &Kernel, mem: &GuestMemory, cpu: &Cpu, rip: u64) -> (String, String) {
    let task = kernel.current(mem, cpu).and_then(|t| kernel.task_at(mem, t).ok());
    // RIP is past the writing instruction, which may have been its function's last.
    (tag(task.as_ref()), code_at(kernel, mem, rip.wrapping_sub(1)))
}

/// One write to sealed memory, as `Vm::take_tampers` has it.
#[derive(Debug, Clone, Copy)]
pub struct Write<'a> {
    pub gva: u64,
    pub old: &'a [u8],
    pub new: &'a [u8],
    pub rip: u64,
    /// Whether the seal refused it, leaving `old` in memory.
    pub refused: bool,
}

/// Writes by one task from the same code to one area, close together in time, all done or all
/// refused.
struct Burst {
    who: String,
    from: String,
    area: &'static str,
    refused: bool,
    /// Each byte written, with what it held before the first write and after the last.
    bytes: BTreeMap<u64, (u8, u8)>,
    last: Instant,
}

/// The writes to sealed memory not reported yet.
#[derive(Default)]
pub struct Reporter {
    areas: Vec<Area>,
    bursts: Vec<Burst>,
}

impl Reporter {
    pub fn new(areas: Vec<Area>) -> Self {
        Self { areas, bursts: Vec::new() }
    }

    /// Adds a write by the vCPU in state `cpu`, at `now`.
    pub fn record(
        &mut self,
        kernel: &Kernel,
        mem: &GuestMemory,
        cpu: &Cpu,
        w: Write<'_>,
        now: Instant,
    ) {
        let (who, from) = writer(kernel, mem, cpu, w.rip);
        let area = self
            .areas
            .iter()
            .find(|a| a.gva < w.gva + w.new.len() as u64 && w.gva < a.gva + a.len)
            .map_or("sealed memory", |a| a.name);
        let refused = w.refused;
        let same =
            |b: &Burst| b.who == who && b.from == from && b.area == area && b.refused == refused;
        let i = match self.bursts.iter().position(same) {
            Some(i) => i,
            None => {
                let bytes = BTreeMap::new();
                self.bursts.push(Burst { who, from, area, refused, bytes, last: now });
                self.bursts.len() - 1
            }
        };
        let burst = &mut self.bursts[i];
        burst.last = now;
        for (i, (&old, &new)) in w.old.iter().zip(w.new).enumerate() {
            burst.bytes.entry(w.gva + i as u64).or_insert((old, new)).1 = new;
        }
    }

    pub fn is_empty(&self) -> bool {
        self.bursts.is_empty()
    }

    /// The lines for the bursts that ended by `now`, or for all of them if `all`, each place
    /// written on a line of its own.
    pub fn flush(
        &mut self,
        kernel: &Kernel,
        mem: &GuestMemory,
        now: Instant,
        all: bool,
    ) -> Vec<String> {
        let (done, open) = std::mem::take(&mut self.bursts)
            .into_iter()
            .partition(|b| all || now.duration_since(b.last) >= QUIET);
        self.bursts = open;
        done.into_iter().flat_map(|b| b.lines(kernel, mem)).collect()
    }
}

impl Burst {
    fn lines(&self, kernel: &Kernel, mem: &GuestMemory) -> Vec<String> {
        let mut places: Vec<(u64, Vec<u8>, Vec<u8>)> = Vec::new();
        for (&addr, &(old, new)) in &self.bytes {
            match places.last_mut() {
                Some((start, o, n)) if *start + o.len() as u64 == addr => {
                    o.push(old);
                    n.push(new);
                }
                _ => places.push((addr, vec![old], vec![new])),
            }
        }
        places
            .into_iter()
            .map(|(addr, old, new)| {
                let place = match kernel.symbols.symbolize(addr) {
                    Some((sym, off)) => format!("{}+{off:#x}", sym.name),
                    None => format!("{addr:#x}"),
                };
                let what = match (self.refused, old == new) {
                    (true, true) => format!("tried to rewrite {} at {place}, unchanged", self.area),
                    (true, false) => format!("tried to change {} at {place}", self.area),
                    (false, true) => format!("rewrote {} at {place}, unchanged", self.area),
                    (false, false) => format!("changed {} at {place}", self.area),
                };
                let values = if old == new {
                    show(kernel, mem, addr, &old)
                } else {
                    format!(
                        "{} -> {}",
                        show(kernel, mem, addr, &old),
                        show(kernel, mem, addr, &new)
                    )
                };
                let refused = if self.refused { " (refused)" } else { "" };
                format!("{} {what}, from {}: {values}{refused}", self.who, self.from)
            })
            .collect()
    }
}

/// Bytes as hex; an aligned 8 bytes as a pointer, with what it points to if that's code.
fn show(kernel: &Kernel, mem: &GuestMemory, addr: u64, bytes: &[u8]) -> String {
    if let Ok(word) = <[u8; 8]>::try_from(bytes)
        && addr.is_multiple_of(8)
    {
        let value = u64::from_le_bytes(word);
        return match pointee(kernel, mem, value) {
            Some(what) => format!("{value:#x} ({what})"),
            None => format!("{value:#x}"),
        };
    }
    let hex: Vec<String> = bytes.iter().take(MAX_SHOWN).map(|b| format!("{b:02x}")).collect();
    let more = if bytes.len() > MAX_SHOWN {
        format!(" ... ({} bytes)", bytes.len())
    } else {
        String::new()
    };
    format!("{}{more}", hex.join(" "))
}
