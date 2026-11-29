//! The Linux kernel as seen from outside: finds it in guest memory, then reads its task list,
//! address spaces and file names using struct layouts from its own BTF.

use thiserror::Error;

use super::btf::{Btf, BtfError};
use super::kallsyms::{KallsymsError, Symbols};
use super::maple;
use super::paging::Paging;
use super::sysargs::{Abi, Param};
use crate::memory::GuestMemory;

const KERNEL_HALF: u64 = 0xffff_8000_0000_0000;
/// `task_struct.flags` bit for kernel threads.
const PF_KTHREAD: u32 = 0x0020_0000;
const MAX_TASKS: usize = 1 << 20;
const MAX_PATH_DEPTH: usize = 256;
const NAME_MAX: usize = 255;
/// Bounds for reading a whole BTF section or a command line out of the guest.
const MAX_BTF: u64 = 64 << 20;
const MAX_CMDLINE: u64 = 4096;
/// More entries than any `sys_call_table` has.
const MAX_SYSCALLS: u64 = 1024;
/// The prefix of the 64-bit system call functions `sys_call_table` points to.
const SYSCALL_PREFIX: &str = "__x64_sys_";

// `vm_flags` bits, as `/proc/PID/maps` shows them.
const VM_READ: u64 = 0x1;
const VM_WRITE: u64 = 0x2;
const VM_EXEC: u64 = 0x4;
const VM_MAYSHARE: u64 = 0x80;

#[derive(Debug, Error)]
pub enum VmiError {
    #[error(transparent)]
    Kallsyms(#[from] KallsymsError),
    #[error("the kernel's BTF: {0}")]
    Btf(#[from] BtfError),
    #[error(
        "this kernel has no BTF type information (CONFIG_DEBUG_INFO_BTF), which introspection \
         needs for struct layouts"
    )]
    NoBtf,
    #[error("the kernel's BTF has no `{0}`")]
    MissingField(String),
    #[error("couldn't place the kernel image in physical memory")]
    NoImage,
    #[error("kernel address {0:#x} isn't mapped")]
    Unmapped(u64),
    #[error("no process with PID {0}")]
    NoSuchProcess(i32),
    #[error("PID {0} is a kernel thread, which has no address space of its own")]
    KernelThread(i32),
    #[error("`sys_call_table` doesn't point to any `{SYSCALL_PREFIX}*` functions")]
    NoSyscalls,
}

pub type Result<T> = std::result::Result<T, VmiError>;

/// The vCPU state introspection needs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Cpu {
    pub cr3: u64,
    pub cr4: u64,
    /// The privilege level the vCPU runs at: 0 in the kernel, 3 in a user process.
    pub cpl: u8,
    pub gs_base: u64,
    /// The other GS base, which `swapgs` swaps in: the kernel's while in user mode.
    pub kernel_gs_base: u64,
    /// The system call entry point.
    pub lstar: u64,
}

/// Reads guest-virtual memory through one address space.
#[derive(Clone, Copy)]
pub struct Reader<'a> {
    pub mem: &'a GuestMemory,
    pub paging: Paging,
}

impl Reader<'_> {
    pub fn read(&self, va: u64, buf: &mut [u8]) -> Result<()> {
        let mut done = 0;
        while done < buf.len() {
            let addr = va.wrapping_add(done as u64);
            let in_page = 0x1000 - (addr & 0xfff) as usize;
            let n = in_page.min(buf.len() - done);
            let gpa = self.paging.translate(self.mem, addr).ok_or(VmiError::Unmapped(addr))?.gpa;
            self.mem.read(gpa, &mut buf[done..done + n]).map_err(|_| VmiError::Unmapped(addr))?;
            done += n;
        }
        Ok(())
    }

    pub fn u64(&self, va: u64) -> Result<u64> {
        let mut b = [0; 8];
        self.read(va, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    pub fn u32(&self, va: u64) -> Result<u32> {
        let mut b = [0; 4];
        self.read(va, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    /// A NUL-terminated string of at most `max` bytes, read up to the first unmapped page.
    pub fn cstr(&self, va: u64, max: usize) -> Result<String> {
        Ok(String::from_utf8_lossy(&self.cstr_bytes(va, max)?).into_owned())
    }

    /// The bytes of a NUL-terminated string, without the NUL, as [`Reader::cstr`] reads them.
    pub fn cstr_bytes(&self, va: u64, max: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut addr = va;
        while out.len() < max {
            let n = (0x1000 - (addr & 0xfff) as usize).min(max - out.len());
            let mut chunk = vec![0; n];
            if self.read(addr, &mut chunk).is_err() {
                if out.is_empty() {
                    return Err(VmiError::Unmapped(addr));
                }
                break;
            }
            if let Some(end) = chunk.iter().position(|&b| b == 0) {
                out.extend_from_slice(&chunk[..end]);
                break;
            }
            out.extend_from_slice(&chunk);
            addr += n as u64;
        }
        Ok(out)
    }
}

impl super::sysargs::UserMemory for Reader<'_> {
    fn string(&self, va: u64, max: usize) -> Option<Vec<u8>> {
        self.cstr_bytes(va, max).ok()
    }

    fn bytes(&self, va: u64, len: usize) -> Option<Vec<u8>> {
        let mut buf = vec![0; len];
        self.read(va, &mut buf).ok()?;
        Some(buf)
    }

    fn u32(&self, va: u64) -> Option<u32> {
        Reader::u32(self, va).ok()
    }

    fn u64(&self, va: u64) -> Option<u64> {
        Reader::u64(self, va).ok()
    }
}

/// Byte offsets of every struct member introspection reads.
#[derive(Debug, Clone, Copy)]
struct Offsets {
    task_tasks: u64,
    task_pid: u64,
    task_tgid: u64,
    task_comm: u64,
    comm_len: usize,
    task_mm: u64,
    task_real_parent: u64,
    task_state: u64,
    task_exit_state: u64,
    task_flags: u64,
    task_cred: u64,
    cred_uid: u64,
    mm_mt_root: u64,
    mm_pgd: u64,
    mm_start_brk: u64,
    mm_brk: u64,
    mm_start_stack: u64,
    mm_arg_start: u64,
    mm_arg_end: u64,
    vma_start: u64,
    vma_end: u64,
    vma_mm: u64,
    vma_flags: u64,
    vma_pgoff: u64,
    vma_file: u64,
    vma_ops: u64,
    vma_private: u64,
    special_mapping_name: u64,
    file_mnt: u64,
    file_dentry: u64,
    dentry_parent: u64,
    dentry_name: u64,
    mount_parent: u64,
    mount_mountpoint: u64,
    mount_mnt: u64,
    vfsmount_root: u64,
    maple: maple::Layout,
    /// Where `pt_regs` keeps a 64-bit system call's six arguments, in order.
    regs_args: [u64; 6],
    /// Where `pt_regs` keeps a 32-bit system call's six arguments: ebx, ecx, edx, esi, edi, ebp.
    regs_args32: [u64; 6],
    regs_ax: u64,
    regs_orig_ax: u64,
    regs_sp: u64,
}

fn field(btf: &Btf, strukt: &str, path: &str) -> Result<u64> {
    let missing = || VmiError::MissingField(format!("{strukt}.{path}"));
    let id = btf.composite(strukt).ok_or_else(missing)?;
    Ok(btf.field(id, path).ok_or_else(missing)?.offset)
}

/// `vm_area_struct.vm_flags` became a union member, and may get renamed again.
fn first_field(btf: &Btf, strukt: &str, paths: &[&str]) -> Result<u64> {
    paths
        .iter()
        .find_map(|p| field(btf, strukt, p).ok())
        .ok_or_else(|| VmiError::MissingField(format!("{strukt}.{}", paths[0])))
}

fn maple_node(btf: &Btf, strukt: &str) -> Result<maple::NodeLayout> {
    let missing = |what: &str| VmiError::MissingField(format!("{strukt}.{what}"));
    let id = btf.composite(strukt).ok_or_else(|| missing("pivot"))?;
    let pivot = btf.field(id, "pivot").ok_or_else(|| missing("pivot"))?;
    let slot = btf.field(id, "slot").ok_or_else(|| missing("slot"))?;
    let (_, pivots) = btf.array(pivot.ty).ok_or_else(|| missing("pivot"))?;
    let (_, slots) = btf.array(slot.ty).ok_or_else(|| missing("slot"))?;
    Ok(maple::NodeLayout {
        pivot: pivot.offset,
        pivots: pivots as usize,
        slot: slot.offset,
        slots: slots as usize,
    })
}

impl Offsets {
    fn from_btf(btf: &Btf) -> Result<Self> {
        let task = |p| field(btf, "task_struct", p);
        let mm = |p| field(btf, "mm_struct", p);
        let vma = |p| field(btf, "vm_area_struct", p);
        let task_id = btf.composite("task_struct").ok_or(VmiError::NoBtf)?;
        let comm = btf
            .field(task_id, "comm")
            .and_then(|f| btf.array(f.ty))
            .ok_or_else(|| VmiError::MissingField("task_struct.comm".into()))?;
        Ok(Self {
            task_tasks: task("tasks")?,
            task_pid: task("pid")?,
            task_tgid: task("tgid")?,
            task_comm: task("comm")?,
            comm_len: comm.1 as usize,
            task_mm: task("mm")?,
            task_real_parent: task("real_parent")?,
            task_state: task("__state")?,
            task_exit_state: task("exit_state")?,
            task_flags: task("flags")?,
            task_cred: task("cred")?,
            cred_uid: field(btf, "cred", "uid")?,
            mm_mt_root: mm("mm_mt.ma_root")?,
            mm_pgd: mm("pgd")?,
            mm_start_brk: mm("start_brk")?,
            mm_brk: mm("brk")?,
            mm_start_stack: mm("start_stack")?,
            mm_arg_start: mm("arg_start")?,
            mm_arg_end: mm("arg_end")?,
            vma_start: vma("vm_start")?,
            vma_end: vma("vm_end")?,
            vma_mm: vma("vm_mm")?,
            vma_flags: first_field(btf, "vm_area_struct", &["vm_flags", "__vm_flags"])?,
            vma_pgoff: vma("vm_pgoff")?,
            vma_file: vma("vm_file")?,
            vma_ops: vma("vm_ops")?,
            vma_private: vma("vm_private_data")?,
            special_mapping_name: field(btf, "vm_special_mapping", "name")?,
            file_mnt: field(btf, "file", "f_path.mnt")?,
            file_dentry: field(btf, "file", "f_path.dentry")?,
            dentry_parent: field(btf, "dentry", "d_parent")?,
            dentry_name: field(btf, "dentry", "d_name.name")?,
            mount_parent: field(btf, "mount", "mnt_parent")?,
            mount_mountpoint: field(btf, "mount", "mnt_mountpoint")?,
            mount_mnt: field(btf, "mount", "mnt")?,
            vfsmount_root: field(btf, "vfsmount", "mnt_root")?,
            maple: maple::Layout {
                range64: maple_node(btf, "maple_range_64")?,
                arange64: maple_node(btf, "maple_arange_64")?,
            },
            regs_args: {
                let reg = |p| field(btf, "pt_regs", p);
                [reg("di")?, reg("si")?, reg("dx")?, reg("r10")?, reg("r8")?, reg("r9")?]
            },
            regs_args32: {
                let reg = |p| field(btf, "pt_regs", p);
                [reg("bx")?, reg("cx")?, reg("dx")?, reg("si")?, reg("di")?, reg("bp")?]
            },
            regs_ax: field(btf, "pt_regs", "ax")?,
            regs_orig_ax: field(btf, "pt_regs", "orig_ax")?,
            regs_sp: field(btf, "pt_regs", "sp")?,
        })
    }
}

/// How a system call came into the kernel, as the function it passed through tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    /// `do_syscall_64(regs, nr)`: the `syscall` instruction in 64-bit code.
    Syscall64,
    /// `do_int80_emulation(regs)` (and its FRED twin): `int $0x80`, with the number still in
    /// `regs->ax`.
    Int80,
    /// `do_int80_syscall_32(regs)`, before 6.7: `int $0x80`, with the number in `orig_ax`.
    Int80Legacy,
    /// `do_fast_syscall_32(regs)`: `sysenter` or `syscall` in 32-bit code, which the vDSO's
    /// `__kernel_vsyscall` makes. The number is in `orig_ax`.
    Fast32,
}

impl Entry {
    pub fn abi(self) -> Abi {
        match self {
            Entry::Syscall64 => Abi::X64,
            Entry::Int80 | Entry::Int80Legacy | Entry::Fast32 => Abi::Ia32,
        }
    }

    /// How the call was made, as a hit message says it.
    pub fn how(self) -> &'static str {
        match self {
            Entry::Syscall64 => "syscall",
            Entry::Int80 | Entry::Int80Legacy => "int $0x80",
            Entry::Fast32 => "sysenter/syscall",
        }
    }
}

/// Where system calls go after the entry assembly, with how they came in. A kernel has some of
/// these: the 32-bit ones need `CONFIG_IA32_EMULATION`, and the `int $0x80` one was renamed.
const ENTRY_POINTS: &[(&str, Entry)] = &[
    ("do_syscall_64", Entry::Syscall64),
    ("do_int80_emulation", Entry::Int80),
    // With FRED, `int $0x80` comes here instead of through the IDT.
    ("fred_int80_emulation", Entry::Int80),
    ("do_int80_syscall_32", Entry::Int80Legacy),
    ("do_fast_syscall_32", Entry::Fast32),
];

/// A system call entry function in a kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryPoint {
    pub symbol: &'static str,
    pub addr: u64,
    pub kind: Entry,
}

/// One process or kernel thread, as `ps` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Task {
    /// The `task_struct`'s address.
    pub addr: u64,
    pub pid: i32,
    pub tgid: i32,
    pub ppid: i32,
    pub uid: u32,
    pub state: char,
    pub comm: String,
    pub kernel_thread: bool,
    /// The `mm_struct`, 0 for kernel threads.
    pub mm: u64,
}

/// One memory mapping, as a line of `/proc/PID/maps`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    pub start: u64,
    pub end: u64,
    pub flags: u64,
    /// In bytes, for file mappings.
    pub offset: u64,
    /// The file's path, a name like `[heap]`, or empty for anonymous memory.
    pub name: String,
}

impl Mapping {
    /// `r-xp` and friends.
    pub fn perms(&self) -> String {
        let bit = |b, c| if self.flags & b != 0 { c } else { '-' };
        let shared = if self.flags & VM_MAYSHARE != 0 { 's' } else { 'p' };
        [bit(VM_READ, 'r'), bit(VM_WRITE, 'w'), bit(VM_EXEC, 'x'), shared].iter().collect()
    }
}

/// A running Linux kernel, found in guest memory.
pub struct Kernel {
    pub symbols: Symbols,
    pub btf: Btf,
    off: Offsets,
    /// The kernel's own address space (`init_top_pgt`), whose upper half every process shares.
    pub paging: Paging,
    /// Kernel image virtual address minus physical address.
    pub image_offset: u64,
    init_task: u64,
    /// The per-CPU variable holding the running task, as an offset from the GS base.
    current_task: u64,
    pub banner: String,
}

/// Reads `len` bytes of the kernel image at virtual address `va`, without page tables: the image
/// is one physically contiguous block.
fn read_image(mem: &GuestMemory, image_offset: u64, va: u64, len: u64) -> Option<Vec<u8>> {
    let mut buf = vec![0; usize::try_from(len).ok()?];
    mem.read(va.wrapping_sub(image_offset), &mut buf).ok()?;
    Some(buf)
}

impl Kernel {
    /// Finds the kernel's symbols, types and page tables in guest memory.
    pub fn discover(mem: &GuestMemory, cpu: &Cpu) -> Result<Self> {
        let symbols = super::kallsyms::find(mem, cpu.lstar)?;
        let image_offset = symbols.location.image_offset.ok_or(VmiError::NoImage)?;
        let probe = symbols.require("kallsyms_token_table")?;
        let probe_gpa = symbols.location.token_table_gpa;
        let maps_probe = |p: &Paging| p.translate(mem, probe).is_some_and(|t| t.gpa == probe_gpa);

        // The kernel's own page tables, or else the vCPU's (minus the KPTI user bit, if set).
        let current = Paging::from_registers(cpu.cr3, cpu.cr4);
        let mut candidates = Vec::new();
        if let Some(pgd) = symbols.lookup("init_top_pgt") {
            candidates.push(current.with_root(pgd.wrapping_sub(image_offset)));
        }
        candidates.push(current.with_root(current.root() & !0x1000));
        candidates.push(current);
        let paging = candidates.into_iter().find(maps_probe).ok_or(VmiError::NoImage)?;

        let (start, stop) = (symbols.require("__start_BTF")?, symbols.require("__stop_BTF")?);
        if stop <= start || stop - start > MAX_BTF {
            return Err(VmiError::NoBtf);
        }
        let btf_bytes =
            read_image(mem, image_offset, start, stop - start).ok_or(VmiError::NoBtf)?;
        let btf = Btf::parse(&btf_bytes)?;
        let off = Offsets::from_btf(&btf)?;

        let init_task = symbols.require("init_task")?;
        // Linux 6.15 moved `current_task` out of `pcpu_hot` and back into its own variable.
        let current_task = match symbols.lookup("current_task") {
            Some(addr) => addr,
            None => {
                let hot = symbols.require("pcpu_hot")?;
                hot + field(&btf, "pcpu_hot", "current_task")?
            }
        };
        let reader = Reader { mem, paging };
        let banner = symbols
            .lookup("linux_banner")
            .and_then(|b| reader.cstr(b, 512).ok())
            .map(|b| b.trim_end().to_owned())
            .unwrap_or_default();
        Ok(Self { symbols, btf, off, paging, image_offset, init_task, current_task, banner })
    }

    pub fn reader<'a>(&self, mem: &'a GuestMemory) -> Reader<'a> {
        Reader { mem, paging: self.paging }
    }

    /// The task running on the vCPU.
    pub fn current(&self, mem: &GuestMemory, cpu: &Cpu) -> Option<u64> {
        // In user mode the kernel's GS base waits in KERNEL_GS_BASE until `swapgs`.
        let bases = if cpu.cpl == 0 {
            [cpu.gs_base, cpu.kernel_gs_base]
        } else {
            [cpu.kernel_gs_base, cpu.gs_base]
        };
        let r = self.reader(mem);
        bases.into_iter().find_map(|base| {
            let task = r.u64(base.wrapping_add(self.current_task)).ok()?;
            // A real task_struct's `tasks` list points to other kernel addresses.
            let next = r.u64(task.wrapping_add(self.off.task_tasks)).ok()?;
            (task >= KERNEL_HALF && next >= KERNEL_HALF).then_some(task)
        })
    }

    fn task(&self, r: &Reader<'_>, addr: u64) -> Result<Task> {
        let o = &self.off;
        let pid = r.u32(addr + o.task_pid)? as i32;
        let tgid = r.u32(addr + o.task_tgid)? as i32;
        let parent = r.u64(addr + o.task_real_parent)?;
        let ppid = if parent == addr { 0 } else { r.u32(parent + o.task_tgid)? as i32 };
        let cred = r.u64(addr + o.task_cred)?;
        let uid = r.u32(cred + o.cred_uid)?;
        let state = task_state(r.u32(addr + o.task_state)?, r.u32(addr + o.task_exit_state)?);
        let mut comm = vec![0; o.comm_len];
        r.read(addr + o.task_comm, &mut comm)?;
        let end = comm.iter().position(|&b| b == 0).unwrap_or(comm.len());
        let comm = String::from_utf8_lossy(&comm[..end]).into_owned();
        let kernel_thread = r.u32(addr + o.task_flags)? & PF_KTHREAD != 0;
        let mm = r.u64(addr + o.task_mm)?;
        Ok(Task { addr, pid, tgid, ppid, uid, state, comm, kernel_thread, mm })
    }

    /// Every process (thread group leader) and kernel thread, starting with the idle task.
    pub fn tasks(&self, mem: &GuestMemory) -> Result<Vec<Task>> {
        let r = self.reader(mem);
        let head = self.init_task + self.off.task_tasks;
        let mut tasks = vec![self.task(&r, self.init_task)?];
        let mut link = r.u64(head)?;
        while link != head && tasks.len() < MAX_TASKS {
            tasks.push(self.task(&r, link - self.off.task_tasks)?);
            link = r.u64(link)?;
        }
        Ok(tasks)
    }

    /// The task whose `task_struct` is at `addr`, such as the one `current` returns.
    pub fn task_at(&self, mem: &GuestMemory, addr: u64) -> Result<Task> {
        self.task(&self.reader(mem), addr)
    }

    /// How many bytes `task_struct.comm` holds, with its NUL: names are cut to one less.
    pub fn comm_len(&self) -> usize {
        self.off.comm_len
    }

    /// The functions system calls go through after the entry code, of the ones this kernel
    /// has. The entry assembly calls them, so unlike the per-call functions they are never
    /// inlined away.
    pub fn syscall_entries(&self) -> Vec<EntryPoint> {
        ENTRY_POINTS
            .iter()
            .filter_map(|&(symbol, kind)| {
                Some(EntryPoint { symbol, addr: self.symbols.lookup(symbol)?, kind })
            })
            .collect()
    }

    /// The names of the 64-bit system calls, indexed by number, from `sys_call_table`. Numbers
    /// without one point to `ni_syscall`. A number can have several names when the compiler
    /// merged identical functions.
    pub fn syscall_names(&self, mem: &GuestMemory) -> Result<Vec<Vec<String>>> {
        let table = self.symbols.require("sys_call_table")?;
        let r = self.reader(mem);
        let mut names = Vec::new();
        for nr in 0..MAX_SYSCALLS {
            let entry = r.u64(table + 8 * nr)?;
            let aliases: Vec<String> = self
                .symbols
                .at(entry)
                .iter()
                .filter_map(|s| s.name.strip_prefix(SYSCALL_PREFIX).map(str::to_owned))
                .collect();
            if aliases.is_empty() {
                break; // Past the end of the table.
            }
            names.push(aliases);
        }
        if names.is_empty() {
            return Err(VmiError::NoSyscalls);
        }
        Ok(names)
    }

    /// The number of the system call stopped at the start of `entry`, whose first two C
    /// arguments are `arg0` (always the saved registers, `struct pt_regs *`) and `arg1`.
    pub fn syscall_nr(&self, mem: &GuestMemory, entry: Entry, arg0: u64, arg1: u64) -> Result<u32> {
        // The kernel uses only the low half of each: `int nr`, and `eax` for 32-bit calls.
        Ok(match entry {
            Entry::Syscall64 => arg1 as u32,
            Entry::Int80 => self.reader(mem).u64(arg0 + self.off.regs_ax)? as u32,
            Entry::Int80Legacy | Entry::Fast32 => {
                self.reader(mem).u64(arg0 + self.off.regs_orig_ax)? as u32
            }
        })
    }

    /// The six arguments of the system call stopped at the start of `entry`, from the
    /// `pt_regs` at `regs` and, for some 32-bit calls, the caller's stack in `user`. An
    /// argument that can't be read is `None`.
    pub fn syscall_args(
        &self,
        mem: &GuestMemory,
        entry: Entry,
        regs: u64,
        user: &Reader,
    ) -> [Option<u64>; 6] {
        let r = self.reader(mem);
        let (offsets, mask) = match entry.abi() {
            Abi::X64 => (self.off.regs_args, u64::MAX),
            Abi::Ia32 => (self.off.regs_args32, u64::from(u32::MAX)),
        };
        let mut args = offsets.map(|offset| r.u64(regs + offset).ok().map(|a| a & mask));
        if entry == Entry::Fast32 {
            // `sysenter` and 32-bit `syscall` lose a register, so the vDSO passes ebp on the
            // stack: `__do_fast_syscall_32` loads it from `(u32 *)regs->sp` after this.
            args[5] = r
                .u64(regs + self.off.regs_sp)
                .ok()
                .and_then(|sp| user.u32(sp & mask).ok())
                .map(u64::from);
        }
        args
    }

    /// Where `regs->ax` is in the `pt_regs` at `regs`: a call's number on the way into
    /// `do_int80_emulation`, and its result on the way out of every entry function.
    pub fn regs_ax(&self, regs: u64) -> u64 {
        regs + self.off.regs_ax
    }

    /// Where `regs->orig_ax` is in the `pt_regs` at `regs`: the number of the call they were
    /// saved for.
    pub fn regs_orig_ax(&self, regs: u64) -> u64 {
        regs + self.off.regs_orig_ax
    }

    /// The value a system call returned, which the kernel leaves in `regs->ax` of the
    /// `pt_regs` at `regs` before it goes back to the caller.
    pub fn syscall_result(&self, mem: &GuestMemory, regs: u64) -> Result<u64> {
        self.reader(mem).u64(regs + self.off.regs_ax)
    }

    /// A system call's parameters, as the kernel's tracing metadata records them
    /// (`CONFIG_FTRACE_SYSCALLS`): `__syscall_meta__NAME` has their count, C types and names.
    /// `None` when the kernel has no metadata for `name`.
    pub fn syscall_params(&self, mem: &GuestMemory, name: &str) -> Option<Vec<Param>> {
        let meta = self.symbols.lookup(&format!("__syscall_meta__{name}"))?;
        let at = |f| field(&self.btf, "syscall_metadata", f).ok();
        let (types, args) = (at("types")?, at("args")?);
        // An int until 6.19 or so, then a bitfield.
        let id = self.btf.composite("syscall_metadata")?;
        let (bit, bits) = self.btf.bitfield(id, "nb_args")?;
        let r = self.reader(mem);
        if bits > 32 || bit % 8 + u64::from(bits) > 64 {
            return None;
        }
        let word = r.u64(meta + bit / 8).ok()?;
        let count = (word >> (bit % 8)) & ((1u64 << bits) - 1);
        if count > 6 {
            return None;
        }
        let (types, args) =
            if count == 0 { (0, 0) } else { (r.u64(meta + types).ok()?, r.u64(meta + args).ok()?) };
        let string =
            |array: u64, i: u64| r.u64(array + 8 * i).ok().and_then(|s| r.cstr(s, 64).ok());
        (0..count).map(|i| Some(Param { ty: string(types, i)?, name: string(args, i)? })).collect()
    }

    /// Whether `addr` is in the kernel's code, as a return address into the entry code is.
    pub fn in_text(&self, addr: u64) -> bool {
        match (self.symbols.lookup("_stext"), self.symbols.lookup("_etext")) {
            (Some(start), Some(end)) => (start..end).contains(&addr),
            _ => addr >= KERNEL_HALF,
        }
    }

    pub fn symbol(&self, name: &str) -> Option<u64> {
        self.symbols.lookup(name)
    }

    /// Whether the first user program runs: PID 1 has an address space once the kernel has
    /// executed `/init`, by which time it has finished patching its own code.
    pub fn userspace_started(&self, mem: &GuestMemory) -> bool {
        self.find_task(mem, 1).is_ok_and(|t| t.mm != 0)
    }

    pub fn find_task(&self, mem: &GuestMemory, pid: i32) -> Result<Task> {
        self.tasks(mem)?.into_iter().find(|t| t.pid == pid).ok_or(VmiError::NoSuchProcess(pid))
    }

    /// The address space of a process.
    pub fn process_paging(&self, mem: &GuestMemory, task: &Task) -> Result<Paging> {
        if task.mm == 0 {
            return Err(VmiError::KernelThread(task.pid));
        }
        let pgd = self.reader(mem).u64(task.mm + self.off.mm_pgd)?;
        let gpa = self.paging.translate(mem, pgd).ok_or(VmiError::Unmapped(pgd))?.gpa;
        Ok(self.paging.with_root(gpa))
    }

    /// The process's arguments, read from its own memory, or `None` if they are paged out.
    pub fn cmdline(&self, mem: &GuestMemory, task: &Task) -> Option<String> {
        let r = self.reader(mem);
        let start = r.u64(task.mm + self.off.mm_arg_start).ok()?;
        let end = r.u64(task.mm + self.off.mm_arg_end).ok()?;
        let len = end.checked_sub(start)?.min(MAX_CMDLINE) as usize;
        let user = Reader { mem, paging: self.process_paging(mem, task).ok()? };
        let mut buf = vec![0; len];
        user.read(start, &mut buf).ok()?;
        let args: Vec<_> =
            buf.split(|&b| b == 0).filter(|a| !a.is_empty()).map(String::from_utf8_lossy).collect();
        (!args.is_empty()).then(|| args.join(" "))
    }

    /// The process's memory mappings, sorted by address.
    pub fn maps(&self, mem: &GuestMemory, task: &Task) -> Result<Vec<Mapping>> {
        if task.mm == 0 {
            return Err(VmiError::KernelThread(task.pid));
        }
        let r = self.reader(mem);
        let o = &self.off;
        let root = r.u64(task.mm + o.mm_mt_root)?;
        let vmas = maple::entries(&r, &o.maple, root)?;
        let brk = (r.u64(task.mm + o.mm_start_brk)?, r.u64(task.mm + o.mm_brk)?);
        let stack = r.u64(task.mm + o.mm_start_stack)?;
        let special_ops = self.symbols.lookup("special_mapping_vmops");

        let mut maps = Vec::with_capacity(vmas.len());
        for vma in vmas {
            // Leaves can hold stale or foreign pointers only if we raced a writer; skip those.
            if r.u64(vma + o.vma_mm).ok() != Some(task.mm) {
                continue;
            }
            let (start, end) = (r.u64(vma + o.vma_start)?, r.u64(vma + o.vma_end)?);
            let flags = r.u64(vma + o.vma_flags)?;
            let file = r.u64(vma + o.vma_file)?;
            let mut offset = 0;
            let name = if file != 0 {
                offset = r.u64(vma + o.vma_pgoff)? << 12;
                self.file_path(&r, file).unwrap_or_else(|_| "?".into())
            } else if special_ops.is_some() && r.u64(vma + o.vma_ops).ok() == special_ops {
                let spec = r.u64(vma + o.vma_private)?;
                let name = r.u64(spec + o.special_mapping_name)?;
                r.cstr(name, NAME_MAX).unwrap_or_default()
            } else if start <= brk.1 && end >= brk.0 {
                "[heap]".into()
            } else if start <= stack && end >= stack {
                "[stack]".into()
            } else {
                String::new()
            };
            maps.push(Mapping { start, end, flags, offset, name });
        }
        maps.sort_by_key(|m| m.start);
        maps.dedup_by_key(|m| m.start);
        if let Some(gate) = self.vsyscall_page(&r) {
            maps.push(gate);
        }
        Ok(maps)
    }

    /// The legacy vsyscall page, which every 64-bit process sees outside its VMA tree (the
    /// "gate VMA"), unless the kernel runs with `vsyscall=none`.
    fn vsyscall_page(&self, r: &Reader<'_>) -> Option<Mapping> {
        const VSYSCALL_NONE: u32 = 2;
        let mode = r.u32(self.symbols.lookup("vsyscall_mode")?).ok()?;
        let gate = self.symbols.lookup("gate_vma")?;
        if mode == VSYSCALL_NONE {
            return None;
        }
        let o = &self.off;
        Some(Mapping {
            start: r.u64(gate + o.vma_start).ok()?,
            end: r.u64(gate + o.vma_end).ok()?,
            flags: r.u64(gate + o.vma_flags).ok()?,
            offset: 0,
            name: "[vsyscall]".into(),
        })
    }

    /// The absolute path of an open `struct file`, crossing mount points like `d_path`.
    fn file_path(&self, r: &Reader<'_>, file: u64) -> Result<String> {
        let o = &self.off;
        let mut dentry = r.u64(file + o.file_dentry)?;
        let mut vfsmount = r.u64(file + o.file_mnt)?;
        let mut parts = Vec::new();
        for _ in 0..MAX_PATH_DEPTH {
            let mount = vfsmount - o.mount_mnt;
            if dentry == r.u64(vfsmount + o.vfsmount_root)? {
                let parent = r.u64(mount + o.mount_parent)?;
                if parent == mount {
                    break; // The root of everything.
                }
                dentry = r.u64(mount + o.mount_mountpoint)?;
                vfsmount = parent + o.mount_mnt;
                continue;
            }
            let parent = r.u64(dentry + o.dentry_parent)?;
            if parent == dentry {
                break;
            }
            parts.push(r.cstr(r.u64(dentry + o.dentry_name)?, NAME_MAX)?);
            dentry = parent;
        }
        parts.reverse();
        Ok(format!("/{}", parts.join("/")))
    }
}

/// The state letter `ps` shows.
fn task_state(state: u32, exit_state: u32) -> char {
    const EXIT_DEAD: u32 = 0x10;
    const EXIT_ZOMBIE: u32 = 0x20;
    const TASK_IDLE: u32 = 0x402; // TASK_UNINTERRUPTIBLE | TASK_NOLOAD
    if exit_state & EXIT_ZOMBIE != 0 {
        return 'Z';
    }
    if exit_state & EXIT_DEAD != 0 {
        return 'X';
    }
    match state {
        0 => 'R',
        s if s & TASK_IDLE == TASK_IDLE => 'I',
        s if s & 0x1 != 0 => 'S',
        s if s & 0x2 != 0 => 'D',
        s if s & 0x4 != 0 => 'T',
        s if s & 0x8 != 0 => 't',
        _ => '?',
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters_states_like_ps() {
        assert_eq!(task_state(0, 0), 'R');
        assert_eq!(task_state(1, 0), 'S');
        assert_eq!(task_state(2, 0), 'D');
        assert_eq!(task_state(0x402, 0), 'I');
        assert_eq!(task_state(4, 0), 'T');
        assert_eq!(task_state(8, 0), 't');
        assert_eq!(task_state(0, 0x20), 'Z');
        assert_eq!(task_state(0x80, 0x10), 'X');
    }

    #[test]
    fn formats_permissions() {
        let m = |flags| Mapping { start: 0, end: 0, flags, offset: 0, name: String::new() };
        assert_eq!(m(VM_READ | VM_EXEC).perms(), "r-xp");
        assert_eq!(m(VM_READ | VM_WRITE | VM_MAYSHARE).perms(), "rw-s");
        assert_eq!(m(0).perms(), "---p");
    }
}
