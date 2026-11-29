//! Locked instructions on write-protected pages, made atomic again.
//!
//! KVM emulates every write to a page mapped read-only to the guest (see `watch`), and does a
//! locked read-modify-write (`lock cmpxchg`, `lock inc`, `xchg`, ...) there as a plain read, then
//! a plain write that exits to us, with the registers and flags already final. Another vCPU's
//! write to the same bytes can land in between, and the plain write then wipes it out: a lost
//! count, a lock two vCPUs hold.
//!
//! Every write to a protected page goes through us, so we keep a short log of them and give each
//! a number. A vCPU's write that another vCPU's write touched since it entered `KVM_RUN` may be
//! such a race. Then we find the instruction: the one ending at RIP, decoded from each of the 15
//! bytes before it, that writes those bytes. It counts only if, run on one of the values those
//! bytes held since the vCPU entered `KVM_RUN`, it gives exactly what KVM wrote and the
//! registers it left, so the tail of an unrelated instruction (`mov dword [rdi], 0x07870000`
//! ends in `xchg [rdi], eax`) can't pass. Such an instruction is done again on what the bytes
//! hold now, as if it ran then: its memory, registers and flags. A `cmpxchg` that failed stays
//! failed, at the moment KVM read; one that succeeded on a value since overwritten fails now.
//!
//! `cmpxchg16b` KVM doesn't emulate at all; the caller does it whole (`Insn::cmpxchg16b`).
//!
//! `lock adc` and `lock sbb` read CF too, which KVM's final flags no longer show. The caller
//! gives it: from its own last write to a protected page when that was the instruction before,
//! as in `lock add [lo]; lock adc [hi]`, or else the one carry some value the bytes held
//! explains. When both do (the bytes held t and t + 1, and an `adc` read one or the other), it's
//! left plain.
//!
//! An operand that crosses a page boundary KVM writes a page at a time, one exit each when both
//! pages are protected; the caller puts the two together and gives the log both pieces
//! (`WriteLog::history`). When only one is, KVM writes the other part itself, unseen, and the
//! write is left plain. So the pages just before and after a watch are protected with it, and
//! an operand across its edge exits whole from the first; one that crosses onto another page
//! that isn't protected makes the caller protect that page too, as a guard (see `watch`), so
//! the next one exits whole.
//!
//! 64-bit, 32-bit and 16-bit code are all decoded, with 16-bit addressing (`[bx + si]`) where
//! the address size is 16 bits. Real mode and virtual-8086 mode aren't: a 64-bit kernel runs
//! neither in user space.
//!
//! KVM reads such an operand a page at a time too, the lower page first, so another vCPU's write
//! can land between the two reads: KVM then read the first piece from before it and the second
//! from after, a value the bytes never held. The history offers those mixes as well, for writes
//! up to `TORN` apart.
//!
//! The log keeps the last `KEPT` writes, 2^18 of them, whichever bytes they wrote. A vCPU that
//! the host preempts between KVM's read and its exit comes back after as many writes as the
//! others made meanwhile, which can be hundreds to the same bytes; it would take a stall of
//! about a second of them to push the race out. Bytes with more writes since the vCPU entered
//! `KVM_RUN` than the log still keeps count as touched, and the instruction is checked against
//! the values it does keep.
//!
//! What's left plain besides: a race with more than `KEPT` writes in between, a torn read with
//! more than `TORN`, an operand partly on a page that no memory slot is left to protect, and
//! the first crossing away from a watch's edge (through another mapping of its pages, or past a
//! neighbour). A `cmpxchg` that failed on a torn value leaves that value in its register, as
//! KVM did; it still doesn't write.
//!
//! This module is only decoding and arithmetic, independent of KVM.

use std::collections::{BTreeSet, HashMap, VecDeque};

use kvm_bindings::kvm_regs;

const CF: u64 = 1 << 0;
const PF: u64 = 1 << 2;
const AF: u64 = 1 << 4;
const ZF: u64 = 1 << 6;
const SF: u64 = 1 << 7;
const OF: u64 = 1 << 11;
const ARITH: u64 = CF | PF | AF | ZF | SF | OF;
/// What a logic op sets; it leaves AF undefined, and KVM's host CPU decides it.
const LOGIC: u64 = CF | PF | ZF | SF | OF;

/// The longest x86 instruction.
pub const MAX_LEN: usize = 15;

/// How the vCPU decodes instructions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// 64-bit code.
    Long,
    /// 32-bit code: compatibility mode under a 64-bit kernel.
    Compat,
    /// 16-bit code: a 16-bit code segment in compatibility mode, as `modify_ldt` makes.
    Compat16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Add,
    Or,
    Adc,
    Sbb,
    And,
    Sub,
    Xor,
    Inc,
    Dec,
    Neg,
    Not,
    Xchg,
    Xadd,
    Cmpxchg,
    Cmpxchg8b,
    Cmpxchg16b,
    Bts,
    Btr,
    Btc,
}

/// A general register operand: its number (0 is RAX, 8 to 15 the REX ones), or one of AH, CH,
/// DH and BH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Reg {
    num: u8,
    high: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Src {
    None,
    Reg(Reg),
    Imm(u64),
}

/// Segment registers in their encoding order, for `Bases`.
const ES: usize = 0;
const CS: usize = 1;
const SS: usize = 2;
const DS: usize = 3;
const FS: usize = 4;
const GS: usize = 5;

/// The bases of ES, CS, SS, DS, FS and GS.
pub type Bases = [u64; 6];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Mem {
    seg: usize,
    base: Option<u8>,
    index: Option<u8>,
    scale: u8,
    disp: i64,
    rip_relative: bool,
    /// The address size in bytes: 2, 4 or 8.
    addr: usize,
}

/// A locked read-modify-write instruction with a memory destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insn {
    op: Op,
    /// The memory operand's size in bytes: 1, 2, 4, 8 or 16.
    pub size: usize,
    pub len: usize,
    mem: Mem,
    src: Src,
}

/// What an instruction does again: the value it stores, if any, and the registers after it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Redo {
    pub store: Option<u64>,
    pub regs: kvm_regs,
}

fn mask(size: usize) -> u64 {
    if size == 8 { u64::MAX } else { (1 << (size * 8)) - 1 }
}

fn sign_extend(v: u64, size: usize) -> u64 {
    let shift = 64 - size * 8;
    (((v << shift) as i64) >> shift) as u64
}

fn gpr(regs: &kvm_regs, num: u8) -> u64 {
    *gpr_mut(&mut { *regs }, num)
}

fn gpr_mut(regs: &mut kvm_regs, num: u8) -> &mut u64 {
    match num {
        0 => &mut regs.rax,
        1 => &mut regs.rcx,
        2 => &mut regs.rdx,
        3 => &mut regs.rbx,
        4 => &mut regs.rsp,
        5 => &mut regs.rbp,
        6 => &mut regs.rsi,
        7 => &mut regs.rdi,
        8 => &mut regs.r8,
        9 => &mut regs.r9,
        10 => &mut regs.r10,
        11 => &mut regs.r11,
        12 => &mut regs.r12,
        13 => &mut regs.r13,
        14 => &mut regs.r14,
        _ => &mut regs.r15,
    }
}

impl Reg {
    const RAX: Self = Self { num: 0, high: false };
    const RCX: Self = Self { num: 1, high: false };
    const RDX: Self = Self { num: 2, high: false };
    const RBX: Self = Self { num: 3, high: false };

    fn read(self, regs: &kvm_regs, size: usize) -> u64 {
        let v = gpr(regs, self.num);
        (if self.high { v >> 8 } else { v }) & mask(size)
    }

    /// Writes like the CPU does: a 32-bit write clears the upper half, narrower ones keep the
    /// rest.
    fn write(self, regs: &mut kvm_regs, size: usize, v: u64) {
        let r = gpr_mut(regs, self.num);
        let v = v & mask(size);
        *r = match (size, self.high) {
            (8, _) => v,
            (4, _) => v,
            (_, true) => (*r & !0xff00) | (v << 8),
            _ => (*r & !mask(size)) | v,
        };
    }
}

/// ZF, SF and PF of `r`.
fn szp(size: usize, r: u64) -> u64 {
    let r = r & mask(size);
    let mut f = 0;
    if r == 0 {
        f |= ZF;
    }
    if r >> (size * 8 - 1) & 1 == 1 {
        f |= SF;
    }
    if (r as u8).count_ones().is_multiple_of(2) {
        f |= PF;
    }
    f
}

fn add(size: usize, a: u64, b: u64) -> (u64, u64) {
    adc(size, a, b, false)
}

/// `a + b + carry`, and its flags.
fn adc(size: usize, a: u64, b: u64, carry: bool) -> (u64, u64) {
    let (a, b, c) = (a & mask(size), b & mask(size), u64::from(carry));
    let r = a.wrapping_add(b).wrapping_add(c) & mask(size);
    let mut f = szp(size, r) | ((a ^ b ^ r) & AF);
    if u128::from(a) + u128::from(b) + u128::from(c) > u128::from(mask(size)) {
        f |= CF;
    }
    if ((a ^ r) & (b ^ r)) >> (size * 8 - 1) & 1 == 1 {
        f |= OF;
    }
    (r, f)
}

fn sub(size: usize, a: u64, b: u64) -> (u64, u64) {
    sbb(size, a, b, false)
}

/// `a - b - borrow`, and its flags.
fn sbb(size: usize, a: u64, b: u64, borrow: bool) -> (u64, u64) {
    let (a, b, c) = (a & mask(size), b & mask(size), u64::from(borrow));
    let r = a.wrapping_sub(b).wrapping_sub(c) & mask(size);
    let mut f = szp(size, r) | ((a ^ b ^ r) & AF);
    if u128::from(a) < u128::from(b) + u128::from(c) {
        f |= CF;
    }
    if ((a ^ b) & (a ^ r)) >> (size * 8 - 1) & 1 == 1 {
        f |= OF;
    }
    (r, f)
}

fn set_flags(regs: &mut kvm_regs, which: u64, f: u64) {
    regs.rflags = (regs.rflags & !which) | (f & which);
}

/// Decodes the instruction at the start of `code`, if it's one this module redoes, or
/// `cmpxchg16b`.
pub fn decode(code: &[u8], mode: Mode) -> Option<Insn> {
    let mut i = 0;
    let (mut lock, mut opsize, mut addrsize, mut seg) = (false, false, false, None);
    let mut b = loop {
        let b = *code.get(i)?;
        match b {
            0xf0 => lock = true,
            0x66 => opsize = true,
            0x67 => addrsize = true,
            0x26 => seg = Some(ES),
            0x2e => seg = Some(CS),
            0x36 => seg = Some(SS),
            0x3e => seg = Some(DS),
            0x64 => seg = Some(FS),
            0x65 => seg = Some(GS),
            // XACQUIRE and XRELEASE: hints a locked instruction may carry.
            0xf2 | 0xf3 => {}
            _ => break b,
        }
        i += 1;
    };
    let mut rex = 0;
    if mode == Mode::Long && (0x40..=0x4f).contains(&b) {
        rex = b;
        i += 1;
        b = *code.get(i)?;
    }
    i += 1;
    let two_byte = b == 0x0f;
    if two_byte {
        b = *code.get(i)?;
        i += 1;
    }
    // 0x66 and 0x67 switch to the size the mode doesn't default to.
    let code16 = mode == Mode::Compat16;
    let wide = if rex & 8 != 0 {
        8
    } else if opsize != code16 {
        2
    } else {
        4
    };
    let modrm = *code.get(i)?;
    i += 1;
    let (md, field, rm) = (modrm >> 6, (modrm >> 3) & 7, modrm & 7);
    if md == 3 {
        return None; // A register destination: nothing to do with memory.
    }
    let reg = |size: usize| {
        let num = field | ((rex & 4) << 1);
        Reg { num, high: size == 1 && rex == 0 && (4..8).contains(&num) }
    };
    // (op, size, source: 0 none, 1 register, 2 imm8, 3 imm16/32, 4 imm8 sign-extended)
    let (op, size, src) = match (two_byte, b) {
        (
            false,
            0x00 | 0x01 | 0x08 | 0x09 | 0x10 | 0x11 | 0x18 | 0x19 | 0x20 | 0x21 | 0x28 | 0x29,
        )
        | (false, 0x30 | 0x31) => {
            let op =
                [Op::Add, Op::Or, Op::Adc, Op::Sbb, Op::And, Op::Sub, Op::Xor][usize::from(b >> 3)];
            (op, if b & 1 == 0 { 1 } else { wide }, 1)
        }
        (false, 0x80 | 0x81 | 0x83) => {
            let op = match field {
                0 => Op::Add,
                1 => Op::Or,
                2 => Op::Adc,
                3 => Op::Sbb,
                4 => Op::And,
                5 => Op::Sub,
                6 => Op::Xor,
                _ => return None, // CMP.
            };
            match b {
                0x80 => (op, 1, 2),
                0x81 => (op, wide, 3),
                _ => (op, wide, 4),
            }
        }
        (false, 0x86 | 0x87) => (Op::Xchg, if b == 0x86 { 1 } else { wide }, 1),
        (false, 0xf6 | 0xf7) => {
            let op = match field {
                2 => Op::Not,
                3 => Op::Neg,
                _ => return None,
            };
            (op, if b == 0xf6 { 1 } else { wide }, 0)
        }
        (false, 0xfe | 0xff) => {
            let op = match field {
                0 => Op::Inc,
                1 => Op::Dec,
                _ => return None,
            };
            (op, if b == 0xfe { 1 } else { wide }, 0)
        }
        (true, 0xb0 | 0xb1) => (Op::Cmpxchg, if b == 0xb0 { 1 } else { wide }, 1),
        (true, 0xc0 | 0xc1) => (Op::Xadd, if b == 0xc0 { 1 } else { wide }, 1),
        (true, 0xc7) if field == 1 && rex & 8 == 0 => (Op::Cmpxchg8b, 8, 0),
        (true, 0xc7) if field == 1 => (Op::Cmpxchg16b, 16, 0),
        (true, 0xab) => (Op::Bts, wide, 1),
        (true, 0xb3) => (Op::Btr, wide, 1),
        (true, 0xbb) => (Op::Btc, wide, 1),
        (true, 0xba) => {
            let op = match field {
                5 => Op::Bts,
                6 => Op::Btr,
                7 => Op::Btc,
                _ => return None,
            };
            (op, wide, 2)
        }
        _ => return None,
    };
    // XCHG with memory locks without the prefix.
    if !lock && op != Op::Xchg {
        return None;
    }
    let addr = match mode {
        Mode::Long if addrsize => 4,
        Mode::Long => 8,
        Mode::Compat | Mode::Compat16 if addrsize != code16 => 2,
        Mode::Compat | Mode::Compat16 => 4,
    };
    let (rex_b, rex_x) = ((rex & 1) << 3, (rex & 2) << 2);
    let mut mem =
        Mem { seg: DS, base: None, index: None, scale: 1, disp: 0, rip_relative: false, addr };
    let mut disp_size = match md {
        1 => 1,
        2 => 4,
        _ => 0,
    };
    if addr == 2 {
        // BX + SI, BX + DI, BP + SI, BP + DI, SI, DI, BP (a bare disp16 with mod 0), BX.
        const BASES: [Option<u8>; 8] =
            [Some(3), Some(3), Some(5), Some(5), None, None, Some(5), Some(3)];
        const INDEXES: [Option<u8>; 8] =
            [Some(6), Some(7), Some(6), Some(7), Some(6), Some(7), None, None];
        let rm = usize::from(rm);
        (mem.base, mem.index) = (BASES[rm], INDEXES[rm]);
        if md == 2 || (md == 0 && rm == 6) {
            disp_size = 2;
        }
        if md == 0 && rm == 6 {
            mem.base = None;
        }
    } else if rm == 4 {
        let sib = *code.get(i)?;
        i += 1;
        mem.scale = 1 << (sib >> 6);
        let index = ((sib >> 3) & 7) | rex_x;
        mem.index = (index != 4).then_some(index);
        if sib & 7 == 5 && md == 0 {
            disp_size = 4;
        } else {
            mem.base = Some((sib & 7) | rex_b);
        }
    } else if rm == 5 && md == 0 {
        mem.rip_relative = mode == Mode::Long;
        disp_size = 4;
    } else {
        mem.base = Some(rm | rex_b);
    }
    // With RSP or RBP as base, or BP in 16-bit addressing.
    if matches!(mem.base, Some(4 | 5)) {
        mem.seg = SS;
    }
    mem.seg = seg.unwrap_or(mem.seg);
    // A little-endian value of `n` (1, 2 or 4) bytes, sign-extended.
    let mut take = |n: usize| -> Option<u64> {
        let bytes = code.get(i..i + n)?;
        i += n;
        Some(sign_extend(bytes.iter().rev().fold(0, |v, &b| v << 8 | u64::from(b)), n))
    };
    if disp_size > 0 {
        mem.disp = take(disp_size)? as i64;
    }
    let src = match src {
        0 => Src::None,
        1 => Src::Reg(reg(size)),
        2 => Src::Imm(take(1)? & 0xff),
        3 => Src::Imm(take(size.min(4))?),
        _ => Src::Imm(take(1)?),
    };
    Some(Insn { op, size, len: i, mem, src })
}

/// The instructions this module redoes that end exactly at the end of `code`, the bytes before
/// RIP, longest first. Not `cmpxchg16b`: KVM never wrote for one.
pub fn ending_at(code: &[u8], mode: Mode) -> Vec<Insn> {
    let n = code.len().min(MAX_LEN);
    (1..=n)
        .rev()
        .filter_map(|k| decode(&code[code.len() - k..], mode).filter(|insn| insn.len == k))
        .filter(|insn| insn.op != Op::Cmpxchg16b)
        .collect()
}

impl Insn {
    /// The linear address the instruction writes, by `regs` after it (RIP past it). Wrong if
    /// the instruction changed a register the address uses, which then won't match the write.
    pub fn address(&self, regs: &kvm_regs, bases: &Bases, mode: Mode) -> u64 {
        let m = &self.mem;
        let mut ea = m.disp as u64;
        if m.rip_relative {
            ea = ea.wrapping_add(regs.rip);
        }
        if let Some(base) = m.base {
            ea = ea.wrapping_add(gpr(regs, base));
        }
        if let Some(index) = m.index {
            ea = ea.wrapping_add(gpr(regs, index).wrapping_mul(u64::from(m.scale)));
        }
        // A register bit offset can reach past the operand, to the ones after it or before.
        if let (Op::Bts | Op::Btr | Op::Btc, Src::Reg(r)) = (self.op, self.src) {
            let offset = sign_extend(r.read(regs, self.size), self.size) as i64;
            let shift = (self.size * 8).trailing_zeros();
            ea = ea.wrapping_add((offset >> shift).wrapping_mul(self.size as i64) as u64);
        }
        ea &= mask(m.addr);
        let base = match mode {
            Mode::Long if m.seg < FS => 0,
            _ => bases[m.seg],
        };
        let linear = base.wrapping_add(ea);
        if mode == Mode::Long { linear } else { linear & 0xffff_ffff }
    }

    fn src(&self, regs: &kvm_regs) -> u64 {
        match self.src {
            Src::None => 0,
            Src::Reg(r) => r.read(regs, self.size),
            Src::Imm(v) => v & mask(self.size),
        }
    }

    fn bit(&self, regs: &kvm_regs) -> u32 {
        (self.src(regs) % (self.size as u64 * 8)) as u32
    }

    /// Whether the instruction reads CF: `adc` and `sbb`. KVM's flags after it don't show what
    /// CF was before, which the caller has to give `redo` and `explains`.
    pub fn uses_carry(&self) -> bool {
        matches!(self.op, Op::Adc | Op::Sbb)
    }

    /// The instruction done atomically on memory holding `now`, given the registers KVM left
    /// after doing it plainly (`post`), the value it wrote then (`wrote`), and, for `adc` and
    /// `sbb`, CF before it (`carry`; other instructions ignore it).
    pub fn redo(&self, post: &kvm_regs, wrote: u64, now: u64, carry: bool) -> Redo {
        let size = self.size;
        let (wrote, now) = (wrote & mask(size), now & mask(size));
        let mut regs = *post;
        let src = self.src(post);
        let store = match self.op {
            Op::Add | Op::Sub => {
                let (r, f) =
                    if self.op == Op::Add { add(size, now, src) } else { sub(size, now, src) };
                set_flags(&mut regs, ARITH, f);
                Some(r)
            }
            Op::Adc | Op::Sbb => {
                let (r, f) = if self.op == Op::Adc {
                    adc(size, now, src, carry)
                } else {
                    sbb(size, now, src, carry)
                };
                set_flags(&mut regs, ARITH, f);
                Some(r)
            }
            Op::Or | Op::And | Op::Xor => {
                let r = match self.op {
                    Op::Or => now | src,
                    Op::And => now & src,
                    _ => now ^ src,
                };
                set_flags(&mut regs, LOGIC, szp(size, r));
                Some(r)
            }
            Op::Inc | Op::Dec => {
                let (r, f) = if self.op == Op::Inc { add(size, now, 1) } else { sub(size, now, 1) };
                set_flags(&mut regs, ARITH & !CF, f);
                Some(r)
            }
            Op::Neg => {
                let (r, f) = sub(size, 0, now);
                set_flags(&mut regs, ARITH, f);
                Some(r)
            }
            Op::Not => Some(!now & mask(size)),
            Op::Xchg | Op::Xadd => {
                let Src::Reg(r) = self.src else { unreachable!("decoded with a register") };
                r.write(&mut regs, size, now);
                if self.op == Op::Xchg {
                    Some(wrote)
                } else {
                    // KVM wrote what it read plus the register, and put what it read there.
                    let addend = wrote.wrapping_sub(r.read(post, size));
                    let (sum, f) = add(size, now, addend);
                    set_flags(&mut regs, ARITH, f);
                    Some(sum)
                }
            }
            // A failure is final at the moment KVM read: it left the value and flags it saw.
            Op::Cmpxchg | Op::Cmpxchg8b if post.rflags & ZF == 0 => None,
            Op::Cmpxchg => {
                let expected = Reg::RAX.read(post, size);
                let (_, f) = sub(size, expected, now);
                set_flags(&mut regs, ARITH, f);
                if now == expected {
                    Some(src)
                } else {
                    Reg::RAX.write(&mut regs, size, now);
                    None
                }
            }
            Op::Cmpxchg8b => {
                let expected = Reg::RDX.read(post, 4) << 32 | Reg::RAX.read(post, 4);
                if now == expected {
                    Some(Reg::RCX.read(post, 4) << 32 | Reg::RBX.read(post, 4))
                } else {
                    regs.rflags &= !ZF;
                    Reg::RAX.write(&mut regs, 4, now);
                    Reg::RDX.write(&mut regs, 4, now >> 32);
                    None
                }
            }
            Op::Cmpxchg16b => unreachable!("not redone: KVM can't do it, so never wrote"),
            Op::Bts | Op::Btr | Op::Btc => {
                let bit = 1 << self.bit(post);
                set_flags(&mut regs, CF, if now & bit != 0 { CF } else { 0 });
                Some(match self.op {
                    Op::Bts => now | bit,
                    Op::Btr => now & !bit,
                    _ => now ^ bit,
                })
            }
        };
        Redo { store, regs }
    }

    /// Whether this is a `cmpxchg16b`, which KVM can't emulate, so the caller does it.
    pub fn is_cmpxchg16b(&self) -> bool {
        self.op == Op::Cmpxchg16b
    }

    /// `cmpxchg16b` done on memory holding `now`, from the registers before it but with RIP past
    /// it (`pre`): the value it stores if RDX:RAX matches, and the registers after it.
    pub fn cmpxchg16b(&self, pre: &kvm_regs, now: u128) -> (Option<u128>, kvm_regs) {
        assert!(self.is_cmpxchg16b(), "{self:?}");
        let mut regs = *pre;
        let pair = |high: u64, low: u64| u128::from(high) << 64 | u128::from(low);
        if now == pair(pre.rdx, pre.rax) {
            regs.rflags |= ZF;
            (Some(pair(pre.rcx, pre.rbx)), regs)
        } else {
            regs.rflags &= !ZF;
            (regs.rax, regs.rdx) = (now as u64, (now >> 64) as u64);
            (None, regs)
        }
    }

    /// Whether KVM doing this instruction on memory holding `then`, with CF `carry` before it
    /// (see `redo`), gives the value it wrote (`wrote`) and the registers it left (`post`).
    pub fn explains(&self, post: &kvm_regs, wrote: u64, then: u64, carry: bool) -> bool {
        let redo = self.redo(post, wrote, then, carry);
        // A failed compare-exchange writes back what it read.
        let stored = redo.store.unwrap_or(then) & mask(self.size);
        redo.regs == *post && stored == wrote & mask(self.size)
    }
}

/// How many writes to protected pages the log keeps, all bytes together: about 8 MiB of them.
const KEPT: usize = 1 << 18;

/// How many writes apart the two pieces of a torn read of an operand across pages can be.
/// KVM reads them one right after the other, so only a preemption in between takes more.
const TORN: usize = 16;

/// The bytes the log keeps writes to in one piece: aligned, and on one page.
const SLOT: u64 = 8;

#[derive(Debug, Clone, Copy)]
struct Entry {
    /// The write's number: the first is 1.
    seq: u64,
    /// Which of the slot's bytes it wrote.
    mask: u8,
    /// What those bytes held before it.
    old: [u8; 8],
}

/// The writes to one slot that the log keeps.
#[derive(Debug, Default)]
struct Slot {
    entries: VecDeque<Entry>,
    /// For each byte, the newest write to it that's no longer kept, or 0.
    dropped: [u64; 8],
}

/// The last writes to protected pages, with what they overwrote: up to `capacity`, `KEPT`
/// unless a test says otherwise.
#[derive(Debug)]
pub struct WriteLog {
    slots: HashMap<u64, Slot>,
    /// The slot of every entry kept, oldest first, for dropping the oldest.
    order: VecDeque<u64>,
    capacity: usize,
}

impl Default for WriteLog {
    fn default() -> Self {
        Self::with_capacity(KEPT)
    }
}

/// The slots `len` bytes at `gpa` cover, with the mask of the bytes in each.
fn slots(gpa: u64, len: usize) -> impl Iterator<Item = (u64, u8)> {
    let end = gpa + len as u64;
    (gpa & !(SLOT - 1)..end).step_by(SLOT as usize).map(move |base| {
        let from = gpa.max(base) - base;
        let to = end.min(base + SLOT) - base;
        let mask = (0xffu16 << from) as u8 & (0xffu16 >> (SLOT - to)) as u8;
        (base, mask)
    })
}

impl WriteLog {
    fn with_capacity(capacity: usize) -> Self {
        Self { slots: HashMap::new(), order: VecDeque::new(), capacity }
    }

    /// Records write number `seq`, which overwrote `old` at `gpa`. Writes come in order.
    pub fn record(&mut self, seq: u64, gpa: u64, old: &[u8]) {
        for (base, mask) in slots(gpa, old.len()) {
            let mut bytes = [0; 8];
            for (j, byte) in bytes.iter_mut().enumerate().filter(|(j, _)| mask >> j & 1 != 0) {
                *byte = old[(base + j as u64 - gpa) as usize];
            }
            self.slots.entry(base).or_default().entries.push_back(Entry { seq, mask, old: bytes });
            self.order.push_back(base);
        }
        while self.order.len() > self.capacity {
            // The oldest entry of all is the oldest of its slot: both grow in write order.
            let base = self.order.pop_front().expect("more than the capacity");
            let slot = self.slots.get_mut(&base).expect("a kept entry's slot");
            let gone = slot.entries.pop_front().expect("the slot's oldest entry");
            for (j, dropped) in slot.dropped.iter_mut().enumerate() {
                if gone.mask >> j & 1 != 0 {
                    *dropped = gone.seq;
                }
            }
        }
    }

    /// Whether a write after number `after` touched `len` bytes at `gpa`: one the log keeps,
    /// or one too far back for it, which may have.
    pub fn touched(&self, after: u64, gpa: u64, len: usize) -> bool {
        slots(gpa, len).any(|(base, mask)| {
            self.slots.get(&base).is_some_and(|slot| {
                let lost = slot
                    .dropped
                    .iter()
                    .enumerate()
                    .any(|(j, &seq)| mask >> j & 1 != 0 && seq > after);
                lost || slot
                    .entries
                    .iter()
                    .rev()
                    .take_while(|e| e.seq > after)
                    .any(|e| e.mask & mask != 0)
            })
        })
    }

    /// The values an operand held from write number `after` on, newest first: `now`, then what
    /// each later write that touched it overwrote, as far back as the log goes. The operand is
    /// at most 8 bytes, in `pieces` of `(gpa, len)` that may be on different pages. With two,
    /// the values a read of the first piece and then, up to `TORN` writes later, the second
    /// gives follow (see the module's documentation).
    pub fn history(&self, after: u64, pieces: &[(u64, usize)], now: u64) -> Vec<u64> {
        let mut values = self.states(after, pieces, now);
        let [(_, first), _] = pieces else { return values };
        // The first piece's bytes from state `old`, the second's from the newer `new`.
        let split = 8 * *first as u32;
        let low = u64::MAX.checked_shr(64 - split).unwrap_or(0);
        let states = values.clone();
        for (old, &before) in states.iter().enumerate() {
            for &later in &states[old.saturating_sub(TORN)..old] {
                let torn = before & low | later & !low;
                if !values.contains(&torn) {
                    values.push(torn);
                }
            }
        }
        values
    }

    /// The values themselves that the operand held, as `history` gives them.
    fn states(&self, after: u64, pieces: &[(u64, usize)], now: u64) -> Vec<u64> {
        let gpas: Vec<u64> = pieces.iter().flat_map(|&(gpa, len)| gpa..gpa + len as u64).collect();
        assert!(gpas.len() <= 8, "{pieces:x?}");
        let mut bases: Vec<u64> = gpas.iter().map(|gpa| gpa & !(SLOT - 1)).collect();
        bases.dedup();
        // The writes to the operand's slots, newest first; one write to several is one step.
        let mut writes: Vec<(u64, &Entry)> = bases
            .iter()
            .filter_map(|base| Some((*base, self.slots.get(base)?)))
            .flat_map(|(base, slot)| {
                slot.entries.iter().rev().take_while(|e| e.seq > after).map(move |e| (base, e))
            })
            .collect();
        writes.sort_by_key(|(_, e)| std::cmp::Reverse(e.seq));
        let mut bytes = now.to_le_bytes();
        let mut values = vec![now];
        for step in writes.chunk_by(|(_, a), (_, b)| a.seq == b.seq) {
            let mut changed = false;
            for &(base, e) in step {
                for (byte, &at) in bytes.iter_mut().zip(&gpas) {
                    let j = at.wrapping_sub(base);
                    if j < SLOT && e.mask >> j & 1 != 0 {
                        *byte = e.old[j as usize];
                        changed = true;
                    }
                }
            }
            if changed {
                values.push(u64::from_le_bytes(bytes));
            }
        }
        values
    }

    /// Forgets the writes to pages not in `pages`, the protected ones, while no vCPU runs: the
    /// next KVM_RUN of each starts after them.
    pub fn retain_pages(&mut self, pages: &BTreeSet<u64>, page_size: u64) {
        self.slots.retain(|base, _| pages.contains(&(base & !(page_size - 1))));
        self.order.retain(|base| self.slots.contains_key(base));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(code: &[u8]) -> Insn {
        let insn = decode(code, Mode::Long).unwrap_or_else(|| panic!("{code:02x?} didn't decode"));
        assert_eq!(insn.len, code.len(), "{code:02x?}");
        insn
    }

    fn regs(f: impl FnOnce(&mut kvm_regs)) -> kvm_regs {
        let mut r = kvm_regs { rflags: 0x2, rdi: 0x1000, ..Default::default() };
        f(&mut r);
        r
    }

    #[test]
    fn decodes_the_locked_forms() {
        // lock cmpxchg [rdi], edx
        let i = one(&[0xf0, 0x0f, 0xb1, 0x17]);
        assert_eq!((i.op, i.size, i.src), (Op::Cmpxchg, 4, Src::Reg(Reg { num: 2, high: false })));
        // lock inc dword [rdi + 4]
        let i = one(&[0xf0, 0xff, 0x47, 0x04]);
        assert_eq!((i.op, i.size, i.mem.disp), (Op::Inc, 4, 4));
        // lock xadd [r12 + rcx*8 - 8], r9
        let i = one(&[0xf0, 0x4d, 0x0f, 0xc1, 0x4c, 0xcc, 0xf8]);
        assert_eq!(
            (i.op, i.size, i.mem.base, i.mem.index, i.mem.scale),
            (Op::Xadd, 8, Some(12), Some(1), 8)
        );
        assert_eq!(i.src, Src::Reg(Reg { num: 9, high: false }));
        // xchg [rip + 0x10], ah: no lock prefix needed.
        let i = one(&[0x86, 0x25, 0x10, 0, 0, 0]);
        assert_eq!((i.op, i.size, i.mem.rip_relative), (Op::Xchg, 1, true));
        assert_eq!(i.src, Src::Reg(Reg { num: 4, high: true }));
        // lock or qword gs:[0x28], -2
        let i = one(&[0x65, 0xf0, 0x48, 0x83, 0x0c, 0x25, 0x28, 0, 0, 0, 0xfe]);
        assert_eq!((i.op, i.size, i.mem.seg, i.mem.base), (Op::Or, 8, GS, None));
        assert_eq!(i.src, Src::Imm(u64::MAX - 1));
        // lock bts word [rbp], 3
        let i = one(&[0x66, 0xf0, 0x0f, 0xba, 0x6d, 0x00, 0x03]);
        assert_eq!((i.op, i.size, i.mem.seg, i.src), (Op::Bts, 2, SS, Src::Imm(3)));
        // lock cmpxchg8b [rsi]
        assert_eq!(one(&[0xf0, 0x0f, 0xc7, 0x0e]).op, Op::Cmpxchg8b);
        // lock cmpxchg16b [rdi]
        let i = one(&[0xf0, 0x48, 0x0f, 0xc7, 0x0f]);
        assert_eq!((i.is_cmpxchg16b(), i.size, i.mem.base), (true, 16, Some(7)));
    }

    #[test]
    fn does_cmpxchg16b() {
        let wide = one(&[0xf0, 0x48, 0x0f, 0xc7, 0x0f]);
        let pre = regs(|r| (r.rax, r.rdx, r.rbx, r.rcx) = (1, 2, 3, 4));
        let (store, post) = wide.cmpxchg16b(&pre, 2 << 64 | 1);
        assert_eq!(store, Some(4 << 64 | 3));
        assert_eq!(post, regs(|r| (r.rax, r.rdx, r.rbx, r.rcx, r.rflags) = (1, 2, 3, 4, 0x2 | ZF)));
        // A mismatch loads RDX:RAX and clears ZF, leaving the other flags.
        let pre = regs(|r| (r.rax, r.rdx, r.rflags) = (1, 2, 0x2 | ZF | CF));
        let (store, post) = wide.cmpxchg16b(&pre, 7 << 64 | 5);
        assert_eq!(store, None);
        assert_eq!(post, regs(|r| (r.rax, r.rdx, r.rflags) = (5, 7, 0x2 | CF)));
        // It's never a candidate for redoing KVM's write.
        assert!(ending_at(&[0xf0, 0x48, 0x0f, 0xc7, 0x0f], Mode::Long).is_empty());
    }

    #[test]
    fn leaves_what_it_cant_redo() {
        for code in [
            &[0x0f, 0xb1, 0x17][..],         // cmpxchg without lock
            &[0xf0, 0x83, 0x3f, 0x01],       // lock cmp: reads only
            &[0xf0, 0x0f, 0xb1, 0xd7],       // a register destination
            &[0x89, 0x07],                   // mov [rdi], eax
            &[0xf0, 0x0f, 0xba, 0x27, 0x01], // lock bt: reads only
        ] {
            assert_eq!(decode(code, Mode::Long), None, "{code:02x?}");
        }
    }

    #[test]
    fn finds_the_instruction_ending_at_rip() {
        // mov rdi, rdx; lock cmpxchg [rdi], edx
        let code = [0x48, 0x89, 0xd7, 0xf0, 0x0f, 0xb1, 0x17];
        let found = ending_at(&code, Mode::Long);
        assert_eq!(found.iter().map(|i| i.len).collect::<Vec<_>>(), [4]);
        // mov dword [rdi], 0x07870000 ends in xchg [rdi], eax: it's found, and has to fail
        // `explains`.
        let code = [0xc7, 0x07, 0x00, 0x00, 0x87, 0x07];
        assert_eq!(ending_at(&code, Mode::Long).len(), 1);
    }

    #[test]
    fn computes_addresses() {
        let r = regs(|r| {
            r.rip = 0x40_0010;
            r.rcx = 3;
        });
        let bases: Bases = [0, 0, 0x5000, 0, 0x7000_0000, 0x9000_0000];
        let long = |code: &[u8]| one(code).address(&r, &bases, Mode::Long);
        assert_eq!(long(&[0xf0, 0xff, 0x47, 0x04]), 0x1004);
        assert_eq!(long(&[0xf0, 0xff, 0x05, 0x10, 0, 0, 0]), 0x40_0020);
        assert_eq!(long(&[0x64, 0xf0, 0xff, 0x04, 0xcf]), 0x7000_1018);
        // SS's base counts only in compatibility mode.
        assert_eq!(long(&[0xf0, 0xff, 0x45, 0x00]), 0);
        // A register bit offset: bit 70 of [rdi] is bit 6 of the qword at rdi + 8; -1 is bit 63
        // of the one before.
        let r = regs(|r| r.rax = 70);
        let bts = one(&[0xf0, 0x48, 0x0f, 0xab, 0x07]);
        assert_eq!(bts.address(&r, &bases, Mode::Long), 0x1008);
        assert_eq!(bts.bit(&r), 6);
        let r = regs(|r| r.rax = u64::MAX);
        assert_eq!(bts.address(&r, &bases, Mode::Long), 0xff8);
        // 32-bit code: every segment's base, and addresses wrap at 4 GiB.
        let i = decode(&[0xf0, 0xff, 0x45, 0x08], Mode::Compat).unwrap();
        let r = regs(|r| r.rbp = 0xffff_fffc);
        assert_eq!(i.address(&r, &bases, Mode::Compat), 0x5004);
    }

    #[test]
    fn decodes_16_bit_code() {
        let code16 = |code: &[u8]| {
            let insn = decode(code, Mode::Compat16).unwrap_or_else(|| panic!("{code:02x?}"));
            assert_eq!(insn.len, code.len(), "{code:02x?}");
            insn
        };
        let bases: Bases = [0, 0x40_0000, 0x5000, 0x40_1000, 0, 0];
        // Bits above the address size don't count.
        let r = regs(|r| (r.rbx, r.rsi, r.rdi, r.rbp) = (0x7_fff0, 0x1_0010, 0x1_0020, 0x30));
        let at = |insn: Insn| insn.address(&r, &bases, Mode::Compat16);
        // lock cmpxchg [si], edx: 0x66 makes it 32-bit.
        let i = code16(&[0xf0, 0x66, 0x0f, 0xb1, 0x14]);
        assert_eq!((i.op, i.size, at(i)), (Op::Cmpxchg, 4, 0x40_1010));
        // lock inc word [si + 4]
        let i = code16(&[0xf0, 0xff, 0x44, 0x04]);
        assert_eq!((i.op, i.size, at(i)), (Op::Inc, 2, 0x40_1014));
        // lock inc dword [edi + 8]: 0x67 makes the address 32-bit.
        let i = code16(&[0xf0, 0x66, 0x67, 0xff, 0x47, 0x08]);
        assert_eq!((i.size, at(i)), (4, 0x41_1028));
        // lock xadd [bp + di + 12], dx: BP means SS, unless overridden.
        let i = code16(&[0xf0, 0x0f, 0xc1, 0x53, 0x0c]);
        assert_eq!((i.op, i.size, i.mem.seg, at(i)), (Op::Xadd, 2, SS, 0x505c));
        let i = code16(&[0x3e, 0xf0, 0x0f, 0xc1, 0x53, 0x0c]);
        assert_eq!((i.mem.seg, at(i)), (DS, 0x40_105c));
        // lock inc word [0x1234]: mod 0 with BP's encoding is a bare disp16.
        let i = code16(&[0xf0, 0xff, 0x06, 0x34, 0x12]);
        assert_eq!((i.mem.base, i.mem.seg, at(i)), (None, DS, 0x40_2234));
        // lock inc word [bx + si + 0x20]: the sum wraps at 64 KiB; so does a negative disp16.
        assert_eq!(at(code16(&[0xf0, 0xff, 0x40, 0x20])), 0x40_1020);
        assert_eq!(at(code16(&[0xf0, 0xff, 0x87, 0x00, 0x80])), 0x40_8ff0);
        // lock add word [bx], 0x1234 takes an imm16; with 0x66, an imm32.
        let i = code16(&[0xf0, 0x81, 0x07, 0x34, 0x12]);
        assert_eq!((i.op, i.size, i.src), (Op::Add, 2, Src::Imm(0x1234)));
        let i = code16(&[0x66, 0xf0, 0x81, 0x07, 0x78, 0x56, 0x34, 0x12]);
        assert_eq!((i.size, i.src), (4, Src::Imm(0x1234_5678)));
        // 32-bit code with 0x67: lock inc dword [bx + si + 0x20], addresses as above.
        let i = decode(&[0x67, 0xf0, 0xff, 0x40, 0x20], Mode::Compat).unwrap();
        assert_eq!((i.size, i.len, i.address(&r, &bases, Mode::Compat)), (4, 5, 0x40_1020));
    }

    #[test]
    fn redoes_cmpxchg_on_what_memory_holds_now() {
        let cmpxchg = one(&[0xf0, 0x0f, 0xb1, 0x17]);
        // KVM saw 5 in eax and memory, and wrote edx = 6.
        let post = regs(|r| {
            r.rax = 0xdead_0000_0000_0005;
            r.rdx = 6;
            r.rflags |= ZF | PF;
        });
        assert!(cmpxchg.explains(&post, 6, 5, false));
        assert!(!cmpxchg.explains(&post, 6, 7, false));
        assert_eq!(cmpxchg.redo(&post, 6, 5, false), Redo { store: Some(6), regs: post });
        // Another vCPU made it 7 meanwhile: the exchange fails, eax gets 7, zero-extended.
        let redo = cmpxchg.redo(&post, 6, 7, false);
        assert_eq!(redo.store, None);
        assert_eq!(redo.regs.rax, 7);
        assert_eq!(redo.regs.rflags & ARITH, CF | AF | SF);
        // A failure stays one, whatever memory holds now.
        let failed = regs(|r| {
            r.rax = 9;
            r.rdx = 10;
        });
        assert!(cmpxchg.explains(&failed, 9, 9, false));
        assert_eq!(cmpxchg.redo(&failed, 9, 3, false), Redo { store: None, regs: failed });
    }

    #[test]
    fn redoes_xadd_xchg_and_inc() {
        // lock xadd [rdi], ecx: KVM read 10, ecx was 3.
        let xadd = one(&[0xf0, 0x0f, 0xc1, 0x0f]);
        let post = regs(|r| {
            r.rcx = 10;
            set_flags(r, ARITH, add(4, 10, 3).1);
        });
        assert!(xadd.explains(&post, 13, 10, false));
        let redo = xadd.redo(&post, 13, 20, false);
        assert_eq!((redo.store, redo.regs.rcx), (Some(23), 20));
        // xchg [rdi], al: KVM read 0x11, al was 0x22.
        let xchg = one(&[0x86, 0x07]);
        let post = regs(|r| r.rax = 0xff11);
        assert!(xchg.explains(&post, 0x22, 0x11, false));
        assert!(!xchg.explains(&post, 0x22, 0x33, false));
        let redo = xchg.redo(&post, 0x22, 0x33, false);
        assert_eq!((redo.store, redo.regs.rax), (Some(0x22), 0xff33));
        // lock inc byte [rdi] keeps CF, and wraps 0xff.
        let inc = one(&[0xf0, 0xfe, 0x07]);
        let post = regs(|r| r.rflags |= CF | AF);
        assert!(inc.explains(&post, 0x10, 0x0f, false));
        let redo = inc.redo(&post, 0x10, 0xff, false);
        assert_eq!(redo.store, Some(0));
        assert_eq!(redo.regs.rflags & ARITH, CF | ZF | AF | PF);
    }

    #[test]
    fn decodes_adc_and_sbb() {
        // lock adc [rdi], eax
        let i = one(&[0xf0, 0x11, 0x07]);
        assert_eq!((i.op, i.size, i.src), (Op::Adc, 4, Src::Reg(Reg { num: 0, high: false })));
        // lock sbb byte [rdi], ch
        let i = one(&[0xf0, 0x18, 0x2f]);
        assert_eq!((i.op, i.size, i.src), (Op::Sbb, 1, Src::Reg(Reg { num: 5, high: true })));
        // lock adc byte [rdi], 5
        let i = one(&[0xf0, 0x80, 0x17, 0x05]);
        assert_eq!((i.op, i.size, i.src), (Op::Adc, 1, Src::Imm(5)));
        // lock sbb qword [rdi + 8], -1
        let i = one(&[0xf0, 0x48, 0x83, 0x5f, 0x08, 0xff]);
        assert_eq!((i.op, i.size, i.mem.disp, i.src(&regs(|_| {}))), (Op::Sbb, 8, 8, u64::MAX));
        assert!(i.uses_carry() && !one(&[0xf0, 0x01, 0x07]).uses_carry());
    }

    /// What the host's `adc` or `sbb` gives on bytes: the result and RFLAGS.
    fn host_byte_op(sbb: bool, a: u8, b: u8, carry: bool) -> (u8, u64) {
        let (mut r, flags): (u8, u64);
        r = a;
        // SAFETY: arithmetic on registers, and a push and pop of the flags.
        unsafe {
            if sbb {
                std::arch::asm!("bt {c:e}, 0", "sbb {r}, {b}", "pushfq", "pop {f}",
                    c = in(reg) u32::from(carry), r = inout(reg_byte) r, b = in(reg_byte) b,
                    f = out(reg) flags);
            } else {
                std::arch::asm!("bt {c:e}, 0", "adc {r}, {b}", "pushfq", "pop {f}",
                    c = in(reg) u32::from(carry), r = inout(reg_byte) r, b = in(reg_byte) b,
                    f = out(reg) flags);
            }
        }
        (r, flags)
    }

    #[test]
    fn adc_and_sbb_flags_match_the_cpu() {
        for (a, b, c) in
            (0..=255u8).flat_map(|a| (0..=255u8).flat_map(move |b| [(a, b, false), (a, b, true)]))
        {
            for sbb_op in [false, true] {
                let (r, f) = if sbb_op {
                    sbb(1, a.into(), b.into(), c)
                } else {
                    adc(1, a.into(), b.into(), c)
                };
                let (hr, hf) = host_byte_op(sbb_op, a, b, c);
                assert_eq!((r, f & ARITH), (u64::from(hr), hf & ARITH), "{a} {b} {c} sbb={sbb_op}");
            }
        }
        // Wider: the carry out of the top.
        assert_eq!(adc(8, u64::MAX, 0, true), (0, CF | ZF | PF | AF));
        assert_eq!(sbb(4, 0, 0xffff_ffff, true), (0, CF | ZF | PF | AF));
    }

    #[test]
    fn redoes_adc_with_the_carry_it_read() {
        // lock adc dword [rdi], 0: KVM read 4 with CF set, and wrote 5.
        let adc_insn = one(&[0xf0, 0x83, 0x17, 0x00]);
        let post = regs(|r| set_flags(r, ARITH, adc(4, 4, 0, true).1));
        assert!(adc_insn.explains(&post, 5, 4, true));
        assert!(!adc_insn.explains(&post, 5, 4, false));
        // Another vCPU's adc made it 5 meanwhile: this one makes it 6.
        let redo = adc_insn.redo(&post, 5, 5, true);
        assert_eq!(redo.store, Some(6));
        assert_eq!(redo.regs.rflags & ARITH, PF);
        // Reading 5 with CF clear explains it as well: which it was, the flags don't tell.
        assert!(adc_insn.explains(&post, 5, 5, false));
        // Except where it changes AF: 0x0f + 1 carries out of the low nibble, 0x10 + 0 doesn't.
        let post = regs(|r| set_flags(r, ARITH, adc(4, 0x0f, 0, true).1));
        assert!(adc_insn.explains(&post, 0x10, 0x0f, true));
        assert!(!adc_insn.explains(&post, 0x10, 0x10, false));
        // lock sbb byte [rdi], 1 with CF set: 0 - 1 - 1 borrows.
        let sbb_insn = one(&[0xf0, 0x80, 0x1f, 0x01]);
        let post = regs(|r| set_flags(r, ARITH, sbb(1, 0, 1, true).1));
        assert!(sbb_insn.explains(&post, 0xfe, 0, true));
        assert_eq!(sbb_insn.redo(&post, 0xfe, 3, true).store, Some(1));
    }

    #[test]
    fn an_unrelated_store_is_not_explained() {
        // mov dword [rdi], 0x07870000 read as xchg [rdi], eax: eax isn't what memory held.
        let xchg = one(&[0x87, 0x07]);
        let post = regs(|r| r.rax = 0x1234);
        for then in [0, 1, 0x0787_0000] {
            assert!(!xchg.explains(&post, 0x0787_0000, then, false));
        }
    }

    #[test]
    fn the_log_gives_what_the_bytes_held() {
        let mut log = WriteLog::default();
        log.record(1, 0x1000, &[1, 0, 0, 0]);
        log.record(2, 0x1002, &[0xaa]); // a byte inside the dword
        log.record(3, 0x2000, &[0; 8]); // elsewhere
        log.record(4, 0x1000, &[2, 0, 0xbb, 0]);
        assert!(log.touched(0, 0x1000, 4));
        assert!(log.touched(3, 0x1003, 1));
        assert!(!log.touched(4, 0x1000, 4));
        assert!(!log.touched(2, 0x1004, 4));
        let now = 0x0000_cc03;
        assert_eq!(
            log.history(0, &[(0x1000, 4)], now),
            [now, 0x00bb_0002, 0x00aa_0002, 0x0000_0001]
        );
        assert_eq!(log.history(2, &[(0x1000, 4)], now), [now, 0x00bb_0002]);
    }

    #[test]
    fn the_log_gives_what_an_operand_split_across_pages_held() {
        // A dword at the last 2 bytes of the page at 0x1000, then the first 2 of the one at
        // 0x7000.
        let pieces = [(0x1ffe, 2), (0x7000, 2)];
        let mut log = WriteLog::default();
        log.record(1, 0x1ffe, &[0x11, 0x22]);
        log.record(2, 0x7000, &[0x33, 0x44]);
        log.record(3, 0x2000, &[0x55, 0x66]); // right after the first piece, but not in it
        log.record(4, 0x6fff, &[0x77, 0x88]); // the byte before the second piece, and its first
        let now = 0x0403_0201;
        let history = log.history(0, &pieces, now);
        assert_eq!(history[..4], [now, 0x0488_0201, 0x4433_0201, 0x4433_2211]);
    }

    #[test]
    fn the_history_has_reads_torn_between_pages() {
        // Another vCPU's split write of a dword across pages: 0x04030201 became 0x08070605, a
        // page at a time.
        let pieces = [(0x1ffe, 2), (0x7000, 2)];
        let mut log = WriteLog::default();
        log.record(1, 0x1ffe, &[0x01, 0x02]);
        log.record(2, 0x7000, &[0x03, 0x04]);
        let history = log.history(0, &pieces, 0x0807_0605);
        // What the bytes held, then KVM's read of the first piece before the write and of the
        // second after it.
        assert_eq!(history, [0x0807_0605, 0x0403_0605, 0x0403_0201, 0x0807_0201]);
        // One piece alone has no such mix.
        assert_eq!(log.history(0, &[(0x1ffe, 2)], 0x0605), [0x0605, 0x0201]);
        // A cmpxchg that read the torn value and failed is explained, and doesn't write.
        let cmpxchg = one(&[0xf0, 0x0f, 0xb1, 0x17]);
        let post = regs(|r| {
            r.rax = 0x0807_0201;
            set_flags(r, ARITH, sub(4, 0x0807_0201, 0x0807_0201).1 & !ZF);
        });
        let failed = |then| cmpxchg.explains(&post, 0x0807_0201, then, false);
        assert!(history.iter().any(|&then| failed(then)));
        assert_eq!(cmpxchg.redo(&post, 0x0807_0201, 0x0807_0605, false).store, None);
    }

    #[test]
    fn a_torn_read_is_at_most_torn_writes_apart() {
        let pieces = [(0x1fff, 1), (0x7000, 1)];
        let mut log = WriteLog::default();
        log.record(1, 0x1fff, &[0xaa]);
        for seq in 2..=TORN as u64 + 2 {
            log.record(seq, 0x7000, &[seq as u8]);
        }
        let history = log.history(0, &pieces, 0xbbcc);
        // The first piece from before write 1, the second from after write `w`, when it held
        // `w + 1`: kept up to `TORN` writes apart, and not one more, nor the newest.
        let torn = |w: usize| (w as u64 + 1) << 8 | 0xaa;
        assert!(history.contains(&torn(1)) && history.contains(&torn(TORN)));
        assert!(!history.contains(&torn(TORN + 1)));
        assert!(!history.contains(&0xbbaa));
    }

    #[test]
    fn writes_elsewhere_push_a_race_out_only_past_the_capacity() {
        let mut log = WriteLog::with_capacity(8);
        log.record(1, 0x1000, &[7, 0, 0, 0]);
        // More writes than one slot would keep, if each had its own, to other bytes.
        for seq in 2..=8 {
            log.record(seq, 0x5000 + 8 * seq, &[0; 8]);
        }
        assert_eq!(log.history(0, &[(0x1000, 4)], 9), [9, 7]);
        // One more, and the race is gone; the bytes still count as touched.
        log.record(9, 0x1008, &[0; 4]);
        assert!(log.touched(0, 0x1000, 4));
        assert!(!log.touched(1, 0x1000, 8));
        assert_eq!(log.history(0, &[(0x1000, 4)], 9), [9]);
    }

    #[test]
    fn bytes_written_more_than_the_log_keeps_count_as_touched() {
        const KEPT: usize = 16;
        let mut log = WriteLog::with_capacity(KEPT);
        for seq in 1..=KEPT as u64 + 3 {
            log.record(seq, 0x1004, &[seq as u8, 0]);
        }
        // The first three are gone: what bytes 4 and 5 held then the log can't give.
        assert!(log.touched(2, 0x1005, 1));
        assert!(!log.touched(KEPT as u64 + 3, 0x1004, 2));
        // The other bytes of the slot only count as touched by what touched them.
        assert!(!log.touched(0, 0x1000, 4));
        assert!(!log.touched(0, 0x1006, 2));
        let history = log.history(0, &[(0x1004, 2)], 0xffff);
        assert_eq!(history.len(), 1 + KEPT);
        assert_eq!(history.last(), Some(&4));
    }

    #[test]
    fn the_log_keeps_writes_in_many_slots_up_to_its_capacity() {
        let mut log = WriteLog::default();
        for seq in 1..=2 * KEPT as u64 {
            log.record(seq, 0x10_0000 + 8 * (seq % 4096), &[0; 8]);
        }
        assert_eq!(log.order.len(), KEPT);
        assert_eq!(log.slots.values().map(|s| s.entries.len()).sum::<usize>(), KEPT);
    }

    #[test]
    fn a_write_across_slots_is_one_step_in_the_history() {
        let mut log = WriteLog::default();
        let old: Vec<u8> = (1..=16).collect();
        log.record(1, 0x1000, &old);
        assert_eq!(slots(0x1000, 16).collect::<Vec<_>>(), [(0x1000, 0xff), (0x1008, 0xff)]);
        assert_eq!(slots(0x1006, 4).collect::<Vec<_>>(), [(0x1000, 0xc0), (0x1008, 0x03)]);
        assert_eq!(log.history(0, &[(0x1004, 8)], 0), [0, 0x0c0b_0a09_0807_0605]);
    }

    #[test]
    fn the_log_forgets_pages_no_longer_protected() {
        let mut log = WriteLog::default();
        log.record(1, 0x1ff8, &[1; 8]);
        log.record(2, 0x2000, &[2; 8]);
        log.retain_pages(&BTreeSet::from([0x2000]), 0x1000);
        assert!(!log.touched(0, 0x1ff8, 8));
        assert!(log.touched(0, 0x2000, 8));
    }
}
