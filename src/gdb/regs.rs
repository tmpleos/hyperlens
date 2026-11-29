//! The x86-64 register file as gdb sees it, mapped onto KVM's register structs.
//!
//! The layout is sent to gdb as `target.xml`, so register numbers are simply positions in
//! `LAYOUT`. It follows gdb's own amd64 features (core, sse, segments) and adds the control
//! registers and EFER as a hyperlens feature, so `p/x $cr3` works in gdb.

use std::fmt::Write as _;

use kvm_bindings::{kvm_fpu, kvm_regs, kvm_sregs};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reg {
    Gpr(Gpr),
    Rip,
    Eflags,
    Selector(Seg),
    St(usize),
    Fctrl,
    Fstat,
    Ftag,
    Fiseg,
    Fioff,
    Foseg,
    Fooff,
    Fop,
    Xmm(usize),
    Mxcsr,
    FsBase,
    GsBase,
    Cr0,
    Cr2,
    Cr3,
    Cr4,
    Cr8,
    Efer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[rustfmt::skip]
enum Gpr { Rax, Rbx, Rcx, Rdx, Rsi, Rdi, Rbp, Rsp, R8, R9, R10, R11, R12, R13, R14, R15 }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seg {
    Cs,
    Ss,
    Ds,
    Es,
    Fs,
    Gs,
}

struct Def {
    name: &'static str,
    bits: usize,
    ty: &'static str,
    group: Option<&'static str>,
    reg: Reg,
}

const fn def(name: &'static str, bits: usize, ty: &'static str, reg: Reg) -> Def {
    Def { name, bits, ty, group: None, reg }
}

const fn grouped(
    name: &'static str,
    bits: usize,
    ty: &'static str,
    group: &'static str,
    reg: Reg,
) -> Def {
    Def { name, bits, ty, group: Some(group), reg }
}

const CORE: &str = "org.gnu.gdb.i386.core";
const SSE: &str = "org.gnu.gdb.i386.sse";
const SEGMENTS: &str = "org.gnu.gdb.i386.segments";
const SYSTEM: &str = "org.hyperlens.x86.system";

use Reg::*;

#[rustfmt::skip]
const LAYOUT: &[(&str, &[Def])] = &[
    (CORE, &[
        def("rax", 64, "int64", Gpr(Gpr::Rax)), def("rbx", 64, "int64", Gpr(Gpr::Rbx)),
        def("rcx", 64, "int64", Gpr(Gpr::Rcx)), def("rdx", 64, "int64", Gpr(Gpr::Rdx)),
        def("rsi", 64, "int64", Gpr(Gpr::Rsi)), def("rdi", 64, "int64", Gpr(Gpr::Rdi)),
        def("rbp", 64, "data_ptr", Gpr(Gpr::Rbp)), def("rsp", 64, "data_ptr", Gpr(Gpr::Rsp)),
        def("r8", 64, "int64", Gpr(Gpr::R8)), def("r9", 64, "int64", Gpr(Gpr::R9)),
        def("r10", 64, "int64", Gpr(Gpr::R10)), def("r11", 64, "int64", Gpr(Gpr::R11)),
        def("r12", 64, "int64", Gpr(Gpr::R12)), def("r13", 64, "int64", Gpr(Gpr::R13)),
        def("r14", 64, "int64", Gpr(Gpr::R14)), def("r15", 64, "int64", Gpr(Gpr::R15)),
        def("rip", 64, "code_ptr", Rip), def("eflags", 32, "i386_eflags", Eflags),
        def("cs", 32, "int32", Selector(Seg::Cs)), def("ss", 32, "int32", Selector(Seg::Ss)),
        def("ds", 32, "int32", Selector(Seg::Ds)), def("es", 32, "int32", Selector(Seg::Es)),
        def("fs", 32, "int32", Selector(Seg::Fs)), def("gs", 32, "int32", Selector(Seg::Gs)),
        def("st0", 80, "i387_ext", St(0)), def("st1", 80, "i387_ext", St(1)),
        def("st2", 80, "i387_ext", St(2)), def("st3", 80, "i387_ext", St(3)),
        def("st4", 80, "i387_ext", St(4)), def("st5", 80, "i387_ext", St(5)),
        def("st6", 80, "i387_ext", St(6)), def("st7", 80, "i387_ext", St(7)),
        grouped("fctrl", 32, "int", "float", Fctrl), grouped("fstat", 32, "int", "float", Fstat),
        grouped("ftag", 32, "int", "float", Ftag), grouped("fiseg", 32, "int", "float", Fiseg),
        grouped("fioff", 32, "int", "float", Fioff), grouped("foseg", 32, "int", "float", Foseg),
        grouped("fooff", 32, "int", "float", Fooff), grouped("fop", 32, "int", "float", Fop),
    ]),
    (SSE, &[
        def("xmm0", 128, "vec128", Xmm(0)), def("xmm1", 128, "vec128", Xmm(1)),
        def("xmm2", 128, "vec128", Xmm(2)), def("xmm3", 128, "vec128", Xmm(3)),
        def("xmm4", 128, "vec128", Xmm(4)), def("xmm5", 128, "vec128", Xmm(5)),
        def("xmm6", 128, "vec128", Xmm(6)), def("xmm7", 128, "vec128", Xmm(7)),
        def("xmm8", 128, "vec128", Xmm(8)), def("xmm9", 128, "vec128", Xmm(9)),
        def("xmm10", 128, "vec128", Xmm(10)), def("xmm11", 128, "vec128", Xmm(11)),
        def("xmm12", 128, "vec128", Xmm(12)), def("xmm13", 128, "vec128", Xmm(13)),
        def("xmm14", 128, "vec128", Xmm(14)), def("xmm15", 128, "vec128", Xmm(15)),
        grouped("mxcsr", 32, "i386_mxcsr", "vector", Mxcsr),
    ]),
    (SEGMENTS, &[def("fs_base", 64, "int", FsBase), def("gs_base", 64, "int", GsBase)]),
    (SYSTEM, &[
        grouped("cr0", 64, "int64", "system", Cr0), grouped("cr2", 64, "data_ptr", "system", Cr2),
        grouped("cr3", 64, "int64", "system", Cr3), grouped("cr4", 64, "int64", "system", Cr4),
        grouped("cr8", 64, "int64", "system", Cr8), grouped("efer", 64, "int64", "system", Efer),
    ]),
];

/// Type definitions gdb's own amd64 feature files use; gdb expects them by these names.
const EFLAGS_TYPE: &str = r#"<flags id="i386_eflags" size="4"><field name="CF" start="0" end="0"/><field name="" start="1" end="1"/><field name="PF" start="2" end="2"/><field name="AF" start="4" end="4"/><field name="ZF" start="6" end="6"/><field name="SF" start="7" end="7"/><field name="TF" start="8" end="8"/><field name="IF" start="9" end="9"/><field name="DF" start="10" end="10"/><field name="OF" start="11" end="11"/><field name="NT" start="14" end="14"/><field name="RF" start="16" end="16"/><field name="VM" start="17" end="17"/><field name="AC" start="18" end="18"/><field name="VIF" start="19" end="19"/><field name="VIP" start="20" end="20"/><field name="ID" start="21" end="21"/></flags>"#;
const SSE_TYPES: &str = r#"<vector id="v4f" type="ieee_single" count="4"/><vector id="v2d" type="ieee_double" count="2"/><vector id="v16i8" type="int8" count="16"/><vector id="v8i16" type="int16" count="8"/><vector id="v4i32" type="int32" count="4"/><vector id="v2i64" type="int64" count="2"/><union id="vec128"><field name="v4_float" type="v4f"/><field name="v2_double" type="v2d"/><field name="v16_int8" type="v16i8"/><field name="v8_int16" type="v8i16"/><field name="v4_int32" type="v4i32"/><field name="v2_int64" type="v2i64"/><field name="uint128" type="uint128"/></union><flags id="i386_mxcsr" size="4"><field name="IE" start="0" end="0"/><field name="DE" start="1" end="1"/><field name="ZE" start="2" end="2"/><field name="OE" start="3" end="3"/><field name="UE" start="4" end="4"/><field name="PE" start="5" end="5"/><field name="DAZ" start="6" end="6"/><field name="IM" start="7" end="7"/><field name="DM" start="8" end="8"/><field name="ZM" start="9" end="9"/><field name="OM" start="10" end="10"/><field name="UM" start="11" end="11"/><field name="PM" start="12" end="12"/><field name="FZ" start="15" end="15"/></flags>"#;

fn defs() -> impl Iterator<Item = &'static Def> {
    LAYOUT.iter().flat_map(|(_, defs)| defs.iter())
}

pub fn count() -> usize {
    defs().count()
}

/// The target description gdb fetches with `qXfer:features:read:target.xml`.
pub fn target_xml() -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\"?><!DOCTYPE target SYSTEM \"gdb-target.dtd\"><target version=\"1.0\">\
         <architecture>i386:x86-64</architecture>",
    );
    for (feature, defs) in LAYOUT {
        write!(xml, "<feature name=\"{feature}\">").unwrap();
        match *feature {
            CORE => xml.push_str(EFLAGS_TYPE),
            SSE => xml.push_str(SSE_TYPES),
            _ => {}
        }
        for d in *defs {
            write!(xml, "<reg name=\"{}\" bitsize=\"{}\" type=\"{}\"", d.name, d.bits, d.ty)
                .unwrap();
            if let Some(group) = d.group {
                write!(xml, " group=\"{group}\"").unwrap();
            }
            xml.push_str("/>");
        }
        xml.push_str("</feature>");
    }
    xml.push_str("</target>");
    xml
}

/// Which KVM struct a register write touched, so only those are written back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Dirty {
    pub regs: bool,
    pub sregs: bool,
    pub fpu: bool,
}

impl Dirty {
    pub fn any(self) -> bool {
        self.regs || self.sregs || self.fpu
    }

    fn merge(&mut self, other: Dirty) {
        self.regs |= other.regs;
        self.sregs |= other.sregs;
        self.fpu |= other.fpu;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegError {
    /// No register has this number.
    Unknown,
    /// The value has the wrong length or isn't hex.
    BadValue,
    /// Changing segment selectors from the debugger isn't supported: KVM would also need the
    /// hidden descriptor cache, which a selector alone doesn't give.
    ReadOnly,
}

/// The vCPU's registers as three KVM structs.
#[derive(Debug, Clone, Copy, Default)]
pub struct CpuState {
    pub regs: kvm_regs,
    pub sregs: kvm_sregs,
    pub fpu: kvm_fpu,
}

const RFLAGS_RESERVED: u64 = 1 << 1;

impl CpuState {
    fn gpr(&mut self, g: Gpr) -> &mut u64 {
        let r = &mut self.regs;
        match g {
            Gpr::Rax => &mut r.rax,
            Gpr::Rbx => &mut r.rbx,
            Gpr::Rcx => &mut r.rcx,
            Gpr::Rdx => &mut r.rdx,
            Gpr::Rsi => &mut r.rsi,
            Gpr::Rdi => &mut r.rdi,
            Gpr::Rbp => &mut r.rbp,
            Gpr::Rsp => &mut r.rsp,
            Gpr::R8 => &mut r.r8,
            Gpr::R9 => &mut r.r9,
            Gpr::R10 => &mut r.r10,
            Gpr::R11 => &mut r.r11,
            Gpr::R12 => &mut r.r12,
            Gpr::R13 => &mut r.r13,
            Gpr::R14 => &mut r.r14,
            Gpr::R15 => &mut r.r15,
        }
    }

    fn selector(&self, s: Seg) -> u16 {
        let sr = &self.sregs;
        match s {
            Seg::Cs => sr.cs.selector,
            Seg::Ss => sr.ss.selector,
            Seg::Ds => sr.ds.selector,
            Seg::Es => sr.es.selector,
            Seg::Fs => sr.fs.selector,
            Seg::Gs => sr.gs.selector,
        }
    }

    /// One register's value, little-endian, `bits / 8` bytes long.
    fn read(&self, d: &Def) -> Vec<u8> {
        let mut copy = *self;
        let (fpu, sregs) = (&self.fpu, &self.sregs);
        let bytes: Vec<u8> = match d.reg {
            Gpr(g) => copy.gpr(g).to_le_bytes().to_vec(),
            Rip => self.regs.rip.to_le_bytes().to_vec(),
            Eflags => (self.regs.rflags as u32).to_le_bytes().to_vec(),
            Selector(s) => u32::from(self.selector(s)).to_le_bytes().to_vec(),
            St(i) => fpu.fpr[i][..10].to_vec(),
            Fctrl => u32::from(fpu.fcw).to_le_bytes().to_vec(),
            Fstat => u32::from(fpu.fsw).to_le_bytes().to_vec(),
            Ftag => u32::from(full_tag_word(fpu)).to_le_bytes().to_vec(),
            // In 64-bit mode the FPU instruction and operand pointers are 64-bit; gdb splits each
            // into a 32-bit offset and the 16 bits above it.
            Fiseg => ((fpu.last_ip >> 32) as u32 & 0xffff).to_le_bytes().to_vec(),
            Fioff => (fpu.last_ip as u32).to_le_bytes().to_vec(),
            Foseg => ((fpu.last_dp >> 32) as u32 & 0xffff).to_le_bytes().to_vec(),
            Fooff => (fpu.last_dp as u32).to_le_bytes().to_vec(),
            Fop => u32::from(fpu.last_opcode & 0x7ff).to_le_bytes().to_vec(),
            Xmm(i) => fpu.xmm[i].to_vec(),
            Mxcsr => fpu.mxcsr.to_le_bytes().to_vec(),
            FsBase => sregs.fs.base.to_le_bytes().to_vec(),
            GsBase => sregs.gs.base.to_le_bytes().to_vec(),
            Cr0 => sregs.cr0.to_le_bytes().to_vec(),
            Cr2 => sregs.cr2.to_le_bytes().to_vec(),
            Cr3 => sregs.cr3.to_le_bytes().to_vec(),
            Cr4 => sregs.cr4.to_le_bytes().to_vec(),
            Cr8 => sregs.cr8.to_le_bytes().to_vec(),
            Efer => sregs.efer.to_le_bytes().to_vec(),
        };
        debug_assert_eq!(bytes.len(), d.bits / 8, "{}", d.name);
        bytes
    }

    fn write(&mut self, d: &Def, v: &[u8]) -> Result<Dirty, RegError> {
        if v.len() != d.bits / 8 {
            return Err(RegError::BadValue);
        }
        let mut b8 = [0u8; 8];
        b8[..v.len().min(8)].copy_from_slice(&v[..v.len().min(8)]);
        let (u64v, u32v) =
            (u64::from_le_bytes(b8), u32::from_le_bytes(b8[..4].try_into().unwrap()));
        let regs = Dirty { regs: true, ..Dirty::default() };
        let sregs = Dirty { sregs: true, ..Dirty::default() };
        let fpu_dirty = Dirty { fpu: true, ..Dirty::default() };
        if let Selector(s) = d.reg {
            return if u32::from(self.selector(s)) == u32v {
                Ok(Dirty::default())
            } else {
                Err(RegError::ReadOnly)
            };
        }
        let fpu = &mut self.fpu;
        let dirty = match d.reg {
            Gpr(g) => {
                *self.gpr(g) = u64v;
                regs
            }
            Rip => {
                self.regs.rip = u64v;
                regs
            }
            Eflags => {
                // gdb sends 32 bits; the upper half of RFLAGS is reserved and zero.
                self.regs.rflags = u64::from(u32v) | RFLAGS_RESERVED;
                regs
            }
            Selector(_) => unreachable!("handled above"),
            St(i) => {
                fpu.fpr[i][..10].copy_from_slice(v);
                fpu_dirty
            }
            Fctrl => {
                fpu.fcw = u32v as u16;
                fpu_dirty
            }
            Fstat => {
                fpu.fsw = u32v as u16;
                fpu_dirty
            }
            Ftag => {
                fpu.ftwx = abridged_tag_word(u32v as u16);
                fpu_dirty
            }
            Fiseg => {
                fpu.last_ip = (fpu.last_ip & 0xffff_ffff) | (u64::from(u32v & 0xffff) << 32);
                fpu_dirty
            }
            Fioff => {
                fpu.last_ip = (fpu.last_ip & !0xffff_ffff) | u64::from(u32v);
                fpu_dirty
            }
            Foseg => {
                fpu.last_dp = (fpu.last_dp & 0xffff_ffff) | (u64::from(u32v & 0xffff) << 32);
                fpu_dirty
            }
            Fooff => {
                fpu.last_dp = (fpu.last_dp & !0xffff_ffff) | u64::from(u32v);
                fpu_dirty
            }
            Fop => {
                fpu.last_opcode = (u32v & 0x7ff) as u16;
                fpu_dirty
            }
            Xmm(i) => {
                fpu.xmm[i].copy_from_slice(v);
                fpu_dirty
            }
            Mxcsr => {
                fpu.mxcsr = u32v;
                fpu_dirty
            }
            FsBase => {
                self.sregs.fs.base = u64v;
                sregs
            }
            GsBase => {
                self.sregs.gs.base = u64v;
                sregs
            }
            Cr0 => {
                self.sregs.cr0 = u64v;
                sregs
            }
            Cr2 => {
                self.sregs.cr2 = u64v;
                sregs
            }
            Cr3 => {
                self.sregs.cr3 = u64v;
                sregs
            }
            Cr4 => {
                self.sregs.cr4 = u64v;
                sregs
            }
            Cr8 => {
                self.sregs.cr8 = u64v;
                sregs
            }
            Efer => {
                self.sregs.efer = u64v;
                sregs
            }
        };
        Ok(dirty)
    }

    /// All registers, concatenated in layout order: the body of a `g` reply.
    pub fn read_all(&self) -> Vec<u8> {
        defs().flat_map(|d| self.read(d)).collect()
    }

    pub fn read_one(&self, regno: usize) -> Result<Vec<u8>, RegError> {
        defs().nth(regno).map(|d| self.read(d)).ok_or(RegError::Unknown)
    }

    pub fn write_one(&mut self, regno: usize, value: &[u8]) -> Result<Dirty, RegError> {
        let d = defs().nth(regno).ok_or(RegError::Unknown)?;
        self.write(d, value)
    }

    /// Applies a `G` packet: every register, in layout order. Unchanged values, including
    /// selectors, are left alone.
    pub fn write_all(&mut self, data: &[u8]) -> Result<Dirty, RegError> {
        let mut dirty = Dirty::default();
        let mut rest = data;
        for d in defs() {
            let len = d.bits / 8;
            let value = rest.get(..len).ok_or(RegError::BadValue)?;
            rest = &rest[len..];
            if self.read(d) != value {
                dirty.merge(self.write(d, value)?);
            }
        }
        if !rest.is_empty() {
            return Err(RegError::BadValue);
        }
        Ok(dirty)
    }

    pub fn pc(&self) -> u64 {
        self.regs.rip
    }
}

/// Expands FXSAVE's abridged tag byte (one "not empty" bit per physical register) to the x87
/// tag word gdb shows: 00 valid, 01 zero, 10 special, 11 empty.
fn full_tag_word(fpu: &kvm_fpu) -> u16 {
    let top = usize::from((fpu.fsw >> 11) & 7);
    let mut tag = 0;
    for phys in 0..8 {
        let t = if fpu.ftwx & (1 << phys) == 0 {
            0b11
        } else {
            // FXSAVE stores registers in stack order: ST(i) is physical register (top + i) % 8.
            classify(&fpu.fpr[(phys + 8 - top) % 8])
        };
        tag |= t << (2 * phys);
    }
    tag
}

fn classify(reg: &[u8; 16]) -> u16 {
    let exponent = u16::from_le_bytes([reg[8], reg[9]]) & 0x7fff;
    let mantissa = u64::from_le_bytes(reg[..8].try_into().unwrap());
    match exponent {
        0x7fff => 0b10,                   // Infinity or NaN.
        0 if mantissa == 0 => 0b01,       // Zero.
        0 => 0b10,                        // Denormal.
        _ if mantissa >> 63 == 0 => 0b10, // Unnormal: integer bit clear.
        _ => 0b00,
    }
}

fn abridged_tag_word(full: u16) -> u8 {
    (0..8).filter(|&p| (full >> (2 * p)) & 0b11 != 0b11).fold(0, |acc, p| acc | 1 << p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> CpuState {
        let mut s = CpuState::default();
        s.regs.rax = 0x1111;
        s.regs.rbp = 0xbbbb;
        s.regs.rsp = 0x5555;
        s.regs.rip = 0xffff_ffff_8100_0000;
        s.regs.rflags = 0x246;
        s.sregs.cs.selector = 0x10;
        s.sregs.cr3 = 0x1234_5000;
        s.fpu.fcw = 0x37f;
        s.fpu.mxcsr = 0x1f80;
        s.fpu.xmm[3][0] = 0xaa;
        s
    }

    fn regno(name: &str) -> usize {
        defs().position(|d| d.name == name).unwrap()
    }

    #[test]
    fn layout_matches_gdbs_amd64_numbering() {
        // gdb's amd64 register numbers for the core and SSE registers.
        assert_eq!(regno("rip"), 16);
        assert_eq!(regno("eflags"), 17);
        assert_eq!(regno("st0"), 24);
        assert_eq!(regno("xmm0"), 40);
        assert_eq!(regno("mxcsr"), 56);
        assert_eq!(count(), 65);
    }

    #[test]
    fn g_packet_has_the_expected_size_and_order() {
        let all = state().read_all();
        let expected: usize = defs().map(|d| d.bits / 8).sum();
        assert_eq!(all.len(), expected);
        assert_eq!(all.len(), 17 * 8 + 7 * 4 + 8 * 10 + 8 * 4 + 16 * 16 + 4 + 2 * 8 + 6 * 8);
        assert_eq!(&all[..8], &0x1111u64.to_le_bytes());
        // gdb puts rbp before rsp; KVM's struct has them the other way round.
        assert_eq!(&all[6 * 8..7 * 8], &0xbbbbu64.to_le_bytes());
        assert_eq!(&all[7 * 8..8 * 8], &0x5555u64.to_le_bytes());
        assert_eq!(&all[16 * 8..17 * 8], &0xffff_ffff_8100_0000u64.to_le_bytes());
    }

    #[test]
    fn reads_and_writes_single_registers() {
        let mut s = state();
        assert_eq!(s.read_one(regno("cr3")).unwrap(), 0x1234_5000u64.to_le_bytes());
        assert_eq!(s.read_one(regno("cs")).unwrap(), 0x10u32.to_le_bytes());
        assert_eq!(s.read_one(regno("xmm3")).unwrap()[0], 0xaa);

        let dirty = s.write_one(regno("rsp"), &0x9999u64.to_le_bytes()).unwrap();
        assert_eq!((s.regs.rsp, dirty), (0x9999, Dirty { regs: true, ..Dirty::default() }));
        s.write_one(regno("eflags"), &0x2u32.to_le_bytes()).unwrap();
        assert_eq!(s.regs.rflags, 0x2);
        let dirty = s.write_one(regno("gs_base"), &7u64.to_le_bytes()).unwrap();
        assert!(dirty.sregs && !dirty.regs);
        assert_eq!(s.sregs.gs.base, 7);
    }

    #[test]
    fn rejects_bad_writes() {
        let mut s = state();
        assert_eq!(s.write_one(999, &[0; 8]), Err(RegError::Unknown));
        assert_eq!(s.write_one(regno("rax"), &[0; 4]), Err(RegError::BadValue));
        assert_eq!(s.write_one(regno("cs"), &0x33u32.to_le_bytes()), Err(RegError::ReadOnly));
        assert_eq!(s.write_one(regno("cs"), &0x10u32.to_le_bytes()), Ok(Dirty::default()));
    }

    #[test]
    fn g_round_trips_and_only_dirties_what_changed() {
        let mut s = state();
        let mut all = s.read_all();
        assert_eq!(s.write_all(&all), Ok(Dirty::default()));
        all[0] = 0x42; // rax
        let dirty = s.write_all(&all).unwrap();
        assert_eq!(dirty, Dirty { regs: true, ..Dirty::default() });
        assert_eq!(s.regs.rax, 0x1142);
        assert_eq!(s.write_all(&all[..all.len() - 1]), Err(RegError::BadValue));
        assert_eq!(s.write_all(&[all.clone(), vec![0]].concat()), Err(RegError::BadValue));
    }

    #[test]
    fn converts_x87_tag_words() {
        let mut fpu = kvm_fpu { fsw: 6 << 11, ftwx: 0b0100_0000, ..Default::default() };
        // TOP = 6, so physical register 6 is ST(0). 1.0: integer bit set, exponent 0x3fff.
        fpu.fpr[0][7] = 0x80;
        fpu.fpr[0][8..10].copy_from_slice(&0x3fffu16.to_le_bytes());
        assert_eq!(full_tag_word(&fpu), 0xcfff); // Physical 6 valid, all others empty.
        assert_eq!(abridged_tag_word(0xcfff), 0b0100_0000);

        fpu.fpr[0] = [0; 16];
        assert_eq!(full_tag_word(&fpu), 0xdfff, "zero tags as 01");
    }

    #[test]
    fn target_xml_lists_every_register_once() {
        let xml = target_xml();
        assert!(xml.starts_with("<?xml"));
        assert!(xml.contains("<architecture>i386:x86-64</architecture>"));
        assert_eq!(xml.matches("<reg ").count(), count());
        assert!(xml.contains(r#"<reg name="cr3" bitsize="64" type="int64" group="system"/>"#));
        // Nothing the packet encoder would have to escape.
        assert!(!xml.contains(['$', '#', '*', '}']));
    }
}
