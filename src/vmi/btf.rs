//! A reader for BTF, the compact type information the kernel carries about itself (in its
//! `.BTF` section, also exposed as `/sys/kernel/btf/vmlinux`). It answers what introspection
//! needs: where a member of a struct sits and how big things are, and what the kernel browser
//! (`browse`) needs to show any value: names of types, members and enum values, and the types
//! of the variables BTF describes.
//!
//! Format: `Documentation/bpf/btf.rst`. Type ID 0 is `void`; IDs count from 1 in file order.

use std::collections::HashMap;

use thiserror::Error;

const MAGIC: u16 = 0xeb9f;
/// magic, version, flags, hdr_len, type_off, type_len, str_off, str_len. Newer kernels append
/// fields (and then a bigger `hdr_len`), which we skip.
const MIN_HEADER: usize = 24;

pub(crate) const KIND_INT: u32 = 1;
pub(crate) const KIND_PTR: u32 = 2;
pub(crate) const KIND_ARRAY: u32 = 3;
pub(crate) const KIND_STRUCT: u32 = 4;
pub(crate) const KIND_UNION: u32 = 5;
pub(crate) const KIND_ENUM: u32 = 6;
pub(crate) const KIND_FWD: u32 = 7;
pub(crate) const KIND_TYPEDEF: u32 = 8;
pub(crate) const KIND_VOLATILE: u32 = 9;
pub(crate) const KIND_CONST: u32 = 10;
pub(crate) const KIND_RESTRICT: u32 = 11;
pub(crate) const KIND_FUNC: u32 = 12;
pub(crate) const KIND_FUNC_PROTO: u32 = 13;
pub(crate) const KIND_VAR: u32 = 14;
pub(crate) const KIND_DATASEC: u32 = 15;
pub(crate) const KIND_FLOAT: u32 = 16;
pub(crate) const KIND_DECL_TAG: u32 = 17;
pub(crate) const KIND_TYPE_TAG: u32 = 18;
pub(crate) const KIND_ENUM64: u32 = 19;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BtfError {
    #[error("no BTF header (magic {0:#06x})")]
    BadMagic(u16),
    #[error("BTF is truncated")]
    Truncated,
    #[error("unknown BTF kind {kind} for type {id}")]
    UnknownKind { kind: u32, id: u32 },
}

pub type TypeId = u32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member {
    name: u32,
    pub ty: TypeId,
    /// In bits from the start of the struct.
    pub bit_offset: u32,
    /// Non-zero for a bitfield.
    pub bit_size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Int {
        size: u32,
        signed: bool,
        /// A `char`, which shows as a character.
        char: bool,
        bool: bool,
    },
    Ptr(TypeId),
    Array {
        elem: TypeId,
        len: u32,
    },
    Struct {
        size: u32,
        members: Vec<Member>,
    },
    Union {
        size: u32,
        members: Vec<Member>,
    },
    Enum {
        size: u32,
        signed: bool,
        /// Each value's name (an offset into the strings) and value.
        values: Vec<(u32, i64)>,
    },
    /// `const`, `volatile`, `restrict` and type tags (`__rcu`): the same type as `ty`.
    Alias(TypeId),
    /// Another name for `ty`.
    Typedef(TypeId),
    Float {
        size: u32,
    },
    /// A struct or union declared but not defined here, by name.
    Fwd {
        union: bool,
    },
    /// A function's type: what a function pointer points to.
    FuncProto,
    /// A variable of this type, by name: vmlinux's BTF has its per-CPU variables.
    Var(TypeId),
    /// Everything introspection never looks into: functions, sections and tags.
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Type {
    name: u32,
    kind: Kind,
}

/// A member found by `Btf::field`: its byte offset from the start of the outer struct.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    pub offset: u64,
    pub ty: TypeId,
}

pub struct Btf {
    /// Index 0 is `void`.
    types: Vec<Type>,
    strings: Vec<u8>,
    /// Named structs and unions with members, by name; the first one wins.
    composites: HashMap<String, TypeId>,
    /// Integers, floats, enums and typedefs, by name; the first one wins.
    named: HashMap<String, TypeId>,
    /// Variables, by name.
    vars: HashMap<String, TypeId>,
    /// Enums' values, by name: the enum's id, and the value; the first one wins.
    enumerators: HashMap<String, (TypeId, i64)>,
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn u32(&mut self) -> Result<u32, BtfError> {
        let bytes = self.data.get(self.pos..self.pos + 4).ok_or(BtfError::Truncated)?;
        self.pos += 4;
        Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
    }

    fn skip(&mut self, words: usize) -> Result<(), BtfError> {
        self.pos += 4 * words;
        if self.pos > self.data.len() { Err(BtfError::Truncated) } else { Ok(()) }
    }
}

fn le_u32(data: &[u8], at: usize) -> Result<u32, BtfError> {
    let bytes = data.get(at..at + 4).ok_or(BtfError::Truncated)?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

fn btf_str(strings: &[u8], offset: u32) -> &str {
    let rest = strings.get(offset as usize..).unwrap_or_default();
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    std::str::from_utf8(&rest[..end]).unwrap_or("")
}

impl Btf {
    pub fn parse(data: &[u8]) -> Result<Self, BtfError> {
        let magic =
            u16::from_le_bytes(data.get(..2).ok_or(BtfError::Truncated)?.try_into().unwrap());
        if magic != MAGIC {
            return Err(BtfError::BadMagic(magic));
        }
        let hdr_len = le_u32(data, 4)? as usize;
        if hdr_len < MIN_HEADER {
            return Err(BtfError::Truncated);
        }
        let [type_off, type_len, str_off, str_len] =
            [8, 12, 16, 20].map(|at| le_u32(data, at).map(|v| v as usize));
        let types_at = hdr_len + type_off?;
        let types = data.get(types_at..types_at + type_len?).ok_or(BtfError::Truncated)?;
        let strings_at = hdr_len + str_off?;
        let strings =
            data.get(strings_at..strings_at + str_len?).ok_or(BtfError::Truncated)?.to_vec();

        let mut btf = Btf {
            types: vec![Type { name: 0, kind: Kind::Other }],
            strings,
            composites: HashMap::new(),
            named: HashMap::new(),
            vars: HashMap::new(),
            enumerators: HashMap::new(),
        };
        let mut r = Reader { data: types, pos: 0 };
        while r.pos < types.len() {
            let id = btf.types.len() as TypeId;
            let name = r.u32()?;
            let info = r.u32()?;
            let size_or_type = r.u32()?;
            let vlen = (info & 0xffff) as usize;
            let kind_flag = info >> 31 != 0;
            let kind = match (info >> 24) & 0x1f {
                KIND_INT => {
                    let encoding = r.u32()? >> 24;
                    Kind::Int {
                        size: size_or_type,
                        signed: encoding & 1 != 0,
                        char: encoding & 2 != 0,
                        bool: encoding & 4 != 0,
                    }
                }
                KIND_PTR => Kind::Ptr(size_or_type),
                KIND_ARRAY => {
                    let elem = r.u32()?;
                    let _index_type = r.u32()?;
                    Kind::Array { elem, len: r.u32()? }
                }
                k @ (KIND_STRUCT | KIND_UNION) => {
                    let mut members = Vec::with_capacity(vlen);
                    for _ in 0..vlen {
                        let name = r.u32()?;
                        let ty = r.u32()?;
                        let offset = r.u32()?;
                        let (bit_offset, bit_size) = if kind_flag {
                            (offset & 0xff_ffff, offset >> 24)
                        } else {
                            (offset, 0)
                        };
                        members.push(Member { name, ty, bit_offset, bit_size });
                    }
                    if k == KIND_STRUCT {
                        Kind::Struct { size: size_or_type, members }
                    } else {
                        Kind::Union { size: size_or_type, members }
                    }
                }
                KIND_ENUM => {
                    let mut values = Vec::with_capacity(vlen);
                    for _ in 0..vlen {
                        let name = r.u32()?;
                        let value = r.u32()?;
                        let value =
                            if kind_flag { i64::from(value as i32) } else { i64::from(value) };
                        values.push((name, value));
                    }
                    Kind::Enum { size: size_or_type, signed: kind_flag, values }
                }
                KIND_ENUM64 => {
                    let mut values = Vec::with_capacity(vlen);
                    for _ in 0..vlen {
                        let name = r.u32()?;
                        let lo = u64::from(r.u32()?);
                        let hi = u64::from(r.u32()?);
                        values.push((name, (hi << 32 | lo) as i64));
                    }
                    Kind::Enum { size: size_or_type, signed: kind_flag, values }
                }
                KIND_TYPEDEF => Kind::Typedef(size_or_type),
                KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_TYPE_TAG => {
                    Kind::Alias(size_or_type)
                }
                KIND_FLOAT => Kind::Float { size: size_or_type },
                KIND_FWD => Kind::Fwd { union: kind_flag },
                KIND_FUNC => Kind::Other,
                KIND_FUNC_PROTO => {
                    r.skip(2 * vlen)?;
                    Kind::FuncProto
                }
                KIND_VAR => {
                    r.skip(1)?;
                    Kind::Var(size_or_type)
                }
                KIND_DECL_TAG => {
                    r.skip(1)?;
                    Kind::Other
                }
                KIND_DATASEC => {
                    r.skip(3 * vlen)?;
                    Kind::Other
                }
                kind => return Err(BtfError::UnknownKind { kind, id }),
            };
            if name != 0 {
                let map = match kind {
                    Kind::Struct { .. } | Kind::Union { .. } => Some(&mut btf.composites),
                    Kind::Int { .. }
                    | Kind::Float { .. }
                    | Kind::Enum { .. }
                    | Kind::Typedef(_) => Some(&mut btf.named),
                    Kind::Var(ty) => {
                        btf.vars.entry(btf_str(&btf.strings, name).to_owned()).or_insert(ty);
                        None
                    }
                    _ => None,
                };
                if let Some(map) = map {
                    map.entry(btf_str(&btf.strings, name).to_owned()).or_insert(id);
                }
            }
            if let Kind::Enum { values, .. } = &kind {
                for &(value_name, value) in values {
                    btf.enumerators
                        .entry(btf_str(&btf.strings, value_name).to_owned())
                        .or_insert((id, value));
                }
            }
            btf.types.push(Type { name, kind });
        }
        Ok(btf)
    }

    fn str_at(&self, offset: u32) -> &str {
        btf_str(&self.strings, offset)
    }

    pub fn len(&self) -> usize {
        self.types.len() - 1
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn kind(&self, id: TypeId) -> Option<&Kind> {
        self.types.get(id as usize).map(|t| &t.kind)
    }

    pub fn name(&self, id: TypeId) -> &str {
        self.types.get(id as usize).map_or("", |t| self.str_at(t.name))
    }

    /// Follows typedefs and qualifiers to the underlying type.
    pub fn resolve(&self, mut id: TypeId) -> TypeId {
        for _ in 0..64 {
            match self.kind(id) {
                Some(Kind::Alias(next) | Kind::Typedef(next)) => id = *next,
                _ => break,
            }
        }
        id
    }

    /// A struct or union with members, by name (`task_struct`, not `struct task_struct`).
    pub fn composite(&self, name: &str) -> Option<TypeId> {
        self.composites.get(name).copied()
    }

    pub fn size_of(&self, id: TypeId) -> Option<u64> {
        match self.kind(self.complete(id))? {
            Kind::Int { size, .. }
            | Kind::Struct { size, .. }
            | Kind::Union { size, .. }
            | Kind::Enum { size, .. }
            | Kind::Float { size } => Some(u64::from(*size)),
            Kind::Ptr(_) => Some(8),
            Kind::Array { elem, len } => self.size_of(*elem)?.checked_mul(u64::from(*len)),
            Kind::Alias(_)
            | Kind::Typedef(_)
            | Kind::Fwd { .. }
            | Kind::FuncProto
            | Kind::Var(_)
            | Kind::Other => None,
        }
    }

    /// Like `resolve`, and a forward declaration becomes the struct or union of that name, if
    /// this BTF defines it.
    pub fn complete(&self, id: TypeId) -> TypeId {
        let id = self.resolve(id);
        match self.kind(id) {
            Some(Kind::Fwd { .. }) => self.composite(self.name(id)).unwrap_or(id),
            _ => id,
        }
    }

    /// An integer, float, enum or typedef, by name (`unsigned int`, `pid_t`).
    pub fn named(&self, name: &str) -> Option<TypeId> {
        self.named.get(name).copied()
    }

    /// The type of a variable BTF describes, by name.
    pub fn var(&self, name: &str) -> Option<TypeId> {
        self.vars.get(name).copied()
    }

    /// The members of a struct or union, in order.
    pub fn members(&self, id: TypeId) -> Option<&[Member]> {
        match self.kind(self.complete(id))? {
            Kind::Struct { members, .. } | Kind::Union { members, .. } => Some(members),
            _ => None,
        }
    }

    /// A member's name, empty for an anonymous struct or union.
    pub fn member_name(&self, member: &Member) -> &str {
        self.str_at(member.name)
    }

    /// An enum's value by its name (`TASK_COMM_LEN`): the enum, and the value.
    pub fn enumerator(&self, name: &str) -> Option<(TypeId, i64)> {
        self.enumerators.get(name).copied()
    }

    /// The name of an enum's value, if it has one.
    pub fn enum_name(&self, id: TypeId, value: i64) -> Option<&str> {
        match self.kind(self.resolve(id))? {
            Kind::Enum { values, .. } => {
                values.iter().find(|&&(_, v)| v == value).map(|&(name, _)| self.str_at(name))
            }
            _ => None,
        }
    }

    /// A type as C spells it: `struct task_struct *`, `char [16]`, `pid_t`.
    pub fn type_name(&self, id: TypeId) -> String {
        self.type_name_depth(id, 0)
    }

    fn type_name_depth(&self, id: TypeId, depth: u32) -> String {
        if depth > 32 {
            return "?".into();
        }
        let name = self.name(id);
        let tagged = |tag: &str| {
            if name.is_empty() { format!("{tag} {{...}}") } else { format!("{tag} {name}") }
        };
        match self.kind(id) {
            None => "?".into(),
            Some(_) if id == 0 => "void".into(),
            Some(Kind::Int { .. } | Kind::Float { .. }) => name.into(),
            Some(Kind::Enum { .. }) => tagged("enum"),
            Some(Kind::Struct { .. }) => tagged("struct"),
            Some(Kind::Union { .. }) => tagged("union"),
            Some(Kind::Fwd { union }) => tagged(if *union { "union" } else { "struct" }),
            Some(Kind::Typedef(_)) => name.into(),
            Some(Kind::Alias(next) | Kind::Var(next)) => self.type_name_depth(*next, depth + 1),
            Some(Kind::Ptr(to)) => {
                if matches!(self.kind(self.resolve(*to)), Some(Kind::FuncProto)) {
                    "function *".into()
                } else {
                    let to = self.type_name_depth(*to, depth + 1);
                    if to.ends_with('*') { format!("{to}*") } else { format!("{to} *") }
                }
            }
            Some(Kind::Array { elem, len }) => {
                format!("{} [{len}]", self.type_name_depth(*elem, depth + 1))
            }
            Some(Kind::FuncProto) => "function".into(),
            Some(Kind::Other) => "?".into(),
        }
    }

    /// The element type and length of an array type.
    pub fn array(&self, id: TypeId) -> Option<(TypeId, u32)> {
        match self.kind(self.resolve(id))? {
            Kind::Array { elem, len } => Some((*elem, *len)),
            _ => None,
        }
    }

    /// Finds a direct member by name, looking into anonymous structs and unions the way C does.
    fn member(&self, id: TypeId, name: &str) -> Option<Field> {
        for m in self.members(id)? {
            if m.bit_size != 0 || m.bit_offset % 8 != 0 {
                continue; // Bitfields have no byte offset.
            }
            let offset = u64::from(m.bit_offset / 8);
            let member_name = self.str_at(m.name);
            if member_name == name {
                return Some(Field { offset, ty: m.ty });
            }
            if member_name.is_empty()
                && let Some(inner) = self.member(m.ty, name)
            {
                return Some(Field { offset: offset + inner.offset, ty: inner.ty });
            }
        }
        None
    }

    /// A direct member that is a bitfield, as (bit offset, bit size). A plain member is a
    /// bitfield as wide as its type.
    pub fn bitfield(&self, id: TypeId, name: &str) -> Option<(u64, u32)> {
        let m = self.members(id)?.iter().find(|m| self.str_at(m.name) == name)?;
        let size = match m.bit_size {
            0 => 8 * u32::try_from(self.size_of(m.ty)?).ok()?,
            bits => bits,
        };
        Some((u64::from(m.bit_offset), size))
    }

    /// The offset of a member given as a dotted path through nested structs, such as
    /// `field(file, "f_path.dentry")`.
    pub fn field(&self, id: TypeId, path: &str) -> Option<Field> {
        let mut field = Field { offset: 0, ty: id };
        for name in path.split('.') {
            let inner = self.member(field.ty, name)?;
            field = Field { offset: field.offset + inner.offset, ty: inner.ty };
        }
        Some(field)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Assembles BTF from type records, each a list of words, with a string table.
    pub(crate) fn blob(types: &[Vec<u32>], strings: &[u8], header_extra: usize) -> Vec<u8> {
        let words: Vec<u8> = types.iter().flatten().flat_map(|w| w.to_le_bytes()).collect();
        let hdr_len = (MIN_HEADER + header_extra) as u32;
        let mut out = Vec::new();
        out.extend_from_slice(&MAGIC.to_le_bytes());
        out.extend_from_slice(&[1, 0]);
        for v in [hdr_len, 0, words.len() as u32, words.len() as u32, strings.len() as u32] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.resize(hdr_len as usize, 0);
        out.extend_from_slice(&words);
        out.extend_from_slice(strings);
        out
    }

    pub(crate) fn info(kind: u32, vlen: u32) -> u32 {
        kind << 24 | vlen
    }

    #[test]
    fn finds_members_through_anonymous_unions_and_typedefs() {
        // 0 "" 1 "int" 5 "point" 11 "x" 13 "y" 15 "tag" 19 "pt" 22 "flags"
        let strings = b"\0int\0point\0x\0y\0tag\0pt\0flags\0";
        let types = [
            vec![1, info(KIND_INT, 0), 4, 32],                   // 1: int
            vec![19, info(KIND_TYPEDEF, 0), 1],                  // 2: typedef int pt
            vec![0, info(KIND_UNION, 2), 4, 11, 2, 0, 13, 1, 0], // 3: union { pt x; int y; }
            vec![0, info(KIND_ARRAY, 0), 0, 1, 1, 16],           // 4: int[16]
            vec![
                5,
                info(KIND_STRUCT, 4) | 1 << 31,
                80,
                22,
                1,
                3 << 24, // flags: 3-bit bitfield at bit 0
                0,
                3,
                32, // anonymous union at byte 4
                15,
                4,
                64, // int tag[16] at byte 8
                13,
                10,
                9 << 24, // never found: a bitfield
            ], // 5: struct point
            vec![0, info(KIND_CONST, 0), 5],                     // 6: const struct point
            vec![0, info(KIND_PTR, 0), 6],                       // 7: const struct point *
            vec![1, info(KIND_FWD, 0), 0],                       // 8
            vec![0, info(KIND_FUNC_PROTO, 1), 1, 0, 1],          // 9
            vec![0, info(KIND_VOLATILE, 0), 0],                  // 10
        ];
        let btf = Btf::parse(&blob(&types, strings, 8)).unwrap();
        assert_eq!(btf.len(), 10);
        let point = btf.composite("point").unwrap();
        assert_eq!(point, 5);
        assert_eq!(btf.field(point, "x"), Some(Field { offset: 4, ty: 2 }));
        assert_eq!(btf.field(point, "y").map(|f| f.offset), Some(4));
        assert_eq!(btf.field(point, "tag").map(|f| f.offset), Some(8));
        assert_eq!(btf.field(point, "flags"), None, "bitfields have no byte offset");
        assert_eq!(btf.field(point, "nope"), None);
        assert_eq!(btf.array(4), Some((1, 16)));
        assert_eq!(btf.size_of(4), Some(64));
        assert_eq!(btf.size_of(7), Some(8));
        assert_eq!(btf.size_of(6), Some(80), "const is transparent");
        assert_eq!(btf.resolve(2), 1);
        assert_eq!(btf.name(1), "int");
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(Btf::parse(b"\x9f\xeb\x01\x00").err(), Some(BtfError::Truncated));
        assert_eq!(Btf::parse(&[0; 32]).err(), Some(BtfError::BadMagic(0)));
        let types = [vec![0, info(31, 0), 0]];
        assert_eq!(
            Btf::parse(&blob(&types, b"\0", 0)).err(),
            Some(BtfError::UnknownKind { kind: 31, id: 1 })
        );
        let mut truncated = blob(&[vec![0, info(KIND_INT, 0), 4, 32]], b"\0", 0);
        truncated[12] += 4; // type_len past the end.
        assert_eq!(Btf::parse(&truncated).err(), Some(BtfError::Truncated));
    }

    /// The host kernel's own BTF, when it has one: a real-world check of the parser.
    #[test]
    fn parses_the_host_kernel() {
        let Ok(data) = std::fs::read("/sys/kernel/btf/vmlinux") else {
            eprintln!("skipping: no /sys/kernel/btf/vmlinux");
            return;
        };
        let btf = Btf::parse(&data).unwrap();
        let task = btf.composite("task_struct").unwrap();
        let comm = btf.field(task, "comm").unwrap();
        assert_eq!(btf.array(comm.ty).map(|(_, len)| len), Some(16));
        let tasks = btf.field(task, "tasks").unwrap();
        assert_eq!(btf.size_of(tasks.ty), Some(16), "a list_head");
        let file = btf.composite("file").unwrap();
        assert!(btf.field(file, "f_path.dentry").is_some());
    }
}
