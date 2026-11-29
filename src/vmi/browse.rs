//! The kernel browser: C expressions over the running kernel's own types, evaluated against live
//! guest memory, and pages that show a value with every field typed from BTF.
//!
//! An expression is C, as far as browsing needs it: members (`.` and `->`), indexing, `*`, `&`,
//! casts to any type BTF knows (`(struct file *)0xffff...`), C's binary operators (not `=`
//! or `?:`) with its precedence, pointer arithmetic, integer types and conversions (`-1 < 0u` is
//! false), `!`, `~`, `sizeof`, numbers (`0x10ul`), characters (`'k'`), and a few functions:
//!
//! - `task(PID)`, `task("COMM")`: a process's `task_struct`, as `monitor read` finds it.
//! - `per_cpu(VAR, CPU)`: a per-CPU variable's copy for one CPU, such as
//!   `per_cpu(runqueues, 0)`.
//! - `container_of(PTR, TYPE, MEMBER)`: the TYPE whose MEMBER (a dotted path) PTR points to.
//! - `offsetof(TYPE, MEMBER)`: where MEMBER (a dotted path) is in TYPE.
//! - `list(HEAD, TYPE, MEMBER[, FILTER])`: a page of the TYPEs on the `list_head` HEAD, linked
//!   by MEMBER; with a FILTER, those it's true for, `it` being each one.
//! - `tasks([FILTER])`: a page of the processes and kernel threads, the first page to open;
//!   with a FILTER, those it's true for, `it` being each one's `task_struct`.
//!
//! `sizeof EXPR` evaluates EXPR, unlike C's, so it reads what EXPR goes through.
//!
//! A name is a kernel symbol, or else an enum's value (`TASK_COMM_LEN`, an `int` as in C). vmlinux's BTF gives types only for its per-CPU variables, so the
//! types of well-known globals (`init_task`, `init_mm`...) are built in, and any other symbol
//! has no type until cast, as in `*(struct module *)&some_symbol` or `(struct module)sym`.
//!
//! A page (`page`) shows what an expression is: a struct or union member by member, an array
//! element by element, or one value; a pointer shows what it points to. Each line can link to
//! another page, by an expression the browser builds from this page's (`task(1).mm`), so
//! following links reads like the path taken. Nothing here stops the guest: a value can be
//! halfway through changing, as the kernel's own lockless readers can see it.

use std::fmt::Write as _;

use super::btf::{Btf, Kind, TypeId};
use super::linux::Task;

/// The most elements an array page shows, and the most entries a list page walks.
const MAX_LINES: usize = 4096;
/// The most bytes of a string a value shows.
const MAX_STRING: usize = 64;
/// The most bytes of a write shown as bytes.
const MAX_SHOWN: usize = 32;
/// How deep a summary like `{counter=1}` goes into nested structs, and how many members it
/// shows before giving up and showing `{...}`.
const SUMMARY_DEPTH: u32 = 2;
const SUMMARY_MEMBERS: usize = 3;
/// More pointer levels than any C type has.
const MAX_POINTERS: u8 = 8;
/// The longest expression the parser takes, which bounds its recursion.
const MAX_EXPR: usize = 1024;

/// The types of well-known global variables, which vmlinux's BTF doesn't record.
const GLOBALS: &[(&str, &str)] = &[
    ("init_task", "struct task_struct"),
    ("init_mm", "struct mm_struct"),
    ("init_nsproxy", "struct nsproxy"),
    ("init_cred", "struct cred"),
    ("init_fs", "struct fs_struct"),
    ("init_files", "struct files_struct"),
    ("init_net", "struct net"),
    ("init_pid_ns", "struct pid_namespace"),
    ("init_uts_ns", "struct uts_namespace"),
    ("init_user_ns", "struct user_namespace"),
    ("init_ipc_ns", "struct ipc_namespace"),
    ("modules", "struct list_head"),
    ("super_blocks", "struct list_head"),
    ("jiffies_64", "u64"),
    ("jiffies", "unsigned long"),
    ("nr_cpu_ids", "unsigned int"),
    ("nr_threads", "int"),
    ("total_forks", "unsigned long"),
    ("max_threads", "int"),
];

/// What the browser reads the kernel through.
pub trait Env {
    fn btf(&self) -> &Btf;
    /// Reads kernel-virtual memory; the error is a message.
    fn read(&self, va: u64, buf: &mut [u8]) -> Result<()>;
    fn symbol(&self, name: &str) -> Option<u64>;
    /// The symbol an address in the kernel image is in, as `name+0x10`.
    fn symbolize(&self, addr: u64) -> Option<String>;
    fn tasks(&self) -> Result<Vec<Task>>;
}

/// Reads the kernel found in guest memory.
pub struct KernelEnv<'a> {
    pub kernel: &'a super::Kernel,
    pub mem: &'a crate::memory::GuestMemory,
}

impl Env for KernelEnv<'_> {
    fn btf(&self) -> &Btf {
        &self.kernel.btf
    }

    fn read(&self, va: u64, buf: &mut [u8]) -> Result<()> {
        self.kernel.reader(self.mem).read(va, buf).map_err(|e| e.to_string())
    }

    fn symbol(&self, name: &str) -> Option<u64> {
        self.kernel.symbol(name)
    }

    fn symbolize(&self, addr: u64) -> Option<String> {
        let (start, end) = (self.kernel.symbol("_text")?, self.kernel.symbol("_end")?);
        if !(start..end).contains(&addr) {
            return None;
        }
        Some(match self.kernel.symbols.symbolize(addr)? {
            (s, 0) => s.name.to_string(),
            (s, off) => format!("{}+{off:#x}", s.name),
        })
    }

    fn tasks(&self) -> Result<Vec<Task>> {
        self.kernel.tasks(self.mem).map_err(|e| e.to_string())
    }
}

type Result<T> = std::result::Result<T, String>;

// ---------------------------------------------------------------------------------------------
// Parsing

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    /// A number, and its type as C gives it: one of `INT`, `UINT`, `LONG`, `ULONG`.
    Num(u64, TypeId),
    Str(String),
    /// One of `PUNCTS`.
    Punct(&'static str),
}

/// The punctuation an expression can have, the longest first so `<<` isn't two `<`s.
const PUNCTS: [&str; 27] = [
    "->", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "(", ")", "[", "]", ".", ",", "*", "/",
    "%", "+", "-", "<", ">", "&", "^", "|", "!", "~",
];

fn tokenize(text: &str) -> Result<Vec<Token>> {
    if text.len() > MAX_EXPR {
        return Err(format!("the expression is longer than {MAX_EXPR} bytes"));
    }
    let mut tokens = Vec::new();
    let mut chars = text.char_indices().peekable();
    while let Some(&(at, c)) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
        } else if c.is_ascii_alphabetic() || c == '_' {
            let mut ident = String::new();
            while let Some(&(_, c)) =
                chars.peek().filter(|(_, c)| c.is_ascii_alphanumeric() || *c == '_')
            {
                ident.push(c);
                chars.next();
            }
            tokens.push(Token::Ident(ident));
        } else if c.is_ascii_digit() {
            let mut word = String::new();
            while let Some(&(_, c)) = chars.peek().filter(|(_, c)| c.is_ascii_alphanumeric()) {
                word.push(c);
                chars.next();
            }
            let bad = || format!("bad number `{word}`");
            let digits = word.trim_end_matches(['u', 'U', 'l', 'L']);
            let suffix = word[digits.len()..].to_ascii_lowercase();
            let (unsigned, long) = match suffix.as_str() {
                "" => (false, false),
                "u" => (true, false),
                "l" | "ll" => (false, true),
                "ul" | "lu" | "ull" | "llu" => (true, true),
                _ => return Err(bad()),
            };
            let (n, decimal) = match digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X"))
            {
                Some(hex) => (u64::from_str_radix(hex, 16), false),
                None => (digits.parse(), true),
            };
            let n = n.map_err(|_| bad())?;
            tokens.push(Token::Num(n, literal_type(n, decimal, unsigned, long)));
        } else if c == '\'' {
            chars.next();
            let bad = || "a character is one ASCII character in quotes, as in 'k'".to_owned();
            let c = match chars.next().ok_or_else(bad)?.1 {
                '\\' => match chars.next().ok_or_else(bad)?.1 {
                    'n' => '\n',
                    't' => '\t',
                    '0' => '\0',
                    c => c,
                },
                '\'' => return Err(bad()),
                c => c,
            };
            if !c.is_ascii() || chars.next().map(|(_, c)| c) != Some('\'') {
                return Err(bad());
            }
            tokens.push(Token::Num(c.into(), INT));
        } else if c == '"' {
            chars.next();
            let mut s = String::new();
            loop {
                match chars.next() {
                    Some((_, '"')) => break,
                    Some((_, '\\')) => match chars.next() {
                        Some((_, c)) => s.push(c),
                        None => return Err("unterminated string".into()),
                    },
                    Some((_, c)) => s.push(c),
                    None => return Err("unterminated string".into()),
                }
            }
            tokens.push(Token::Str(s));
        } else {
            let punct =
                PUNCTS.into_iter().find(|p| text[at..].starts_with(p)).ok_or_else(|| {
                    if c == '=' {
                        "unexpected `=`; compare with `==`".to_owned()
                    } else {
                        format!("unexpected `{c}`")
                    }
                })?;
            for _ in 0..punct.len() {
                chars.next();
            }
            tokens.push(Token::Punct(punct));
        }
    }
    Ok(tokens)
}

/// A type as written in a cast or a function's argument.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TypeSpec {
    base: Base,
    ptrs: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Base {
    Void,
    /// `struct NAME` or `union NAME`.
    Composite(String),
    /// `enum NAME`, a typedef or an integer's name.
    Named(String),
    /// An integer by C's words, which GCC and Clang spell differently in BTF: each spelling.
    Int(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Expr {
    Num(u64, TypeId),
    Str(String),
    Name(String),
    Call(String, Vec<Arg>),
    Member(Box<Expr>, String),
    Index(Box<Expr>, Box<Expr>),
    Deref(Box<Expr>),
    AddrOf(Box<Expr>),
    Neg(Box<Expr>),
    /// `!`.
    Not(Box<Expr>),
    /// `~`.
    BitNot(Box<Expr>),
    Cast(TypeSpec, Box<Expr>),
    SizeofType(TypeSpec),
    SizeofValue(Box<Expr>),
    Binary(Op, Box<Expr>, Box<Expr>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Mul,
    Div,
    Rem,
    Add,
    Sub,
    Shl,
    Shr,
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
    BitAnd,
    BitXor,
    BitOr,
    And,
    Or,
}

impl Op {
    /// The operator a token is, and how tightly it binds, as in C: `*` the tightest, `||` the
    /// loosest.
    fn of(punct: &str) -> Option<(Op, u8)> {
        Some(match punct {
            "*" => (Op::Mul, 10),
            "/" => (Op::Div, 10),
            "%" => (Op::Rem, 10),
            "+" => (Op::Add, 9),
            "-" => (Op::Sub, 9),
            "<<" => (Op::Shl, 8),
            ">>" => (Op::Shr, 8),
            "<" => (Op::Lt, 7),
            "<=" => (Op::Le, 7),
            ">" => (Op::Gt, 7),
            ">=" => (Op::Ge, 7),
            "==" => (Op::Eq, 6),
            "!=" => (Op::Ne, 6),
            "&" => (Op::BitAnd, 5),
            "^" => (Op::BitXor, 4),
            "|" => (Op::BitOr, 3),
            "&&" => (Op::And, 2),
            "||" => (Op::Or, 1),
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Arg {
    Expr(Expr),
    Type(TypeSpec),
}

impl Expr {
    /// Whether `.member` can follow this expression's text without parentheses.
    fn is_postfix(&self) -> bool {
        matches!(
            self,
            Expr::Num(..)
                | Expr::Str(_)
                | Expr::Name(_)
                | Expr::Call(..)
                | Expr::Member(..)
                | Expr::Index(..)
        )
    }
}

const INT_WORDS: [&str; 6] = ["unsigned", "signed", "int", "long", "short", "char"];

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    btf: &'a Btf,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn peek_at(&self, ahead: usize) -> Option<&Token> {
        self.tokens.get(self.pos + ahead)
    }

    fn eat(&mut self, punct: &str) -> bool {
        if matches!(self.peek(), Some(Token::Punct(p)) if *p == punct) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, punct: &str) -> Result<()> {
        if self.eat(punct) { Ok(()) } else { Err(format!("expected `{punct}` {}", self.here())) }
    }

    fn here(&self) -> String {
        match self.peek() {
            None => "at the end".into(),
            Some(Token::Ident(s)) => format!("at `{s}`"),
            Some(Token::Num(n, _)) => format!("at `{n}`"),
            Some(Token::Str(s)) => format!("at \"{s}\""),
            Some(Token::Punct(p)) => format!("at `{p}`"),
        }
    }

    fn ident(&mut self) -> Result<String> {
        match self.peek() {
            Some(Token::Ident(s)) => {
                let s = s.clone();
                self.pos += 1;
                Ok(s)
            }
            _ => Err(format!("expected a name {}", self.here())),
        }
    }

    /// Whether a type starts here: a keyword, or a type's name that isn't also a symbol
    /// (`pid_t`, `u64`).
    fn type_starts(&self, ahead: usize) -> bool {
        match self.peek_at(ahead) {
            Some(Token::Ident(s)) => {
                matches!(s.as_str(), "struct" | "union" | "enum" | "void")
                    || INT_WORDS.contains(&s.as_str())
                    || (self.btf.named(s).is_some()
                        && matches!(self.peek_at(ahead + 1), Some(Token::Punct(")" | "*"))))
            }
            _ => false,
        }
    }

    fn type_spec(&mut self) -> Result<TypeSpec> {
        let word = self.ident()?;
        let base = match word.as_str() {
            "struct" | "union" => Base::Composite(self.ident()?),
            "enum" => Base::Named(self.ident()?),
            "void" => Base::Void,
            w if INT_WORDS.contains(&w) => {
                let mut words = vec![word];
                while let Some(Token::Ident(w)) = self.peek()
                    && INT_WORDS.contains(&w.as_str())
                {
                    words.push(w.clone());
                    self.pos += 1;
                }
                Base::Int(int_names(&words))
            }
            _ => Base::Named(word),
        };
        let mut ptrs = 0;
        while self.eat("*") {
            ptrs += 1;
            if ptrs > MAX_POINTERS {
                return Err("too many `*`s".into());
            }
        }
        Ok(TypeSpec { base, ptrs })
    }

    fn expr(&mut self) -> Result<Expr> {
        self.binary(0)
    }

    /// Operators that bind at least as tightly as `min`, each left to right.
    fn binary(&mut self, min: u8) -> Result<Expr> {
        let mut left = self.unary()?;
        while let Some(Token::Punct(p)) = self.peek()
            && let Some((op, binds)) = Op::of(p)
            && binds >= min
        {
            self.pos += 1;
            let right = self.binary(binds + 1)?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn unary(&mut self) -> Result<Expr> {
        if matches!(self.peek(), Some(Token::Ident(s)) if s == "sizeof") {
            self.pos += 1;
            if matches!(self.peek(), Some(Token::Punct("("))) && self.type_starts(1) {
                self.pos += 1;
                let ty = self.type_spec()?;
                self.expect(")")?;
                return Ok(Expr::SizeofType(ty));
            }
            return Ok(Expr::SizeofValue(Box::new(self.unary()?)));
        }
        if self.eat("!") {
            return Ok(Expr::Not(Box::new(self.unary()?)));
        }
        if self.eat("~") {
            return Ok(Expr::BitNot(Box::new(self.unary()?)));
        }
        if self.eat("*") {
            return Ok(Expr::Deref(Box::new(self.unary()?)));
        }
        if self.eat("&") {
            return Ok(Expr::AddrOf(Box::new(self.unary()?)));
        }
        if self.eat("-") {
            return Ok(Expr::Neg(Box::new(self.unary()?)));
        }
        if matches!(self.peek(), Some(Token::Punct("("))) && self.type_starts(1) {
            self.pos += 1;
            let ty = self.type_spec()?;
            self.expect(")")?;
            return Ok(Expr::Cast(ty, Box::new(self.unary()?)));
        }
        self.postfix()
    }

    fn postfix(&mut self) -> Result<Expr> {
        let mut e = self.primary()?;
        loop {
            if self.eat(".") {
                e = Expr::Member(Box::new(e), self.ident()?);
            } else if self.eat("->") {
                // The same as `.`: either follows a pointer, and either reads a struct, so
                // `task(1)->mm` works as well as `task(1).mm`.
                e = Expr::Member(Box::new(e), self.ident()?);
            } else if self.eat("[") {
                let index = self.expr()?;
                self.expect("]")?;
                e = Expr::Index(Box::new(e), Box::new(index));
            } else {
                return Ok(e);
            }
        }
    }

    fn primary(&mut self) -> Result<Expr> {
        match self.peek().cloned() {
            Some(Token::Num(n, ty)) => {
                self.pos += 1;
                Ok(Expr::Num(n, ty))
            }
            Some(Token::Str(s)) => {
                self.pos += 1;
                Ok(Expr::Str(s))
            }
            Some(Token::Ident(name)) => {
                self.pos += 1;
                if !self.eat("(") {
                    return Ok(Expr::Name(name));
                }
                let mut args = Vec::new();
                if !self.eat(")") {
                    loop {
                        args.push(if self.type_starts(0) {
                            Arg::Type(self.type_spec()?)
                        } else {
                            Arg::Expr(self.expr()?)
                        });
                        if self.eat(")") {
                            break;
                        }
                        self.expect(",")?;
                    }
                }
                Ok(Expr::Call(name, args))
            }
            Some(Token::Punct("(")) => {
                self.pos += 1;
                let e = self.expr()?;
                self.expect(")")?;
                Ok(e)
            }
            _ => Err(format!("expected a value {}", self.here())),
        }
    }
}

/// The names BTF can have for an integer type, from C's words in any order: `unsigned long`
/// is GCC's `long unsigned int` and Clang's `unsigned long`.
fn int_names(words: &[String]) -> Vec<String> {
    let has = |w: &str| words.iter().any(|x| x == w);
    let longs = words.iter().filter(|w| *w == "long").count();
    let unsigned = has("unsigned");
    if has("char") {
        let name = match (unsigned, has("signed")) {
            (true, _) => "unsigned char",
            (false, true) => "signed char",
            (false, false) => "char",
        };
        return vec![name.into()];
    }
    let size = match (has("short"), longs) {
        (true, _) => "short",
        (false, 0) => "",
        (false, 1) => "long",
        _ => "long long",
    };
    match (size, unsigned) {
        ("", false) => vec!["int".into()],
        ("", true) => vec!["unsigned int".into()],
        (size, false) => vec![format!("{size} int"), size.into()],
        (size, true) => vec![format!("{size} unsigned int"), format!("unsigned {size}")],
    }
}

fn parse(btf: &Btf, text: &str) -> Result<Expr> {
    let tokens = tokenize(text)?;
    let mut p = Parser { tokens: &tokens, pos: 0, btf };
    let e = p.expr()?;
    if p.pos != tokens.len() {
        return Err(format!("unexpected {}", p.here().trim_start_matches("at ")));
    }
    Ok(e)
}

// ---------------------------------------------------------------------------------------------
// Types and values

/// A BTF type with pointer levels on top, so `&x` has a type even where BTF has no pointer to
/// x's type. `id` is never itself a pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ty {
    id: TypeId,
    ptrs: u8,
}

/// C's integer types, which numbers and computed values have, and which BTF may not have: ids
/// above BTF's own.
const INT: TypeId = TypeId::MAX - 3;
const UINT: TypeId = TypeId::MAX - 2;
const LONG: TypeId = TypeId::MAX - 1;
const ULONG: TypeId = TypeId::MAX;

/// Each of C's integer types: its id, size, whether it's signed and its name.
const ARITH: [(TypeId, u32, bool, &str); 4] = [
    (INT, 4, true, "int"),
    (UINT, 4, false, "unsigned int"),
    (LONG, 8, true, "long"),
    (ULONG, 8, false, "unsigned long"),
];

fn arith(size: u32, signed: bool) -> Ty {
    let id = ARITH.iter().find(|a| a.1 == size && a.2 == signed).map_or(LONG, |a| a.0);
    Ty { id, ptrs: 0 }
}

/// A number's type as C gives it: the first of `int`, `unsigned int`, `long` and
/// `unsigned long` that holds it, skipping the unsigned ones for a decimal number, the signed
/// ones for a `u` suffix and the 4-byte ones for an `l` suffix.
fn literal_type(n: u64, decimal: bool, unsigned: bool, long: bool) -> TypeId {
    ARITH
        .iter()
        .filter(|&&(_, size, signed, _)| {
            let sign = if unsigned { !signed } else { signed || !decimal };
            sign && !(long && size == 4)
        })
        .find(|&&(_, size, signed, _)| match (size, signed) {
            (4, true) => n <= i32::MAX as u64,
            (4, false) => n <= u32::MAX.into(),
            (_, true) => n <= i64::MAX as u64,
            _ => true,
        })
        .map_or(ULONG, |a| a.0)
}

impl Ty {
    fn of(btf: &Btf, mut id: TypeId) -> Ty {
        let mut ptrs = 0;
        while ptrs < MAX_POINTERS {
            match btf.kind(btf.resolve(id)) {
                Some(Kind::Ptr(to)) => {
                    ptrs += 1;
                    id = *to;
                }
                _ => break,
            }
        }
        Ty { id, ptrs }
    }

    fn pointer(self) -> Result<Ty> {
        if self.ptrs >= MAX_POINTERS {
            return Err("too many pointer levels".into());
        }
        Ok(Ty { ptrs: self.ptrs + 1, ..self })
    }

    fn pointee(self) -> Ty {
        Ty { ptrs: self.ptrs - 1, ..self }
    }

    fn shape(self, btf: &Btf) -> Shape {
        if self.ptrs > 0 {
            return Shape::Ptr;
        }
        if let Some(&(_, size, signed, _)) = ARITH.iter().find(|a| a.0 == self.id) {
            return Shape::Int { size, signed, char: false, bool: false };
        }
        let id = btf.complete(self.id);
        match btf.kind(id) {
            _ if id == 0 => Shape::Void,
            Some(&Kind::Int { size, signed, char, bool }) => {
                // pahole doesn't mark chars; their names do. A `u8` is a byte, not a character.
                let char = char
                    || (size == 1
                        && matches!(btf.name(id), "char" | "signed char" | "unsigned char")
                        && !matches!(
                            btf.name(self.id),
                            "u8" | "__u8" | "s8" | "__s8" | "uint8_t" | "int8_t"
                        ));
                Shape::Int { size, signed, char, bool }
            }
            Some(&Kind::Enum { size, signed, .. }) => Shape::Enum { size, signed },
            Some(&Kind::Float { size }) => Shape::Float { size },
            Some(Kind::Struct { .. } | Kind::Union { .. }) => Shape::Composite,
            Some(&Kind::Array { elem, len }) => Shape::Array { elem: Ty::of(btf, elem), len },
            Some(Kind::FuncProto) => Shape::Func,
            _ => Shape::Void,
        }
    }

    fn size(self, btf: &Btf) -> Option<u64> {
        match self.shape(btf) {
            Shape::Ptr => Some(8),
            Shape::Int { size, .. } => Some(size.into()),
            Shape::Void | Shape::Func => None,
            _ => btf.size_of(self.id),
        }
    }

    fn name(self, btf: &Btf) -> String {
        let mut name = match ARITH.iter().find(|a| a.0 == self.id) {
            Some(a) => a.3.to_owned(),
            None => btf.type_name(self.id),
        };
        for _ in 0..self.ptrs {
            if name == "function" {
                name = "function *".into();
            } else if name.ends_with('*') {
                name.push('*');
            } else {
                name.push_str(" *");
            }
        }
        name
    }

    fn is_char(self, btf: &Btf) -> bool {
        matches!(self.shape(btf), Shape::Int { size: 1, char: true, .. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    Void,
    Ptr,
    Int { size: u32, signed: bool, char: bool, bool: bool },
    Enum { size: u32, signed: bool },
    Float { size: u32 },
    Composite,
    Array { elem: Ty, len: u32 },
    Func,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Loc {
    /// In memory at this address; for a bitfield, this many bits (`.1`) this many bits past it
    /// (`.0`).
    Mem(u64, Option<(u32, u32)>),
    /// Computed, not in memory.
    Imm(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Value {
    ty: Ty,
    loc: Loc,
}

fn read_bytes(env: &dyn Env, addr: u64, len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0; len];
    env.read(addr, &mut buf)?;
    Ok(buf)
}

fn read_u64(env: &dyn Env, addr: u64) -> Result<u64> {
    let b = read_bytes(env, addr, 8)?;
    Ok(u64::from_le_bytes(b.try_into().expect("8 bytes")))
}

fn sign_extend(v: u64, bits: u32) -> u64 {
    if bits == 0 || bits >= 64 {
        return v;
    }
    let shift = 64 - bits;
    (((v << shift) as i64) >> shift) as u64
}

impl Value {
    fn address(&self) -> Result<u64> {
        match self.loc {
            Loc::Mem(addr, None) => Ok(addr),
            Loc::Mem(_, Some(_)) => Err("a bitfield has no address".into()),
            Loc::Imm(_) => Err("that value isn't in memory, so it has no address".into()),
        }
    }

    /// The value as a number: an integer, enum, float's bits, pointer, or the address an array
    /// decays to.
    fn scalar(&self, env: &dyn Env) -> Result<u64> {
        let btf = env.btf();
        let shape = self.ty.shape(btf);
        let signed =
            matches!(shape, Shape::Int { signed: true, .. } | Shape::Enum { signed: true, .. });
        let size = match shape {
            Shape::Array { .. } => return self.address(),
            Shape::Ptr => 8,
            Shape::Int { size, .. } | Shape::Enum { size, .. } | Shape::Float { size } => size,
            Shape::Composite => {
                return Err(format!("`{}` isn't a number", self.ty.name(btf)));
            }
            Shape::Void | Shape::Func => {
                return Err(format!("`{}` has no value; cast it", self.ty.name(btf)));
            }
        };
        match self.loc {
            Loc::Imm(v) => Ok(v),
            Loc::Mem(addr, None) => {
                if !matches!(size, 1 | 2 | 4 | 8) {
                    return Err(format!("can't read a {size}-byte number"));
                }
                let mut b = [0; 8];
                env.read(addr, &mut b[..size as usize])?;
                let v = u64::from_le_bytes(b);
                Ok(if signed { sign_extend(v, 8 * size) } else { v })
            }
            Loc::Mem(addr, Some((bit, bits))) => {
                let len = (bit + bits).div_ceil(8) as usize;
                let mut b = [0; 16];
                env.read(addr, &mut b[..len])?;
                let wide = u128::from_le_bytes(b) >> bit;
                let v = (wide & ((1u128 << bits) - 1)) as u64;
                Ok(if signed { sign_extend(v, bits) } else { v })
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Evaluation

fn resolve_type(btf: &Btf, spec: &TypeSpec) -> Result<Ty> {
    let id = match &spec.base {
        Base::Void => 0,
        Base::Composite(name) => {
            btf.composite(name).ok_or_else(|| format!("the kernel's BTF has no `struct {name}`"))?
        }
        Base::Named(name) => {
            btf.named(name).ok_or_else(|| format!("the kernel's BTF has no type `{name}`"))?
        }
        Base::Int(names) => names
            .iter()
            .find_map(|n| btf.named(n))
            .ok_or_else(|| format!("the kernel's BTF has no type `{}`", names[0]))?,
    };
    let ty = Ty::of(btf, id);
    Ok(Ty { ptrs: ty.ptrs + spec.ptrs, ..ty })
}

/// Parses a type the way a cast spells it, such as `struct list_head` or `unsigned long *`.
fn type_from_str(btf: &Btf, text: &str) -> Result<Ty> {
    let tokens = tokenize(text)?;
    let mut p = Parser { tokens: &tokens, pos: 0, btf };
    resolve_type(btf, &p.type_spec()?)
}

/// Where a member is in a struct, looking into anonymous structs and unions as C does: (its
/// offset in bits, its size in bits for a bitfield or 0, its type).
fn find_member(btf: &Btf, id: TypeId, name: &str, depth: u32) -> Option<(u64, u32, TypeId)> {
    if depth > 16 {
        return None;
    }
    for m in btf.members(id)? {
        let member_name = btf.member_name(m);
        if member_name == name {
            return Some((m.bit_offset.into(), m.bit_size, m.ty));
        }
        if member_name.is_empty()
            && let Some((offset, bits, ty)) = find_member(btf, m.ty, name, depth + 1)
        {
            return Some((u64::from(m.bit_offset) + offset, bits, ty));
        }
    }
    None
}

/// A member of a struct or union in memory at `base`.
fn member_at(btf: &Btf, base: u64, bit_offset: u64, bit_size: u32, ty: TypeId) -> Value {
    let ty = Ty::of(btf, ty);
    let addr = base + bit_offset / 8;
    let loc = if bit_size == 0 && bit_offset.is_multiple_of(8) {
        Loc::Mem(addr, None)
    } else {
        let bits = if bit_size == 0 { ty.size(btf).unwrap_or(0) as u32 * 8 } else { bit_size };
        Loc::Mem(addr, Some(((bit_offset % 8) as u32, bits)))
    };
    Value { ty, loc }
}

/// A dotted member path, written as an expression (`tasks` or `se.group_node`).
fn member_path(e: &Expr) -> Option<String> {
    match e {
        Expr::Name(n) => Some(n.clone()),
        Expr::Member(inner, n) => Some(format!("{}.{n}", member_path(inner)?)),
        _ => None,
    }
}

/// The byte offset of a member path in a struct.
fn path_offset(btf: &Btf, ty: Ty, path: &str) -> Result<u64> {
    let mut id = ty.id;
    let mut offset = 0;
    for name in path.split('.') {
        let (bits, size, inner) = find_member(btf, id, name, 0)
            .ok_or_else(|| format!("`{}` has no member `{name}`", btf.type_name(id)))?;
        if size != 0 || bits % 8 != 0 {
            return Err(format!("`{name}` is a bitfield"));
        }
        offset += bits / 8;
        id = btf.resolve(inner);
    }
    Ok(offset)
}

struct Eval<'a> {
    env: &'a dyn Env,
    /// What `it` is: the entry a filter looks at.
    it: Option<Value>,
}

/// A computed number of one of C's integer types.
fn number(ty: TypeId, v: u64) -> Value {
    Value { ty: Ty { id: ty, ptrs: 0 }, loc: Loc::Imm(v) }
}

impl<'a> Eval<'a> {
    fn new(env: &'a dyn Env) -> Self {
        Eval { env, it: None }
    }

    fn btf(&self) -> &Btf {
        self.env.btf()
    }

    fn eval(&self, e: &Expr) -> Result<Value> {
        let btf = self.btf();
        match e {
            Expr::Num(n, ty) => Ok(number(*ty, *n)),
            Expr::Str(s) => Err(format!("\"{s}\" can only be an argument, as in task(\"{s}\")")),
            Expr::Name(name) => self.name(name),
            Expr::Call(name, args) => self.call(name, args),
            Expr::Member(inner, name) => {
                let mut v = self.eval(inner)?;
                // C wants `->` for a pointer; take either.
                while v.ty.ptrs > 0 {
                    v = self.deref(v)?;
                }
                if v.ty.shape(btf) != Shape::Composite {
                    return Err(format!("`{}` has no members", v.ty.name(btf)));
                }
                let (bits, size, ty) = find_member(btf, v.ty.id, name, 0)
                    .ok_or_else(|| format!("`{}` has no member `{name}`", v.ty.name(btf)))?;
                Ok(member_at(btf, v.address()?, bits, size, ty))
            }
            Expr::Index(inner, index) => {
                let v = self.eval(inner)?;
                let i = self.eval(index)?.scalar(self.env)? as i64;
                self.index(v, i)
            }
            Expr::Deref(inner) => {
                let v = self.eval(inner)?;
                if let Shape::Array { .. } = v.ty.shape(btf) {
                    return self.index(v, 0);
                }
                self.deref(v)
            }
            Expr::AddrOf(inner) => {
                let v = self.eval(inner)?;
                Ok(Value { ty: v.ty.pointer()?, loc: Loc::Imm(v.address()?) })
            }
            Expr::Neg(inner) | Expr::BitNot(inner) => {
                let v = self.eval(inner)?;
                let n = v.scalar(self.env)?;
                let ty = self.promoted(v.ty)?;
                let n = if let Expr::Neg(_) = e { n.wrapping_neg() } else { !n };
                Ok(Value { ty, loc: Loc::Imm(self.truncate(ty, n)) })
            }
            Expr::Not(inner) => Ok(number(INT, u64::from(!self.truth(inner)?))),
            Expr::SizeofType(spec) => {
                let ty = resolve_type(btf, spec)?;
                let size = ty.size(btf).ok_or_else(|| format!("`{}` has no size", ty.name(btf)))?;
                Ok(number(ULONG, size))
            }
            Expr::SizeofValue(inner) => {
                let v = self.eval(inner)?;
                if let Loc::Mem(_, Some(_)) = v.loc {
                    return Err("a bitfield has no size".into());
                }
                let size =
                    v.ty.size(btf).ok_or_else(|| format!("`{}` has no size", v.ty.name(btf)))?;
                Ok(number(ULONG, size))
            }
            Expr::Cast(spec, inner) => {
                let ty = resolve_type(btf, spec)?;
                let v = self.eval(inner)?;
                match ty.shape(btf) {
                    // Reading memory as another type: `(struct module)sym`.
                    Shape::Composite | Shape::Array { .. } => {
                        Ok(Value { ty, loc: Loc::Mem(v.address()?, None) })
                    }
                    Shape::Void => Err("can't cast to `void`".into()),
                    _ => Ok(Value { ty, loc: Loc::Imm(self.truncate(ty, v.scalar(self.env)?)) }),
                }
            }
            Expr::Binary(op, a, b) => self.binary(*op, a, b),
        }
    }

    /// Whether a value is true, as `if` sees it: a number or pointer that isn't 0.
    fn truth(&self, e: &Expr) -> Result<bool> {
        let v = self.eval(e)?;
        let n = v.scalar(self.env)?;
        self.promoted(v.ty)?;
        Ok(n != 0)
    }

    /// The type C computes with a value in: at least an `int`. A pointer, or an array's
    /// address, is an `unsigned long` here, as the kernel's own code would cast it.
    fn promoted(&self, ty: Ty) -> Result<Ty> {
        let btf = self.btf();
        match ty.shape(btf) {
            Shape::Ptr | Shape::Array { .. } => Ok(arith(8, false)),
            Shape::Int { size, signed, .. } | Shape::Enum { size, signed } => Ok(match size {
                ..4 => arith(4, true),
                4 | 8 => arith(size, signed),
                _ => return Err(format!("can't compute with a {size}-byte number")),
            }),
            Shape::Float { .. } => Err(format!("can't compute with `{}`", ty.name(btf))),
            _ => Err(format!("`{}` isn't a number", ty.name(btf))),
        }
    }

    /// The type C computes `a OP b` in: the wider of the two, or the unsigned one of two as
    /// wide.
    fn common(&self, a: Ty, b: Ty) -> Result<Ty> {
        let shape = |t: Ty| match t.shape(self.btf()) {
            Shape::Int { size, signed, .. } => (size, signed),
            _ => unreachable!("promoted to an integer"),
        };
        let ((wa, sa), (wb, sb)) = (shape(self.promoted(a)?), shape(self.promoted(b)?));
        Ok(match wa.cmp(&wb) {
            std::cmp::Ordering::Equal => arith(wa, sa && sb),
            std::cmp::Ordering::Greater => arith(wa, sa),
            std::cmp::Ordering::Less => arith(wb, sb),
        })
    }

    fn binary(&self, op: Op, a: &Expr, b: &Expr) -> Result<Value> {
        let btf = self.btf();
        match op {
            Op::Add | Op::Sub => return self.add(a, b, op == Op::Sub),
            // `p && p->x` doesn't look through a NULL `p`.
            Op::And | Op::Or => {
                let first = self.truth(a)?;
                let v = if first == (op == Op::Or) { first } else { self.truth(b)? };
                return Ok(number(INT, v.into()));
            }
            _ => {}
        }
        let (a, b) = (self.eval(a)?, self.eval(b)?);
        let (x, y) = (a.scalar(self.env)?, b.scalar(self.env)?);
        // A shift is in its left side's type, by a count in the right side's; the rest in
        // both sides' common type.
        let shift = matches!(op, Op::Shl | Op::Shr);
        let (ty, y_ty) = if shift {
            (self.promoted(a.ty)?, self.promoted(b.ty)?)
        } else {
            let ty = self.common(a.ty, b.ty)?;
            (ty, ty)
        };
        let signed = |t: Ty| matches!(t.shape(btf), Shape::Int { signed: true, .. });
        let (x, y) = (self.truncate(ty, x), self.truncate(y_ty, y));
        let yes = |b: bool| Ok(number(INT, b.into()));
        let less = if signed(ty) { (x as i64) < (y as i64) } else { x < y };
        let v = match op {
            Op::Mul => x.wrapping_mul(y),
            Op::Div | Op::Rem if y == 0 => return Err("division by zero".into()),
            Op::Div if signed(ty) => (x as i64).wrapping_div(y as i64) as u64,
            Op::Div => x / y,
            Op::Rem if signed(ty) => (x as i64).wrapping_rem(y as i64) as u64,
            Op::Rem => x % y,
            Op::Shl | Op::Shr => {
                let bits = 8 * ty.size(btf).expect("an integer has a size");
                if (signed(y_ty) && (y as i64) < 0) || y >= bits {
                    return Err(format!("can't shift a {bits}-bit number by {}", y as i64));
                }
                match op {
                    Op::Shl => x << y,
                    _ if signed(ty) => ((x as i64) >> y) as u64,
                    _ => x >> y,
                }
            }
            Op::Lt => return yes(less),
            Op::Le => return yes(less || x == y),
            Op::Gt => return yes(!less && x != y),
            Op::Ge => return yes(!less),
            Op::Eq => return yes(x == y),
            Op::Ne => return yes(x != y),
            Op::BitAnd => x & y,
            Op::BitXor => x ^ y,
            Op::BitOr => x | y,
            Op::Add | Op::Sub | Op::And | Op::Or => unreachable!("handled above"),
        };
        Ok(Value { ty, loc: Loc::Imm(self.truncate(ty, v)) })
    }

    /// Keeps the bits of a cast's type, as C does.
    fn truncate(&self, ty: Ty, v: u64) -> u64 {
        match ty.shape(self.btf()) {
            Shape::Int { size, signed, .. } | Shape::Enum { size, signed } if size < 8 => {
                let v = v & ((1 << (8 * size)) - 1);
                if signed { sign_extend(v, 8 * size) } else { v }
            }
            _ => v,
        }
    }

    fn add(&self, a: &Expr, b: &Expr, sub: bool) -> Result<Value> {
        let btf = self.btf();
        let (a, b) = (self.eval(a)?, self.eval(b)?);
        let decays = |v: &Value| match v.ty.shape(btf) {
            Shape::Array { elem, .. } => Some(elem),
            Shape::Ptr => Some(v.ty.pointee()),
            _ => None,
        };
        let step = |to: Ty| to.size(btf).unwrap_or(1).max(1);
        let (x, y) = (a.scalar(self.env)?, b.scalar(self.env)?);
        match (decays(&a), decays(&b)) {
            (Some(to), None) => {
                let delta = y.wrapping_mul(step(to));
                let v = if sub { x.wrapping_sub(delta) } else { x.wrapping_add(delta) };
                Ok(Value { ty: to.pointer()?, loc: Loc::Imm(v) })
            }
            (None, Some(to)) if !sub => Ok(Value {
                ty: to.pointer()?,
                loc: Loc::Imm(y.wrapping_mul(step(to)).wrapping_add(x)),
            }),
            // A ptrdiff_t.
            (Some(to), Some(_)) if sub => {
                Ok(number(LONG, (x.wrapping_sub(y) as i64 / step(to) as i64) as u64))
            }
            (None, None) => {
                let ty = self.common(a.ty, b.ty)?;
                let (x, y) = (self.truncate(ty, x), self.truncate(ty, y));
                let v = if sub { x.wrapping_sub(y) } else { x.wrapping_add(y) };
                Ok(Value { ty, loc: Loc::Imm(self.truncate(ty, v)) })
            }
            _ => Err("can't add two pointers".into()),
        }
    }

    fn deref(&self, v: Value) -> Result<Value> {
        let btf = self.btf();
        if v.ty.ptrs == 0 {
            return Err(format!("`{}` isn't a pointer", v.ty.name(btf)));
        }
        let to = v.ty.pointee();
        if matches!(to.shape(btf), Shape::Void | Shape::Func) && to.ptrs == 0 {
            return Err(format!("can't look through a `{}`; cast it", v.ty.name(btf)));
        }
        let addr = v.scalar(self.env)?;
        if addr == 0 {
            return Err("that pointer is NULL".into());
        }
        Ok(Value { ty: to, loc: Loc::Mem(addr, None) })
    }

    fn index(&self, v: Value, i: i64) -> Result<Value> {
        let btf = self.btf();
        let (elem, base) = match v.ty.shape(btf) {
            Shape::Array { elem, .. } => (elem, v.address()?),
            Shape::Ptr => (self.deref(v)?.ty, v.scalar(self.env)?),
            _ => return Err(format!("`{}` can't be indexed", v.ty.name(btf))),
        };
        let size = elem.size(btf).ok_or_else(|| format!("`{}` has no size", elem.name(btf)))?;
        Ok(Value {
            ty: elem,
            loc: Loc::Mem(base.wrapping_add((i as u64).wrapping_mul(size)), None),
        })
    }

    fn name(&self, name: &str) -> Result<Value> {
        let btf = self.btf();
        if name == "it" {
            return self.it.ok_or_else(|| {
                "`it` is the entry a filter looks at, as in tasks(it.prio < 120)".into()
            });
        }
        let Some(addr) = self.env.symbol(name) else {
            // An enum's value is an `int` in C, or as wide as its enum if that doesn't hold it.
            let (ty, value) = btf.enumerator(name).ok_or_else(|| format!("no symbol `{name}`"))?;
            let ty = match i32::try_from(value) {
                Ok(_) => arith(4, true),
                Err(_) => self.promoted(Ty { id: ty, ptrs: 0 })?,
            };
            return Ok(Value { ty, loc: Loc::Imm(value as u64) });
        };
        let ty = match (btf.var(name), GLOBALS.iter().find(|(n, _)| *n == name)) {
            (Some(id), _) => Ty::of(btf, id),
            (None, Some((_, ty))) => type_from_str(btf, ty).unwrap_or(Ty { id: 0, ptrs: 0 }),
            (None, None) => Ty { id: 0, ptrs: 0 },
        };
        Ok(Value { ty, loc: Loc::Mem(addr, None) })
    }

    fn call(&self, name: &str, args: &[Arg]) -> Result<Value> {
        let btf = self.btf();
        let expr = |i: usize| match args.get(i) {
            Some(Arg::Expr(e)) => Ok(e),
            _ => Err(format!("{name}() wants a value as argument {}", i + 1)),
        };
        let ty = |i: usize| match args.get(i) {
            Some(Arg::Type(t)) => resolve_type(btf, t),
            _ => Err(format!("{name}() wants a type as argument {}", i + 1)),
        };
        let count = |n: usize| {
            if args.len() == n {
                Ok(())
            } else {
                Err(format!("{name}() takes {n} argument{}", if n == 1 { "" } else { "s" }))
            }
        };
        match name {
            "task" => {
                count(1)?;
                let task = match expr(0)? {
                    Expr::Str(comm) => self.task_named(comm)?,
                    e => {
                        let pid = self.eval(e)?.scalar(self.env)? as i32;
                        self.env
                            .tasks()?
                            .into_iter()
                            .find(|t| t.pid == pid)
                            .ok_or_else(|| format!("no process with PID {pid}"))?
                    }
                };
                let ty =
                    btf.composite("task_struct").ok_or("the kernel's BTF has no task_struct")?;
                Ok(Value { ty: Ty { id: ty, ptrs: 0 }, loc: Loc::Mem(task.addr, None) })
            }
            "per_cpu" => {
                count(2)?;
                let v = self.eval(expr(0)?)?;
                let cpu = self.eval(expr(1)?)?.scalar(self.env)?;
                if let Some(n) = self.env.symbol("nr_cpu_ids") {
                    let mut b = [0; 4];
                    self.env.read(n, &mut b)?;
                    let n = u32::from_le_bytes(b);
                    if cpu >= n.into() {
                        return Err(format!("CPU {cpu} doesn't exist; the guest has {n}"));
                    }
                }
                let offset = match self.env.symbol("__per_cpu_offset") {
                    Some(table) => read_u64(self.env, table + 8 * cpu)?,
                    None => 0,
                };
                Ok(Value { ty: v.ty, loc: Loc::Mem(v.address()?.wrapping_add(offset), None) })
            }
            "container_of" => {
                count(3)?;
                let ptr = self.eval(expr(0)?)?.scalar(self.env)?;
                let ty = ty(1)?;
                let path = member_path(expr(2)?)
                    .ok_or_else(|| format!("{name}()'s third argument is a member's name"))?;
                let offset = path_offset(btf, ty, &path)?;
                Ok(Value { ty, loc: Loc::Mem(ptr.wrapping_sub(offset), None) })
            }
            "offsetof" => {
                count(2)?;
                let ty = ty(0)?;
                if ty.ptrs > 0 || ty.shape(btf) != Shape::Composite {
                    return Err(format!("{name}()'s first argument is a struct"));
                }
                let path = member_path(expr(1)?)
                    .ok_or_else(|| format!("{name}()'s second argument is a member's name"))?;
                Ok(number(ULONG, path_offset(btf, ty, &path)?))
            }
            "list" | "tasks" => Err(format!("{name}() is a page of its own, not a value")),
            _ => Err(format!("no function `{name}`")),
        }
    }

    fn task_named(&self, comm: &str) -> Result<Task> {
        let tasks = self.env.tasks()?;
        let mut found = tasks.into_iter().filter(|t| t.comm == comm);
        match (found.next(), found.next()) {
            (Some(t), None) => Ok(t),
            (None, _) => Err(format!("no process `{comm}`")),
            (Some(a), Some(b)) => Err(format!(
                "more than one process is `{comm}` (PIDs {}, {}...); use task(PID)",
                a.pid, b.pid
            )),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Showing values

/// What a browser shows for one expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// The expression.
    pub title: String,
    /// What it is: `struct task_struct at 0xffff888003a1c000`.
    pub what: String,
    pub lines: Vec<Line>,
}

/// One line of a page: a member, an element or the value itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub name: String,
    pub ty: String,
    pub value: String,
    /// The expression of the page this line leads to, if any.
    pub link: Option<String>,
    /// The expression of what the line shows, to watch it by (see `watched`), if it's in
    /// memory.
    pub watch: Option<String>,
}

impl Page {
    /// The page as text, one line per member, for `monitor browse`.
    pub fn text(&self) -> String {
        let mut out = format!("{} = {}\n", self.title, self.what);
        let width = |f: fn(&Line) -> &str, cap| {
            self.lines.iter().map(|l| f(l).chars().count()).max().unwrap_or(0).min(cap)
        };
        let (name_w, ty_w) = (width(|l| &l.name, 28), width(|l| &l.ty, 32));
        for l in &self.lines {
            let mark = if l.link.is_some() { " >" } else { "" };
            let _ = writeln!(out, "  {:name_w$}  {:ty_w$}  {}{mark}", l.name, l.ty, l.value);
        }
        out
    }
}

/// How an expression's text continues with a member or an element.
struct Path {
    text: String,
    /// `.` after a struct, `->` after the pointer to one.
    member: &'static str,
}

impl Path {
    fn member(&self, name: &str) -> String {
        format!("{}{}{name}", self.text, self.member)
    }

    fn index(&self, i: usize) -> String {
        format!("{}[{i}]", self.text)
    }
}

/// The text of a value for one line, and whether it can be opened as a page.
fn show(env: &dyn Env, v: &Value) -> (String, bool) {
    let btf = env.btf();
    match show_inner(env, v, 0) {
        Ok(text) => {
            let opens = match v.ty.shape(btf) {
                Shape::Composite => true,
                Shape::Array { elem, .. } => !elem.is_char(btf),
                Shape::Ptr => {
                    let to = v.ty.pointee();
                    !matches!(to.shape(btf), Shape::Void | Shape::Func) || to.ptrs > 0
                }
                _ => false,
            } && !(v.ty.ptrs > 0 && v.scalar(env).is_ok_and(|p| p == 0));
            (text, opens)
        }
        Err(e) => (format!("<{e}>"), false),
    }
}

fn show_inner(env: &dyn Env, v: &Value, depth: u32) -> Result<String> {
    let btf = env.btf();
    match v.ty.shape(btf) {
        Shape::Void => {
            let addr = v.address()?;
            let bytes = read_bytes(env, addr, 16)?;
            Ok(format!("no type in BTF; cast it. {}", hex(&bytes)))
        }
        Shape::Func => Ok(format!("function at {:#x}", v.address()?)),
        Shape::Ptr => {
            let p = v.scalar(env)?;
            if p == 0 {
                return Ok("NULL".into());
            }
            let to = v.ty.pointee();
            let mut text = format!("{p:#x}");
            if let Some(sym) = env.symbolize(p) {
                let _ = write!(text, " <{sym}>");
            } else if to.is_char(btf)
                && let Some(s) = read_string(env, p, MAX_STRING)
            {
                let _ = write!(text, " {s}");
            }
            Ok(text)
        }
        Shape::Int { bool: true, .. } => Ok((v.scalar(env)? != 0).to_string()),
        Shape::Int { size: 1, char: true, .. } => {
            let c = v.scalar(env)? as u8;
            Ok(if c.is_ascii_graphic() || c == b' ' {
                format!("{} '{}'", c as i8, c as char)
            } else {
                (c as i8).to_string()
            })
        }
        Shape::Int { signed: true, .. } => Ok((v.scalar(env)? as i64).to_string()),
        Shape::Int { .. } => {
            let n = v.scalar(env)?;
            Ok(match n {
                // An address, or bits: no use in decimal.
                0x1_0000_0000_0000.. => format!("{n:#x}"),
                0x1_0000.. => format!("{n} ({n:#x})"),
                _ => n.to_string(),
            })
        }
        Shape::Enum { .. } => {
            let n = v.scalar(env)?;
            let n = n as i64;
            Ok(match btf.enum_name(v.ty.id, n) {
                Some(name) => name.to_owned(),
                None => n.to_string(),
            })
        }
        Shape::Float { size } => {
            let bits = v.scalar(env)?;
            Ok(match size {
                4 => f32::from_bits(bits as u32).to_string(),
                8 => f64::from_bits(bits).to_string(),
                _ => format!("{bits:#x}"),
            })
        }
        Shape::Array { elem, len } => {
            let addr = v.address()?;
            if elem.is_char(btf) {
                let bytes = read_bytes(env, addr, (len as usize).min(MAX_STRING * 4))?;
                let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
                return Ok(quote(&bytes[..end], end < len as usize));
            }
            if depth >= SUMMARY_DEPTH {
                return Ok(format!("[{len}]"));
            }
            let shown = (len as usize).min(SUMMARY_MEMBERS);
            let size = elem.size(btf).unwrap_or(0);
            let mut items = Vec::new();
            for i in 0..shown {
                let e = Value { ty: elem, loc: Loc::Mem(addr + i as u64 * size, None) };
                items.push(show_inner(env, &e, depth + 1).unwrap_or_else(|e| format!("<{e}>")));
            }
            let more = if shown < len as usize { ", ..." } else { "" };
            Ok(format!("[{len}] {{{}{more}}}", items.join(", ")))
        }
        Shape::Composite => {
            let addr = v.address()?;
            read_bytes(env, addr, 1)?;
            let fields = flat_members(btf, v.ty.id, addr);
            if depth >= SUMMARY_DEPTH || fields.len() > SUMMARY_MEMBERS {
                return Ok("{...}".into());
            }
            let parts: Vec<String> = fields
                .iter()
                .map(|(name, m)| {
                    let shown = show_inner(env, m, depth + 1).unwrap_or_else(|e| format!("<{e}>"));
                    format!("{name}={shown}")
                })
                .collect();
            Ok(format!("{{{}}}", parts.join(", ")))
        }
    }
}

/// A struct's or union's members as C names them, the members of anonymous ones included.
fn flat_members(btf: &Btf, id: TypeId, base: u64) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    flatten(btf, id, base, 0, 0, &mut out);
    out
}

fn flatten(
    btf: &Btf,
    id: TypeId,
    base: u64,
    bit_base: u64,
    depth: u32,
    out: &mut Vec<(String, Value)>,
) {
    let Some(members) = btf.members(id) else { return };
    for m in members {
        let bits = bit_base + u64::from(m.bit_offset);
        let name = btf.member_name(m);
        if name.is_empty() && depth < 16 && btf.members(m.ty).is_some() {
            flatten(btf, m.ty, base, bits, depth + 1, out);
        } else {
            out.push((name.to_owned(), member_at(btf, base, bits, m.bit_size, m.ty)));
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
}

/// Bytes as a C string: printable ASCII as it is, the rest escaped.
fn quote(bytes: &[u8], complete: bool) -> String {
    let mut s = String::from("\"");
    for &b in bytes {
        match b {
            b'"' => s.push_str("\\\""),
            b'\\' => s.push_str("\\\\"),
            b'\n' => s.push_str("\\n"),
            b'\t' => s.push_str("\\t"),
            0x20..=0x7e => s.push(b as char),
            _ => {
                let _ = write!(s, "\\x{b:02x}");
            }
        }
    }
    s.push('"');
    if !complete {
        s.push_str("...");
    }
    s
}

fn read_string(env: &dyn Env, addr: u64, max: usize) -> Option<String> {
    let mut out = Vec::new();
    let mut at = addr;
    while out.len() < max {
        let n = (0x1000 - (at & 0xfff) as usize).min(max - out.len());
        // Up to the first byte that isn't there, for a string that ends just before it.
        let chunk = read_bytes(env, at, n).ok().or_else(|| {
            let bytes: Vec<u8> = (0..n as u64)
                .map_while(|i| read_bytes(env, at + i, 1).ok())
                .map(|b| b[0])
                .collect();
            (!bytes.is_empty() && bytes.contains(&0)).then_some(bytes)
        })?;
        if let Some(end) = chunk.iter().position(|&b| b == 0) {
            out.extend_from_slice(&chunk[..end]);
            return Some(quote(&out, true));
        }
        out.extend_from_slice(&chunk);
        at += n as u64;
    }
    Some(quote(&out, false))
}

/// Opens the page for an expression; with nothing, the list of processes.
pub fn page(env: &dyn Env, text: &str) -> Result<Page> {
    let text = text.trim();
    if text.is_empty() {
        return tasks_page(env, "tasks()", None);
    }
    let btf = env.btf();
    let expr = parse(btf, text)?;
    match &expr {
        Expr::Call(name, args) if name == "tasks" => {
            return match &args[..] {
                [] => tasks_page(env, text, None),
                [Arg::Expr(filter)] => tasks_page(env, text, Some(filter)),
                _ => Err("tasks() takes a filter or nothing, as in tasks(it.prio < 120)".into()),
            };
        }
        Expr::Call(name, args) if name == "list" => return list_page(env, text, args),
        _ => {}
    }
    let eval = Eval::new(env);
    let mut v = eval.eval(&expr)?;
    let paren = if expr.is_postfix() { text.to_owned() } else { format!("({text})") };
    let mut base = Path { text: paren, member: "." };
    let mut what = String::new();
    // A pointer shows what it points to; the line shows the pointer itself.
    if v.ty.ptrs > 0 {
        let to = v.ty.pointee();
        let opens = !matches!(to.shape(btf), Shape::Void | Shape::Func) || to.ptrs > 0;
        let p = v.scalar(env)?;
        if opens && p != 0 {
            let _ = write!(what, "{} {p:#x} -> ", v.ty.name(btf));
            v = Value { ty: to, loc: Loc::Mem(p, None) };
            if to.shape(btf) == Shape::Composite {
                base.member = "->";
            } else {
                base.text = format!("(*{text})");
            }
        }
    }
    let _ = write!(what, "{}", v.ty.name(btf));
    if let Loc::Mem(addr, None) = v.loc {
        let _ = write!(what, " at {addr:#x}");
        if let Some(sym) = env.symbolize(addr) {
            let _ = write!(what, " <{sym}>");
        }
    }
    let line = |name: String, v: &Value, link: String| {
        let (value, opens) = show(env, v);
        let watch = Some(link.clone());
        Line { name, ty: v.ty.name(btf), value, link: opens.then_some(link), watch }
    };
    let lines = match v.ty.shape(btf) {
        Shape::Composite => flat_members(btf, v.ty.id, v.address()?)
            .into_iter()
            .map(|(name, m)| {
                let link = base.member(&name);
                line(name, &m, link)
            })
            .collect(),
        Shape::Array { elem, len } if !elem.is_char(btf) => {
            let size = elem.size(btf).ok_or_else(|| format!("`{}` has no size", elem.name(btf)))?;
            let addr = v.address()?;
            let mut lines: Vec<Line> = (0..(len as usize).min(MAX_LINES))
                .map(|i| {
                    let e = Value { ty: elem, loc: Loc::Mem(addr + i as u64 * size, None) };
                    line(format!("[{i}]"), &e, base.index(i))
                })
                .collect();
            if len as usize > MAX_LINES {
                lines.push(Line {
                    name: "...".into(),
                    ty: String::new(),
                    value: format!("{} more", len as usize - MAX_LINES),
                    link: None,
                    watch: None,
                });
            }
            lines
        }
        _ => {
            let (value, _) = show(env, &v);
            let watch = matches!(v.loc, Loc::Mem(..)).then(|| base.text.clone());
            vec![Line { name: String::new(), ty: v.ty.name(btf), value, link: None, watch }]
        }
    };
    Ok(Page { title: text.to_owned(), what, lines })
}

/// The value of an expression on one line, for `monitor print`.
pub fn print(env: &dyn Env, text: &str) -> Result<String> {
    let btf = env.btf();
    let v = Eval::new(env).eval(&parse(btf, text)?)?;
    Ok(format!("({}) {}", v.ty.name(btf), show_inner(env, &v, 0)?))
}

// ---------------------------------------------------------------------------------------------
// Watches

/// The most bytes one watch covers.
pub const MAX_WATCH: u64 = 1 << 16;

/// A value in kernel memory under a watch (see `lens`), to say what the writes to it change.
#[derive(Debug, Clone)]
pub struct Watched {
    value: Value,
    /// Where its bytes are; a bitfield's are the bytes it's in.
    pub addr: u64,
    pub len: u64,
    /// What it is: `int at 0xffff888003a1c4d8`.
    pub what: String,
}

/// What one write to a watched value changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The member or element written, as a path from the watched value (`se.vruntime`,
    /// `[3].counter`), or nothing for the value itself.
    pub place: String,
    pub old: String,
    pub new: String,
}

/// The bytes a value takes up in memory: where they start, and how many.
fn extent(btf: &Btf, v: &Value) -> Option<(u64, u64)> {
    match v.loc {
        Loc::Mem(addr, None) => Some((addr, v.ty.size(btf)?)),
        Loc::Mem(addr, Some((bit, bits))) => Some((addr, u64::from(bit + bits).div_ceil(8))),
        Loc::Imm(_) => None,
    }
}

/// What an expression names, to watch.
pub fn watched(env: &dyn Env, text: &str) -> Result<Watched> {
    let btf = env.btf();
    let v = Eval::new(env).eval(&parse(btf, text)?)?;
    if let Loc::Imm(_) = v.loc {
        return Err("that value isn't in memory, so nothing writes it".into());
    }
    let name = v.ty.name(btf);
    let (addr, len) = extent(btf, &v)
        .filter(|&(_, n)| n > 0)
        .ok_or_else(|| format!("`{name}` has no size to watch"))?;
    if len > MAX_WATCH {
        return Err(format!("`{name}` is {len} bytes; a watch covers at most {MAX_WATCH}"));
    }
    let mut what = format!("{name} at {addr:#x}");
    if let Some(sym) = env.symbolize(addr) {
        let _ = write!(what, " <{sym}>");
    }
    Ok(Watched { value: v, addr, len, what })
}

/// The kernel's memory with a write's bytes in place of what's there now.
struct Patched<'a> {
    env: &'a dyn Env,
    at: u64,
    bytes: &'a [u8],
}

impl Env for Patched<'_> {
    fn btf(&self) -> &Btf {
        self.env.btf()
    }

    fn read(&self, va: u64, buf: &mut [u8]) -> Result<()> {
        self.env.read(va, buf)?;
        for (i, b) in buf.iter_mut().enumerate() {
            let at = va.wrapping_add(i as u64).wrapping_sub(self.at);
            if let Some(&patched) = usize::try_from(at).ok().and_then(|at| self.bytes.get(at)) {
                *b = patched;
            }
        }
        Ok(())
    }

    fn symbol(&self, name: &str) -> Option<u64> {
        self.env.symbol(name)
    }

    fn symbolize(&self, addr: u64) -> Option<String> {
        self.env.symbolize(addr)
    }

    fn tasks(&self) -> Result<Vec<Task>> {
        self.env.tasks()
    }
}

impl Watched {
    /// What a write of `new` over `old` at `at` changed: the smallest member or element that
    /// holds all of it, before and after, the rest of it read from memory as it is now.
    pub fn change(&self, env: &dyn Env, at: u64, old: &[u8], new: &[u8]) -> Change {
        let btf = env.btf();
        let end = at.saturating_add(new.len() as u64);
        let holds = |v: &Value| extent(btf, v).is_some_and(|(a, n)| a <= at && end <= a + n);
        let mut place = String::new();
        let mut v = self.value;
        for _ in 0..MAX_EXPR {
            let inner = match (v.ty.shape(btf), v.loc) {
                (Shape::Composite, Loc::Mem(addr, None)) => {
                    flat_members(btf, v.ty.id, addr).into_iter().find(|(_, m)| holds(m))
                }
                (Shape::Array { elem, len }, Loc::Mem(addr, None)) if !elem.is_char(btf) => {
                    elem.size(btf).filter(|&n| n > 0).and_then(|size| {
                        let i = at.checked_sub(addr)? / size;
                        let e = Value { ty: elem, loc: Loc::Mem(addr + i * size, None) };
                        (i < u64::from(len) && holds(&e)).then(|| (format!("[{i}]"), e))
                    })
                }
                _ => None,
            };
            let Some((name, m)) = inner else { break };
            if !place.is_empty() && !name.starts_with('[') {
                place.push('.');
            }
            place.push_str(&name);
            v = m;
        }
        let show = |bytes: &[u8]| {
            let patched = Patched { env, at, bytes };
            show_inner(&patched, &v, 0).unwrap_or_else(|e| format!("<{e}>"))
        };
        let (old_text, new_text) = (show(old), show(new));
        // Too big a struct to sum up: the bytes written, and where.
        if old_text == "{...}" {
            let start = extent(btf, &v).map_or(0, |(a, _)| a);
            let _ = write!(place, "+{:#x}", at.wrapping_sub(start));
            let shown = |bytes: &[u8]| {
                let more = bytes.len() > MAX_SHOWN;
                let text = hex(&bytes[..bytes.len().min(MAX_SHOWN)]);
                if more { format!("{text} ... ({} bytes)", bytes.len()) } else { text }
            };
            return Change { place, old: shown(old), new: shown(new) };
        }
        Change { place, old: old_text, new: new_text }
    }
}

/// The entries a page's filter keeps: those it's true for, `it` being the entry.
struct Filter<'a> {
    expr: Option<&'a Expr>,
    checked: usize,
    kept: usize,
    failed: usize,
    first_error: Option<String>,
}

impl<'a> Filter<'a> {
    fn new(expr: Option<&'a Expr>) -> Self {
        Filter { expr, checked: 0, kept: 0, failed: 0, first_error: None }
    }

    /// Whether to show an entry. One the filter can't be worked out for isn't shown.
    fn keeps(&mut self, env: &dyn Env, it: Value) -> bool {
        self.checked += 1;
        let keep = match self.expr {
            None => true,
            Some(e) => match (Eval { env, it: Some(it) }).truth(e) {
                Ok(keep) => keep,
                Err(e) => {
                    self.failed += 1;
                    self.first_error.get_or_insert(e);
                    false
                }
            },
        };
        self.kept += usize::from(keep);
        keep
    }

    /// How many of how many `things` it kept, and why it couldn't check any it didn't. A filter
    /// that couldn't check any of them is wrong, as `it.nope` would be.
    fn what(self, things: &str) -> Result<String> {
        if self.expr.is_none() {
            return Ok(format!("{} {things}", self.checked));
        }
        let mut what = format!("{} of {} {things}", self.kept, self.checked);
        if let Some(e) = self.first_error {
            if self.failed == self.checked {
                return Err(e);
            }
            let _ = write!(what, "; the filter failed on {}: {e}", self.failed);
        }
        Ok(what)
    }
}

fn tasks_page(env: &dyn Env, title: &str, filter: Option<&Expr>) -> Result<Page> {
    let btf = env.btf();
    let task_struct = btf.composite("task_struct").ok_or("the kernel's BTF has no task_struct")?;
    let mut filter = Filter::new(filter);
    let lines = env
        .tasks()?
        .iter()
        .filter(|t| {
            let it = Value { ty: Ty { id: task_struct, ptrs: 0 }, loc: Loc::Mem(t.addr, None) };
            filter.keeps(env, it)
        })
        .map(|t| Line {
            name: t.pid.to_string(),
            ty: "struct task_struct".into(),
            value: if t.kernel_thread { format!("[{}]", t.comm) } else { t.comm.clone() },
            link: Some(format!("task({})", t.pid)),
            watch: None,
        })
        .collect();
    Ok(Page { title: title.into(), what: filter.what("processes and kernel threads")?, lines })
}

/// Members whose value names a list entry on its line, in the order to show them.
const LABELS: [&str; 5] = ["pid", "comm", "name", "s_id", "i_ino"];

fn list_page(env: &dyn Env, title: &str, args: &[Arg]) -> Result<Page> {
    let btf = env.btf();
    let eval = Eval::new(env);
    let (head, spec, member, filter) = match args {
        [Arg::Expr(head), Arg::Type(spec), Arg::Expr(member)] => (head, spec, member, None),
        [Arg::Expr(head), Arg::Type(spec), Arg::Expr(member), Arg::Expr(filter)] => {
            (head, spec, member, Some(filter))
        }
        _ => {
            return Err("list() takes the list's head, the type of its entries, their member \
                        and a filter if any, as in list(init_task.tasks, struct task_struct, \
                        tasks, it.pid > 1)"
                .into());
        }
    };
    let mut filter = Filter::new(filter);
    let mut head = eval.eval(head)?;
    if head.ty.ptrs > 0 {
        head = eval.deref(head)?;
    }
    let head = head.address()?;
    let ty = resolve_type(btf, spec)?;
    if ty.ptrs > 0 || ty.shape(btf) != Shape::Composite {
        return Err("list()'s entries are a struct".into());
    }
    let path = member_path(member).ok_or("list()'s third argument is a member's name")?;
    let offset = path_offset(btf, ty, &path)?;
    let ty_name = ty.name(btf);
    let mut lines = Vec::new();
    let mut link = read_u64(env, head)?;
    let mut walked = 0;
    while link != head && walked < MAX_LINES {
        let entry = link.wrapping_sub(offset);
        if filter.keeps(env, Value { ty, loc: Loc::Mem(entry, None) }) {
            let fields = flat_members(btf, ty.id, entry);
            let label: Vec<String> = LABELS
                .iter()
                .filter_map(|want| fields.iter().find(|(name, _)| name == want))
                .map(|(name, v)| format!("{name}={}", show(env, v).0))
                .collect();
            lines.push(Line {
                name: format!("[{walked}]"),
                ty: ty_name.clone(),
                value: if label.is_empty() { format!("{entry:#x}") } else { label.join(" ") },
                link: Some(format!("*({ty_name} *){entry:#x}")),
                watch: None,
            });
        }
        walked += 1;
        link = match read_u64(env, link) {
            Ok(next) => next,
            Err(e) => {
                lines.push(Line {
                    name: "...".into(),
                    ty: String::new(),
                    value: format!("<{e}>"),
                    link: None,
                    watch: None,
                });
                break;
            }
        };
    }
    let what = filter.what(&format!("{ty_name}s on the list at {head:#x}"))?;
    Ok(Page { title: title.into(), what, lines })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vmi::btf::tests::{blob, info};
    use crate::vmi::btf::{
        KIND_ARRAY, KIND_ENUM, KIND_INT, KIND_PTR, KIND_STRUCT, KIND_TYPEDEF, KIND_UNION, KIND_VAR,
    };
    use std::collections::HashMap;

    /// A little kernel: one task_struct-like struct, in memory at 0x1000 and 0x2000, on a list.
    struct Fake {
        btf: Btf,
        mem: HashMap<u64, u8>,
        syms: Vec<(&'static str, u64)>,
    }

    impl Env for Fake {
        fn btf(&self) -> &Btf {
            &self.btf
        }
        fn read(&self, va: u64, buf: &mut [u8]) -> Result<()> {
            for (i, b) in buf.iter_mut().enumerate() {
                let at = va + i as u64;
                *b = *self.mem.get(&at).ok_or(format!("kernel address {at:#x} isn't mapped"))?;
            }
            Ok(())
        }
        fn symbol(&self, name: &str) -> Option<u64> {
            self.syms.iter().find(|(n, _)| *n == name).map(|&(_, a)| a)
        }
        fn symbolize(&self, addr: u64) -> Option<String> {
            self.syms.iter().find(|&&(_, a)| a == addr).map(|(n, _)| n.to_string())
        }
        fn tasks(&self) -> Result<Vec<Task>> {
            Ok([(0x1000, 1, "init"), (0x2000, 7, "sh")]
                .map(|(addr, pid, comm)| Task {
                    addr,
                    pid,
                    tgid: pid,
                    ppid: 0,
                    uid: 0,
                    state: 'S',
                    comm: comm.into(),
                    kernel_thread: false,
                    mm: 0,
                })
                .to_vec())
        }
    }

    impl Fake {
        fn put(&mut self, at: u64, bytes: &[u8]) {
            for (i, &b) in bytes.iter().enumerate() {
                self.mem.insert(at + i as u64, b);
            }
        }
    }

    fn member(name: u32, ty: u32, bit_offset: u32) -> [u32; 3] {
        [name, ty, bit_offset]
    }

    fn fake() -> Fake {
        // String offsets.
        let names = [
            "",
            "int",
            "char",
            "task_struct",
            "pid",
            "comm",
            "tasks",
            "list_head",
            "next",
            "prev",
            "state",
            "TASK_RUNNING",
            "TASK_STOPPED",
            "flags",
            "u64",
            "parent",
            "counter",
            "usage",
            "atomic_t",
            "runqueues",
            "nr",
            "long unsigned int",
        ];
        let mut strings = Vec::new();
        let mut at = HashMap::new();
        for n in names {
            at.insert(n, strings.len() as u32);
            strings.extend_from_slice(n.as_bytes());
            strings.push(0);
        }
        let s = |n: &str| at[n];
        let types = [
            vec![s("int"), info(KIND_INT, 0), 4, 1 << 24 | 32], // 1: int (signed)
            vec![s("char"), info(KIND_INT, 0), 1, 3 << 24 | 8], // 2: char
            vec![0, info(KIND_ARRAY, 0), 0, 2, 1, 8],           // 3: char[8]
            vec![s("list_head"), info(KIND_STRUCT, 2), 16, s("next"), 5, 0, s("prev"), 5, 64], // 4
            vec![0, info(KIND_PTR, 0), 4],                      // 5: struct list_head *
            vec![s("state"), info(KIND_ENUM, 2), 4, s("TASK_RUNNING"), 0, s("TASK_STOPPED"), 4], // 6
            vec![s("long unsigned int"), info(KIND_INT, 0), 8, 64], // 7
            vec![s("u64"), info(KIND_TYPEDEF, 0), 7],               // 8: u64
            [
                vec![s("task_struct"), info(KIND_STRUCT, 7) | 1 << 31, 64],
                member(s("pid"), 1, 0).to_vec(),
                member(s("comm"), 3, 32).to_vec(),
                member(s("tasks"), 4, 128).to_vec(),
                member(s("state"), 6, 256).to_vec(),
                member(s("flags"), 1, 3 << 24 | 288).to_vec(), // int flags:3 at bit 288
                member(s("parent"), 10, 320).to_vec(),
                member(0, 12, 384).to_vec(), // anonymous union at byte 48
            ]
            .concat(), // 9
            vec![0, info(KIND_PTR, 0), 9],                          // 10: struct task_struct *
            vec![s("atomic_t"), info(KIND_STRUCT, 1), 4, s("counter"), 1, 0], // 11
            vec![0, info(KIND_UNION, 2), 16, s("usage"), 11, 0, s("nr"), 8, 64], // 12
            vec![s("runqueues"), info(KIND_VAR, 0), 1, 1],          // 13: int runqueues (per-CPU)
        ];
        let btf = Btf::parse(&blob(&types, &strings, 0)).unwrap();
        let mut f = Fake {
            btf,
            mem: HashMap::new(),
            syms: vec![
                ("init_task", 0x1000),
                ("runqueues", 0x40),
                ("__per_cpu_offset", 0x3000),
                ("nr_cpu_ids", 0x3100),
            ],
        };
        let head = 0x1000 + 16;
        for (addr, pid, comm, next, prev, state, flags, parent) in [
            (0x1000u64, 1i32, &b"init\0\0\0\0"[..], 0x2000 + 16, 0x2000 + 16, 0, 5u8, 0x1000u64),
            (0x2000, 7, b"sh\0\0\0\0\0\0", head, head, 4, 2, 0x1000),
        ] {
            f.put(addr, &[0; 64]);
            f.put(addr, &pid.to_le_bytes());
            f.put(addr + 4, comm);
            f.put(addr + 16, &(next as u64).to_le_bytes());
            f.put(addr + 24, &(prev as u64).to_le_bytes());
            f.put(addr + 32, &(state as u32).to_le_bytes());
            f.put(addr + 36, &[flags | 0xf8]); // bits above the bitfield's three stay out
            f.put(addr + 40, &parent.to_le_bytes());
            f.put(addr + 48, &(pid as u32 * 10).to_le_bytes());
            f.put(addr + 56, &0x1_0000_0000u64.to_le_bytes());
        }
        f.put(0x3000, &[0x00, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x50, 0, 0, 0, 0, 0, 0]); // CPU 1 at +0x5000
        f.put(0x3100, &2u32.to_le_bytes());
        f.put(0x40, &11i32.to_le_bytes());
        f.put(0x5040, &(-3i32).to_le_bytes());
        f
    }

    fn p(f: &Fake, e: &str) -> String {
        print(f, e).unwrap_or_else(|e| format!("error: {e}"))
    }

    #[test]
    fn evaluates_c_expressions() {
        let f = fake();
        assert_eq!(p(&f, "init_task.pid"), "(int) 1");
        assert_eq!(p(&f, "init_task.comm"), "(char [8]) \"init\"");
        assert_eq!(p(&f, "task(7).state"), "(enum state) TASK_STOPPED");
        assert_eq!(p(&f, "task(\"sh\")->parent->comm"), "(char [8]) \"init\"");
        assert_eq!(p(&f, "init_task.flags"), "(int) -3", "a signed 3-bit field of 0b101");
        assert_eq!(p(&f, "task(7).flags"), "(int) 2");
        assert_eq!(p(&f, "init_task.usage.counter"), "(int) 10", "through the anonymous union");
        assert_eq!(p(&f, "task(7).nr"), "(u64) 4294967296 (0x100000000)");
        assert_eq!(p(&f, "init_task.usage"), "(struct atomic_t) {counter=10}");
        assert_eq!(p(&f, "init_task.tasks"), "(struct list_head) {next=0x2010, prev=0x2010}");
        assert_eq!(p(&f, "&init_task"), "(struct task_struct *) 0x1000 <init_task>");
        assert_eq!(p(&f, "*&init_task.pid"), "(int) 1");
        assert_eq!(p(&f, "&init_task.comm[2]"), "(char *) 0x1006 \"it\"");
        assert_eq!(p(&f, "init_task.comm[1]"), "(char) 110 'n'");
        assert_eq!(p(&f, "(struct task_struct *)0x2000 + 1"), "(struct task_struct *) 0x2040");
        assert_eq!(p(&f, "&task(7) - &init_task"), "(long) 64");
        assert_eq!(p(&f, "(u64)-1"), "(u64) 0xffffffffffffffff");
        assert_eq!(p(&f, "(unsigned long)init_task.pid + 0x10"), "(unsigned long) 17");
        assert_eq!(
            p(&f, "container_of(init_task.tasks.next, struct task_struct, tasks)->pid"),
            "(int) 7"
        );
        assert_eq!(p(&f, "per_cpu(runqueues, 0)"), "(int) 11");
        assert_eq!(p(&f, "per_cpu(runqueues, 1)"), "(int) -3");
        assert_eq!(p(&f, "-(1 + 2) - 1"), "(int) -4");
        assert_eq!(p(&f, "(int)0x1ffffffff"), "(int) -1");
    }

    #[test]
    fn computes_as_c_does() {
        let f = fake();
        for (expr, value) in [
            ("1 + 2 * 3", "(int) 7"),
            ("(1 + 2) * 3", "(int) 9"),
            ("7 / 2", "(int) 3"),
            ("-7 / 2", "(int) -3"),
            ("-7 % 2", "(int) -1"),
            ("1 << 4 | 1", "(int) 17"),
            ("0xff & ~0xf", "(int) 240"),
            ("1 ^ 3", "(int) 2"),
            ("-8 >> 1", "(int) -4"),
            ("10 - 2 - 3", "(int) 5"),
            ("1 + 2 == 3 && 2 < 1 || 4 >= 4", "(int) 1"),
            // A number's type is C's: the first of int, unsigned int, long and unsigned long
            // that holds it, as its suffix allows.
            ("0xffffffff", "(unsigned int) 4294967295 (0xffffffff)"),
            ("4294967295", "(long) 4294967295"),
            ("0x7fffffff + 1", "(int) -2147483648"),
            ("1ul << 63", "(unsigned long) 0x8000000000000000"),
            ("0u - 1", "(unsigned int) 4294967295 (0xffffffff)"),
            ("'k'", "(int) 107"),
            ("'\\n' + 0", "(int) 10"),
            // C's usual arithmetic conversions: -1 is unsigned beside an unsigned of its
            // width, and stays -1 beside a narrower one.
            ("-1 < 0", "(int) 1"),
            ("-1 < 0u", "(int) 0"),
            ("-1L < 0u", "(int) 1"),
            ("-1 < (u64)0", "(int) 0"),
            ("task(7).nr >> 32", "(unsigned long) 1"),
            ("task(7).pid > init_task.pid", "(int) 1"),
            ("init_task.flags < 0", "(int) 1"),
            ("task(7).state == 4", "(int) 1"),
            ("TASK_STOPPED", "(int) 4"),
            ("TASK_STOPPED + 1", "(int) 5"),
            ("init_task.comm[0] == 'i'", "(int) 1"),
            ("&init_task == &task(1)", "(int) 1"),
            ("task(7).parent != 0", "(int) 1"),
            ("!init_task.pid", "(int) 0"),
            ("!!task(7).parent", "(int) 1"),
            // `&&` and `||` don't evaluate what they needn't.
            ("(struct task_struct *)0 && ((struct task_struct *)0)->pid", "(int) 0"),
            ("1 || *(int *)0", "(int) 1"),
            ("sizeof(struct task_struct)", "(unsigned long) 64"),
            ("sizeof init_task.comm", "(unsigned long) 8"),
            ("sizeof(init_task.pid) * 2", "(unsigned long) 8"),
            ("sizeof(u64) + sizeof(int *)", "(unsigned long) 16"),
            ("sizeof(struct list_head) + sizeof init_task", "(unsigned long) 80"),
            ("offsetof(struct task_struct, usage.counter)", "(unsigned long) 48"),
            ("offsetof(struct task_struct, tasks.next)", "(unsigned long) 16"),
        ] {
            assert_eq!(p(&f, expr), value, "{expr}");
        }
    }

    #[test]
    fn explains_what_is_wrong() {
        let f = fake();
        for (expr, error) in [
            ("per_cpu(runqueues, 2)", "CPU 2 doesn't exist; the guest has 2"),
            ("init_task.nope", "`struct task_struct` has no member `nope`"),
            ("&init_task.flags", "a bitfield has no address"),
            ("task(99)", "no process with PID 99"),
            ("task(\"nobody\")", "no process `nobody`"),
            ("nosuch", "no symbol `nosuch`"),
            ("init_task.pid.x", "`int` has no members"),
            ("*init_task.pid", "`int` isn't a pointer"),
            ("(struct nope *)0", "the kernel's BTF has no `struct nope`"),
            ("init_task +", "expected a value at the end"),
            ("init_task)", "unexpected `)`"),
            ("((struct task_struct *)0)->pid", "that pointer is NULL"),
            ("*(struct task_struct *)0x9000", "kernel address 0x9000 isn't mapped"),
            ("init_task @", "unexpected `@`"),
            ("init_task.pid = 1", "unexpected `=`; compare with `==`"),
            ("1z", "bad number `1z`"),
            ("1uu", "bad number `1uu`"),
            ("''", "a character is one ASCII character in quotes, as in 'k'"),
            ("'ab'", "a character is one ASCII character in quotes, as in 'k'"),
            ("1 / 0", "division by zero"),
            ("1 % (init_task.pid - 1)", "division by zero"),
            ("1 << 32", "can't shift a 32-bit number by 32"),
            ("1 << -1", "can't shift a 32-bit number by -1"),
            ("init_task == 1", "`struct task_struct` isn't a number"),
            ("sizeof init_task.flags", "a bitfield has no size"),
            ("sizeof(void)", "`void` has no size"),
            ("offsetof(struct task_struct, nope)", "`struct task_struct` has no member `nope`"),
            ("offsetof(int, pid)", "offsetof()'s first argument is a struct"),
            ("it.pid", "`it` is the entry a filter looks at, as in tasks(it.prio < 120)"),
            ("tasks(it.pid > 1)", "tasks() is a page of its own, not a value"),
        ] {
            assert_eq!(p(&f, expr), format!("error: {error}"), "{expr}");
        }
    }

    #[test]
    fn shows_a_struct_with_links() {
        let f = fake();
        let page = page(&f, "task(7)").unwrap();
        assert_eq!(page.what, "struct task_struct at 0x2000");
        let lines: Vec<_> = page
            .lines
            .iter()
            .map(|l| {
                format!("{} {} = {} {}", l.ty, l.name, l.value, l.link.as_deref().unwrap_or("-"))
            })
            .collect();
        assert_eq!(
            lines,
            [
                "int pid = 7 -",
                "char [8] comm = \"sh\" -",
                "struct list_head tasks = {next=0x1010, prev=0x1010} task(7).tasks",
                "enum state state = TASK_STOPPED -",
                "int flags = 2 -",
                "struct task_struct * parent = 0x1000 <init_task> task(7).parent",
                "struct atomic_t usage = {counter=70} task(7).usage",
                "u64 nr = 4294967296 (0x100000000) -",
            ]
        );
        // A pointer opens what it points to, and its members follow with `->`.
        let parent = super::page(&f, "task(7).parent").unwrap();
        assert_eq!(
            parent.what,
            "struct task_struct * 0x1000 -> struct task_struct at 0x1000 <init_task>"
        );
        assert_eq!(parent.lines[5].link.as_deref(), Some("task(7).parent->parent"));
        // Expressions that aren't postfix get parentheses before a member.
        let cast = super::page(&f, "*(struct task_struct *)0x2000").unwrap();
        assert_eq!(cast.lines[2].link.as_deref(), Some("(*(struct task_struct *)0x2000).tasks"));
        let text = page.text();
        assert!(text.starts_with("task(7) = struct task_struct at 0x2000\n  pid "), "{text}");
        assert!(text.contains("parent  struct task_struct *  0x1000 <init_task> >\n"), "{text}");
    }

    #[test]
    fn shows_arrays_scalars_and_lists() {
        let f = fake();
        let comm = page(&f, "init_task.comm").unwrap();
        assert_eq!(comm.lines.len(), 1);
        assert_eq!(comm.lines[0].value, "\"init\"");
        let pid = page(&f, "init_task.pid").unwrap();
        assert_eq!(
            (pid.what.as_str(), pid.lines[0].value.as_str()),
            ("int at 0x1000 <init_task>", "1")
        );
        let tasks = page(&f, "").unwrap();
        assert_eq!(
            tasks.lines.iter().map(|l| l.link.clone().unwrap()).collect::<Vec<_>>(),
            ["task(1)", "task(7)"]
        );
        assert_eq!(tasks.lines[1].value, "sh");
        let list = page(&f, "list(init_task.tasks, struct task_struct, tasks)").unwrap();
        assert_eq!(list.what, "1 struct task_structs on the list at 0x1010");
        assert_eq!(list.lines[0].value, "pid=7 comm=\"sh\"");
        assert_eq!(list.lines[0].link.as_deref(), Some("*(struct task_struct *)0x2000"));
        let entry = page(&f, list.lines[0].link.as_deref().unwrap()).unwrap();
        assert_eq!(entry.lines[0].value, "7");
        assert!(page(&f, "list(init_task.tasks, struct task_struct, nope)").is_err());
    }

    #[test]
    fn filters_processes_and_lists() {
        let f = fake();
        let links =
            |page: &Page| page.lines.iter().map(|l| l.link.clone().unwrap()).collect::<Vec<_>>();
        let older = page(&f, "tasks(it.pid > 1)").unwrap();
        assert_eq!(older.what, "1 of 2 processes and kernel threads");
        assert_eq!(links(&older), ["task(7)"]);
        let none = page(&f, "tasks(it.comm[0] == 'x')").unwrap();
        assert_eq!(
            (none.what.as_str(), none.lines.len()),
            ("0 of 2 processes and kernel threads", 0)
        );
        // Entries the filter fails on aren't shown, and the page says why.
        let some = page(&f, "tasks(*(int *)(it.pid * 0x1000))").unwrap();
        assert_eq!(
            some.what,
            "1 of 2 processes and kernel threads; the filter failed on 1: kernel address 0x7000 \
             isn't mapped"
        );
        assert_eq!(links(&some), ["task(1)"]);
        // One that fails on every entry is wrong.
        assert_eq!(
            page(&f, "tasks(it.nope)").unwrap_err(),
            "`struct task_struct` has no member `nope`"
        );
        assert!(page(&f, "tasks(1, 2)").is_err());
        let list = "list(init_task.tasks, struct task_struct, tasks";
        let sh = page(&f, &format!("{list}, it.state == TASK_STOPPED)")).unwrap();
        assert_eq!(sh.what, "1 of 1 struct task_structs on the list at 0x1010");
        assert_eq!(
            (sh.lines[0].name.as_str(), sh.lines[0].value.as_str()),
            ("[0]", "pid=7 comm=\"sh\"")
        );
        let not = page(&f, &format!("{list}, it.pid != 7)")).unwrap();
        assert_eq!(not.what, "0 of 1 struct task_structs on the list at 0x1010");
        assert!(not.lines.is_empty());
    }

    #[test]
    fn says_what_writes_to_a_watched_value_change() {
        let f = fake();
        let counter = watched(&f, "task(7).usage.counter").unwrap();
        assert_eq!(
            (counter.addr, counter.len, counter.what.as_str()),
            (0x2030, 4, "int at 0x2030")
        );
        let change = |w: &Watched, at, old: &[u8], new: &[u8]| {
            let c = w.change(&f, at, old, new);
            format!("{}: {} -> {}", c.place, c.old, c.new)
        };
        assert_eq!(
            change(&counter, 0x2030, &70u32.to_le_bytes(), &71u32.to_le_bytes()),
            ": 70 -> 71"
        );
        // A write into a struct names the member it went to, however deep.
        let task = watched(&f, "*&task(7)").unwrap();
        assert_eq!((task.addr, task.len), (0x2000, 64));
        assert_eq!(
            change(&task, 0x2030, &70u32.to_le_bytes(), &71u32.to_le_bytes()),
            "usage.counter: 70 -> 71"
        );
        assert_eq!(
            change(&task, 0x2028, &0x1000u64.to_le_bytes(), &0x2000u64.to_le_bytes()),
            "parent: 0x1000 <init_task> -> 0x2000"
        );
        assert_eq!(change(&task, 0x2005, b"h", b"x"), "comm: \"sh\" -> \"sx\"");
        // One across two members shows its bytes.
        assert_eq!(
            change(&task, 0x2022, &[0, 0, 0, 0], &[1, 0, 9, 0]),
            "+0x22: 00 00 00 00 -> 01 00 09 00"
        );
        // A bitfield is watched by the byte it's in, and shows as its bits.
        let flags = watched(&f, "task(7).flags").unwrap();
        assert_eq!((flags.addr, flags.len), (0x2024, 1));
        assert_eq!(change(&flags, 0x2024, &[0xfa], &[0xfb]), ": 2 -> 3");
        assert_eq!(
            watched(&f, "&init_task").unwrap_err(),
            "that value isn't in memory, so nothing writes it"
        );
        // Lines say how to watch them: members and the value itself, but not processes.
        let page = page(&f, "task(7)").unwrap();
        assert_eq!(page.lines[0].watch.as_deref(), Some("task(7).pid"));
        assert_eq!(
            super::page(&f, "init_task.pid").unwrap().lines[0].watch.as_deref(),
            Some("init_task.pid")
        );
        assert_eq!(super::page(&f, "").unwrap().lines[0].watch, None);
    }

    #[test]
    fn spells_integer_types_as_gcc_and_clang_do() {
        let w = |s: &str| int_names(&s.split(' ').map(String::from).collect::<Vec<_>>());
        assert_eq!(w("unsigned long"), ["long unsigned int", "unsigned long"]);
        assert_eq!(w("long unsigned int"), ["long unsigned int", "unsigned long"]);
        assert_eq!(w("long long"), ["long long int", "long long"]);
        assert_eq!(w("unsigned"), ["unsigned int"]);
        assert_eq!(w("short"), ["short int", "short"]);
        assert_eq!(w("unsigned char"), ["unsigned char"]);
        assert_eq!(w("int"), ["int"]);
    }
}
