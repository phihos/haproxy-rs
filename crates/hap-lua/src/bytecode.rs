//! Compiled functions: a register machine close enough to Lua 5.4's that the names in error messages can be found the
//! way `ldebug.c` finds them.

use std::sync::Arc;
use std::sync::atomic::AtomicU32;

use crate::value::Value;

/// Register, relative to the frame's base.
pub(crate) type Reg = u8;

/// An operand that is a register or a numeric constant.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Rk {
    R(Reg),
    K(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArithOp {
    Add,
    Sub,
    Mul,
    Mod,
    Pow,
    Div,
    IDiv,
    BAnd,
    BOr,
    BXor,
    Shl,
    Shr,
    Unm,
    BNot,
}

impl ArithOp {
    pub fn is_bitwise(self) -> bool {
        matches!(
            self,
            ArithOp::BAnd
                | ArithOp::BOr
                | ArithOp::BXor
                | ArithOp::Shl
                | ArithOp::Shr
                | ArithOp::BNot
        )
    }
}

/// Jump offsets are relative to the next instruction. A conditional instruction (`Eq`, `Lt`, `Le`, `Test`, `TestSet`)
/// is always followed by a `Jmp`, which it takes when the condition equals `k` and skips otherwise.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Op {
    Move {
        a: Reg,
        b: Reg,
    },
    LoadK {
        a: Reg,
        k: u32,
    },
    /// A small integer or float constant, which error messages do not name.
    LoadInt {
        a: Reg,
        i: i32,
    },
    LoadFloat {
        a: Reg,
        i: i32,
    },
    LoadBool {
        a: Reg,
        b: bool,
    },
    /// Loads `false` and skips the next instruction.
    LoadFalseSkip {
        a: Reg,
    },
    /// Sets `a ..= a + n` to nil.
    LoadNil {
        a: Reg,
        n: u8,
    },
    GetUpval {
        a: Reg,
        up: u8,
    },
    SetUpval {
        a: Reg,
        up: u8,
    },
    GetTabUp {
        a: Reg,
        up: u8,
        k: u32,
    },
    GetTable {
        a: Reg,
        t: Reg,
        key: Reg,
    },
    GetI {
        a: Reg,
        t: Reg,
        i: u8,
    },
    GetField {
        a: Reg,
        t: Reg,
        k: u32,
    },
    SetTabUp {
        up: u8,
        k: u32,
        v: Rk,
    },
    SetTable {
        t: Reg,
        key: Reg,
        v: Rk,
    },
    SetI {
        t: Reg,
        i: u8,
        v: Rk,
    },
    SetField {
        t: Reg,
        k: u32,
        v: Rk,
    },
    NewTable {
        a: Reg,
        array: u32,
        hash: u32,
    },
    /// `a + 1 = t; a = t[key]`.
    Method {
        a: Reg,
        t: Reg,
        key: Rk,
    },
    Arith {
        op: ArithOp,
        a: Reg,
        b: Rk,
        c: Rk,
    },
    Unary {
        op: ArithOp,
        a: Reg,
        b: Reg,
    },
    Not {
        a: Reg,
        b: Reg,
    },
    Len {
        a: Reg,
        b: Reg,
    },
    /// Concatenates the `n` values from `a` into `a`.
    Concat {
        a: Reg,
        n: u8,
    },
    /// Closes upvalues and to-be-closed variables from register `a` up.
    Close {
        a: Reg,
    },
    Tbc {
        a: Reg,
    },
    Jmp {
        offset: i32,
        /// Follows a test: C takes the jump as a part of it and does not fetch it.
        tested: bool,
    },
    Eq {
        b: Rk,
        c: Rk,
        k: bool,
    },
    Lt {
        b: Rk,
        c: Rk,
        k: bool,
    },
    Le {
        b: Rk,
        c: Rk,
        k: bool,
    },
    Test {
        a: Reg,
        k: bool,
    },
    TestSet {
        a: Reg,
        b: Reg,
        k: bool,
    },
    /// `b - 1` arguments (`b == 0`: up to top), `c - 1` results (`c == 0`: all of them).
    Call {
        a: Reg,
        b: u8,
        c: u8,
    },
    TailCall {
        a: Reg,
        b: u8,
    },
    /// `b - 1` results (`b == 0`: up to top).
    Return {
        a: Reg,
        b: u8,
        /// Follows a tail call: C returns at once from one of a function of the library.
        tail: bool,
    },
    ForPrep {
        a: Reg,
        offset: u32,
    },
    ForLoop {
        a: Reg,
        offset: u32,
    },
    TForPrep {
        a: Reg,
        offset: u32,
    },
    TForCall {
        a: Reg,
        c: u8,
    },
    TForLoop {
        a: Reg,
        offset: u32,
    },
    /// Stores `n` values from `a + 1` (`n == 0`: up to top) into table `a` from index `first + 1`.
    SetList {
        a: Reg,
        n: u8,
        first: u32,
    },
    Closure {
        a: Reg,
        proto: u32,
    },
    /// `c - 1` values (`c == 0`: all of them).
    Vararg {
        a: Reg,
        c: u8,
    },
}

impl Op {
    /// The register an instruction writes first, if it writes register `a` (`testAMode`).
    pub fn target(self) -> Option<Reg> {
        match self {
            Op::Move { a, .. }
            | Op::LoadK { a, .. }
            | Op::LoadInt { a, .. }
            | Op::LoadFloat { a, .. }
            | Op::LoadBool { a, .. }
            | Op::LoadFalseSkip { a }
            | Op::LoadNil { a, .. }
            | Op::GetUpval { a, .. }
            | Op::GetTabUp { a, .. }
            | Op::GetTable { a, .. }
            | Op::GetI { a, .. }
            | Op::GetField { a, .. }
            | Op::NewTable { a, .. }
            | Op::Method { a, .. }
            | Op::Arith { a, .. }
            | Op::Unary { a, .. }
            | Op::Not { a, .. }
            | Op::Len { a, .. }
            | Op::Concat { a, .. }
            | Op::TestSet { a, .. }
            | Op::Call { a, .. }
            | Op::TailCall { a, .. }
            | Op::ForPrep { a, .. }
            | Op::ForLoop { a, .. }
            | Op::TForLoop { a, .. }
            | Op::Closure { a, .. }
            | Op::Vararg { a, .. } => Some(a),
            Op::SetUpval { .. }
            | Op::SetTabUp { .. }
            | Op::SetTable { .. }
            | Op::SetI { .. }
            | Op::SetField { .. }
            | Op::Close { .. }
            | Op::Tbc { .. }
            | Op::Jmp { .. }
            | Op::Eq { .. }
            | Op::Lt { .. }
            | Op::Le { .. }
            | Op::Test { .. }
            | Op::Return { .. }
            | Op::TForPrep { .. }
            | Op::TForCall { .. }
            | Op::SetList { .. } => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct UpvalDesc {
    /// The upvalue is a register of the enclosing function, else one of its upvalues.
    pub in_stack: bool,
    pub index: u8,
    pub name: crate::value::StrRef,
}

#[derive(Clone, Debug)]
pub(crate) struct LocalVar {
    pub name: Box<str>,
    pub start_pc: u32,
    pub end_pc: u32,
}

/// A compiled function.
#[derive(Debug, Default)]
pub(crate) struct Proto {
    pub code: Vec<Op>,
    pub lines: Vec<u32>,
    pub constants: Vec<Value>,
    pub protos: Vec<Arc<Proto>>,
    pub upvalues: Vec<UpvalDesc>,
    /// Upvalue names as text, for messages.
    pub upvalue_names: Vec<Box<str>>,
    pub locals: Vec<LocalVar>,
    pub params: u8,
    pub vararg: bool,
    pub max_stack: u8,
    /// The chunk name as given to `load`.
    pub source: Arc<[u8]>,
    pub line_defined: u32,
    pub last_line_defined: u32,
    /// Collection in which the constants were marked last.
    pub mark: AtomicU32,
}

impl Proto {
    /// The name of the local in register `reg` at `pc`.
    pub fn local_name(&self, reg: usize, pc: usize) -> Option<&str> {
        self.locals
            .iter()
            .take_while(|l| l.start_pc as usize <= pc)
            .filter(|l| pc < l.end_pc as usize)
            .nth(reg)
            .map(|l| &*l.name)
    }

    pub fn size_bytes(&self) -> usize {
        128 + self.code.len() * 8 + self.constants.len() * 16 + self.locals.len() * 24
    }
}
