//! The compiler: a one-pass recursive descent from source bytes to [`Proto`], with the errors of `lparser.c`.

mod code;
mod expr;
pub(crate) mod lexer;
mod statement;

use std::collections::HashMap;
use std::sync::Arc;

use crate::bytecode::Op;
use crate::bytecode::{LocalVar, Proto, Reg, UpvalDesc};
use crate::heap::{Heap, MAX_HASHED};
use crate::value::StrRef;
use lexer::{Lexer, Token};

/// A register number that means "no register".
const NO_REG: Reg = 255;
const MAX_LOCALS: usize = 200;
const MAX_UPVALUES: usize = 255;
/// Nesting depth of the parser, shared with the C stack of the caller (`LUAI_MAXCCALLS`).
const MAX_DEPTH: usize = 200;

#[derive(Debug)]
pub(crate) struct CompileError {
    pub message: Vec<u8>,
    /// The memory limit was hit.
    pub memory: bool,
}

impl CompileError {
    fn new(message: Vec<u8>) -> CompileError {
        CompileError {
            message,
            memory: false,
        }
    }

    fn memory() -> CompileError {
        CompileError {
            message: Vec::new(),
            memory: true,
        }
    }
}

type Parsed<T> = Result<T, CompileError>;

/// What an expression is so far.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Kind {
    /// An empty expression list.
    Void,
    Nil,
    True,
    False,
    /// A value in the constant table.
    Constant(u32),
    Int(i64),
    Float(f64),
    Str(StrRef),
    /// A value in a fixed register.
    NonReloc(Reg),
    Local {
        reg: Reg,
        var: usize,
    },
    Upval(u8),
    /// A `<const>` variable known at compile time, by its index in the variable list.
    Const(usize),
    Indexed {
        t: Reg,
        key: Reg,
    },
    IndexUp {
        up: u8,
        k: u32,
    },
    IndexInt {
        t: Reg,
        i: u8,
    },
    IndexStr {
        t: Reg,
        k: u32,
    },
    /// A comparison: the pc of its jump.
    Jump(usize),
    /// The result of the instruction at this pc can go to any register.
    Reloc(usize),
    Call(usize),
    Vararg(usize),
}

#[derive(Clone, Debug)]
pub(crate) struct Exp {
    pub kind: Kind,
    /// Jumps taken when the expression is true.
    pub t: Vec<usize>,
    /// Jumps taken when the expression is false.
    pub f: Vec<usize>,
}

impl Exp {
    pub fn new(kind: Kind) -> Exp {
        Exp {
            kind,
            t: Vec::new(),
            f: Vec::new(),
        }
    }

    pub fn has_jumps(&self) -> bool {
        !self.t.is_empty() || !self.f.is_empty()
    }

    fn has_multiple_results(&self) -> bool {
        matches!(self.kind, Kind::Call(_) | Kind::Vararg(_))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ConstantKey {
    Nil,
    Bool(bool),
    Int(i64),
    Float(u64),
    Str(StrRef),
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum VarKind {
    Regular,
    Const,
    ToClose,
    /// A `<const>` with a constant value, which needs no register.
    CompileTime(Kind),
}

struct Var {
    name: Arc<[u8]>,
    kind: VarKind,
    reg: Reg,
    /// Index of the debug record.
    debug: usize,
}

struct Block {
    first_label: usize,
    first_goto: usize,
    /// Active variables outside the block.
    nactvar: usize,
    /// Some variable of the block is an upvalue.
    upval: bool,
    is_loop: bool,
    inside_tbc: bool,
}

#[derive(Clone)]
struct Label {
    name: Arc<[u8]>,
    pc: usize,
    line: u32,
    nactvar: usize,
    /// Registers in use by variables where a pending goto stands.
    level: usize,
    /// The goto leaves a scope with upvalues.
    close: bool,
}

struct FuncState {
    proto: Proto,
    constants: HashMap<ConstantKey, u32>,
    free_reg: u8,
    nactvar: usize,
    first_var: usize,
    first_label: usize,
    blocks: Vec<Block>,
    last_target: usize,
    upvalue_kinds: Vec<VarKind>,
    upvalue_texts: Vec<Arc<[u8]>>,
}

pub(crate) struct Parser<'a> {
    heap: &'a mut Heap,
    lexer: Lexer<'a>,
    token: Token,
    ahead: Option<Token>,
    /// Line of the last token consumed.
    last_line: u32,
    funcs: Vec<FuncState>,
    vars: Vec<Var>,
    gotos: Vec<Label>,
    labels: Vec<Label>,
    depth: usize,
    source: Arc<[u8]>,
    /// The long strings of this chunk: the heap does not share them, C's lexer does.
    literals: HashMap<Box<[u8]>, StrRef>,
}

const LUA_IDSIZE: usize = 60;

/// The name of a chunk as messages show it (`luaO_chunkid`).
pub(crate) fn chunk_id(source: &[u8]) -> String {
    let mut out = Vec::new();
    match source.first() {
        Some(b'=') => {
            let rest = &source[1..];
            out.extend_from_slice(&rest[..rest.len().min(LUA_IDSIZE - 1)]);
        }
        Some(b'@') => {
            let rest = &source[1..];
            if source.len() <= LUA_IDSIZE {
                out.extend_from_slice(rest);
            } else {
                out.extend_from_slice(b"...");
                out.extend_from_slice(&rest[rest.len() - (LUA_IDSIZE - 4)..]);
            }
        }
        _ => {
            let newline = source.iter().position(|&c| c == b'\n');
            let room = LUA_IDSIZE - b"[string \"...\"]".len() - 1;
            out.extend_from_slice(b"[string \"");
            if source.len() < room && newline.is_none() {
                out.extend_from_slice(source);
            } else {
                let len = newline.unwrap_or(source.len()).min(room);
                out.extend_from_slice(&source[..len]);
                out.extend_from_slice(b"...");
            }
            out.extend_from_slice(b"\"]");
        }
    }
    let end = out.iter().position(|&c| c == 0).unwrap_or(out.len());
    String::from_utf8_lossy(&out[..end]).into_owned()
}

/// Compiles a chunk into its main function. `depth` is the C stack depth of the caller.
pub(crate) fn compile(heap: &mut Heap, input: &[u8], source: &[u8], depth: usize) -> Parsed<Proto> {
    let source: Arc<[u8]> = Arc::from(source);
    let mut parser = Parser {
        heap,
        lexer: Lexer::new(input, chunk_id(&source)),
        token: Token::Eof,
        ahead: None,
        last_line: 1,
        funcs: Vec::new(),
        vars: Vec::new(),
        gotos: Vec::new(),
        labels: Vec::new(),
        depth,
        source,
        literals: HashMap::new(),
    };
    parser.main_function()
}

impl<'a> Parser<'a> {
    fn fs(&mut self) -> &mut FuncState {
        let last = self.funcs.len() - 1;
        &mut self.funcs[last]
    }

    fn fs_ref(&self) -> &FuncState {
        &self.funcs[self.funcs.len() - 1]
    }

    fn advance(&mut self) -> Parsed<()> {
        self.last_line = self.lexer.line;
        self.token = match self.ahead.take() {
            Some(t) => t,
            None => self.lexer.next_token()?,
        };
        Ok(())
    }

    fn lookahead(&mut self) -> Parsed<&Token> {
        let token = self.lexer.next_token()?;
        Ok(self.ahead.insert(token))
    }

    fn syntax_error(&self, message: &str) -> CompileError {
        self.lexer.error_near(message, &self.token)
    }

    /// An error that no token is to blame for.
    fn semantic_error(&self, message: &str) -> CompileError {
        self.lexer.locate(message)
    }

    fn expected(&self, token: &Token) -> CompileError {
        self.syntax_error(&format!("{} expected", token.describe()))
    }

    fn test_next(&mut self, token: &Token) -> Parsed<bool> {
        let found = self.token == *token;
        if found {
            self.advance()?;
        }
        Ok(found)
    }

    fn test_char(&mut self, c: u8) -> Parsed<bool> {
        self.test_next(&Token::Char(c))
    }

    fn check(&mut self, token: &Token) -> Parsed<()> {
        if self.token == *token {
            Ok(())
        } else {
            Err(self.expected(token))
        }
    }

    fn check_next(&mut self, token: &Token) -> Parsed<()> {
        self.check(token)?;
        self.advance()
    }

    fn check_char(&mut self, c: u8) -> Parsed<()> {
        self.check_next(&Token::Char(c))
    }

    /// Expects `what`, which closes `who` opened at `line`.
    fn check_match(&mut self, what: &Token, who: &Token, line: u32) -> Parsed<()> {
        if !self.test_next(what)? {
            if line == self.lexer.line {
                return Err(self.expected(what));
            }
            return Err(self.syntax_error(&format!(
                "{} expected (to close {} at line {line})",
                what.describe(),
                who.describe()
            )));
        }
        Ok(())
    }

    fn check_name(&mut self) -> Parsed<Arc<[u8]>> {
        let Token::Name(name) = &self.token else {
            return Err(self.expected(&Token::Name(Arc::from(&b""[..]))));
        };
        let name = name.clone();
        self.advance()?;
        Ok(name)
    }

    fn intern(&mut self, s: &[u8]) -> Parsed<StrRef> {
        if let Some(&made) = self.literals.get(s) {
            return Ok(made);
        }
        let made = self.heap.intern(s).map_err(|_| CompileError::memory())?;
        if s.len() > MAX_HASHED {
            self.literals.insert(s.into(), made);
        }
        Ok(made)
    }

    fn enter_level(&mut self) -> Parsed<()> {
        self.depth += 1;
        if self.depth >= MAX_DEPTH {
            return Err(CompileError::new(b"C stack overflow".to_vec()));
        }
        Ok(())
    }

    fn leave_level(&mut self) {
        self.depth -= 1;
    }

    fn limit_error(&mut self, limit: usize, what: &str) -> CompileError {
        let line = self.fs().proto.line_defined;
        let place = if line == 0 {
            "main function".to_string()
        } else {
            format!("function at line {line}")
        };
        self.syntax_error(&format!("too many {what} (limit is {limit}) in {place}"))
    }

    /// Registers used by the first `nvar` variables of the current function.
    fn reg_level(&self, mut nvar: usize) -> usize {
        let first = self.fs_ref().first_var;
        while nvar > 0 {
            nvar -= 1;
            let var = &self.vars[first + nvar];
            if !matches!(var.kind, VarKind::CompileTime(_)) {
                return var.reg as usize + 1;
            }
        }
        0
    }

    fn var_stack(&self) -> usize {
        self.reg_level(self.fs_ref().nactvar)
    }

    fn var(&mut self, index: usize) -> &mut Var {
        let first = self.fs_ref().first_var;
        &mut self.vars[first + index]
    }

    /// Declares a variable, not yet in scope; returns its index in the function.
    fn new_local(&mut self, name: Arc<[u8]>) -> Parsed<usize> {
        let first = self.fs().first_var;
        if self.vars.len() + 1 - first > MAX_LOCALS {
            return Err(self.limit_error(MAX_LOCALS, "local variables"));
        }
        self.vars.push(Var {
            name,
            kind: VarKind::Regular,
            reg: 0,
            debug: 0,
        });
        Ok(self.vars.len() - 1 - first)
    }

    fn new_local_named(&mut self, name: &str) -> Parsed<usize> {
        self.new_local(Arc::from(name.as_bytes()))
    }

    /// Brings the last `n` declared variables into scope.
    fn activate_locals(&mut self, n: usize) {
        let first = self.var_stack();
        for reg in first..first + n {
            let index = self.fs().nactvar;
            self.fs().nactvar += 1;
            let fs_pc = self.pc() as u32;
            let name: Box<str> = String::from_utf8_lossy(&self.var(index).name).into();
            let debug = self.fs().proto.locals.len();
            self.fs().proto.locals.push(LocalVar {
                name,
                start_pc: fs_pc,
                end_pc: 0,
            });
            let var = self.var(index);
            var.reg = reg as u8;
            var.debug = debug;
        }
    }

    fn remove_locals(&mut self, level: usize) {
        let pc = self.pc() as u32;
        let first = self.fs().first_var;
        while self.fs().nactvar > level {
            self.fs().nactvar -= 1;
            let index = first + self.fs().nactvar;
            let var = &self.vars[index];
            if !matches!(var.kind, VarKind::CompileTime(_)) {
                let debug = var.debug;
                self.fs().proto.locals[debug].end_pc = pc;
            }
        }
        self.vars.truncate(first + level);
    }

    fn add_upvalue(
        &mut self,
        level: usize,
        name: &Arc<[u8]>,
        in_stack: bool,
        index: u8,
        kind: VarKind,
    ) -> Parsed<u8> {
        if self.funcs[level].proto.upvalues.len() + 1 > MAX_UPVALUES {
            return Err(self.limit_error(MAX_UPVALUES, "upvalues"));
        }
        let interned = self.intern(name)?;
        let fs = &mut self.funcs[level];
        fs.proto.upvalues.push(UpvalDesc {
            in_stack,
            index,
            name: interned,
        });
        fs.proto
            .upvalue_names
            .push(String::from_utf8_lossy(name).into());
        fs.upvalue_kinds.push(kind);
        fs.upvalue_texts.push(name.clone());
        Ok((fs.proto.upvalues.len() - 1) as u8)
    }

    /// Looks `name` up from function `level` outwards. `None` for a global.
    fn find_var(&mut self, level: usize, name: &Arc<[u8]>, base: bool) -> Parsed<Option<Kind>> {
        let fs = &self.funcs[level];
        let (first, nactvar) = (fs.first_var, fs.nactvar);
        let found = (0..nactvar)
            .rev()
            .find(|&i| self.vars[first + i].name == *name);
        if let Some(index) = found {
            let var = &self.vars[first + index];
            if let VarKind::CompileTime(_) = var.kind {
                return Ok(Some(Kind::Const(first + index)));
            }
            let reg = var.reg;
            if !base {
                // The local will be used as an upvalue: mark its block.
                if let Some(block) = self.funcs[level]
                    .blocks
                    .iter_mut()
                    .rev()
                    .find(|b| b.nactvar <= index)
                {
                    block.upval = true;
                }
            }
            return Ok(Some(Kind::Local { reg, var: index }));
        }
        let existing = self.funcs[level]
            .upvalue_texts
            .iter()
            .position(|u| u == name);
        if let Some(i) = existing {
            return Ok(Some(Kind::Upval(i as u8)));
        }
        if level == 0 {
            return Ok(None);
        }
        let upvalue = match self.find_var(level - 1, name, false)? {
            Some(Kind::Local { reg, var }) => {
                let kind = self.vars[self.funcs[level - 1].first_var + var].kind;
                self.add_upvalue(level, name, true, reg, kind)?
            }
            Some(Kind::Upval(i)) => {
                let kind = self.funcs[level - 1].upvalue_kinds[i as usize];
                self.add_upvalue(level, name, false, i, kind)?
            }
            other => return Ok(other),
        };
        Ok(Some(Kind::Upval(upvalue)))
    }

    /// A name: a local, an upvalue, a compile-time constant, or a field of `_ENV`.
    fn single_var(&mut self) -> Parsed<Exp> {
        let name = self.check_name()?;
        let level = self.funcs.len() - 1;
        if let Some(kind) = self.find_var(level, &name, true)? {
            return Ok(Exp::new(kind));
        }
        let env: Arc<[u8]> = Arc::from(&b"_ENV"[..]);
        let env_kind = self.find_var(level, &env, true)?.unwrap_or(Kind::Upval(0));
        let mut table = Exp::new(env_kind);
        self.exp_to_reg_or_upval(&mut table)?;
        let mut key = Exp::new(Kind::Str(self.intern(&name)?));
        self.indexed(&mut table, &mut key)?;
        Ok(table)
    }

    fn check_readonly(&mut self, e: &Exp) -> Parsed<()> {
        let name = match e.kind {
            Kind::Const(index) => Some(self.vars[index].name.clone()),
            Kind::Local { var, .. } => {
                let var = self.var(var);
                (var.kind != VarKind::Regular).then(|| var.name.clone())
            }
            Kind::Upval(i) => {
                let fs = self.fs();
                (fs.upvalue_kinds[i as usize] != VarKind::Regular)
                    .then(|| fs.upvalue_texts[i as usize].clone())
            }
            _ => None,
        };
        match name {
            Some(name) => Err(self.semantic_error(&format!(
                "attempt to assign to const variable '{}'",
                String::from_utf8_lossy(&name)
            ))),
            None => Ok(()),
        }
    }

    fn load_compile_constant(&mut self, e: &mut Exp, index: usize) {
        if let VarKind::CompileTime(kind) = self.vars[index].kind {
            e.kind = kind;
        }
    }

    fn open_function(&mut self, line: u32, vararg_main: bool) {
        let mut proto = Proto {
            source: self.source.clone(),
            line_defined: line,
            max_stack: 2,
            ..Proto::default()
        };
        proto.vararg = vararg_main;
        let first_var = self.vars.len();
        let first_label = self.labels.len();
        self.funcs.push(FuncState {
            proto,
            constants: HashMap::new(),
            free_reg: 0,
            nactvar: 0,
            first_var,
            first_label,
            blocks: Vec::new(),
            last_target: 0,
            upvalue_kinds: Vec::new(),
            upvalue_texts: Vec::new(),
        });
        self.enter_block(false);
    }

    fn close_function(&mut self) -> Parsed<Proto> {
        let level = self.var_stack() as u8;
        self.code_return(level, Some(0));
        self.leave_block()?;
        let mut proto = self.funcs.pop().map(|fs| fs.proto).unwrap_or_default();
        finish_code(&mut proto.code);
        proto.code.shrink_to_fit();
        proto.lines.shrink_to_fit();
        self.heap
            .charge(proto.size_bytes())
            .map_err(|_| CompileError::memory())?;
        Ok(proto)
    }

    fn main_function(&mut self) -> Parsed<Proto> {
        self.open_function(0, true);
        let env: Arc<[u8]> = Arc::from(&b"_ENV"[..]);
        self.add_upvalue(0, &env, true, 0, VarKind::Regular)?;
        self.advance()?;
        self.statement_list()?;
        self.check(&Token::Eof)?;
        self.close_function()
    }
}

/// What is known once the code is made: a jump to a jump goes where the last one does
/// (`luaK_finish`, `finaltarget`), and the instructions which C's interpreter does not fetch are
/// marked, for the counts of the hooks.
fn finish_code(code: &mut [Op]) {
    for pc in 0..code.len() {
        let before = pc.checked_sub(1).map(|before| code[before]);
        if let Some(Op::Return { tail, .. }) = code.get_mut(pc) {
            *tail = matches!(before, Some(Op::TailCall { .. }));
        }
        if !matches!(code[pc], Op::Jmp { .. }) {
            continue;
        }
        let mut target = pc;
        for _ in 0..100 {
            match code.get(target) {
                Some(&Op::Jmp { offset, .. }) => {
                    target = (target as isize + 1 + offset as isize) as usize;
                }
                _ => break,
            }
        }
        code[pc] = Op::Jmp {
            offset: (target as isize - pc as isize - 1) as i32,
            tested: matches!(
                before,
                Some(
                    Op::Eq { .. }
                        | Op::Lt { .. }
                        | Op::Le { .. }
                        | Op::Test { .. }
                        | Op::TestSet { .. }
                )
            ),
        };
    }
}
