//! Code generation: registers, constants, jumps and operators.
//!
//! The choices follow `lcode.c` where a script can tell: which value sits in which register decides the names in
//! error messages, and the line recorded for an instruction is the line those messages report.

use super::{CompileError, ConstantKey, Exp, Kind, NO_REG, Parser};
use crate::bytecode::{ArithOp, Op, Reg, Rk};
use crate::number::float_to_int;
use crate::value::{StrRef, Value};

const MAX_REGS: usize = 255;
/// Largest constant or field index that fits the operand of the C instructions; beyond it C uses a register, which
/// changes how errors name the value.
const MAX_ARG: u32 = 255;
const SMALL_INT_MIN: i64 = -65535;
const SMALL_INT_MAX: i64 = 65536;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum BinOp {
    Arith(ArithOp),
    Concat,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum UnOp {
    Minus,
    BNot,
    Not,
    Len,
}

type Coded<T> = Result<T, CompileError>;

fn numeral(e: &Exp) -> Option<Value> {
    if e.has_jumps() {
        return None;
    }
    match e.kind {
        Kind::Int(i) => Some(Value::Int(i)),
        Kind::Float(f) => Some(Value::Float(f)),
        _ => None,
    }
}

/// What C's instruction of an operator has room for in one of its operands.
#[derive(Clone, Copy, PartialEq)]
enum Holds {
    /// A register: a constant is loaded into one first.
    Nothing,
    /// A constant of the function, among the first 256.
    Constant,
    /// A number in the instruction itself.
    Immediate,
}

/// `fitsC`: what an instruction takes as a number of its own.
const IMMEDIATE: std::ops::RangeInclusive<i64> = -127..=128;

/// `isSCnumber`: an integer of 8 bits, or a float which is one.
fn immediate(e: &Exp) -> bool {
    match numeral(e) {
        Some(Value::Int(i)) => IMMEDIATE.contains(&i),
        // `float_to_int` takes only a float which is an integer.
        Some(Value::Float(f)) => float_to_int(f).is_some_and(|i| IMMEDIATE.contains(&i)),
        _ => false,
    }
}

/// Which operands of an arithmetic operator may stay constants (`luaK_posfix`).
fn arithmetic_holds(op: ArithOp, e1: &Exp, e2: &Exp) -> (Holds, Holds) {
    // `isSCint`, and for a subtrahend `finishbinexpneg`.
    let small = |e: &Exp| match numeral(e) {
        Some(Value::Int(i)) => IMMEDIATE.contains(&i),
        _ => false,
    };
    let negatable = |e: &Exp| matches!(numeral(e), Some(Value::Int(-127..=127)));
    let integer = |e: &Exp| matches!(numeral(e), Some(Value::Int(_)));
    let second = |holds| (Holds::Nothing, holds);
    let first = |holds| (holds, Holds::Nothing);
    match op {
        // The constant of the two goes second.
        ArithOp::Add | ArithOp::Mul => {
            let immediately = |e: &Exp| op == ArithOp::Add && small(e);
            match numeral(e1) {
                Some(_) if immediately(e1) => first(Holds::Immediate),
                Some(_) => first(Holds::Constant),
                None if immediately(e2) => second(Holds::Immediate),
                None => second(Holds::Constant),
            }
        }
        ArithOp::Sub if negatable(e2) => second(Holds::Immediate),
        ArithOp::Sub | ArithOp::Div | ArithOp::IDiv | ArithOp::Mod | ArithOp::Pow => {
            second(Holds::Constant)
        }
        ArithOp::BAnd | ArithOp::BOr | ArithOp::BXor => {
            if integer(e1) {
                first(Holds::Constant)
            } else if integer(e2) {
                second(Holds::Constant)
            } else {
                second(Holds::Nothing)
            }
        }
        ArithOp::Shl if small(e1) => first(Holds::Immediate),
        ArithOp::Shl if negatable(e2) => second(Holds::Immediate),
        ArithOp::Shr if small(e2) => second(Holds::Immediate),
        _ => second(Holds::Nothing),
    }
}

impl Parser<'_> {
    pub(super) fn pc(&mut self) -> usize {
        self.fs().proto.code.len()
    }

    /// Appends an instruction on the line of the last token.
    pub(super) fn emit(&mut self, op: Op) -> usize {
        let line = self.last_line;
        let fs = self.fs();
        fs.proto.code.push(op);
        fs.proto.lines.push(line);
        fs.proto.code.len() - 1
    }

    pub(super) fn fix_line(&mut self, line: u32) {
        if let Some(last) = self.fs().proto.lines.last_mut() {
            *last = line;
        }
    }

    fn op(&mut self, pc: usize) -> Op {
        self.fs().proto.code[pc]
    }

    pub(super) fn op_mut(&mut self, pc: usize) -> &mut Op {
        &mut self.fs().proto.code[pc]
    }

    fn set_target(&mut self, pc: usize, reg: Reg) {
        match self.op_mut(pc) {
            Op::GetUpval { a, .. }
            | Op::GetTabUp { a, .. }
            | Op::GetTable { a, .. }
            | Op::GetI { a, .. }
            | Op::GetField { a, .. }
            | Op::NewTable { a, .. }
            | Op::Arith { a, .. }
            | Op::Unary { a, .. }
            | Op::Not { a, .. }
            | Op::Len { a, .. }
            | Op::Closure { a, .. }
            | Op::Vararg { a, .. } => *a = reg,
            _ => {}
        }
    }

    pub(super) fn check_stack(&mut self, n: usize) -> Coded<()> {
        let needed = self.fs().free_reg as usize + n;
        if needed > self.fs().proto.max_stack as usize {
            if needed >= MAX_REGS {
                return Err(self.syntax_error("function or expression needs too many registers"));
            }
            self.fs().proto.max_stack = needed as u8;
        }
        Ok(())
    }

    pub(super) fn reserve(&mut self, n: usize) -> Coded<()> {
        self.check_stack(n)?;
        self.fs().free_reg += n as u8;
        Ok(())
    }

    fn free_reg(&mut self, reg: Reg) {
        if reg as usize >= self.var_stack() {
            self.fs().free_reg -= 1;
        }
    }

    /// Frees two registers, the higher one first.
    fn free_two(&mut self, a: Option<Reg>, b: Option<Reg>) {
        let (high, low) = if a >= b { (a, b) } else { (b, a) };
        for reg in [high, low].into_iter().flatten() {
            self.free_reg(reg);
        }
    }

    pub(super) fn free_exp(&mut self, e: &Exp) {
        if let Kind::NonReloc(r) = e.kind {
            self.free_reg(r);
        }
    }

    fn register_of(e: &Exp) -> Option<Reg> {
        match e.kind {
            Kind::NonReloc(r) => Some(r),
            _ => None,
        }
    }

    pub(super) fn add_constant(&mut self, key: ConstantKey) -> u32 {
        let fs = self.fs();
        if let Some(&k) = fs.constants.get(&key) {
            return k;
        }
        let value = match key {
            ConstantKey::Nil => Value::Nil,
            ConstantKey::Bool(b) => Value::Bool(b),
            ConstantKey::Int(i) => Value::Int(i),
            ConstantKey::Float(bits) => Value::Float(f64::from_bits(bits)),
            ConstantKey::Str(s) => Value::Str(s),
        };
        let k = fs.proto.constants.len() as u32;
        fs.proto.constants.push(value);
        fs.constants.insert(key, k);
        k
    }

    fn string_constant(&mut self, s: StrRef) -> u32 {
        self.add_constant(ConstantKey::Str(s))
    }

    /// The constant index of a constant expression.
    fn constant_of(&mut self, e: &Exp) -> Option<u32> {
        if e.has_jumps() {
            return None;
        }
        let key = match e.kind {
            Kind::Nil => ConstantKey::Nil,
            Kind::True => ConstantKey::Bool(true),
            Kind::False => ConstantKey::Bool(false),
            Kind::Int(i) => ConstantKey::Int(i),
            Kind::Float(f) => ConstantKey::Float(f.to_bits()),
            Kind::Str(s) => ConstantKey::Str(s),
            Kind::Constant(k) => return (k <= MAX_ARG).then_some(k),
            _ => return None,
        };
        let k = self.add_constant(key);
        (k <= MAX_ARG).then_some(k)
    }

    pub(super) fn code_nil(&mut self, from: Reg, n: usize) {
        let mut from = from as usize;
        let mut last = from + n - 1;
        let pc = self.pc();
        if pc > self.fs().last_target
            && pc > 0
            && let Op::LoadNil { a, n } = self.op(pc - 1)
        {
            let (pfrom, plast) = (a as usize, a as usize + n as usize);
            if (pfrom <= from && from <= plast + 1) || (from <= pfrom && pfrom <= last + 1) {
                from = from.min(pfrom);
                last = last.max(plast);
                *self.op_mut(pc - 1) = Op::LoadNil {
                    a: from as u8,
                    n: (last - from) as u8,
                };
                return;
            }
        }
        self.emit(Op::LoadNil {
            a: from as u8,
            n: (last - from) as u8,
        });
    }

    pub(super) fn code_int(&mut self, reg: Reg, i: i64) {
        if (SMALL_INT_MIN..=SMALL_INT_MAX).contains(&i) {
            self.emit(Op::LoadInt {
                a: reg,
                i: i as i32,
            });
        } else {
            let k = self.add_constant(ConstantKey::Int(i));
            self.emit(Op::LoadK { a: reg, k });
        }
    }

    fn code_float(&mut self, reg: Reg, f: f64) {
        match float_to_int(f) {
            Some(i) if (SMALL_INT_MIN..=SMALL_INT_MAX).contains(&i) => {
                self.emit(Op::LoadFloat {
                    a: reg,
                    i: i as i32,
                });
            }
            _ => {
                let k = self.add_constant(ConstantKey::Float(f.to_bits()));
                self.emit(Op::LoadK { a: reg, k });
            }
        }
    }

    pub(super) fn set_returns(&mut self, e: &mut Exp, results: Option<usize>) -> Coded<()> {
        let c = results.map_or(0, |n| n + 1) as u8;
        match e.kind {
            Kind::Call(pc) => {
                if let Op::Call { c: field, .. } = self.op_mut(pc) {
                    *field = c;
                }
            }
            Kind::Vararg(pc) => {
                let reg = self.fs().free_reg;
                *self.op_mut(pc) = Op::Vararg { a: reg, c };
                self.reserve(1)?;
            }
            _ => {}
        }
        Ok(())
    }

    pub(super) fn set_one_return(&mut self, e: &mut Exp) {
        match e.kind {
            Kind::Call(pc) => {
                if let Op::Call { a, .. } = self.op(pc) {
                    e.kind = Kind::NonReloc(a);
                }
            }
            Kind::Vararg(pc) => {
                if let Op::Vararg { c, .. } = self.op_mut(pc) {
                    *c = 2;
                }
                e.kind = Kind::Reloc(pc);
            }
            _ => {}
        }
    }

    /// Turns a variable reference into a value.
    pub(super) fn discharge_vars(&mut self, e: &mut Exp) {
        match e.kind {
            Kind::Const(index) => self.load_compile_constant(e, index),
            Kind::Local { reg, .. } => e.kind = Kind::NonReloc(reg),
            Kind::Upval(up) => e.kind = Kind::Reloc(self.emit(Op::GetUpval { a: 0, up })),
            Kind::IndexUp { up, k } => {
                e.kind = Kind::Reloc(self.emit(Op::GetTabUp { a: 0, up, k }));
            }
            Kind::IndexInt { t, i } => {
                self.free_reg(t);
                e.kind = Kind::Reloc(self.emit(Op::GetI { a: 0, t, i }));
            }
            Kind::IndexStr { t, k } => {
                self.free_reg(t);
                e.kind = Kind::Reloc(self.emit(Op::GetField { a: 0, t, k }));
            }
            Kind::Indexed { t, key } => {
                self.free_two(Some(t), Some(key));
                e.kind = Kind::Reloc(self.emit(Op::GetTable { a: 0, t, key }));
            }
            Kind::Call(_) | Kind::Vararg(_) => self.set_one_return(e),
            _ => {}
        }
    }

    fn discharge_to_reg(&mut self, e: &mut Exp, reg: Reg) {
        self.discharge_vars(e);
        match e.kind {
            Kind::Nil => self.code_nil(reg, 1),
            Kind::False => {
                self.emit(Op::LoadBool { a: reg, b: false });
            }
            Kind::True => {
                self.emit(Op::LoadBool { a: reg, b: true });
            }
            Kind::Str(s) => {
                let k = self.string_constant(s);
                self.emit(Op::LoadK { a: reg, k });
            }
            Kind::Constant(k) => {
                self.emit(Op::LoadK { a: reg, k });
            }
            Kind::Int(i) => self.code_int(reg, i),
            Kind::Float(f) => self.code_float(reg, f),
            Kind::Reloc(pc) => self.set_target(pc, reg),
            Kind::NonReloc(r) => {
                if r != reg {
                    self.emit(Op::Move { a: reg, b: r });
                }
            }
            _ => return,
        }
        e.kind = Kind::NonReloc(reg);
    }

    fn discharge_to_any_reg(&mut self, e: &mut Exp) -> Coded<()> {
        if !matches!(e.kind, Kind::NonReloc(_)) {
            self.reserve(1)?;
            let reg = self.fs().free_reg - 1;
            self.discharge_to_reg(e, reg);
        }
        Ok(())
    }

    /// The instruction that decides whether the jump at `pc` is taken.
    fn jump_control(&mut self, pc: usize) -> usize {
        if pc >= 1
            && matches!(
                self.op(pc - 1),
                Op::Eq { .. }
                    | Op::Lt { .. }
                    | Op::Le { .. }
                    | Op::Test { .. }
                    | Op::TestSet { .. }
            )
        {
            pc - 1
        } else {
            pc
        }
    }

    fn needs_value(&mut self, list: &[usize]) -> bool {
        list.iter().any(|&pc| {
            let control = self.jump_control(pc);
            !matches!(self.op(control), Op::TestSet { .. })
        })
    }

    /// Makes the `TestSet` before a jump store into `reg`, or only test.
    fn patch_test_reg(&mut self, jump: usize, reg: Reg) -> bool {
        let control = self.jump_control(jump);
        let Op::TestSet { b, k, .. } = self.op(control) else {
            return false;
        };
        *self.op_mut(control) = if reg != NO_REG && reg != b {
            Op::TestSet { a: reg, b, k }
        } else {
            Op::Test { a: b, k }
        };
        true
    }

    fn fix_jump(&mut self, pc: usize, target: usize) {
        if let Op::Jmp { offset, .. } = self.op_mut(pc) {
            *offset = target as i32 - (pc as i32 + 1);
        }
    }

    fn patch_with_values(&mut self, list: &[usize], value_target: usize, reg: Reg, default: usize) {
        for &pc in list {
            if self.patch_test_reg(pc, reg) {
                self.fix_jump(pc, value_target);
            } else {
                self.fix_jump(pc, default);
            }
        }
    }

    pub(super) fn patch_list(&mut self, list: &[usize], target: usize) {
        self.patch_with_values(list, target, NO_REG, target);
    }

    /// The current position, noted as the target of a jump.
    pub(super) fn label(&mut self) -> usize {
        let pc = self.pc();
        self.fs().last_target = pc;
        pc
    }

    pub(super) fn patch_to_here(&mut self, list: &[usize]) {
        let here = self.label();
        self.patch_list(list, here);
    }

    pub(super) fn jump(&mut self) -> usize {
        self.emit(Op::Jmp {
            offset: -1,
            tested: false,
        })
    }

    pub(super) fn jump_to(&mut self, target: usize) {
        let pc = self.jump();
        self.patch_list(&[pc], target);
    }

    fn exp_to_reg(&mut self, e: &mut Exp, reg: Reg) {
        self.discharge_to_reg(e, reg);
        if let Kind::Jump(pc) = e.kind {
            e.t.push(pc);
        }
        if e.has_jumps() {
            let t = std::mem::take(&mut e.t);
            let f = std::mem::take(&mut e.f);
            let (mut load_false, mut load_true) = (0, 0);
            if self.needs_value(&t) || self.needs_value(&f) {
                let skip = (!matches!(e.kind, Kind::Jump(_))).then(|| self.jump());
                self.label();
                load_false = self.emit(Op::LoadFalseSkip { a: reg });
                self.label();
                load_true = self.emit(Op::LoadBool { a: reg, b: true });
                self.patch_to_here(skip.as_slice());
            }
            let end = self.label();
            self.patch_with_values(&f, end, reg, load_false);
            self.patch_with_values(&t, end, reg, load_true);
        }
        e.kind = Kind::NonReloc(reg);
    }

    pub(super) fn exp_to_next_reg(&mut self, e: &mut Exp) -> Coded<()> {
        self.discharge_vars(e);
        self.free_exp(e);
        self.reserve(1)?;
        let reg = self.fs().free_reg - 1;
        self.exp_to_reg(e, reg);
        Ok(())
    }

    pub(super) fn exp_to_any_reg(&mut self, e: &mut Exp) -> Coded<Reg> {
        self.discharge_vars(e);
        if let Kind::NonReloc(r) = e.kind {
            if !e.has_jumps() {
                return Ok(r);
            }
            if r as usize >= self.var_stack() {
                self.exp_to_reg(e, r);
                return Ok(r);
            }
        }
        self.exp_to_next_reg(e)?;
        Ok(self.fs().free_reg - 1)
    }

    /// Like `exp_to_any_reg`, but an upvalue may stay an upvalue.
    pub(super) fn exp_to_reg_or_upval(&mut self, e: &mut Exp) -> Coded<()> {
        if !matches!(e.kind, Kind::Upval(_)) || e.has_jumps() {
            self.exp_to_any_reg(e)?;
        }
        Ok(())
    }

    pub(super) fn exp_to_value(&mut self, e: &mut Exp) -> Coded<()> {
        if e.has_jumps() {
            self.exp_to_any_reg(e)?;
        } else {
            self.discharge_vars(e);
        }
        Ok(())
    }

    /// An operand that is a constant when it can be.
    fn exp_to_rk(&mut self, e: &mut Exp) -> Coded<Rk> {
        match self.constant_of(e) {
            Some(k) => {
                e.kind = Kind::Constant(k);
                Ok(Rk::K(k))
            }
            None => Ok(Rk::R(self.exp_to_any_reg(e)?)),
        }
    }

    /// An operand of an arithmetic or order operator. It stays a constant
    /// where C's instruction has it: elsewhere it is loaded by an instruction
    /// of its own, which a count hook hears of.
    fn operand(&mut self, e: &mut Exp, holds: Holds) -> Coded<Rk> {
        match (holds, numeral(e)) {
            (Holds::Constant, Some(_)) => self.exp_to_rk(e),
            // Part of C's instruction, however many constants there are.
            (Holds::Immediate, Some(Value::Int(i))) => {
                Ok(Rk::K(self.add_constant(ConstantKey::Int(i))))
            }
            (Holds::Immediate, Some(Value::Float(f))) => {
                Ok(Rk::K(self.add_constant(ConstantKey::Float(f.to_bits()))))
            }
            _ => Ok(Rk::R(self.exp_to_any_reg(e)?)),
        }
    }

    /// `t[key]`; `t` is a register or an upvalue.
    pub(super) fn indexed(&mut self, t: &mut Exp, key: &mut Exp) -> Coded<()> {
        if let Kind::Str(s) = key.kind
            && !key.has_jumps()
        {
            key.kind = Kind::Constant(self.string_constant(s));
        }
        let field = match key.kind {
            Kind::Constant(k) if !key.has_jumps() && k <= MAX_ARG => {
                let constant = self.fs().proto.constants[k as usize];
                match constant {
                    Value::Str(s) if self.heap.str(s).len() <= 40 => Some(k),
                    _ => None,
                }
            }
            _ => None,
        };
        if matches!(t.kind, Kind::Upval(_)) && field.is_none() {
            self.exp_to_any_reg(t)?;
        }
        if let (Kind::Upval(up), Some(k)) = (t.kind, field) {
            t.kind = Kind::IndexUp { up, k };
            return Ok(());
        }
        let table = match t.kind {
            Kind::Local { reg, .. } => reg,
            Kind::NonReloc(reg) => reg,
            _ => self.exp_to_any_reg(t)?,
        };
        t.kind = match (field, &key.kind) {
            (Some(k), _) => Kind::IndexStr { t: table, k },
            (None, &Kind::Int(i)) if !key.has_jumps() && (0..=255).contains(&i) => Kind::IndexInt {
                t: table,
                i: i as u8,
            },
            _ => Kind::Indexed {
                t: table,
                key: self.exp_to_any_reg(key)?,
            },
        };
        Ok(())
    }

    pub(super) fn self_op(&mut self, e: &mut Exp, key: &mut Exp) -> Coded<()> {
        self.exp_to_any_reg(e)?;
        let table = Self::register_of(e).unwrap_or(0);
        self.free_exp(e);
        let a = self.fs().free_reg;
        e.kind = Kind::NonReloc(a);
        self.reserve(2)?;
        let key_operand = self.exp_to_rk(key)?;
        self.emit(Op::Method {
            a,
            t: table,
            key: key_operand,
        });
        self.free_exp(key);
        Ok(())
    }

    fn negate_condition(&mut self, jump: usize) {
        let control = self.jump_control(jump);
        match self.op_mut(control) {
            Op::Eq { k, .. } | Op::Lt { k, .. } | Op::Le { k, .. } => *k = !*k,
            _ => {}
        }
    }

    fn cond_jump(&mut self, op: Op) -> usize {
        self.emit(op);
        self.jump()
    }

    fn jump_on_condition(&mut self, e: &mut Exp, k: bool) -> Coded<usize> {
        if let Kind::Reloc(pc) = e.kind
            && let Op::Not { b, .. } = self.op(pc)
        {
            let fs = self.fs();
            fs.proto.code.pop();
            fs.proto.lines.pop();
            return Ok(self.cond_jump(Op::Test { a: b, k: !k }));
        }
        self.discharge_to_any_reg(e)?;
        let b = Self::register_of(e).unwrap_or(0);
        self.free_exp(e);
        Ok(self.cond_jump(Op::TestSet { a: NO_REG, b, k }))
    }

    /// Falls through when `e` is true; `e.f` collects the jumps taken otherwise.
    pub(super) fn go_if_true(&mut self, e: &mut Exp) -> Coded<()> {
        self.discharge_vars(e);
        let jump = match e.kind {
            Kind::Jump(pc) => {
                self.negate_condition(pc);
                Some(pc)
            }
            Kind::Constant(_) | Kind::Float(_) | Kind::Int(_) | Kind::Str(_) | Kind::True => None,
            _ => Some(self.jump_on_condition(e, false)?),
        };
        e.f.extend(jump);
        let t = std::mem::take(&mut e.t);
        self.patch_to_here(&t);
        Ok(())
    }

    pub(super) fn go_if_false(&mut self, e: &mut Exp) -> Coded<()> {
        self.discharge_vars(e);
        let jump = match e.kind {
            Kind::Jump(pc) => Some(pc),
            Kind::Nil | Kind::False => None,
            _ => Some(self.jump_on_condition(e, true)?),
        };
        e.t.extend(jump);
        let f = std::mem::take(&mut e.f);
        self.patch_to_here(&f);
        Ok(())
    }

    fn code_not(&mut self, e: &mut Exp) -> Coded<()> {
        match e.kind {
            Kind::Nil | Kind::False => e.kind = Kind::True,
            Kind::Constant(_) | Kind::Float(_) | Kind::Int(_) | Kind::Str(_) | Kind::True => {
                e.kind = Kind::False;
            }
            Kind::Jump(pc) => self.negate_condition(pc),
            _ => {
                self.discharge_to_any_reg(e)?;
                self.free_exp(e);
                let b = Self::register_of(e).unwrap_or(0);
                e.kind = Kind::Reloc(self.emit(Op::Not { a: 0, b }));
            }
        }
        std::mem::swap(&mut e.t, &mut e.f);
        for list in [e.f.clone(), e.t.clone()] {
            for pc in list {
                self.patch_test_reg(pc, NO_REG);
            }
        }
        Ok(())
    }

    pub(super) fn store_var(&mut self, var: &Exp, value: &mut Exp) -> Coded<()> {
        match var.kind {
            Kind::Local { reg, .. } => {
                self.free_exp(value);
                self.exp_to_reg(value, reg);
                return Ok(());
            }
            Kind::Upval(up) => {
                let a = self.exp_to_any_reg(value)?;
                self.emit(Op::SetUpval { a, up });
            }
            Kind::IndexUp { up, k } => {
                let v = self.exp_to_rk(value)?;
                self.emit(Op::SetTabUp { up, k, v });
            }
            Kind::IndexInt { t, i } => {
                let v = self.exp_to_rk(value)?;
                self.emit(Op::SetI { t, i, v });
            }
            Kind::IndexStr { t, k } => {
                let v = self.exp_to_rk(value)?;
                self.emit(Op::SetField { t, k, v });
            }
            Kind::Indexed { t, key } => {
                let v = self.exp_to_rk(value)?;
                self.emit(Op::SetTable { t, key, v });
            }
            _ => {}
        }
        self.free_exp(value);
        Ok(())
    }

    fn fold(&mut self, op: ArithOp, e1: &mut Exp, e2: &Exp) -> bool {
        let (Some(a), Some(b)) = (numeral(e1), numeral(e2)) else {
            return false;
        };
        let valid = if op.is_bitwise() {
            let integral = |v| match v {
                Value::Float(f) => float_to_int(f).is_some(),
                _ => true,
            };
            integral(a) && integral(b)
        } else if matches!(op, ArithOp::Div | ArithOp::IDiv | ArithOp::Mod) {
            !matches!(b, Value::Int(0)) && !matches!(b, Value::Float(f) if f == 0.0)
        } else {
            true
        };
        if !valid {
            return false;
        }
        match crate::vm::ops::arithmetic(op, a, b) {
            Ok(Value::Int(i)) => e1.kind = Kind::Int(i),
            // Neither NaN nor zero, to keep the sign of -0.0.
            Ok(Value::Float(f)) if !f.is_nan() && f != 0.0 => e1.kind = Kind::Float(f),
            _ => return false,
        }
        true
    }

    fn finish_unary(&mut self, e: &mut Exp, line: u32, make: impl Fn(Reg) -> Op) -> Coded<()> {
        let b = self.exp_to_any_reg(e)?;
        self.free_exp(e);
        e.kind = Kind::Reloc(self.emit(make(b)));
        self.fix_line(line);
        Ok(())
    }

    pub(super) fn prefix(&mut self, op: UnOp, e: &mut Exp, line: u32) -> Coded<()> {
        self.discharge_vars(e);
        let zero = Exp::new(Kind::Int(0));
        match op {
            UnOp::Minus | UnOp::BNot => {
                let op = if op == UnOp::Minus {
                    ArithOp::Unm
                } else {
                    ArithOp::BNot
                };
                if !self.fold(op, e, &zero) {
                    self.finish_unary(e, line, |b| Op::Unary { op, a: 0, b })?;
                }
            }
            UnOp::Len => self.finish_unary(e, line, |b| Op::Len { a: 0, b })?,
            UnOp::Not => self.code_not(e)?,
        }
        Ok(())
    }

    /// Prepares the first operand before the second one is read.
    pub(super) fn infix(&mut self, op: BinOp, v: &mut Exp) -> Coded<()> {
        self.discharge_vars(v);
        match op {
            BinOp::And => self.go_if_true(v)?,
            BinOp::Or => self.go_if_false(v)?,
            BinOp::Concat => self.exp_to_next_reg(v)?,
            BinOp::Eq | BinOp::Ne => {
                if numeral(v).is_none() {
                    self.exp_to_rk(v)?;
                }
            }
            BinOp::Arith(_) => {
                if numeral(v).is_none() {
                    self.exp_to_any_reg(v)?;
                }
            }
            BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                if !immediate(v) {
                    self.exp_to_any_reg(v)?;
                }
            }
        }
        Ok(())
    }

    fn concat(&mut self, e1: &mut Exp, e2: &mut Exp, line: u32) {
        let pc = self.pc();
        let first = Self::register_of(e1).unwrap_or(0);
        if pc > self.fs().last_target
            && pc > 0
            && let Op::Concat { n, .. } = self.op(pc - 1)
        {
            // Merge into the concatenation of the right operand.
            self.free_exp(e2);
            *self.op_mut(pc - 1) = Op::Concat { a: first, n: n + 1 };
        } else {
            self.emit(Op::Concat { a: first, n: 2 });
            self.free_exp(e2);
            self.fix_line(line);
        }
    }

    /// Codes a binary operator once both operands are read.
    pub(super) fn posfix(&mut self, op: BinOp, e1: &mut Exp, mut e2: Exp, line: u32) -> Coded<()> {
        self.discharge_vars(&mut e2);
        if let BinOp::Arith(op) = op
            && self.fold(op, e1, &e2)
        {
            return Ok(());
        }
        match op {
            BinOp::And => {
                e2.f.append(&mut e1.f);
                *e1 = e2;
            }
            BinOp::Or => {
                e2.t.append(&mut e1.t);
                *e1 = e2;
            }
            BinOp::Concat => {
                self.exp_to_next_reg(&mut e2)?;
                self.concat(e1, &mut e2, line);
            }
            BinOp::Arith(op) => {
                let (first, second) = arithmetic_holds(op, e1, &e2);
                let c = self.operand(&mut e2, second)?;
                let b = self.operand(e1, first)?;
                self.free_two(Self::register_of(e1), Self::register_of(&e2));
                e1.kind = Kind::Reloc(self.emit(Op::Arith { op, a: 0, b, c }));
                self.fix_line(line);
            }
            BinOp::Eq | BinOp::Ne => {
                if !matches!(e1.kind, Kind::NonReloc(_)) {
                    std::mem::swap(e1, &mut e2);
                }
                let b = Rk::R(self.exp_to_any_reg(e1)?);
                let c = self.exp_to_rk(&mut e2)?;
                self.free_two(Self::register_of(e1), Self::register_of(&e2));
                let k = op == BinOp::Eq;
                e1.kind = Kind::Jump(self.cond_jump(Op::Eq { b, c, k }));
            }
            BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                if matches!(op, BinOp::Gt | BinOp::Ge) {
                    std::mem::swap(e1, &mut e2);
                }
                let (first, second) = if immediate(&e2) {
                    (Holds::Nothing, Holds::Immediate)
                } else if immediate(e1) {
                    (Holds::Immediate, Holds::Nothing)
                } else {
                    (Holds::Nothing, Holds::Nothing)
                };
                let b = self.operand(e1, first)?;
                let c = self.operand(&mut e2, second)?;
                self.free_two(Self::register_of(e1), Self::register_of(&e2));
                let jump = self.cond_jump(if matches!(op, BinOp::Lt | BinOp::Gt) {
                    Op::Lt { b, c, k: true }
                } else {
                    Op::Le { b, c, k: true }
                });
                *e1 = Exp::new(Kind::Jump(jump));
            }
        }
        Ok(())
    }

    pub(super) fn code_return(&mut self, first: Reg, results: Option<usize>) {
        let b = results.map_or(0, |n| n + 1) as u8;
        self.emit(Op::Return {
            a: first,
            b,
            tail: false,
        });
    }

    pub(super) fn set_list(&mut self, base: Reg, stored: usize, pending: Option<usize>) {
        self.emit(Op::SetList {
            a: base,
            n: pending.unwrap_or(0) as u8,
            first: stored as u32,
        });
        self.fs().free_reg = base + 1;
    }
}
