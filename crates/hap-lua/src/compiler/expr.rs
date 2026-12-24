//! Expressions.

use super::code::{BinOp, UnOp};
use super::lexer::Token;
use super::{CompileError, Exp, Kind, Parser};
use crate::bytecode::{ArithOp, Op};

type Parsed<T> = Result<T, CompileError>;

/// Items of a table constructor stored by one `SetList`.
const FIELDS_PER_FLUSH: usize = 50;
const UNARY_PRIORITY: u8 = 12;

/// An operator with its left and right priorities.
type Priority = (BinOp, u8, u8);

fn binary_op(token: &Token) -> Option<Priority> {
    use ArithOp::*;
    let arith = BinOp::Arith;
    Some(match token {
        Token::Char(b'+') => (arith(Add), 10, 10),
        Token::Char(b'-') => (arith(Sub), 10, 10),
        Token::Char(b'*') => (arith(Mul), 11, 11),
        Token::Char(b'%') => (arith(Mod), 11, 11),
        Token::Char(b'^') => (arith(Pow), 14, 13),
        Token::Char(b'/') => (arith(Div), 11, 11),
        Token::IDiv => (arith(IDiv), 11, 11),
        Token::Char(b'&') => (arith(BAnd), 6, 6),
        Token::Char(b'|') => (arith(BOr), 4, 4),
        Token::Char(b'~') => (arith(BXor), 5, 5),
        Token::Shl => (arith(Shl), 7, 7),
        Token::Shr => (arith(Shr), 7, 7),
        Token::Concat => (BinOp::Concat, 9, 8),
        Token::Ne => (BinOp::Ne, 3, 3),
        Token::Eq => (BinOp::Eq, 3, 3),
        Token::Char(b'<') => (BinOp::Lt, 3, 3),
        Token::Le => (BinOp::Le, 3, 3),
        Token::Char(b'>') => (BinOp::Gt, 3, 3),
        Token::Ge => (BinOp::Ge, 3, 3),
        Token::And => (BinOp::And, 2, 2),
        Token::Or => (BinOp::Or, 1, 1),
        _ => return None,
    })
}

struct Constructor {
    table: u8,
    /// The last positional item read, not yet in a register.
    item: Exp,
    hash: usize,
    array: usize,
    pending: usize,
}

impl Parser<'_> {
    pub(super) fn expression(&mut self) -> Parsed<Exp> {
        Ok(self.sub_expression(0)?.0)
    }

    /// An expression of operators with priority above `limit`, and the first operator left over.
    fn sub_expression(&mut self, limit: u8) -> Parsed<(Exp, Option<Priority>)> {
        self.enter_level()?;
        let unary = match self.token {
            Token::Not => Some(UnOp::Not),
            Token::Char(b'-') => Some(UnOp::Minus),
            Token::Char(b'~') => Some(UnOp::BNot),
            Token::Char(b'#') => Some(UnOp::Len),
            _ => None,
        };
        let mut e = match unary {
            Some(op) => {
                let line = self.lexer.line;
                self.advance()?;
                let mut e = self.sub_expression(UNARY_PRIORITY)?.0;
                self.prefix(op, &mut e, line)?;
                e
            }
            None => self.simple_expression()?,
        };
        let mut next = binary_op(&self.token);
        while let Some((op, left, right)) = next {
            if left <= limit {
                break;
            }
            let line = self.lexer.line;
            self.advance()?;
            self.infix(op, &mut e)?;
            let (second, following) = self.sub_expression(right)?;
            self.posfix(op, &mut e, second, line)?;
            next = following;
        }
        self.leave_level();
        Ok((e, next))
    }

    fn simple_expression(&mut self) -> Parsed<Exp> {
        let kind = match &self.token {
            Token::Float(f) => Kind::Float(*f),
            Token::Int(i) => Kind::Int(*i),
            Token::Str(s) => {
                let s = s.clone();
                Kind::Str(self.intern(&s)?)
            }
            Token::Nil => Kind::Nil,
            Token::True => Kind::True,
            Token::False => Kind::False,
            Token::Dots => {
                if !self.fs().proto.vararg {
                    return Err(self.syntax_error("cannot use '...' outside a vararg function"));
                }
                Kind::Vararg(self.emit(Op::Vararg { a: 0, c: 1 }))
            }
            Token::Char(b'{') => return self.constructor(),
            Token::Function => {
                self.advance()?;
                let line = self.lexer.line;
                return self.function_body(false, line);
            }
            _ => return self.suffixed_expression(),
        };
        self.advance()?;
        Ok(Exp::new(kind))
    }

    fn primary_expression(&mut self) -> Parsed<Exp> {
        match self.token {
            Token::Char(b'(') => {
                let line = self.lexer.line;
                self.advance()?;
                let mut e = self.expression()?;
                self.check_match(&Token::Char(b')'), &Token::Char(b'('), line)?;
                self.discharge_vars(&mut e);
                Ok(e)
            }
            Token::Name(_) => self.single_var(),
            _ => Err(self.syntax_error("unexpected symbol")),
        }
    }

    /// `.name` or `:name` after `v`.
    pub(super) fn field_selector(&mut self, v: &mut Exp) -> Parsed<()> {
        self.exp_to_reg_or_upval(v)?;
        self.advance()?;
        let name = self.check_name()?;
        let mut key = Exp::new(Kind::Str(self.intern(&name)?));
        self.indexed(v, &mut key)
    }

    fn index_brackets(&mut self) -> Parsed<Exp> {
        self.advance()?;
        let mut key = self.expression()?;
        self.exp_to_value(&mut key)?;
        self.check_char(b']')?;
        Ok(key)
    }

    pub(super) fn suffixed_expression(&mut self) -> Parsed<Exp> {
        let line = self.lexer.line;
        let mut v = self.primary_expression()?;
        loop {
            match self.token {
                Token::Char(b'.') => self.field_selector(&mut v)?,
                Token::Char(b'[') => {
                    self.exp_to_reg_or_upval(&mut v)?;
                    let mut key = self.index_brackets()?;
                    self.indexed(&mut v, &mut key)?;
                }
                Token::Char(b':') => {
                    self.advance()?;
                    let name = self.check_name()?;
                    let mut key = Exp::new(Kind::Str(self.intern(&name)?));
                    self.self_op(&mut v, &mut key)?;
                    self.call_arguments(&mut v, line)?;
                }
                Token::Char(b'(') | Token::Str(_) | Token::Char(b'{') => {
                    self.exp_to_next_reg(&mut v)?;
                    self.call_arguments(&mut v, line)?;
                }
                _ => return Ok(v),
            }
        }
    }

    fn call_arguments(&mut self, function: &mut Exp, line: u32) -> Parsed<()> {
        let mut args = match &self.token {
            Token::Char(b'(') => {
                self.advance()?;
                let args = if self.token == Token::Char(b')') {
                    Exp::new(Kind::Void)
                } else {
                    let mut args = self.expression_list()?.1;
                    if args.has_multiple_results() {
                        self.set_returns(&mut args, None)?;
                    }
                    args
                };
                self.check_match(&Token::Char(b')'), &Token::Char(b'('), line)?;
                args
            }
            Token::Char(b'{') => self.constructor()?,
            Token::Str(s) => {
                let s = s.clone();
                let args = Exp::new(Kind::Str(self.intern(&s)?));
                self.advance()?;
                args
            }
            _ => return Err(self.syntax_error("function arguments expected")),
        };
        let Kind::NonReloc(base) = function.kind else {
            return Err(self.syntax_error("function arguments expected"));
        };
        let b = if args.has_multiple_results() {
            0
        } else {
            if args.kind != Kind::Void {
                self.exp_to_next_reg(&mut args)?;
            }
            self.fs().free_reg - base
        };
        let pc = self.emit(Op::Call { a: base, b, c: 2 });
        *function = Exp::new(Kind::Call(pc));
        self.fix_line(line);
        // The call removes the function and its arguments and leaves one result.
        self.fs().free_reg = base + 1;
        Ok(())
    }

    /// Returns how many expressions there are and the last one.
    pub(super) fn expression_list(&mut self) -> Parsed<(usize, Exp)> {
        let mut n = 1;
        let mut e = self.expression()?;
        while self.test_char(b',')? {
            self.exp_to_next_reg(&mut e)?;
            e = self.expression()?;
            n += 1;
        }
        Ok((n, e))
    }

    fn record_field(&mut self, cons: &mut Constructor) -> Parsed<()> {
        let reg = self.fs().free_reg;
        let mut key = if let Token::Name(_) = self.token {
            let name = self.check_name()?;
            Exp::new(Kind::Str(self.intern(&name)?))
        } else {
            self.index_brackets()?
        };
        cons.hash += 1;
        self.check_char(b'=')?;
        let mut table = Exp::new(Kind::NonReloc(cons.table));
        self.indexed(&mut table, &mut key)?;
        let mut value = self.expression()?;
        self.store_var(&table, &mut value)?;
        self.fs().free_reg = reg;
        Ok(())
    }

    fn close_list_field(&mut self, cons: &mut Constructor) -> Parsed<()> {
        if cons.item.kind == Kind::Void {
            return Ok(());
        }
        self.exp_to_next_reg(&mut cons.item)?;
        cons.item.kind = Kind::Void;
        if cons.pending == FIELDS_PER_FLUSH {
            self.set_list(cons.table, cons.array, Some(cons.pending));
            cons.array += cons.pending;
            cons.pending = 0;
        }
        Ok(())
    }

    fn last_list_field(&mut self, cons: &mut Constructor) -> Parsed<()> {
        if cons.pending == 0 {
            return Ok(());
        }
        if cons.item.has_multiple_results() {
            self.set_returns(&mut cons.item, None)?;
            self.set_list(cons.table, cons.array, None);
            // The number of values of the last expression is unknown: it is not counted.
            cons.pending -= 1;
        } else {
            if cons.item.kind != Kind::Void {
                self.exp_to_next_reg(&mut cons.item)?;
            }
            self.set_list(cons.table, cons.array, Some(cons.pending));
        }
        cons.array += cons.pending;
        Ok(())
    }

    fn constructor(&mut self) -> Parsed<Exp> {
        let line = self.lexer.line;
        let table = self.fs().free_reg;
        let pc = self.emit(Op::NewTable {
            a: table,
            array: 0,
            hash: 0,
        });
        self.reserve(1)?;
        let mut cons = Constructor {
            table,
            item: Exp::new(Kind::Void),
            hash: 0,
            array: 0,
            pending: 0,
        };
        self.check_char(b'{')?;
        loop {
            if self.token == Token::Char(b'}') {
                break;
            }
            self.close_list_field(&mut cons)?;
            let record = match self.token {
                Token::Name(_) => *self.lookahead()? == Token::Char(b'='),
                Token::Char(b'[') => true,
                _ => false,
            };
            if record {
                self.record_field(&mut cons)?;
            } else {
                cons.item = self.expression()?;
                cons.pending += 1;
            }
            if !(self.test_char(b',')? || self.test_char(b';')?) {
                break;
            }
        }
        self.check_match(&Token::Char(b'}'), &Token::Char(b'{'), line)?;
        self.last_list_field(&mut cons)?;
        *self.op_mut(pc) = Op::NewTable {
            a: table,
            array: cons.array as u32,
            hash: cons.hash as u32,
        };
        Ok(Exp::new(Kind::NonReloc(table)))
    }
}
