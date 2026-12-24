//! Statements, blocks, functions and jumps.

use std::sync::Arc;

use super::lexer::Token;
use super::{Block, CompileError, Exp, Kind, Label, Parser, VarKind};
use crate::bytecode::Op;

type Parsed<T> = Result<T, CompileError>;

impl Parser<'_> {
    fn block_follows(&self, with_until: bool) -> bool {
        match self.token {
            Token::Else | Token::ElseIf | Token::End | Token::Eof => true,
            Token::Until => with_until,
            _ => false,
        }
    }

    pub(super) fn statement_list(&mut self) -> Parsed<()> {
        while !self.block_follows(true) {
            let last = self.token == Token::Return;
            self.statement()?;
            if last {
                break;
            }
        }
        Ok(())
    }

    pub(super) fn enter_block(&mut self, is_loop: bool) {
        let first_label = self.labels.len();
        let first_goto = self.gotos.len();
        let fs = self.fs();
        let inside_tbc = fs.blocks.last().is_some_and(|b| b.inside_tbc);
        let nactvar = fs.nactvar;
        fs.blocks.push(Block {
            first_label,
            first_goto,
            nactvar,
            upval: false,
            is_loop,
            inside_tbc,
        });
    }

    pub(super) fn leave_block(&mut self) -> Parsed<()> {
        let Some(block) = self.fs().blocks.last() else {
            return Ok(());
        };
        let (nactvar, is_loop) = (block.nactvar, block.is_loop);
        let level = self.reg_level(nactvar);
        self.remove_locals(nactvar);
        let mut closed = false;
        if is_loop {
            // Pending breaks jump here.
            closed = self.create_label(Arc::from(&b"break"[..]), 0, false)?;
        }
        let nested = self.fs().blocks.len() > 1;
        let Some(block) = self.fs().blocks.pop() else {
            return Ok(());
        };
        if !closed && nested && block.upval {
            self.emit(Op::Close { a: level as u8 });
        }
        self.fs().free_reg = level as u8;
        self.labels.truncate(block.first_label);
        if nested {
            self.move_gotos_out(&block);
        } else if let Some(goto) = self.gotos.get(block.first_goto) {
            let message = if &*goto.name == b"break" {
                format!("break outside loop at line {}", goto.line)
            } else {
                format!(
                    "no visible label '{}' for <goto> at line {}",
                    String::from_utf8_lossy(&goto.name),
                    goto.line
                )
            };
            return Err(self.semantic_error(&message));
        }
        Ok(())
    }

    /// Gotos pending in a block become pending in the enclosing one.
    fn move_gotos_out(&mut self, block: &Block) {
        let level = self.reg_level(block.nactvar);
        for goto in &mut self.gotos[block.first_goto..] {
            goto.close |= goto.level > level && block.upval;
            goto.level = level;
            goto.nactvar = block.nactvar;
        }
    }

    fn solve_goto(&mut self, index: usize, label: &Label) -> Parsed<()> {
        let goto = self.gotos.remove(index);
        if goto.nactvar < label.nactvar {
            let name = self.var(goto.nactvar).name.clone();
            return Err(self.semantic_error(&format!(
                "<goto {}> at line {} jumps into the scope of local '{}'",
                String::from_utf8_lossy(&goto.name),
                goto.line,
                String::from_utf8_lossy(&name)
            )));
        }
        self.patch_list(&[goto.pc], label.pc);
        Ok(())
    }

    /// Declares a label here and resolves the gotos of the block that name it.
    /// True when a `Close` was needed.
    fn create_label(&mut self, name: Arc<[u8]>, line: u32, last: bool) -> Parsed<bool> {
        let pc = self.label();
        let block = self.fs().blocks.last();
        let (block_vars, first_goto) = block.map_or((0, 0), |b| (b.nactvar, b.first_goto));
        let label = Label {
            name,
            pc,
            line,
            // A label that ends its block is outside the scope of the block's locals.
            nactvar: if last { block_vars } else { self.fs().nactvar },
            level: 0,
            close: false,
        };
        self.labels.push(label.clone());
        let mut needs_close = false;
        let mut i = first_goto;
        while i < self.gotos.len() {
            if self.gotos[i].name == label.name {
                needs_close |= self.gotos[i].close;
                self.solve_goto(i, &label)?;
            } else {
                i += 1;
            }
        }
        if needs_close {
            let a = self.var_stack() as u8;
            self.emit(Op::Close { a });
        }
        Ok(needs_close)
    }

    fn find_label(&mut self, name: &[u8]) -> Option<Label> {
        let first = self.fs().first_label;
        self.labels[first..]
            .iter()
            .find(|l| &*l.name == name)
            .cloned()
    }

    fn new_goto(&mut self, name: Arc<[u8]>, line: u32, pc: usize) {
        let nactvar = self.fs().nactvar;
        let level = self.reg_level(nactvar);
        self.gotos.push(Label {
            name,
            pc,
            line,
            nactvar,
            level,
            close: false,
        });
    }

    fn block(&mut self) -> Parsed<()> {
        self.enter_block(false);
        self.statement_list()?;
        self.leave_block()
    }

    fn goto_statement(&mut self) -> Parsed<()> {
        let line = self.lexer.line;
        let name = self.check_name()?;
        match self.find_label(&name) {
            None => {
                // A forward jump, resolved when the label appears.
                let pc = self.jump();
                self.new_goto(name, line, pc);
            }
            Some(label) => {
                let level = self.reg_level(label.nactvar);
                if self.var_stack() > level {
                    self.emit(Op::Close { a: level as u8 });
                }
                self.jump_to(label.pc);
            }
        }
        Ok(())
    }

    fn label_statement(&mut self, name: Arc<[u8]>, line: u32) -> Parsed<()> {
        self.check_next(&Token::DbColon)?;
        while matches!(self.token, Token::Char(b';') | Token::DbColon) {
            self.statement()?;
        }
        if let Some(label) = self.find_label(&name) {
            return Err(self.semantic_error(&format!(
                "label '{}' already defined on line {}",
                String::from_utf8_lossy(&name),
                label.line
            )));
        }
        let last = self.block_follows(false);
        self.create_label(name, line, last)?;
        Ok(())
    }

    /// A condition; returns the jumps taken when it is false.
    fn condition(&mut self) -> Parsed<Vec<usize>> {
        let mut e = self.expression()?;
        if e.kind == Kind::Nil {
            e.kind = Kind::False;
        }
        self.go_if_true(&mut e)?;
        Ok(e.f)
    }

    fn while_statement(&mut self, line: u32) -> Parsed<()> {
        self.advance()?;
        let start = self.label();
        let exit = self.condition()?;
        self.enter_block(true);
        self.check_next(&Token::Do)?;
        self.block()?;
        self.jump_to(start);
        self.check_match(&Token::End, &Token::While, line)?;
        self.leave_block()?;
        self.patch_to_here(&exit);
        Ok(())
    }

    fn repeat_statement(&mut self, line: u32) -> Parsed<()> {
        let start = self.label();
        self.enter_block(true);
        self.enter_block(false);
        self.advance()?;
        self.statement_list()?;
        self.check_match(&Token::Until, &Token::Repeat, line)?;
        // The condition is inside the scope of the body.
        let mut again = self.condition()?;
        let (upval, nactvar) = self
            .fs()
            .blocks
            .last()
            .map_or((false, 0), |b| (b.upval, b.nactvar));
        let level = self.reg_level(nactvar) as u8;
        self.leave_block()?;
        if upval {
            let exit = self.jump();
            self.patch_to_here(&again);
            self.emit(Op::Close { a: level });
            again = vec![self.jump()];
            self.patch_to_here(&[exit]);
        }
        self.patch_list(&again, start);
        self.leave_block()
    }

    fn expression_in_register(&mut self) -> Parsed<()> {
        let mut e = self.expression()?;
        self.exp_to_next_reg(&mut e)
    }

    /// The body of a `for` loop whose control values start at `base`.
    fn for_body(&mut self, base: u8, line: u32, vars: usize, generic: bool) -> Parsed<()> {
        self.check_next(&Token::Do)?;
        let prep = self.emit(if generic {
            Op::TForPrep { a: base, offset: 0 }
        } else {
            Op::ForPrep { a: base, offset: 0 }
        });
        self.enter_block(false);
        self.activate_locals(vars);
        self.reserve(vars)?;
        self.block()?;
        self.leave_block()?;
        let target = self.label();
        let skip = (target - (prep + 1)) as u32;
        if let Op::ForPrep { offset, .. } | Op::TForPrep { offset, .. } = self.op_mut(prep) {
            *offset = skip;
        }
        if generic {
            self.emit(Op::TForCall {
                a: base,
                c: vars as u8,
            });
            self.fix_line(line);
        }
        let back = (self.pc() + 1 - (prep + 1)) as u32;
        self.emit(if generic {
            Op::TForLoop {
                a: base,
                offset: back,
            }
        } else {
            Op::ForLoop {
                a: base,
                offset: back,
            }
        });
        self.fix_line(line);
        Ok(())
    }

    fn numeric_for(&mut self, name: Arc<[u8]>, line: u32) -> Parsed<()> {
        let base = self.fs().free_reg;
        for _ in 0..3 {
            self.new_local_named("(for state)")?;
        }
        self.new_local(name)?;
        self.check_char(b'=')?;
        self.expression_in_register()?;
        self.check_char(b',')?;
        self.expression_in_register()?;
        if self.test_char(b',')? {
            self.expression_in_register()?;
        } else {
            let reg = self.fs().free_reg;
            self.code_int(reg, 1);
            self.reserve(1)?;
        }
        self.activate_locals(3);
        self.for_body(base, line, 1, false)
    }

    fn generic_for(&mut self, name: Arc<[u8]>) -> Parsed<()> {
        let base = self.fs().free_reg;
        let mut vars = 1;
        for _ in 0..4 {
            self.new_local_named("(for state)")?;
        }
        self.new_local(name)?;
        while self.test_char(b',')? {
            let name = self.check_name()?;
            self.new_local(name)?;
            vars += 1;
        }
        self.check_next(&Token::In)?;
        let line = self.lexer.line;
        let (n, mut e) = self.expression_list()?;
        self.adjust_assign(4, n, &mut e)?;
        self.activate_locals(4);
        // The fourth value is closed when the loop ends.
        if let Some(block) = self.fs().blocks.last_mut() {
            block.upval = true;
            block.inside_tbc = true;
        }
        self.check_stack(3)?;
        self.for_body(base, line, vars, true)
    }

    fn for_statement(&mut self, line: u32) -> Parsed<()> {
        self.enter_block(true);
        self.advance()?;
        let name = self.check_name()?;
        match self.token {
            Token::Char(b'=') => self.numeric_for(name, line)?,
            Token::Char(b',') | Token::In => self.generic_for(name)?,
            _ => return Err(self.syntax_error("'=' or 'in' expected")),
        }
        self.check_match(&Token::End, &Token::For, line)?;
        self.leave_block()
    }

    /// `if cond then` or `elseif cond then` with its block.
    fn then_block(&mut self, escapes: &mut Vec<usize>) -> Parsed<()> {
        self.advance()?;
        let mut e = self.expression()?;
        self.check_next(&Token::Then)?;
        let skip = if self.token == Token::Break {
            let line = self.lexer.line;
            self.go_if_false(&mut e)?;
            self.advance()?;
            self.enter_block(false);
            for pc in std::mem::take(&mut e.t) {
                self.new_goto(Arc::from(&b"break"[..]), line, pc);
            }
            while self.test_char(b';')? {}
            if self.block_follows(false) {
                // The jump is the whole block.
                return self.leave_block();
            }
            vec![self.jump()]
        } else {
            self.go_if_true(&mut e)?;
            self.enter_block(false);
            e.f
        };
        self.statement_list()?;
        self.leave_block()?;
        if matches!(self.token, Token::Else | Token::ElseIf) {
            escapes.push(self.jump());
        }
        self.patch_to_here(&skip);
        Ok(())
    }

    fn if_statement(&mut self, line: u32) -> Parsed<()> {
        let mut escapes = Vec::new();
        self.then_block(&mut escapes)?;
        while self.token == Token::ElseIf {
            self.then_block(&mut escapes)?;
        }
        if self.test_next(&Token::Else)? {
            self.block()?;
        }
        self.check_match(&Token::End, &Token::If, line)?;
        self.patch_to_here(&escapes);
        Ok(())
    }

    /// The parameters and body of a function, leaving the closure in a register.
    pub(super) fn function_body(&mut self, method: bool, line: u32) -> Parsed<Exp> {
        self.open_function(line, false);
        self.check_char(b'(')?;
        if method {
            self.new_local_named("self")?;
            self.activate_locals(1);
        }
        let mut params = 0;
        let mut vararg = false;
        if self.token != Token::Char(b')') {
            loop {
                match self.token {
                    Token::Name(_) => {
                        let name = self.check_name()?;
                        self.new_local(name)?;
                        params += 1;
                    }
                    Token::Dots => {
                        self.advance()?;
                        vararg = true;
                    }
                    _ => return Err(self.syntax_error("<name> or '...' expected")),
                }
                if vararg || !self.test_char(b',')? {
                    break;
                }
            }
        }
        self.activate_locals(params);
        let nactvar = self.fs().nactvar;
        self.fs().proto.params = nactvar as u8;
        self.fs().proto.vararg = vararg;
        self.reserve(nactvar)?;
        self.check_char(b')')?;
        self.statement_list()?;
        self.fs().proto.last_line_defined = self.lexer.line;
        self.check_match(&Token::End, &Token::Function, line)?;
        let proto = self.close_function()?;
        let protos = &mut self.fs().proto.protos;
        protos.push(Arc::new(proto));
        let index = (protos.len() - 1) as u32;
        let mut e = Exp::new(Kind::Reloc(self.emit(Op::Closure { a: 0, proto: index })));
        self.exp_to_next_reg(&mut e)?;
        Ok(e)
    }

    /// Makes `n` expressions, the last of them `e`, fill `wanted` registers.
    fn adjust_assign(&mut self, wanted: usize, n: usize, e: &mut Exp) -> Parsed<()> {
        let needed = wanted as isize - n as isize;
        if e.has_multiple_results() {
            let extra = (needed + 1).max(0) as usize;
            self.set_returns(e, Some(extra))?;
        } else {
            if e.kind != Kind::Void {
                self.exp_to_next_reg(e)?;
            }
            if needed > 0 {
                let from = self.fs().free_reg;
                self.code_nil(from, needed as usize);
            }
        }
        if needed > 0 {
            self.reserve(needed as usize)?;
        } else {
            let fs = self.fs();
            fs.free_reg = (fs.free_reg as isize + needed) as u8;
        }
        Ok(())
    }

    /// An assignment to `v` must not disturb the tables and keys of the targets before it.
    fn check_conflict(&mut self, targets: &mut [Exp], v: &Exp) -> Parsed<()> {
        let extra = self.fs().free_reg;
        let mut conflict = false;
        for target in targets.iter_mut() {
            match target.kind {
                Kind::IndexUp { up, k } => {
                    if v.kind == Kind::Upval(up) {
                        conflict = true;
                        target.kind = Kind::IndexStr { t: extra, k };
                    }
                }
                Kind::Indexed { .. } | Kind::IndexStr { .. } | Kind::IndexInt { .. } => {
                    let Kind::Local { reg, .. } = v.kind else {
                        continue;
                    };
                    if let Kind::Indexed { t, key } = &mut target.kind {
                        if *t == reg {
                            conflict = true;
                            *t = extra;
                        }
                        if *key == reg {
                            conflict = true;
                            *key = extra;
                        }
                    } else if let Kind::IndexStr { t, .. } | Kind::IndexInt { t, .. } =
                        &mut target.kind
                        && *t == reg
                    {
                        conflict = true;
                        *t = extra;
                    }
                }
                _ => {}
            }
        }
        if conflict {
            match v.kind {
                Kind::Local { reg, .. } => {
                    self.emit(Op::Move { a: extra, b: reg });
                }
                Kind::Upval(up) => {
                    self.emit(Op::GetUpval { a: extra, up });
                }
                _ => {}
            }
            self.reserve(1)?;
        }
        Ok(())
    }

    fn check_assignable(&mut self, e: &Exp) -> Parsed<()> {
        if !matches!(
            e.kind,
            Kind::Local { .. }
                | Kind::Upval(_)
                | Kind::Const(_)
                | Kind::Indexed { .. }
                | Kind::IndexUp { .. }
                | Kind::IndexInt { .. }
                | Kind::IndexStr { .. }
        ) {
            return Err(self.syntax_error("syntax error"));
        }
        self.check_readonly(e)
    }

    /// An assignment whose first target is `first`, or a call.
    fn expression_statement(&mut self) -> Parsed<()> {
        let first = self.suffixed_expression()?;
        if !matches!(self.token, Token::Char(b'=' | b',')) {
            let Kind::Call(pc) = first.kind else {
                return Err(self.syntax_error("syntax error"));
            };
            if let Op::Call { c, .. } = self.op_mut(pc) {
                *c = 1;
            }
            return Ok(());
        }
        let mut targets = vec![first];
        let depth = self.depth;
        loop {
            let last = targets[targets.len() - 1].clone();
            self.check_assignable(&last)?;
            if !self.test_char(b',')? {
                break;
            }
            let next = self.suffixed_expression()?;
            if !matches!(
                next.kind,
                Kind::Indexed { .. }
                    | Kind::IndexUp { .. }
                    | Kind::IndexInt { .. }
                    | Kind::IndexStr { .. }
            ) {
                self.check_conflict(&mut targets, &next)?;
            }
            targets.push(next);
            self.enter_level()?;
        }
        self.check_char(b'=')?;
        let (n, mut e) = self.expression_list()?;
        let wanted = targets.len();
        if n == wanted {
            self.set_one_return(&mut e);
            if let Some(last) = targets.pop() {
                self.store_var(&last, &mut e)?;
            }
        } else {
            self.adjust_assign(wanted, n, &mut e)?;
        }
        while let Some(target) = targets.pop() {
            let reg = self.fs().free_reg - 1;
            let mut value = Exp::new(Kind::NonReloc(reg));
            self.store_var(&target, &mut value)?;
        }
        self.depth = depth;
        Ok(())
    }

    fn attribute(&mut self) -> Parsed<VarKind> {
        if !self.test_char(b'<')? {
            return Ok(VarKind::Regular);
        }
        let attribute = self.check_name()?;
        self.check_char(b'>')?;
        match &*attribute {
            b"const" => Ok(VarKind::Const),
            b"close" => Ok(VarKind::ToClose),
            other => Err(self.semantic_error(&format!(
                "unknown attribute '{}'",
                String::from_utf8_lossy(other)
            ))),
        }
    }

    fn local_statement(&mut self) -> Parsed<()> {
        let mut to_close = None;
        let mut names = 0;
        let mut last;
        loop {
            let name = self.check_name()?;
            last = self.new_local(name)?;
            let kind = self.attribute()?;
            self.var(last).kind = kind;
            if kind == VarKind::ToClose {
                if to_close.is_some() {
                    return Err(
                        self.semantic_error("multiple to-be-closed variables in local list")
                    );
                }
                to_close = Some(self.fs().nactvar + names);
            }
            names += 1;
            if !self.test_char(b',')? {
                break;
            }
        }
        let (n, mut e) = if self.test_char(b'=')? {
            self.expression_list()?
        } else {
            (0, Exp::new(Kind::Void))
        };
        let constant = match e.kind {
            Kind::Nil | Kind::True | Kind::False | Kind::Int(_) | Kind::Float(_) | Kind::Str(_)
                if !e.has_jumps() =>
            {
                Some(e.kind)
            }
            Kind::Const(index) if !e.has_jumps() => match self.vars[index].kind {
                VarKind::CompileTime(kind) => Some(kind),
                _ => None,
            },
            _ => None,
        };
        match constant {
            Some(value) if names == n && self.var(last).kind == VarKind::Const => {
                self.var(last).kind = VarKind::CompileTime(value);
                self.activate_locals(names - 1);
                self.fs().nactvar += 1;
            }
            _ => {
                self.adjust_assign(names, n, &mut e)?;
                self.activate_locals(names);
            }
        }
        if let Some(var) = to_close {
            if let Some(block) = self.fs().blocks.last_mut() {
                block.upval = true;
                block.inside_tbc = true;
            }
            let a = self.reg_level(var) as u8;
            self.emit(Op::Tbc { a });
        }
        Ok(())
    }

    fn local_function(&mut self) -> Parsed<()> {
        let name = self.check_name()?;
        let var = self.new_local(name)?;
        self.activate_locals(1);
        let line = self.lexer.line;
        self.function_body(false, line)?;
        // The variable is only visible to debuggers from here.
        let debug = self.var(var).debug;
        let pc = self.pc() as u32;
        self.fs().proto.locals[debug].start_pc = pc;
        Ok(())
    }

    fn function_statement(&mut self, line: u32) -> Parsed<()> {
        self.advance()?;
        let mut v = self.single_var()?;
        while self.token == Token::Char(b'.') {
            self.field_selector(&mut v)?;
        }
        let mut method = false;
        if self.token == Token::Char(b':') {
            method = true;
            self.field_selector(&mut v)?;
        }
        let mut body = self.function_body(method, line)?;
        self.check_readonly(&v)?;
        self.store_var(&v, &mut body)?;
        self.fix_line(line);
        Ok(())
    }

    fn return_statement(&mut self) -> Parsed<()> {
        let mut first = self.var_stack() as u8;
        let results;
        if self.block_follows(true) || self.token == Token::Char(b';') {
            results = Some(0);
        } else {
            let (n, mut e) = self.expression_list()?;
            if e.has_multiple_results() {
                self.set_returns(&mut e, None)?;
                let inside_tbc = self.fs().blocks.last().is_some_and(|b| b.inside_tbc);
                if let Kind::Call(pc) = e.kind
                    && n == 1
                    && !inside_tbc
                    && let Op::Call { a, b, .. } = *self.op_mut(pc)
                {
                    *self.op_mut(pc) = Op::TailCall { a, b };
                }
                results = None;
            } else {
                if n == 1 {
                    first = self.exp_to_any_reg(&mut e)?;
                } else {
                    self.exp_to_next_reg(&mut e)?;
                }
                results = Some(n);
            }
        }
        self.code_return(first, results);
        self.test_char(b';')?;
        Ok(())
    }

    fn statement(&mut self) -> Parsed<()> {
        let line = self.lexer.line;
        self.enter_level()?;
        match self.token {
            Token::Char(b';') => self.advance()?,
            Token::If => self.if_statement(line)?,
            Token::While => self.while_statement(line)?,
            Token::Do => {
                self.advance()?;
                self.block()?;
                self.check_match(&Token::End, &Token::Do, line)?;
            }
            Token::For => self.for_statement(line)?,
            Token::Repeat => self.repeat_statement(line)?,
            Token::Function => self.function_statement(line)?,
            Token::Local => {
                self.advance()?;
                if self.test_next(&Token::Function)? {
                    self.local_function()?;
                } else {
                    self.local_statement()?;
                }
            }
            Token::DbColon => {
                self.advance()?;
                let name = self.check_name()?;
                self.label_statement(name, line)?;
            }
            Token::Return => {
                self.advance()?;
                self.return_statement()?;
            }
            Token::Break => {
                let line = self.lexer.line;
                self.advance()?;
                let pc = self.jump();
                self.new_goto(Arc::from(&b"break"[..]), line, pc);
            }
            Token::Goto => {
                self.advance()?;
                self.goto_statement()?;
            }
            _ => self.expression_statement()?,
        }
        let level = self.var_stack() as u8;
        self.fs().free_reg = level;
        self.leave_level();
        Ok(())
    }
}
