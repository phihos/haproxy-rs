//! Turning a compiled log-format into bytes.
//! C: log.c: sess_build_logline_orig

use super::compile::{Format, LogFormat, Node, Typecast};
use super::options;
use super::scratch;
use super::stream::{Counts, LogContext};
use super::write::{Line, Written};
use crate::expr::Expr;
use crate::sample::{Data, Sample, SmpType, opt};
use hap_core::encode::{ByteSet, HTTP_MAP};

impl LogFormat {
    /// Builds the line for `ctx`. `size` is the room C has for it, including
    /// the final zero: at most `size - 1` bytes come back, cut where C cuts.
    ///
    /// The format must have been through [`LogFormat::check`].
    pub fn render(&self, ctx: &mut dyn LogContext, size: usize) -> Vec<u8> {
        self.render_into(ctx, size, Vec::new())
    }

    /// [`LogFormat::render`] into the room of `out`, whatever is in it.
    pub fn render_into(&self, ctx: &mut dyn LogContext, size: usize, out: Vec<u8>) -> Vec<u8> {
        self.build(ctx, size, out, false)
    }

    /// [`LogFormat::render_into`] for the line of a stream's log, over which
    /// what is said while it is made goes (see [`scratch::said`]).
    pub fn render_logline(&self, ctx: &mut dyn LogContext, size: usize, out: Vec<u8>) -> Vec<u8> {
        scratch::listen(|| self.build(ctx, size, out, true)).0
    }

    fn build(&self, ctx: &mut dyn LogContext, size: usize, out: Vec<u8>, logline: bool) -> Vec<u8> {
        let mut builder = Builder {
            line: Line::new(size, self.options, out),
            logline,
            counts: None,
            global: self.options,
            space_done: true,
            first_name: true,
            spaces_seen: false,
        };
        // a line that is full just ends
        let _ = builder.build(&self.nodes, ctx);
        builder.line.out
    }
}

pub(super) struct Builder {
    pub line: Line,
    /// This is the line of a stream's log.
    logline: bool,
    /// The counters, once a field has asked for them.
    pub counts: Option<Counts>,
    /// The options of the whole format.
    global: u32,
    /// The last thing written was a separator, or nothing yet.
    space_done: bool,
    first_name: bool,
    /// A request line with a space was seen. C does not reset its count from
    /// one alias to the next.
    pub spaces_seen: bool,
}

impl Builder {
    fn prepare(&mut self, format: Option<&Format>) {
        (self.line.options, self.line.typecast) = match format {
            Some(format) => (format.options, format.typecast),
            None => (self.global, Typecast::Same),
        };
    }

    /// Writes what has been said over the line of a log. To be called after
    /// anything which may run a script, before its value is written.
    pub(super) fn overwritten(&mut self) {
        if self.logline {
            scratch::overwrite(&mut self.line.out, &scratch::take());
        }
    }

    fn build(&mut self, nodes: &[Node], ctx: &mut dyn LogContext) -> Written {
        if self.global & options::JSON != 0 {
            self.line.char(b'{')?;
        } else if self.global & options::CBOR != 0 {
            self.line.cbor_byte(0xbf)?;
        }
        let encoding = self.global & options::ENCODE != 0;
        for node in nodes {
            let format = match node {
                Node::Separator => {
                    if !encoding && !self.space_done {
                        self.line.char(b' ')?;
                        self.space_done = true;
                    }
                    continue;
                }
                Node::Text(text) => {
                    if !encoding {
                        self.line.literal(text)?;
                        self.space_done = false;
                    }
                    continue;
                }
                Node::Expr(_, format) | Node::Alias(_, format) => format,
            };
            if encoding {
                self.prepare(None);
                // an anonymous value cannot be represented
                let Some(name) = &format.name else {
                    self.space_done = false;
                    continue;
                };
                self.name(name)?;
            }
            let base = self.line.out.len();
            self.prepare(Some(format));
            match node {
                Node::Expr(expr, _) => {
                    self.expression(expr, ctx)?;
                    self.space_done = false;
                }
                Node::Alias(alias, _) => self.field(alias.field, ctx)?,
                _ => {}
            }
            if self.line.out.len() == base {
                if self.line.has(options::JSON) {
                    self.line.put(b"null")?;
                }
                if self.line.has(options::CBOR) {
                    self.line.cbor_byte(0xf6)?;
                }
            }
            self.line.end_text()?;
            if self.line.out.len() != base {
                self.space_done = false;
            }
        }
        self.prepare(None);
        if self.global & options::JSON != 0 {
            self.line.char(b'}')?;
        } else if self.global & options::CBOR != 0 {
            self.line.cbor_byte(0xff)?;
        }
        Ok(())
    }

    /// The key of a value in an encoded line.
    fn name(&mut self, name: &[u8]) -> Written {
        if self.line.has(options::JSON) {
            if !self.first_name {
                self.line.char(b',')?;
                self.line.char(b' ')?;
            }
            self.line.char(b'"')?;
            self.line.literal(name)?;
            self.line.char(b'"')?;
            self.line.char(b':')?;
            self.line.char(b' ')?;
        } else {
            self.line.cbor_text(name)?;
        }
        self.first_name = false;
        Ok(())
    }

    fn expression(&mut self, expr: &Expr, ctx: &mut dyn LogContext) -> Written {
        let line = &mut self.line;
        let mut fetch = |direction: u32| {
            let mut smp = Sample::new(direction | opt::FINAL);
            expr.process(&mut smp, ctx).then_some(smp.data)
        };
        let mut value = None;
        if line.has(options::REQ_CAP) {
            value = fetch(opt::DIR_REQ);
        }
        if value.is_none() && line.has(options::RES_CAP) {
            value = fetch(opt::DIR_RES);
        }
        if value.is_none() && !line.has(options::REQ_CAP | options::RES_CAP) {
            value = fetch(opt::DIR_REQ);
        }
        self.overwritten();
        let line = &mut self.line;

        let had = value.as_ref().map(Data::kind);
        let mut kind = SmpType::Str;
        if had == Some(SmpType::Bin)
            && line.has(options::BIN)
            && line.typecast != Typecast::To(SmpType::Str)
        {
            kind = SmpType::Bin;
        }
        if line.has(options::ENCODE) {
            match line.typecast {
                Typecast::Raw => {
                    // the value as it is, whatever the options say
                    line.options = 0;
                    kind = SmpType::Bin;
                }
                Typecast::To(wanted) => kind = wanted,
                Typecast::Same => match had {
                    Some(t @ (SmpType::Sint | SmpType::Bool)) => kind = t,
                    Some(SmpType::Bin) if line.has(options::CBOR) => kind = SmpType::Bin,
                    _ => {}
                },
            }
        }
        let value = value.and_then(|mut data| data.convert(kind).then_some(data));
        let bytes = value.as_ref().map_or(&[][..], Data::bytes);
        if line.has(options::HTTP) {
            return line.encode_chunk(bytes, b'%', &HTTP_MAP);
        }
        match (&value, kind) {
            (Some(_), SmpType::Bin) => line.encode_chunk(bytes, 0, &ByteSet::empty()),
            (Some(data), SmpType::Sint) => line.encoded_int(data.sint()),
            (Some(data), SmpType::Bool) => line.boolean(data.sint() != 0),
            _ => line.bytes(bytes),
        }
    }
}
