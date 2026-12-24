//! What a TCP stream's first bytes say about its TLS handshake.
//! C: payload.c: smp_client_hello_parse and the `ssl_*` fetches

use super::{Raw, bytes, raw, too_short as wait};
use crate::args::{Arg, NONE};
use crate::context::{Context, Direction};
use crate::place::use_;
use crate::registry::{Fetch, FetchFn, new_fetch as fetch};
use crate::sample::{Cursor, Data, Sample, SmpType as T, flag};

const fn plain(name: &'static str, output: T, use_bits: u32, run: FetchFn) -> Fetch {
    fetch(name, NONE, None, output, use_bits, run)
}

const L6: u32 = use_::L6REQ;
/// The lists a fingerprint is made of are also usable later.
const LATER: u32 = use_::L6REQ | use_::L4CLI | use_::L5CLI | use_::FTEND;

pub(super) const TABLE: &[Fetch] = &[
    plain("rep_ssl_hello_type", T::Sint, use_::L6RES, hello_type),
    plain("req_ssl_hello_type", T::Sint, L6, hello_type),
    plain("req_ssl_sni", T::Str, L6, sni),
    plain("req_ssl_ver", T::Sint, L6, version),
    plain("req.ssl_ec_ext", T::Bool, L6, ec_ext),
    plain("req.ssl_st_ext", T::Sint, L6, st_ext),
    plain("req.ssl_hello_type", T::Sint, L6, hello_type),
    plain("req.ssl_sni", T::Str, L6, sni),
    plain("req.ssl_cipherlist", T::Bin, LATER, cipherlist),
    plain("req.ssl_supported_groups", T::Bin, LATER, supported_groups),
    plain("req.ssl_sigalgs", T::Bin, LATER, sigalgs),
    plain("req.ssl_keyshare_groups", T::Bin, LATER, keyshare_groups),
    plain("req.ssl_alpn", T::Str, L6, alpn),
    plain("req.ssl_ver", T::Sint, L6, version),
    plain("res.ssl_hello_type", T::Sint, use_::L6RES, hello_type),
];

/// Why there is nothing to report.
enum Miss {
    /// This is no TLS hello.
    No,
    /// More bytes are needed to tell.
    Short,
}

fn finish(smp: &mut Sample, result: Result<(), Miss>) -> bool {
    match result {
        Ok(()) => true,
        Err(Miss::No) => false,
        Err(Miss::Short) => {
            wait(smp);
            smp.flags = flag::MAY_CHANGE;
            false
        }
    }
}

fn byte(data: &[u8], at: usize) -> Result<usize, Miss> {
    data.get(at).map(|&b| usize::from(b)).ok_or(Miss::No)
}

fn word(data: &[u8], at: usize) -> Result<usize, Miss> {
    Ok(byte(data, at)? << 8 | byte(data, at + 1)?)
}

fn part(data: &[u8], at: usize, len: usize) -> Result<&[u8], Miss> {
    data.get(at..).and_then(|d| d.get(..len)).ok_or(Miss::No)
}

/// The ClientHello from its ciphers on, and the length of their list.
fn client_hello<'a>(data: &'a [u8]) -> Result<(&'a [u8], usize), Miss> {
    let need = |n: usize| {
        if data.len() < n {
            Err(Miss::Short)
        } else {
            Ok(())
        }
    };
    need(1)?;
    if data[0] != 0x16 {
        return Err(Miss::No);
    }
    need(3)?;
    if data[1] < 0x03 {
        return Err(Miss::No);
    }
    need(5)?;
    let record = word(data, 3)?;
    if record < 1 + 3 + 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + 2 {
        return Err(Miss::No);
    }
    need(5 + record)?;
    let data = &data[5..];
    if data[0] != 0x01 {
        return Err(Miss::No);
    }
    let hello = usize::from(data[1]) << 16 | word(data, 2)?;
    if hello < 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + 2 || hello + 4 > record {
        return Err(Miss::No);
    }
    let data = part(data, 4, hello)?;
    if data[0] < 0x03 || data[1] < 0x01 {
        return Err(Miss::No);
    }
    let session = byte(data, 34)?;
    if session > 32 || session > hello - 35 {
        return Err(Miss::No);
    }
    let data = &data[35 + session..];
    if data.len() < 4 {
        return Err(Miss::No);
    }
    let ciphers = word(data, 0)?;
    if ciphers < 2 || ciphers > data.len() - 2 {
        return Err(Miss::No);
    }
    Ok((data, ciphers))
}

/// The extensions of the ClientHello: types and contents. An extension that
/// does not fit ends the hello as no hello.
struct Extensions<'a>(&'a [u8]);

impl<'a> Extensions<'a> {
    fn of(data: &'a [u8]) -> Result<Extensions<'a>, Miss> {
        let (data, ciphers) = client_hello(data)?;
        let data = &data[2 + ciphers..];
        if data.len() < 2 || data[0] < 1 || usize::from(data[0]) > data.len() {
            return Err(Miss::No);
        }
        let data = data.get(1 + usize::from(data[0])..).ok_or(Miss::No)?;
        if data.len() < 2 || word(data, 0)? > data.len() - 2 {
            return Err(Miss::No);
        }
        Ok(Extensions(&data[2..2 + word(data, 0)?]))
    }

    /// The contents of the next extension of type `wanted`.
    fn find(&mut self, wanted: usize) -> Result<Option<&'a [u8]>, Miss> {
        while self.0.len() >= 4 {
            let kind = word(self.0, 0)?;
            let len = word(self.0, 2)?;
            let body = part(self.0, 4, len)?;
            self.0 = &self.0[4 + len..];
            if kind == wanted {
                return Ok(Some(body));
            }
        }
        Ok(None)
    }
}

fn channel<'c>(smp: &Sample, ctx: &'c dyn Context) -> Option<Raw<'c>> {
    raw(ctx, Direction::of(smp.opt))
}

fn found(smp: &mut Sample, data: Data) {
    smp.data = data;
    smp.flags = flag::VOLATILE;
}

/// Looks for extension `wanted` and lets `read` take what it needs from it.
fn extension(
    smp: &mut Sample,
    ctx: &mut dyn Context,
    wanted: usize,
    read: impl FnOnce(&mut Sample, Option<&[u8]>) -> Result<(), Miss>,
) -> bool {
    let Some(raw) = channel(smp, ctx) else {
        return false;
    };
    let result = Extensions::of(raw.data)
        .and_then(|mut all| all.find(wanted))
        .and_then(|body| read(smp, body));
    finish(smp, result)
}

/// Session tickets: 0 none, 1 supported, 2 one is sent.
fn st_ext(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    extension(smp, ctx, 35, |smp, body| {
        let value = body.map_or(0, |b| if b.is_empty() { 1 } else { 2 });
        found(smp, Data::Sint(value));
        Ok(())
    })
}

/// Whether elliptic curves are offered.
fn ec_ext(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    extension(smp, ctx, 10, |smp, body| {
        found(smp, Data::Bool(body.is_some().into()));
        Ok(())
    })
}

/// The entries of an extension that starts with their total length.
fn list(body: Option<&[u8]>, least: usize) -> Result<&[u8], Miss> {
    let body = body.ok_or(Miss::No)?;
    if body.len() < 2 {
        return Err(Miss::No);
    }
    let len = word(body, 0)?;
    if len < least || len > body.len() - 2 {
        return Err(Miss::No);
    }
    part(body, 2, len)
}

fn supported_groups(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    extension(smp, ctx, 10, |smp, body| {
        let value = list(body, 2)?.to_vec();
        bytes(smp, value);
        smp.flags = flag::VOL_SESS | flag::CONST;
        Ok(())
    })
}

fn sigalgs(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    extension(smp, ctx, 13, |smp, body| {
        let value = list(body, 2)?.to_vec();
        bytes(smp, value);
        Ok(())
    })
}

/// The groups of the key shares.
fn keyshare_groups(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    extension(smp, ctx, 51, |smp, body| {
        let shares = list(body, 4)?;
        let mut groups = Vec::new();
        let mut at = 0;
        while at + 4 <= shares.len() {
            groups.extend_from_slice(&shares[at..at + 2]);
            at += word(shares, at + 2)? + 4;
        }
        bytes(smp, groups);
        Ok(())
    })
}

fn cipherlist(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(raw) = channel(smp, ctx) else {
        return false;
    };
    let result = client_hello(raw.data).and_then(|(data, len)| {
        let value = part(data, 2, len)?.to_vec();
        bytes(smp, value);
        Ok(())
    });
    finish(smp, result)
}

/// The server name the client asks for.
fn sni(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(raw) = channel(smp, ctx) else {
        return false;
    };
    let result = Extensions::of(raw.data).and_then(|mut all| {
        while let Some(body) = all.find(0)? {
            if body.len() < 2 {
                return Err(Miss::No);
            }
            let names = word(body, 0)?;
            if names < 4 || names > body.len() - 2 {
                return Err(Miss::No);
            }
            let kind = byte(body, 2)?;
            let len = word(body, 3)?;
            if len + 3 > names {
                return Err(Miss::No);
            }
            // only host names, which never contain a NUL
            if kind == 0 {
                let name = part(body, 5, len)?;
                if name.contains(&0) {
                    return Err(Miss::No);
                }
                smp.set_str(name);
                smp.flags = flag::VOLATILE | flag::CONST;
                return Ok(());
            }
        }
        Err(Miss::No)
    });
    finish(smp, result)
}

/// The protocols the client offers, one per call when iterating.
fn alpn(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let next = match smp.cursor {
        Cursor::Offset(at) => at,
        _ => 0,
    };
    extension(smp, ctx, 16, |smp, body| {
        let body = body.ok_or(Miss::No)?;
        if body.len() < 3 {
            return Err(Miss::No);
        }
        // names follow the length of their list
        let mut at = next.max(2);
        loop {
            let len = byte(body, at)?;
            if len + at + 1 > body.len() {
                return Err(Miss::No);
            }
            let name = part(body, at + 1, len)?;
            let more = len + at + 1 < body.len();
            if name.contains(&0) {
                if !more {
                    return Err(Miss::No);
                }
                at += len + 1;
                continue;
            }
            smp.set_str(name);
            smp.flags = flag::VOLATILE | flag::CONST;
            if more {
                smp.cursor = Cursor::Offset(at + len + 1);
                smp.flags |= flag::NOT_LAST;
            }
            return Ok(());
        }
    })
}

/// The type of the hello, in either direction.
fn hello_type(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(raw) = channel(smp, ctx) else {
        return false;
    };
    let data = raw.data;
    let result = (|| {
        let first = *data.first().ok_or(Miss::Short)?;
        if !(0x14..=0x17).contains(&first) && first != 0xff {
            return Err(Miss::No);
        }
        if data.len() < 9 {
            return Err(Miss::Short);
        }
        if usize::from(data[1]) << 16 | usize::from(data[2]) < 0x0003_0000 || word(data, 3)? < 4 {
            return Err(Miss::No);
        }
        let len = usize::from(data[6]) << 16 | word(data, 7)?;
        if data.len() < 9 + len {
            return Err(Miss::Short);
        }
        found(smp, Data::Sint(data[5].into()));
        Ok(())
    })();
    finish(smp, result)
}

/// The protocol version a request asks for, from an SSL 3 record or an SSL 2
/// hello.
fn version(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(raw) = raw(ctx, Direction::Request) else {
        return false;
    };
    let result = request_version(&raw).map(|v| found(smp, Data::Sint(v)));
    finish(smp, result)
}

fn request_version(raw: &Raw<'_>) -> Result<i64, Miss> {
    let data = raw.data;
    let need = |n: usize| {
        if data.len() < n {
            Err(Miss::Short)
        } else {
            Ok(())
        }
    };
    let record_version =
        |at: usize| -> Result<usize, Miss> { Ok(byte(data, at)? << 16 | byte(data, at + 1)?) };
    need(1)?;
    let first = data[0];
    let (version, header, mut length) = if (0x14..=0x17).contains(&first) || first == 0xff {
        need(11)?;
        let length = word(data, 3)?;
        if record_version(1)? < 0x0003_0000 || !(6..=(1 << 14) + 2048).contains(&length) {
            return Err(Miss::No);
        }
        // the client's version, not that of the record
        (record_version(9)?, 5, length)
    } else {
        let (record, padding, header) = if first & 0x80 != 0 {
            need(3)?;
            ((usize::from(first & 0x7f) << 8) | byte(data, 1)?, 0, 2)
        } else {
            need(4)?;
            (
                (usize::from(first & 0x3f) << 8) | byte(data, 1)?,
                byte(data, 2)?,
                3,
            )
        };
        if byte(data, header)? != 1 {
            return Err(Miss::No);
        }
        need(header + 9)?;
        let at = header + 1;
        let (ciphers, session, challenge) = (
            word(data, at + 2)?,
            word(data, at + 4)?,
            word(data, at + 6)?,
        );
        if ciphers % 3 != 0
            || (session != 0 && session != 16)
            || !(16..=32).contains(&challenge)
            || record != 9 + ciphers + session + challenge
        {
            return Err(Miss::No);
        }
        (
            record_version(at)?,
            at + 8,
            ciphers + session + challenge + padding,
        )
    };
    // as much of the message as the buffer can hold must be there
    length = length.min(raw.limit);
    need(header + length)?;
    i64::try_from(version).map_err(|_| Miss::No)
}
