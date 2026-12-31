//! The HTTP class of `txn.http` (`hlua_http_*`).

use hap_sample::regex::Regex;

use super::core::{Method, Outcome, c_string, check_args};
use super::txn::{NO_STREAM, check_stream, on_txn};
use super::{Edit, Host, Part, Shared};
use crate::error::LuaError;
use crate::value::{TableRef, Type, Value};
use crate::vm::{Action, Lua};

/// `check_args` and `hlua_checkhttp`, then the direction: C raises whatever is on top of the stack when the
/// object is used on the wrong side.
fn check(
    lua: &mut Lua,
    data: &Shared,
    wanted: Option<(usize, &str)>,
    response: bool,
) -> Result<(), LuaError> {
    if let Some((count, name)) = wanted {
        check_args(lua, count, name)?;
    }
    if check_stream(lua, data, |classes| &classes.http)?.response != response {
        let top = lua.arg(lua.top());
        return Err(lua.raise(top));
    }
    Ok(())
}

/// `luaL_checklstring`
fn string(lua: &mut Lua, index: usize) -> Result<Vec<u8>, LuaError> {
    lua.check_string(index)
}

/// Gives the stream the edit; `answer` says whether the method tells if it was done.
fn edit(response: bool, edit: Edit<'static>, answer: bool) -> Outcome {
    on_txn(move |lua, txn| {
        let done = txn.edit(response, edit);
        if !answer {
            return Ok(Action::Return(0));
        }
        lua.push(Value::Bool(done))?;
        Ok(Action::Return(1))
    })
}

/// The headers by name, each with an array of values from index 0.
fn get_headers(lua: &mut Lua, data: &Shared, response: bool, name: &str) -> Outcome {
    check(lua, data, Some((1, name)), response)?;
    on_txn(move |lua, txn| {
        let headers = txn.headers(response);
        let all = header_table(lua, headers.into_iter())?;
        lua.push(Value::Table(all))?;
        Ok(Action::Return(1))
    })
}

/// The headers by name, each with an array of values from index 0 (`hlua_http_get_headers`).
pub(super) fn header_table(
    lua: &mut Lua,
    headers: impl Iterator<Item = (impl AsRef<[u8]>, impl AsRef<[u8]>)>,
) -> Result<TableRef, LuaError> {
    let all = lua.create_table(0, 0)?;
    for (name, value) in headers {
        let name = lua.new_string(name)?;
        let value = lua.new_string(value)?;
        match lua.raw_get(all, name) {
            Value::Table(values) => {
                let end = lua.raw_len(values) + 1;
                lua.raw_set(values, Value::Int(end), value)?;
            }
            _ => {
                let values = lua.create_table(1, 0)?;
                lua.raw_set(values, Value::Int(0), value)?;
                lua.raw_set(all, name, Value::Table(values))?;
            }
        }
    }
    Ok(all)
}

fn del_header(lua: &mut Lua, data: &Shared, response: bool, name: &str) -> Outcome {
    check(lua, data, Some((2, name)), response)?;
    lua.check_text(2)?;
    Ok(Action::Hosted(if response {
        remove_header::<true>
    } else {
        remove_header::<false>
    }))
}

fn remove_header<const RESPONSE: bool>(lua: &mut Lua, host: &mut dyn Host) -> Outcome {
    let Some(txn) = host.txn() else {
        return Err(lua.error_from_host(NO_STREAM));
    };
    txn.edit(RESPONSE, Edit::DelHeaders(lua.text(2).into()));
    Ok(Action::Return(0))
}

/// `hlua_http_add_hdr`: values which would end a line are refused, with whatever is on top of the stack.
/// [`Lua::text`] then has the name in argument 2 and the value in argument 3.
fn check_header(lua: &mut Lua) -> Result<(), LuaError> {
    lua.check_text(2)?;
    lua.check_text(3)?;
    let breaks = |text: &[u8]| text.iter().any(|c| matches!(c, 0 | b'\r' | b'\n'));
    if breaks(lua.text(2)) || breaks(lua.text(3)) {
        let top = lua.arg(lua.top());
        return Err(lua.raise(top));
    }
    Ok(())
}

/// [`check_header`] with a copy, for who may wait before the header is added.
pub(super) fn header_to_add(lua: &mut Lua) -> Result<(Vec<u8>, Vec<u8>), LuaError> {
    check_header(lua)?;
    Ok((lua.text(2).to_vec(), lua.text(3).to_vec()))
}

fn add_header(lua: &mut Lua, data: &Shared, response: bool, name: &str) -> Outcome {
    check(lua, data, Some((3, name)), response)?;
    check_header(lua)?;
    Ok(Action::Hosted(if response {
        append_header::<true>
    } else {
        append_header::<false>
    }))
}

fn append_header<const RESPONSE: bool>(lua: &mut Lua, host: &mut dyn Host) -> Outcome {
    let Some(txn) = host.txn() else {
        return Err(lua.error_from_host(NO_STREAM));
    };
    txn.edit(
        RESPONSE,
        Edit::AddHeader(lua.text(2).into(), lua.text(3).into()),
    );
    Ok(Action::Return(0))
}

fn set_header(lua: &mut Lua, data: &Shared, response: bool, name: &str) -> Outcome {
    check(lua, data, Some((3, name)), response)?;
    lua.check_text(2)?;
    Ok(Action::Hosted(if response {
        replace_header::<true>
    } else {
        replace_header::<false>
    }))
}

/// The second half of `set_header`: the old lines go before the new value is looked at.
fn replace_header<const RESPONSE: bool>(lua: &mut Lua, host: &mut dyn Host) -> Outcome {
    let Some(txn) = host.txn() else {
        return Err(lua.error_from_host(NO_STREAM));
    };
    txn.edit(RESPONSE, Edit::DelHeaders(lua.text(2).into()));
    check_header(lua)?;
    txn.edit(
        RESPONSE,
        Edit::AddHeader(lua.text(2).into(), lua.text(3).into()),
    );
    Ok(Action::Return(0))
}

/// `rep_header` rewrites whole header lines, `rep_value` each value of the list.
fn replace(lua: &mut Lua, data: &Shared, response: bool, name: &str, whole: bool) -> Outcome {
    check(lua, data, Some((4, name)), response)?;
    let header = string(lua, 2)?;
    let pattern = c_string(lua, 3)?;
    let value = c_string(lua, 4)?;
    let Ok(regex) = Regex::new(&pattern, false) else {
        return Err(lua.arg_error(3, "invalid regex"));
    };
    edit(
        response,
        Edit::ReplaceHeader {
            name: header.into(),
            regex: Box::new(regex),
            value: value.into(),
            whole,
        },
        false,
    )
}

/// `req_set_method`, `_path`, `_query` and `_uri`; C does not count their arguments.
fn set_part(lua: &mut Lua, data: &Shared, part: Part) -> Outcome {
    let stream = check_stream(lua, data, |classes| &classes.http)?;
    // C converts a number before it looks at the direction, and raises what is on top of the stack.
    let value = string(lua, 2)?;
    if stream.response {
        let top = lua.arg(lua.top());
        return Err(lua.raise(top));
    }
    edit(false, Edit::Line(part, value.into()), true)
}

fn set_status(lua: &mut Lua, data: &Shared) -> Outcome {
    check_stream(lua, data, |classes| &classes.http)?;
    let status = lua.check_integer(2)? as u32;
    let reason = match lua.arg_type(3) {
        None | Some(Type::Nil) => None,
        Some(_) => Some(c_string(lua, 3)?),
    };
    check(lua, data, None, true)?;
    edit(true, Edit::Status(status, reason.map(Into::into)), false)
}

macro_rules! sided {
    ($($function:ident => $with:ident($response:literal, $name:literal $(, $more:literal)?)),*) => {
        $(fn $function(lua: &mut Lua, data: &Shared) -> Outcome {
            $with(lua, data, $response, $name $(, $more)?)
        })*
    };
}

sided!(
    req_get_headers => get_headers(false, "req_get_headers"),
    res_get_headers => get_headers(true, "res_get_headers"),
    req_del_header => del_header(false, "req_del_hdr"),
    res_del_header => del_header(true, "res_del_hdr"),
    req_add_header => add_header(false, "req_add_hdr"),
    res_add_header => add_header(true, "res_add_hdr"),
    req_set_header => set_header(false, "req_set_hdr"),
    res_set_header => set_header(true, "res_set_hdr"),
    req_rep_header => replace(false, "req_rep_hdr", true),
    res_rep_header => replace(true, "res_rep_hdr", true),
    req_rep_value => replace(false, "req_rep_hdr", false),
    res_rep_value => replace(true, "res_rep_val", false)
);

macro_rules! parts {
    ($($function:ident => $part:ident),*) => {
        $(fn $function(lua: &mut Lua, data: &Shared) -> Outcome {
            set_part(lua, data, Part::$part)
        })*
    };
}

parts!(
    req_set_method => Method,
    req_set_path => Path,
    req_set_query => Query,
    req_set_uri => Uri
);

pub(super) const METHODS: [(&str, Method); 17] = [
    ("req_get_headers", req_get_headers),
    ("req_del_header", req_del_header),
    ("req_rep_header", req_rep_header),
    ("req_rep_value", req_rep_value),
    ("req_add_header", req_add_header),
    ("req_set_header", req_set_header),
    ("req_set_method", req_set_method),
    ("req_set_path", req_set_path),
    ("req_set_query", req_set_query),
    ("req_set_uri", req_set_uri),
    ("res_get_headers", res_get_headers),
    ("res_del_header", res_del_header),
    ("res_rep_header", res_rep_header),
    ("res_rep_value", res_rep_value),
    ("res_add_header", res_add_header),
    ("res_set_header", res_set_header),
    ("res_set_status", set_status),
];
