//! The Channel class of `txn.req` and `txn.res` (`hlua_channel_*`): the bytes of a TCP stream which have come
//! and have not been sent on.

use std::sync::Arc;

use super::core::{Method, Outcome, check_args};
use super::txn::{check_stream, on_txn};
use super::{ChannelEdit, ChannelState, Shared, Txn, lock};
use crate::error::LuaError;
use crate::value::Value;
use crate::vm::{Action, Lua};

/// The methods change or show data, which a stream of HTTP messages does not have as bytes.
fn refuse_http(lua: &mut Lua, state: &ChannelState) -> Result<(), LuaError> {
    if !state.http {
        return Ok(());
    }
    let message = lua.new_string("Cannot manipulate HAProxy channels in HTTP mode.")?;
    Err(lua.raise(message))
}

/// Which channel an object is of.
#[derive(Clone, Copy)]
struct Chn {
    response: bool,
    /// The one a filter's callback was given.
    own: bool,
}

/// `hlua_checkchannel`
fn check(lua: &mut Lua, data: &Shared) -> Result<Chn, LuaError> {
    let stream = check_stream(lua, data, |classes| &classes.channel)?;
    Ok(Chn {
        response: stream.response,
        own: stream.own,
    })
}

/// A filter's channel shows data only to its payload callback: elsewhere C raises what is on top of the stack.
fn refuse_outside_payload(lua: &mut Lua, txn: &mut dyn Txn, chn: Chn) -> Result<(), LuaError> {
    if !chn.own || txn.in_payload(chn.response, chn.own) {
        return Ok(());
    }
    let top = lua.arg(lua.top());
    Err(lua.raise(top))
}

/// The checks every method which touches data makes.
fn refuse(lua: &mut Lua, txn: &mut dyn Txn, chn: Chn) -> Result<(), LuaError> {
    refuse_http(lua, &txn.channel(chn.response, chn.own))?;
    refuse_outside_payload(lua, txn, chn)
}

/// A message raised as it is, without the position of the script.
fn bare(lua: &mut Lua, message: &str) -> LuaError {
    match lua.new_string(message) {
        Ok(value) => lua.raise(value),
        Err(error) => error,
    }
}

fn give(lua: &mut Lua, value: Value) -> Outcome {
    lua.push(value)?;
    Ok(Action::Return(1))
}

fn give_int(lua: &mut Lua, value: i64) -> Outcome {
    give(lua, Value::Int(value))
}

fn give_bytes(lua: &mut Lua, bytes: &[u8]) -> Outcome {
    let value = lua.new_string(bytes)?;
    give(lua, value)
}

/// Waits for the stream to change if the rules let the function wait.
fn may_wait(data: &Shared) -> bool {
    lock(data).running.as_ref().is_some_and(|r| r.may_yield)
}

fn wait_then(then: impl FnOnce(&mut Lua) -> Outcome + Send + 'static) -> Outcome {
    Ok(Action::Yield {
        values: 0,
        then: Some(Box::new(move |lua, _| then(lua))),
    })
}

/// Which part of the input `data` and `line` were asked for.
#[derive(Clone, Copy)]
struct Window {
    /// From the start of the input, or when negative from its end.
    offset: i64,
    /// Only given with three arguments.
    length: Option<i64>,
}

fn window(lua: &mut Lua) -> Result<Window, LuaError> {
    let offset = if lua.top() > 1 {
        i64::from(lua.check_integer(2)? as i32)
    } else {
        0
    };
    Ok(Window {
        offset,
        length: None,
    })
}

fn length(lua: &mut Lua, at: usize) -> Result<Option<i64>, LuaError> {
    if lua.top() != at {
        return Ok(None);
    }
    Ok(Some(i64::from(lua.check_integer(at)? as i32)))
}

/// The offset in an input of `input` bytes.
fn from_start(offset: i64, input: usize) -> usize {
    if offset < 0 {
        (input as i64 + offset).max(0) as usize
    } else {
        offset as usize
    }
}

/// `hlua_channel_get_data_yield` and, with `line`, `hlua_channel_get_line_yield`.
fn read(data: Shared, chn: Chn, asked: Window, line: bool) -> Outcome {
    on_txn(move |lua, txn| {
        let state = txn.channel(chn.response, chn.own);
        let input = txn.channel_input(chn.response, chn.own);
        let offset = from_start(asked.offset, input.len());
        let available = input.len().saturating_sub(offset);
        // Beyond the input nothing is looked at.
        let beyond = if line {
            offset > input.len()
        } else {
            offset >= input.len()
        };
        let mut wanted = 0;
        if !beyond {
            wanted = match asked.length {
                None => available,
                Some(0) => return give_bytes(lua, b""),
                Some(-1) => state.size,
                Some(n) if n < 0 => return Err(bare(lua, "length out of range.")),
                Some(n) => n as usize,
            };
            if line {
                let found = input[offset..]
                    .iter()
                    .take(wanted)
                    .position(|&c| c == b'\n');
                if let Some(end) = found {
                    return give_bytes(lua, &input[offset..=offset + end]);
                }
                if asked.length.is_some() && wanted <= available {
                    return give_bytes(lua, &input[offset..offset + wanted]);
                }
            } else if wanted > 0 && wanted <= available {
                return give_bytes(lua, &input[offset..offset + wanted]);
            }
        }
        if may_wait(&data) && !state.input_closed && state.may_recv {
            return wait_then(move |_| read(data, chn, asked, line));
        }
        if input.is_empty() {
            return give(lua, Value::Nil);
        }
        if wanted == 0 {
            return give_bytes(lua, b"");
        }
        give_bytes(lua, &input[offset.min(input.len())..])
    })
}

fn get_data(lua: &mut Lua, data: &Shared, line: bool) -> Outcome {
    if !(1..=3).contains(&lua.top()) {
        let name = if line { "line" } else { "data" };
        return Err(lua.error_from_host(format!("'{name}' expects at most 2 arguments")));
    }
    let chn = check(lua, data)?;
    let data = data.clone();
    let asked = window(lua);
    let asked = asked.and_then(|mut asked| {
        asked.length = length(lua, 3)?;
        Ok(asked)
    });
    on_txn(move |lua, txn| {
        refuse(lua, txn, chn)?;
        read(data, chn, asked?, line)
    })
}

fn data_method(lua: &mut Lua, data: &Shared) -> Outcome {
    get_data(lua, data, false)
}

fn line_method(lua: &mut Lua, data: &Shared) -> Outcome {
    get_data(lua, data, true)
}

/// `_hlua_channel_insert`: -1 if it does not fit.
fn insert(txn: &mut dyn Txn, chn: Chn, at: usize, remove: usize, text: &[u8]) -> i64 {
    let fits = text.len() <= txn.channel(chn.response, chn.own).room + remove;
    let text = if fits { text } else { b"" };
    if remove > 0 || !text.is_empty() {
        txn.channel_edit(
            chn.response,
            chn.own,
            ChannelEdit::Splice {
                at,
                remove,
                insert: text.to_vec(),
            },
        );
    }
    if fits { text.len() as i64 } else { -1 }
}

/// Where `append`, `prepend` and `insert` put their text.
#[derive(Clone, Copy)]
enum Place {
    End,
    Start,
    At(i64),
}

fn put(chn: Chn, text: Vec<u8>, place: Place) -> Outcome {
    on_txn(move |lua, txn| {
        let input = txn.channel(chn.response, chn.own).input;
        let at = match place {
            Place::End => input,
            Place::Start => 0,
            Place::At(offset) => from_start(offset, input),
        };
        if at > input {
            return Err(bare(lua, "offset out of range."));
        }
        refuse(lua, txn, chn)?;
        let done = insert(txn, chn, at, 0, &text);
        give_int(lua, done)
    })
}

fn add_text(lua: &mut Lua, data: &Shared, name: &str, place: Place) -> Outcome {
    check_args(lua, 2, name)?;
    let chn = check(lua, data)?;
    let text = lua.check_string(2)?;
    put(chn, text, place)
}

fn append(lua: &mut Lua, data: &Shared) -> Outcome {
    add_text(lua, data, "append", Place::End)
}

fn prepend(lua: &mut Lua, data: &Shared) -> Outcome {
    add_text(lua, data, "prepend", Place::Start)
}

fn insert_method(lua: &mut Lua, data: &Shared) -> Outcome {
    if !(2..=3).contains(&lua.top()) {
        return Err(
            lua.error_from_host("'insert' expects at least 1 argument and at most 2 arguments")
        );
    }
    let chn = check(lua, data)?;
    let text = lua.check_string(2)?;
    let offset = if lua.top() > 2 {
        i64::from(lua.check_integer(3)? as i32)
    } else {
        0
    };
    put(chn, text, Place::At(offset))
}

/// The offset and length `set` and `remove` work on, or the message C raises.
fn range(input: usize, offset: i64, length: Option<i64>) -> Result<(usize, usize), &'static str> {
    let at = from_start(offset, input);
    if at > input {
        return Err("offset out of range.");
    }
    let rest = input - at;
    match length {
        None | Some(-1) => Ok((at, rest)),
        Some(n) if n < 0 || n as usize > rest => Err("length out of range."),
        Some(n) => Ok((at, n as usize)),
    }
}

fn set(lua: &mut Lua, data: &Shared) -> Outcome {
    if !(2..=4).contains(&lua.top()) {
        return Err(
            lua.error_from_host("'set' expects at least 1 argument and at most 3 arguments")
        );
    }
    let chn = check(lua, data)?;
    let text = lua.check_string(2)?;
    // The offset is the third argument here.
    let asked = if lua.top() > 2 {
        Some(i64::from(lua.check_integer(3)? as i32))
    } else {
        None
    };
    let count = length(lua, 4)?;
    on_txn(move |lua, txn| {
        let state = txn.channel(chn.response, chn.own);
        refuse_http(lua, &state)?;
        refuse_outside_payload(lua, txn, chn)?;
        let (at, remove) =
            range(state.input, asked.unwrap_or(0), count).map_err(|message| bare(lua, message))?;
        let done = insert(txn, chn, at, remove, &text);
        give_int(lua, done)
    })
}

fn remove(lua: &mut Lua, data: &Shared) -> Outcome {
    if !(1..=3).contains(&lua.top()) {
        return Err(lua.error_from_host("'remove' expects at most 2 arguments"));
    }
    let chn = check(lua, data)?;
    let asked = window(lua);
    let count = length(lua, 3);
    on_txn(move |lua, txn| {
        let state = txn.channel(chn.response, chn.own);
        refuse_http(lua, &state)?;
        refuse_outside_payload(lua, txn, chn)?;
        let (at, count) =
            range(state.input, asked?.offset, count?).map_err(|message| bare(lua, message))?;
        insert(txn, chn, at, count, b"");
        give_int(lua, count as i64)
    })
}

/// `hlua_channel_send_yield`: `sent` bytes of `text` are out already.
fn send_from(data: Shared, chn: Chn, text: Arc<[u8]>, sent: usize) -> Outcome {
    on_txn(move |lua, txn| {
        let state = txn.channel(chn.response, chn.own);
        if state.output_closed {
            return give_int(lua, -1);
        }
        // A filter is refused what fits: C only takes a part of a text larger than the buffer's room.
        if state.filter && state.room > text.len() - sent {
            return give_int(lua, -1);
        }
        let count = state.room.min(text.len() - sent);
        if count > 0 {
            let part = text[sent..sent + count].to_vec();
            txn.channel_edit(chn.response, chn.own, ChannelEdit::Send(part));
        }
        let sent = sent + count;
        // Without anything to be sent there will never be more room.
        let pending = txn.channel(chn.response, chn.own).output > 0;
        if sent < text.len() && pending && may_wait(&data) {
            if let Some(running) = &mut lock(&data).running {
                running.on_write = true;
            }
            return wait_then(move |_| send_from(data, chn, text, sent));
        }
        give_int(lua, sent as i64)
    })
}

fn send(lua: &mut Lua, data: &Shared) -> Outcome {
    check_args(lua, 2, "send")?;
    let chn = check(lua, data)?;
    let data = data.clone();
    let text = lua.check_bytes(2);
    on_txn(move |lua, txn| {
        refuse(lua, txn, chn)?;
        send_from(data, chn, text?, 0)
    })
}

/// `hlua_channel_forward_yield`
fn forward_from(data: Shared, chn: Chn, wanted: u64, done: u64) -> Outcome {
    on_txn(move |lua, txn| {
        let state = txn.channel(chn.response, chn.own);
        let count = (wanted - done).min(state.input as u64);
        if count > 0 {
            txn.channel_edit(chn.response, chn.own, ChannelEdit::Forward(count as usize));
        }
        let done = done + count;
        if done < wanted && !state.input_closed && !state.output_closed && may_wait(&data) {
            return wait_then(move |_| forward_from(data, chn, wanted, done));
        }
        give_int(lua, done as i64)
    })
}

fn forward(lua: &mut Lua, data: &Shared) -> Outcome {
    check_args(lua, 2, "forward")?;
    let chn = check(lua, data)?;
    let data = data.clone();
    let wanted = lua.check_integer(2);
    on_txn(move |lua, txn| {
        refuse(lua, txn, chn)?;
        forward_from(data, chn, wanted? as u64, 0)
    })
}

/// `dup`, `get` and `getline`: all of the input, or its first line, which `take` removes.
fn whole(data: Shared, chn: Chn, take: bool, line: bool) -> Outcome {
    on_txn(move |lua, txn| {
        let state = txn.channel(chn.response, chn.own);
        let mut input = txn.channel_input(chn.response, chn.own);
        if input.is_empty() && state.input_closed {
            return give(lua, Value::Nil);
        }
        if line {
            match input.iter().position(|&c| c == b'\n') {
                Some(end) => input.truncate(end + 1),
                None if may_wait(&data) && !state.input_closed && state.may_recv => {
                    return wait_then(move |_| whole(data, chn, take, line));
                }
                None => {}
            }
        }
        if take {
            insert(txn, chn, 0, input.len(), b"");
        }
        give_bytes(lua, &input)
    })
}

fn deprecated(lua: &mut Lua, data: &Shared, name: &str, take: bool, line: bool) -> Outcome {
    check_args(lua, 1, name)?;
    let chn = check(lua, data)?;
    let data = data.clone();
    on_txn(move |lua, txn| {
        refuse(lua, txn, chn)?;
        whole(data, chn, take, line)
    })
}

fn dup(lua: &mut Lua, data: &Shared) -> Outcome {
    deprecated(lua, data, "dup", false, false)
}

fn get(lua: &mut Lua, data: &Shared) -> Outcome {
    deprecated(lua, data, "get", true, false)
}

fn getline(lua: &mut Lua, data: &Shared) -> Outcome {
    deprecated(lua, data, "getline", true, true)
}

/// A method which only tells something of the channel, in both modes.
fn figure(
    lua: &mut Lua,
    data: &Shared,
    name: &str,
    of: fn(&ChannelState, bool) -> Value,
) -> Outcome {
    check_args(lua, 1, name)?;
    let chn = check(lua, data)?;
    on_txn(move |lua, txn| {
        let value = of(&txn.channel(chn.response, chn.own), chn.response);
        give(lua, value)
    })
}

fn input(lua: &mut Lua, data: &Shared) -> Outcome {
    figure(lua, data, "input", |state, _| {
        Value::Int(state.input as i64)
    })
}

fn output(lua: &mut Lua, data: &Shared) -> Outcome {
    figure(lua, data, "output", |state, _| {
        Value::Int(state.output as i64)
    })
}

fn is_full(lua: &mut Lua, data: &Shared) -> Outcome {
    figure(lua, data, "is_full", |state, _| {
        Value::Bool(state.room == 0)
    })
}

fn may_recv(lua: &mut Lua, data: &Shared) -> Outcome {
    figure(lua, data, "may_recv", |state, _| {
        Value::Bool(!state.input_closed && state.may_recv)
    })
}

fn is_resp(lua: &mut Lua, data: &Shared) -> Outcome {
    figure(lua, data, "is_resp", |_, response| Value::Bool(response))
}

pub(super) const METHODS: [(&str, Method); 19] = [
    ("data", data_method),
    ("line", line_method),
    ("set", set),
    ("remove", remove),
    ("append", append),
    ("prepend", prepend),
    ("insert", insert_method),
    ("send", send),
    ("forward", forward),
    ("input", input),
    ("output", output),
    ("may_recv", may_recv),
    ("is_full", is_full),
    ("is_resp", is_resp),
    ("get", get),
    ("dup", dup),
    ("getline", getline),
    ("get_in_len", input),
    ("get_out_len", output),
];
