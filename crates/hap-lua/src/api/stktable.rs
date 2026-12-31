//! The `StickTable` class, the `stktable` of a proxy (`hlua_stktable_*`).

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use hap_sample::Data;
use hap_stick::{DataType, EntryRef, KeyType, Kind, Table};

use super::core::{Outcome, add, not_served};
use super::proxy::{class, held, object, returns, world};
use super::{Shared, c_bytes};
use crate::error::LuaError;
use crate::value::{TableRef, Type, Value};
use crate::vm::{Action, Lua};

/// `STKTABLE_FILTER_LEN`
const FILTERS: usize = 4;

/// The number of the proxy whose table it is.
#[derive(Clone, Copy)]
struct StickTable(usize);

/// `hlua_fcn_new_stktable`
pub(super) fn new(lua: &mut Lua, data: &Shared, proxy: usize) -> Result<Value, LuaError> {
    let class = class(lua, "StickTable", |lua, class| {
        let methods = lua.create_table(0, 3)?;
        add(lua, data, methods, "info", info)?;
        add(lua, data, methods, "lookup", lookup)?;
        add(lua, data, methods, "dump", dump)?;
        lua.set_field(class, "__index", Value::Table(methods))
    })?;
    object(lua, class, StickTable(proxy)).map(Value::Table)
}

/// The table of the object in argument 1, and the tick it is.
fn table(lua: &mut Lua, data: &Shared, name: &str) -> Result<(Arc<Table>, u32), LuaError> {
    let object: StickTable = held(lua, "StickTable")?;
    world(data)
        .stick_table(object.0)
        .ok_or_else(|| lua.error_from_host(not_served(name)))
}

/// A number of the 64 bits a Lua integer does not all take (`hlua_fcn_pushunsigned_ll`).
fn unsigned(value: u64) -> Value {
    match i64::try_from(value) {
        Ok(value) => Value::Int(value),
        Err(_) => Value::Float(value as f64),
    }
}

fn info(lua: &mut Lua, data: &Shared) -> Outcome {
    let (table, _) = table(lua, data, "StickTable:info")?;
    let settings = table.settings();
    let result = lua.create_table(0, 7)?;
    let kind = lua.new_string(settings.key_type.name())?;
    lua.set_field(result, "type", kind)?;
    lua.set_field(result, "length", unsigned(settings.key_size))?;
    lua.set_field(result, "size", unsigned(settings.size.into()))?;
    lua.set_field(result, "used", Value::Int(table.used().into()))?;
    lua.set_field(result, "nopurge", Value::Bool(settings.no_purge))?;
    lua.set_field(result, "expire", Value::Int(settings.expire.into()))?;
    let types = lua.create_table(0, 0)?;
    for data_type in DataType::ALL {
        if table.stores(data_type) {
            let period = match data_type.kind() {
                Kind::Rate => i64::from(table.period(data_type)),
                _ => -1,
            };
            lua.set_field(types, data_type.name(), Value::Int(period))?;
        }
    }
    lua.set_field(result, "data", Value::Table(types))?;
    returns(lua, Value::Table(result))
}

/// Puts what the entry holds into `into`; of an array its first element (`hlua_stktable_entry`).
fn values(lua: &mut Lua, into: TableRef, entry: &EntryRef, now: u32) -> Result<(), LuaError> {
    for data_type in DataType::ALL {
        if !entry.table().stores(data_type) {
            continue;
        }
        // The entry is not locked while the script's memory is asked for.
        let value = {
            let values = entry.values();
            match data_type.kind() {
                Kind::Sint => values.sint(data_type, 0).map(|v| Ok(v.into())),
                Kind::Uint => values.uint(data_type, 0).map(|v| Ok(v.into())),
                Kind::Ull => values.ull(data_type).map(|v| match i64::try_from(v) {
                    Ok(v) => Ok(v),
                    Err(_) => Err(Some(v as f64)),
                }),
                Kind::Rate => values.rate(data_type, 0, now).map(|v| Ok(v.into())),
                Kind::Dictionary => Some(Err(None)),
            }
        };
        let value: Option<Result<i64, Option<f64>>> = value;
        let value = match value {
            Some(Ok(number)) => Value::Int(number),
            Some(Err(Some(number))) => Value::Float(number),
            Some(Err(None)) => {
                let name = entry.values().server_key().map(<[u8]>::to_vec);
                lua.new_string(c_bytes(name.as_deref().unwrap_or(b"-")))?
            }
            None => continue,
        };
        lua.set_field(into, data_type.name(), value)?;
    }
    Ok(())
}

fn lookup(lua: &mut Lua, data: &Shared) -> Outcome {
    let (table, now) = table(lua, data, "StickTable:lookup")?;
    // `lua_tolstring`: what is neither a string nor a number is nothing.
    let text = match lua.arg_type(2) {
        Some(Type::String | Type::Number) => lua.check_string(2)?,
        _ => Vec::new(),
    };
    let mut sample = Data::Str(text);
    let entry = hap_sample::table::key_of(&table, &mut sample).and_then(|key| table.lookup(&key));
    let Some(entry) = entry else {
        return returns(lua, Value::Nil);
    };
    let result = lua.create_table(0, 0)?;
    let others = entry.holders().saturating_sub(1);
    lua.set_field(result, "use", Value::Int(others.into()))?;
    let left = entry.remaining(now).max(0);
    lua.set_field(result, "expire", Value::Int(left.into()))?;
    values(lua, result, &entry, now)?;
    returns(lua, Value::Table(result))
}

#[derive(Clone, Copy)]
enum Operator {
    Eq,
    Ne,
    Le,
    Ge,
    Lt,
    Gt,
}

/// A condition of `dump` on what an entry holds.
struct Filter {
    data: DataType,
    operator: Operator,
    value: i64,
}

impl Filter {
    fn skips(&self, entry: &EntryRef, now: u32) -> bool {
        let values = entry.values();
        let held = match self.data.kind() {
            Kind::Sint => values.sint(self.data, 0).map(i64::from),
            Kind::Uint => values.uint(self.data, 0).map(i64::from),
            Kind::Ull => values.ull(self.data).map(|v| v as i64),
            Kind::Rate => values.rate(self.data, 0, now).map(i64::from),
            Kind::Dictionary => None,
        };
        let Some(held) = held else {
            return false;
        };
        !match self.operator {
            Operator::Eq => held == self.value,
            Operator::Ne => held != self.value,
            Operator::Le => held <= self.value,
            Operator::Ge => held >= self.value,
            Operator::Lt => held < self.value,
            Operator::Gt => held > self.value,
        }
    }
}

/// `lua_tointeger`
fn integer(lua: &Lua, value: Value) -> i64 {
    let number = match value {
        Value::Int(_) | Value::Float(_) => Some(value),
        _ => lua.bytes(value).and_then(|text| lua.string_to_number(text)),
    };
    match number {
        Some(Value::Int(number)) => number,
        Some(Value::Float(number)) if number.fract() == 0.0 => {
            let fits = number >= -(2f64.powi(63)) && number < 2f64.powi(63);
            if fits { number as i64 } else { 0 }
        }
        _ => 0,
    }
}

/// The filters of `dump`'s argument, or what is wrong with them.
fn filters(
    lua: &mut Lua,
    table: &Table,
    list: TableRef,
) -> Result<Result<Vec<Filter>, String>, LuaError> {
    let mut filters = Vec::new();
    let mut key = Value::Nil;
    while let Some((next, item)) = lua.next_entry(list, key)? {
        key = next;
        let number = filters.len() + 1;
        if filters.len() >= FILTERS {
            return Ok(Err(format!("Filter table too large (len > {FILTERS})")));
        }
        let triplet = match item {
            Value::Table(triplet) if lua.raw_len(triplet) == 3 => triplet,
            _ => {
                return Ok(Err(format!(
                    "Filter table entry must be a triplet: {{\"data_col\", \"op\", val}} (entry #{number})"
                )));
            }
        };
        let wrong = |what: &str| Ok(Err(format!("{what} (entry #{number})")));
        let (mut data, mut operator) = (None, None);
        let mut at = Value::Nil;
        let mut index = 0;
        while let Some((next, value)) = lua.next_entry(triplet, at)? {
            at = next;
            let text = match value.type_of() {
                Type::String => lua.bytes(value).map(|text| c_bytes(text).to_vec()),
                _ => None,
            };
            match index {
                0 => {
                    let Some(text) = text else {
                        return wrong("Filter table data column must be string");
                    };
                    let found = DataType::ALL
                        .into_iter()
                        .find(|d| d.name().as_bytes() == text);
                    let Some(found) = found.filter(|&d| table.stores(d)) else {
                        return wrong("Filter table data column not present in stick table");
                    };
                    data = Some(found);
                }
                1 => {
                    let Some(text) = text else {
                        return wrong("Filter table operator must be string");
                    };
                    operator = Some(match text.as_slice() {
                        b"eq" => Operator::Eq,
                        b"ne" => Operator::Ne,
                        b"le" => Operator::Le,
                        b"ge" => Operator::Ge,
                        b"lt" => Operator::Lt,
                        b"gt" => Operator::Gt,
                        _ => return wrong("Unknown operator in filter table"),
                    });
                }
                2 => {
                    if let (Some(data), Some(operator)) = (data, operator) {
                        let value = integer(lua, value);
                        filters.push(Filter {
                            data,
                            operator,
                            value,
                        });
                    }
                }
                _ => {}
            }
            index += 1;
        }
    }
    Ok(Ok(filters))
}

/// `nil` and the message (`hlua_error`).
fn failed(lua: &mut Lua, message: &str) -> Outcome {
    let message = lua.new_string(message)?;
    lua.push(Value::Nil)?;
    lua.push(message)?;
    Ok(Action::Return(2))
}

fn dump(lua: &mut Lua, data: &Shared) -> Outcome {
    let (table, now) = table(lua, data, "StickTable:dump")?;
    let filters = match lua.arg(2) {
        Value::Nil => Vec::new(),
        Value::Table(list) => match filters(lua, &table, list)? {
            Ok(filters) => filters,
            Err(message) => return failed(lua, &message),
        },
        _ => return failed(lua, "filter table expected"),
    };
    let result = lua.create_table(0, 0)?;
    // What is made for an entry is held by `result` once it is in it: not to be pinned as well.
    let pinned = lua.pinned.len();
    let mut last: Option<EntryRef> = None;
    let mut walked = 0u32;
    let process = world(data);
    while let Some(entry) = table.walk(last.as_ref()) {
        // A large table takes long, and ours longer the first time.
        walked = walked.wrapping_add(1);
        if walked.is_multiple_of(1024) {
            process.working();
        }
        last = Some(entry);
        let Some(entry) = &last else { break };
        if filters.iter().any(|filter| filter.skips(entry, now)) {
            continue;
        }
        let bytes = entry.key();
        let key = match table.settings().key_type {
            KeyType::Ip => {
                let address: [u8; 4] = bytes.try_into().unwrap_or_default();
                lua.new_string(Ipv4Addr::from(address).to_string())?
            }
            KeyType::Ipv6 => {
                let address: [u8; 16] = bytes.try_into().unwrap_or_default();
                lua.new_string(hap_core::ip::format_ip(Ipv6Addr::from(address).into()))?
            }
            // Its first byte alone.
            KeyType::Integer => Value::Int(bytes.first().copied().unwrap_or_default().into()),
            KeyType::Str => lua.new_string(c_bytes(bytes))?,
            KeyType::Binary => {
                std::mem::forget(last);
                return failed(lua, "Unsupported stick table key type");
            }
        };
        let held = lua.create_table(0, 0)?;
        values(lua, held, entry, now)?;
        lua.raw_set(result, key, Value::Table(held))?;
        lua.pinned.truncate(pinned);
        lua.collect_if_due();
    }
    returns(lua, Value::Table(result))
}
