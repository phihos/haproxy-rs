//! `add-acl`, `del-acl`, `set-map` and `del-map`
//! C: http_act.c: http_action_set_map, pattern.c: pat_ref_*

use std::net::Ipv4Addr;

use hap_config::proxy::http_rules::{MapOp, MapValueType};
use hap_core::number::read_i64;
use hap_sample::Data;
use hap_sample::logformat::LogFormat;
use hap_sample::pattern::{Listing, Parser};
use hap_sample::vars::{Scope, VarDesc, check_name};

use super::{Target, as_log};
use crate::runtime::Shared;

/// Changes the patterns of `file`, if anything has loaded it.
pub(super) fn update(
    op: MapOp,
    file: &[u8],
    key: &LogFormat,
    value: Option<&LogFormat>,
    target: &mut dyn Target,
) {
    let shared = target.shared().clone();
    let Some(file) = shared.pattern_file(file) else {
        return;
    };
    let size = shared.global.tune.bufsize as usize;
    let mut render = |format: &LogFormat| {
        let mut text = format.render(as_log(target), size);
        // C works on NUL-terminated text.
        if let Some(end) = text.iter().position(|&c| c == 0) {
            text.truncate(end);
        }
        text
    };
    let key = render(key);
    let value = value.map(render);
    // Names are not looked up while serving.
    let resolve = |_: &[u8]| -> Option<Ipv4Addr> { None };
    let parser = Parser {
        bufsize: size,
        resolve: &resolve,
        deferred: false,
    };
    // A value the matching method cannot read is dropped without a word.
    match op {
        MapOp::DelAcl | MapOp::DelMap => {
            file.delete_key(&key);
        }
        MapOp::AddAcl => {
            let _ = file.add_new(&key, parser);
        }
        MapOp::SetMap => {
            let _ = file.set_key(&key, &value.unwrap_or_default(), parser);
        }
    }
}

/// `set-vars-from-map`: one variable of `scope` for each entry of `file`
/// whose key can name one, as far as `tune.vars.from-map.max`
/// (`action_set_vars_from_map`).
pub(crate) fn variables(
    scope: Scope,
    file: &[u8],
    kind: MapValueType,
    shared: &Shared,
    context: &mut dyn hap_sample::Context,
) {
    let Some(file) = shared.pattern_file(file) else {
        return;
    };
    let limit = shared.global.tune.vars.from_map_max as usize;
    let mut left = Listing::new(file.versions().0);
    let mut seen = 0;
    let mut values = Vec::new();
    file.list(&mut left, |_, line| {
        seen += 1;
        if seen > limit {
            return false;
        }
        if !line.key.is_empty() && check_name(&line.key).is_ok() {
            let value = line.value.as_deref().unwrap_or_default();
            if let Some(data) = parsed(value, kind) {
                values.push((VarDesc::new(scope, false, &line.key), data));
            }
        }
        true
    });
    context.with_vars(&mut |scopes, limits| {
        for (var, data) in &values {
            scopes.set(var, Some(data), 0, limits);
        }
    });
}

/// The value of an entry, or nothing if it is not one of `kind`.
fn parsed(value: &[u8], kind: MapValueType) -> Option<Data> {
    let number = |text: &[u8]| {
        let (number, used) = read_i64(text);
        (!text.is_empty() && used == text.len()).then_some(number)
    };
    match kind {
        MapValueType::Str => Some(Data::Str(value.to_vec())),
        MapValueType::Int => number(value).map(Data::Sint),
        MapValueType::Bool if value.eq_ignore_ascii_case(b"true") => Some(Data::Bool(1)),
        MapValueType::Bool if value.eq_ignore_ascii_case(b"false") => Some(Data::Bool(0)),
        MapValueType::Bool => match number(value)? {
            0 => Some(Data::Bool(0)),
            1 => Some(Data::Bool(1)),
            _ => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_read_strictly() {
        assert_eq!(parsed(b"-12", MapValueType::Int), Some(Data::Sint(-12)));
        assert_eq!(parsed(b"12a", MapValueType::Int), None);
        assert_eq!(parsed(b"", MapValueType::Int), None);
        assert_eq!(parsed(b"TRUE", MapValueType::Bool), Some(Data::Bool(1)));
        assert_eq!(parsed(b"0", MapValueType::Bool), Some(Data::Bool(0)));
        assert_eq!(parsed(b"2", MapValueType::Bool), None);
        assert_eq!(
            parsed(b" a ", MapValueType::Str),
            Some(Data::Str(b" a ".to_vec()))
        );
    }
}
