//! `add-acl`, `del-acl`, `set-map` and `del-map`
//! C: http_act.c: http_action_set_map, pattern.c: pat_ref_*

use std::net::Ipv4Addr;

use hap_config::proxy::http_rules::MapOp;
use hap_sample::logformat::LogFormat;
use hap_sample::pattern::Parser;

use super::{Target, as_log};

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
    };
    // A value the matching method cannot read is dropped without a word.
    let _one_at_a_time = shared.pattern_updates.lock();
    let ids = file.ids_of(&key);
    match op {
        MapOp::DelAcl | MapOp::DelMap => {
            for id in ids {
                file.delete(id);
            }
        }
        MapOp::AddAcl => {
            if ids.is_empty() {
                let _ = file.add(&key, None, parser);
            }
        }
        MapOp::SetMap => {
            let value = value.unwrap_or_default();
            if ids.is_empty() {
                let _ = file.add(&key, Some(&value), parser);
            }
            for id in ids {
                let _ = file.set_value(id, &value, parser);
            }
        }
    }
}
