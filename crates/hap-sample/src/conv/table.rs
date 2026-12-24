//! Converters that look a value up in a stick table. Declared only:
//! `served.rs` has them until the tables are there.
//! C: stick_table.c

use crate::args::{ArgType as A, Spec};
use crate::fetch::check_index;
use crate::registry::{Conv, later_conv as conv, spec};
use crate::sample::SmpType as T;

const SINT_TAB_2: Spec = spec(2, &[A::Sint, A::Tab]);
const TAB_1: Spec = spec(1, &[A::Tab]);
const TAB_SINT_1: Spec = spec(1, &[A::Tab, A::Sint]);

#[rustfmt::skip]
pub(super) const LATER: &[Conv] = &[
    // src/stick_table.c
    conv("in_table", TAB_1, None, T::Any, T::Bool),
    conv("table_bytes_in_rate", TAB_1, None, T::Any, T::Sint),
    conv("table_bytes_out_rate", TAB_1, None, T::Any, T::Sint),
    conv("table_clr_gpc", SINT_TAB_2, Some(check_index), T::Any, T::Sint),
    conv("table_clr_gpc0", TAB_1, None, T::Any, T::Sint),
    conv("table_clr_gpc1", TAB_1, None, T::Any, T::Sint),
    conv("table_conn_cnt", TAB_1, None, T::Any, T::Sint),
    conv("table_conn_cur", TAB_1, None, T::Any, T::Sint),
    conv("table_conn_rate", TAB_1, None, T::Any, T::Sint),
    conv("table_expire", TAB_SINT_1, None, T::Any, T::Sint),
    conv("table_glitch_cnt", TAB_1, None, T::Any, T::Sint),
    conv("table_glitch_rate", TAB_1, None, T::Any, T::Sint),
    conv("table_gpc", SINT_TAB_2, Some(check_index), T::Any, T::Sint),
    conv("table_gpc0", TAB_1, None, T::Any, T::Sint),
    conv("table_gpc0_rate", TAB_1, None, T::Any, T::Sint),
    conv("table_gpc1", TAB_1, None, T::Any, T::Sint),
    conv("table_gpc1_rate", TAB_1, None, T::Any, T::Sint),
    conv("table_gpc_rate", SINT_TAB_2, Some(check_index), T::Any, T::Sint),
    conv("table_gpt", SINT_TAB_2, Some(check_index), T::Any, T::Sint),
    conv("table_gpt0", TAB_1, None, T::Any, T::Sint),
    conv("table_http_err_cnt", TAB_1, None, T::Any, T::Sint),
    conv("table_http_err_rate", TAB_1, None, T::Any, T::Sint),
    conv("table_http_fail_cnt", TAB_1, None, T::Any, T::Sint),
    conv("table_http_fail_rate", TAB_1, None, T::Any, T::Sint),
    conv("table_http_req_cnt", TAB_1, None, T::Any, T::Sint),
    conv("table_http_req_rate", TAB_1, None, T::Any, T::Sint),
    conv("table_idle", TAB_SINT_1, None, T::Any, T::Sint),
    conv("table_inc_gpc", SINT_TAB_2, Some(check_index), T::Any, T::Sint),
    conv("table_inc_gpc0", TAB_1, None, T::Any, T::Sint),
    conv("table_inc_gpc1", TAB_1, None, T::Any, T::Sint),
    conv("table_kbytes_in", TAB_1, None, T::Any, T::Sint),
    conv("table_kbytes_out", TAB_1, None, T::Any, T::Sint),
    conv("table_server_id", TAB_1, None, T::Any, T::Sint),
    conv("table_sess_cnt", TAB_1, None, T::Any, T::Sint),
    conv("table_sess_rate", TAB_1, None, T::Any, T::Sint),
    conv("table_trackers", TAB_1, None, T::Any, T::Sint),
];
