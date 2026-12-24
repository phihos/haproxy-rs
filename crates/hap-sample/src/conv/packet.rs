//! Converters over Ethernet, IP and TCP headers. Declared only: `served.rs`
//! has them.
//! C: net_helper.c

use crate::args::{ArgType as A, NONE, Spec};
use crate::registry::{Conv, later_conv as conv, spec};
use crate::sample::SmpType as T;

const SINT_0: Spec = spec(0, &[A::Sint]);

#[rustfmt::skip]
pub(super) const LATER: &[Conv] = &[
    // src/net_helper.c
    conv("eth.data", NONE, None, T::Bin, T::Bin),
    conv("eth.dst", NONE, None, T::Bin, T::Bin),
    conv("eth.hdr", NONE, None, T::Bin, T::Bin),
    conv("eth.proto", NONE, None, T::Bin, T::Sint),
    conv("eth.src", NONE, None, T::Bin, T::Bin),
    conv("eth.vlan", NONE, None, T::Bin, T::Sint),
    conv("ip.data", NONE, None, T::Bin, T::Bin),
    conv("ip.df", NONE, None, T::Bin, T::Sint),
    conv("ip.dst", NONE, None, T::Bin, T::Addr),
    conv("ip.fp", SINT_0, None, T::Bin, T::Bin),
    conv("ip.hdr", NONE, None, T::Bin, T::Bin),
    conv("ip.proto", NONE, None, T::Bin, T::Sint),
    conv("ip.src", NONE, None, T::Bin, T::Addr),
    conv("ip.tos", NONE, None, T::Bin, T::Sint),
    conv("ip.ttl", NONE, None, T::Bin, T::Sint),
    conv("ip.ver", NONE, None, T::Bin, T::Sint),
    conv("tcp.dst", NONE, None, T::Bin, T::Sint),
    conv("tcp.flags", NONE, None, T::Bin, T::Sint),
    conv("tcp.options.mss", NONE, None, T::Bin, T::Sint),
    conv("tcp.options.sack", NONE, None, T::Bin, T::Sint),
    conv("tcp.options.tsopt", NONE, None, T::Bin, T::Sint),
    conv("tcp.options.tsval", NONE, None, T::Bin, T::Sint),
    conv("tcp.options.wscale", NONE, None, T::Bin, T::Sint),
    conv("tcp.options.wsopt", NONE, None, T::Bin, T::Sint),
    conv("tcp.options_list", NONE, None, T::Bin, T::Bin),
    conv("tcp.seq", NONE, None, T::Bin, T::Sint),
    conv("tcp.src", NONE, None, T::Bin, T::Sint),
    conv("tcp.win", NONE, None, T::Bin, T::Sint),
];
