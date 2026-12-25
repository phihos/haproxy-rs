//! Which of C's analysers a stream still has to run (`channel->analysers`). Nothing here runs by it: the
//! `trace` filter prints these bits and is told before and after each analyser, so a chain with such a filter
//! keeps them as the stream goes. C: channel-t.h, proxy.c: proxy_finalize, stream.c: process_stream

use std::cell::Cell;

use hap_config::proxy::{Mode, Proxy};

use crate::tcp::handshake;

pub(crate) const REQ_FLT_START_FE: u32 = 0x0000_0001;
pub(crate) const REQ_INSPECT_FE: u32 = 0x0000_0002;
pub(crate) const REQ_WAIT_HTTP: u32 = 0x0000_0004;
pub(crate) const REQ_HTTP_BODY: u32 = 0x0000_0008;
pub(crate) const REQ_HTTP_PROCESS_FE: u32 = 0x0000_0010;
pub(crate) const REQ_SWITCHING_RULES: u32 = 0x0000_0020;
pub(crate) const REQ_FLT_START_BE: u32 = 0x0000_0040;
pub(crate) const REQ_INSPECT_BE: u32 = 0x0000_0080;
pub(crate) const REQ_HTTP_PROCESS_BE: u32 = 0x0000_0100;
pub(crate) const REQ_HTTP_TARPIT: u32 = 0x0000_0200;
pub(crate) const REQ_SRV_RULES: u32 = 0x0000_0400;
pub(crate) const REQ_HTTP_INNER: u32 = 0x0000_0800;
pub(crate) const REQ_PRST_RDP_COOKIE: u32 = 0x0000_1000;
pub(crate) const REQ_STICKING_RULES: u32 = 0x0000_2000;
pub(crate) const REQ_FLT_HTTP_HDRS: u32 = 0x0000_4000;
pub(crate) const REQ_HTTP_XFER_BODY: u32 = 0x0000_8000;
pub(crate) const REQ_FLT_XFER_DATA: u32 = 0x0002_0000;
pub(crate) const REQ_FLT_END: u32 = 0x0004_0000;
pub(crate) const RES_FLT_START_FE: u32 = 0x0008_0000;
pub(crate) const RES_FLT_START_BE: u32 = 0x0010_0000;
pub(crate) const RES_INSPECT: u32 = 0x0020_0000;
pub(crate) const RES_WAIT_HTTP: u32 = 0x0040_0000;
pub(crate) const RES_STORE_RULES: u32 = 0x0080_0000;
pub(crate) const RES_HTTP_PROCESS: u32 = 0x0100_0000;
pub(crate) const RES_FLT_HTTP_HDRS: u32 = 0x0200_0000;
pub(crate) const RES_HTTP_XFER_BODY: u32 = 0x0400_0000;
pub(crate) const RES_FLT_XFER_DATA: u32 = 0x1000_0000;
pub(crate) const RES_FLT_END: u32 = 0x2000_0000;

/// The bits of the response's side.
const RESPONSE: u32 = 0x3ff8_0000;

/// Which channel a bit belongs to.
pub(crate) fn side_of(bit: u32) -> usize {
    usize::from(bit & RESPONSE != 0)
}

/// The analysers a proxy brings to a stream, of the request and of the response.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Brought {
    pub request: u32,
    pub response: u32,
}

/// What a proxy has as a frontend (`fe_req_ana`, `fe_rsp_ana`).
pub(crate) fn of_frontend(proxy: &Proxy) -> Brought {
    let mut brought = Brought {
        request: REQ_SWITCHING_RULES,
        response: 0,
    };
    if handshake::content_lists(proxy, None)
        .iter()
        .any(|rules| !rules.is_empty())
    {
        brought.request |= REQ_INSPECT_FE;
    }
    if proxy.mode == Mode::Http {
        brought.request |= REQ_WAIT_HTTP | REQ_HTTP_PROCESS_FE;
        brought.response |= RES_WAIT_HTTP | RES_HTTP_PROCESS;
    }
    if !proxy.filters.all.is_empty() {
        brought.request |= REQ_FLT_START_FE | REQ_FLT_XFER_DATA | REQ_FLT_END;
        brought.response |= RES_FLT_START_FE | RES_FLT_XFER_DATA | RES_FLT_END;
    }
    brought
}

/// What it has as a backend (`be_req_ana`, `be_rsp_ana`).
pub(crate) fn of_backend(proxy: &Proxy) -> Brought {
    let mut brought = Brought::default();
    if handshake::content_lists(proxy, None)
        .iter()
        .any(|rules| !rules.is_empty())
    {
        brought.request |= REQ_INSPECT_BE;
    }
    if handshake::lists(proxy, |p| &p.tcp.response)
        .iter()
        .any(|rules| !rules.is_empty())
    {
        brought.response |= RES_INSPECT;
    }
    if proxy.mode == Mode::Http {
        brought.request |= REQ_WAIT_HTTP | REQ_HTTP_INNER | REQ_HTTP_PROCESS_BE;
        brought.response |= RES_WAIT_HTTP | RES_HTTP_PROCESS;
    }
    if proxy.persistence.rdp {
        brought.request |= REQ_PRST_RDP_COOKIE;
    }
    if !proxy.server_rules.is_empty() {
        brought.request |= REQ_SRV_RULES;
    }
    if !proxy.stick_rules.is_empty() {
        brought.request |= REQ_STICKING_RULES;
        brought.response |= RES_STORE_RULES;
    }
    if !proxy.filters.all.is_empty() {
        brought.request |= REQ_FLT_START_BE | REQ_FLT_XFER_DATA | REQ_FLT_END;
        brought.response |= RES_FLT_START_BE | RES_FLT_XFER_DATA | RES_FLT_END;
    }
    brought
}

/// The two masks of a stream and what its trace lines say about it.
#[derive(Debug, Default)]
pub(crate) struct Analysers {
    masks: [Cell<u32>; 2],
}

impl Analysers {
    pub fn get(&self, side: usize) -> u32 {
        self.masks[side].get()
    }

    pub fn has(&self, bit: u32) -> bool {
        self.get(side_of(bit)) & bit != 0
    }

    pub fn add(&self, bits: u32) {
        for (side, mask) in [bits & !RESPONSE, bits & RESPONSE].into_iter().enumerate() {
            self.masks[side].set(self.masks[side].get() | mask);
        }
    }

    pub fn remove(&self, bits: u32) {
        for mask in &self.masks {
            mask.set(mask.get() & !bits);
        }
    }

    /// Leaves only `bits` of the direction `side`.
    pub fn keep(&self, side: usize, bits: u32) {
        self.masks[side].set(self.masks[side].get() & bits);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bits_go_to_their_channel() {
        let analysers = Analysers::default();
        analysers.add(REQ_WAIT_HTTP | RES_WAIT_HTTP | REQ_FLT_END);
        assert_eq!(analysers.get(0), 0x0004_0004);
        assert_eq!(analysers.get(1), 0x0040_0000);
        assert!(analysers.has(RES_WAIT_HTTP));
        analysers.remove(REQ_WAIT_HTTP);
        analysers.keep(1, RES_FLT_END);
        assert_eq!((analysers.get(0), analysers.get(1)), (0x0004_0000, 0));
    }
}

/// What a stream is to its `trace` lines.
#[derive(Debug, Default)]
pub(crate) struct StreamInfo {
    pub analysers: Analysers,
    /// `%rt`
    pub number: u32,
    /// The frontend speaks HTTP.
    pub frontend_http: bool,
    /// Whether the backend speaks it, once one is set (`SF_BE_ASSIGNED`).
    pub backend_http: Cell<Option<bool>>,
}
