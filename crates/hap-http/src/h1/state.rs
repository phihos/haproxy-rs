//! Parser states and message flags, as `show errors` prints them.
//! C: h1.h: enum h1m_state, h1m_state_str, H1_MF_*

macro_rules! states {
    ($($variant:ident => $name:literal,)*) => {
        /// Where the parser is in a message. The order matters.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub enum State {
            $($variant,)*
        }

        impl State {
            /// The name C prints.
            pub fn name(self) -> &'static str {
                match self {
                    $(State::$variant => $name,)*
                }
            }
        }
    };
}

states! {
    RqBefore => "MSG_RQBEFORE",
    RqBeforeCr => "MSG_RQBEFORE_CR",
    RqMeth => "MSG_RQMETH",
    RqMethSp => "MSG_RQMETH_SP",
    RqUri => "MSG_RQURI",
    RqUriSp => "MSG_RQURI_SP",
    RqVer => "MSG_RQVER",
    RqLineEnd => "MSG_RQLINE_END",
    RpBefore => "MSG_RPBEFORE",
    RpBeforeCr => "MSG_RPBEFORE_CR",
    RpVer => "MSG_RPVER",
    RpVerSp => "MSG_RPVER_SP",
    RpCode => "MSG_RPCODE",
    RpCodeSp => "MSG_RPCODE_SP",
    RpReason => "MSG_RPREASON",
    RpLineEnd => "MSG_RPLINE_END",
    HdrFirst => "MSG_HDR_FIRST",
    HdrName => "MSG_HDR_NAME",
    HdrCol => "MSG_HDR_COL",
    HdrL1Sp => "MSG_HDR_L1_SP",
    HdrL1Lf => "MSG_HDR_L1_LF",
    HdrL1Lws => "MSG_HDR_L1_LWS",
    HdrVal => "MSG_HDR_VAL",
    HdrL2Lf => "MSG_HDR_L2_LF",
    HdrL2Lws => "MSG_HDR_L2_LWS",
    LastLf => "MSG_LAST_LF",
    ChunkSize => "MSG_CHUNK_SIZE",
    Data => "MSG_DATA",
    ChunkCrlf => "MSG_CHUNK_CRLF",
    Trailers => "MSG_TRAILERS",
    Done => "MSG_DONE",
    Tunnel => "MSG_TUNNEL",
}

/// `H1_MF_*`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MsgFlags(pub u32);

impl MsgFlags {
    pub const CLEN: u32 = 0x0000_0001;
    pub const CHNK: u32 = 0x0000_0002;
    pub const RESP: u32 = 0x0000_0004;
    pub const VER_11: u32 = 0x0000_0010;
    pub const CONN_CLO: u32 = 0x0000_0020;
    pub const CONN_KAL: u32 = 0x0000_0040;
    pub const CONN_UPG: u32 = 0x0000_0080;
    pub const XFER_LEN: u32 = 0x0000_0100;
    pub const XFER_ENC: u32 = 0x0000_0200;
    pub const NO_PHDR: u32 = 0x0000_0400;
    pub const HDRS_ONLY: u32 = 0x0000_0800;
    pub const CLEAN_CONN_HDR: u32 = 0x0000_1000;
    pub const METH_CONNECT: u32 = 0x0000_2000;
    pub const METH_HEAD: u32 = 0x0000_4000;
    pub const UPG_WEBSOCKET: u32 = 0x0000_8000;
    pub const TE_CHUNKED: u32 = 0x0001_0000;
    pub const TE_OTHER: u32 = 0x0002_0000;
    pub const UPG_HDR: u32 = 0x0004_0000;
    pub const NOT_HTTP: u32 = 0x0008_0000;

    /// Kept when the headers are parsed again.
    pub(crate) const RESTART_MASK: u32 = Self::RESP
        | Self::NO_PHDR
        | Self::HDRS_ONLY
        | Self::CLEAN_CONN_HDR
        | Self::METH_CONNECT
        | Self::METH_HEAD
        | Self::CONN_CLO
        | Self::CONN_KAL;

    /// Whether any bit of `mask` is set.
    pub fn has(self, mask: u32) -> bool {
        self.0 & mask != 0
    }

    pub(crate) fn set(&mut self, mask: u32) {
        self.0 |= mask;
    }

    pub(crate) fn clear(&mut self, mask: u32) {
        self.0 &= !mask;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_are_numbered_as_in_c() {
        assert_eq!(State::HdrFirst as u8, 16);
        assert_eq!(State::ChunkSize as u8, 26);
        assert_eq!(State::Tunnel as u8, 31);
        assert_eq!(State::RqUri.name(), "MSG_RQURI");
    }
}
