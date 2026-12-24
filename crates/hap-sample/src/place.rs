//! Where keywords may be used: the sources a fetch reads (`SMP_USE_*`) and the
//! points of processing (`SMP_VAL_*`) they give access to.
//! C: sample-t.h, sample.c: fetch_cap

/// Sources of information, as bits.
pub mod use_ {
    pub const CONST: u32 = 1 << 0;
    pub const INTRN: u32 = 1 << 1;
    pub const LISTN: u32 = 1 << 2;
    pub const FTEND: u32 = 1 << 3;
    pub const L4CLI: u32 = 1 << 4;
    pub const L5CLI: u32 = 1 << 5;
    pub const TRACK: u32 = 1 << 6;
    pub const L6REQ: u32 = 1 << 7;
    pub const HRQHV: u32 = 1 << 8;
    pub const HRQHP: u32 = 1 << 9;
    pub const HRQBO: u32 = 1 << 10;
    pub const BKEND: u32 = 1 << 11;
    pub const SERVR: u32 = 1 << 12;
    pub const L4SRV: u32 = 1 << 13;
    pub const L5SRV: u32 = 1 << 14;
    pub const L6RES: u32 = 1 << 15;
    pub const HRSHV: u32 = 1 << 16;
    pub const HRSHP: u32 = 1 << 17;
    pub const HRSBO: u32 = 1 << 18;
    pub const RQFIN: u32 = 1 << 19;
    pub const RSFIN: u32 = 1 << 20;
    pub const TXFIN: u32 = 1 << 21;
    pub const SSFIN: u32 = 1 << 22;

    /// Anything that needs an HTTP transaction.
    pub const HTTP_ANY: u32 = HRQHV | HRQHP | HRQBO | HRSHV | HRSHP | HRSBO;
    /// Not a source: the contents have several equivalent forms.
    pub const MAY_ALIAS: u32 = 1 << 31;
}

/// Points of processing, as bits.
pub mod val {
    pub const FE_CON_ACC: u32 = 1 << 0;
    pub const FE_SES_ACC: u32 = 1 << 1;
    pub const FE_REQ_CNT: u32 = 1 << 2;
    pub const FE_HRQ_HDR: u32 = 1 << 3;
    pub const FE_HRQ_BDY: u32 = 1 << 4;
    pub const FE_SET_BCK: u32 = 1 << 5;
    pub const BE_REQ_CNT: u32 = 1 << 6;
    pub const BE_HRQ_HDR: u32 = 1 << 7;
    pub const BE_HRQ_BDY: u32 = 1 << 8;
    pub const BE_SET_SRV: u32 = 1 << 9;
    pub const BE_SRV_CON: u32 = 1 << 10;
    pub const BE_RES_CNT: u32 = 1 << 11;
    pub const BE_HRS_HDR: u32 = 1 << 12;
    pub const BE_HRS_BDY: u32 = 1 << 13;
    pub const BE_STO_RUL: u32 = 1 << 14;
    pub const FE_RES_CNT: u32 = 1 << 15;
    pub const FE_HRS_HDR: u32 = 1 << 16;
    pub const FE_HRS_BDY: u32 = 1 << 17;
    pub const FE_LOG_END: u32 = 1 << 18;
    pub const BE_CHK_RUL: u32 = 1 << 19;
    pub const CFG_PARSER: u32 = 1 << 20;
    pub const CLI_PARSER: u32 = 1 << 21;

    pub const REQUEST: u32 = FE_CON_ACC
        | FE_SES_ACC
        | FE_REQ_CNT
        | FE_HRQ_HDR
        | FE_HRQ_BDY
        | FE_SET_BCK
        | BE_REQ_CNT
        | BE_HRQ_HDR
        | BE_HRQ_BDY
        | BE_SET_SRV
        | BE_CHK_RUL;
    pub const RESPONSE: u32 = BE_SRV_CON
        | BE_RES_CNT
        | BE_HRS_HDR
        | BE_HRS_BDY
        | BE_STO_RUL
        | FE_RES_CNT
        | FE_HRS_HDR
        | FE_HRS_BDY
        | FE_LOG_END
        | BE_CHK_RUL;
}

const SOURCES: usize = 23;
const PLACES: usize = 22;

/// The bits from `first` to `last`.
const fn span(first: u32, last: u32) -> u32 {
    (last | (last - 1)) & !(first - 1)
}

/// The places each source can be read at (`fetch_cap`).
const CAPS: [u32; SOURCES] = {
    use val::*;
    let all = span(FE_CON_ACC, CLI_PARSER);
    let to_log = span(FE_CON_ACC, FE_LOG_END);
    let l6req = span(FE_REQ_CNT, BE_SRV_CON);
    [
        all,
        all & !CFG_PARSER,
        to_log,
        to_log,
        to_log | BE_CHK_RUL,
        span(FE_SES_ACC, FE_LOG_END),
        to_log,
        l6req,
        l6req,
        span(FE_REQ_CNT, FE_LOG_END),
        span(FE_HRQ_BDY, BE_SRV_CON),
        span(BE_REQ_CNT, BE_CHK_RUL),
        span(BE_SRV_CON, BE_CHK_RUL),
        span(BE_RES_CNT, BE_CHK_RUL),
        span(BE_RES_CNT, BE_CHK_RUL),
        span(BE_RES_CNT, FE_HRS_BDY) | BE_CHK_RUL,
        span(BE_RES_CNT, FE_HRS_BDY) | BE_CHK_RUL,
        span(BE_RES_CNT, BE_CHK_RUL),
        span(BE_HRS_BDY, FE_HRS_BDY) | BE_CHK_RUL,
        span(FE_REQ_CNT, FE_LOG_END),
        span(BE_SET_SRV, FE_LOG_END),
        span(FE_REQ_CNT, FE_LOG_END),
        to_log,
    ]
};

const SOURCE_NAMES: [&str; SOURCES] = [
    "(null)",
    "internal state",
    "listener",
    "frontend",
    "client address",
    "client-side connection",
    "track counters",
    "request buffer",
    "HTTP request headers",
    "HTTP request",
    "HTTP request body",
    "backend",
    "server",
    "server address",
    "server-side connection",
    "response buffer",
    "HTTP response headers",
    "HTTP response",
    "HTTP response body",
    "request buffer statistics",
    "response buffer statistics",
    "transaction statistics",
    "session statistics",
];

const PLACE_NAMES: [&str; PLACES] = [
    "frontend tcp-request connection rule",
    "frontend tcp-request session rule",
    "frontend tcp-request content rule",
    "frontend http-request header rule",
    "frontend http-request body rule",
    "frontend use-backend rule",
    "backend tcp-request content rule",
    "backend http-request header rule",
    "backend http-request body rule",
    "backend use-server, balance or stick-match rule",
    "server source selection",
    "backend tcp-response content rule",
    "backend http-response header rule",
    "backend http-response body rule",
    "backend stick-store rule",
    "frontend tcp-response content rule",
    "frontend http-response header rule",
    "frontend http-response body rule",
    "logs",
    "backend tcp-check rule",
    "configuration parser",
    "CLI parser",
];

/// The places a keyword reading the sources `use_bits` may be used at.
pub const fn valid_places(use_bits: u32) -> u32 {
    let mut places = 0;
    let mut bit = 0;
    while bit < SOURCES {
        if use_bits & (1 << bit) != 0 {
            places |= CAPS[bit];
        }
        bit += 1;
    }
    places
}

/// The comma-separated names of the sources in `use_bits` (`sample_src_names`).
pub fn source_names(use_bits: u32) -> String {
    let names: Vec<&str> = (0..SOURCES)
        .filter(|&bit| use_bits & (1 << bit) != 0)
        .map(|bit| SOURCE_NAMES[bit])
        .collect();
    names.join(",")
}

/// The name of the first place in `places` (`sample_ckp_names`).
pub fn place_name(places: u32) -> &'static str {
    (0..PLACES).find(|&bit| places & (1 << bit) != 0).map_or(
        "unknown sample check place, please report this bug",
        |bit| PLACE_NAMES[bit],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities() {
        use val::*;
        assert_eq!(valid_places(use_::CONST), (1 << 22) - 1);
        assert_eq!(valid_places(use_::INTRN) & CFG_PARSER, 0);
        assert_eq!(valid_places(use_::HRQHV) & (FE_CON_ACC | BE_RES_CNT), 0);
        assert_ne!(valid_places(use_::HRQHP) & FE_LOG_END, 0);
        assert_eq!(
            valid_places(use_::HRSHV) & (FE_LOG_END | BE_HRS_HDR),
            BE_HRS_HDR
        );
        assert_eq!(
            source_names(use_::HRQHV | use_::HRSHV),
            "HTTP request headers,HTTP response headers"
        );
        assert_eq!(place_name(FE_HRQ_HDR), "frontend http-request header rule");
    }
}
