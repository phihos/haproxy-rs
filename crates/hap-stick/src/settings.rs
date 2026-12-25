//! What a `stick-table` line says: the type of the keys, the limits and what an
//! entry holds.

/// What the keys of a table are (`stktable_types`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    Integer,
    Ip,
    Ipv6,
    Str,
    Binary,
}

impl KeyType {
    pub fn name(self) -> &'static str {
        match self {
            KeyType::Integer => "integer",
            KeyType::Ip => "ip",
            KeyType::Ipv6 => "ipv6",
            KeyType::Str => "string",
            KeyType::Binary => "binary",
        }
    }

    /// The key size without `len`, and whether `len` may change it.
    pub fn size(self) -> (u64, bool) {
        match self {
            KeyType::Integer | KeyType::Ip => (4, false),
            KeyType::Ipv6 => (16, false),
            KeyType::Str | KeyType::Binary => (32, true),
        }
    }
}

/// How the value of a data type is kept (`STD_T_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Sint,
    Uint,
    Ull,
    /// A frequency counter.
    Rate,
    /// The name or address of a server.
    Dictionary,
}

/// What an entry of a table can hold, in the order of the reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataType {
    ServerId,
    Gpt0,
    Gpc0,
    Gpc0Rate,
    ConnCnt,
    ConnRate,
    ConnCur,
    SessCnt,
    SessRate,
    HttpReqCnt,
    HttpReqRate,
    HttpErrCnt,
    HttpErrRate,
    BytesInCnt,
    BytesInRate,
    BytesOutCnt,
    BytesOutRate,
    Gpc1,
    Gpc1Rate,
    ServerKey,
    HttpFailCnt,
    HttpFailRate,
    Gpt,
    Gpc,
    GpcRate,
    GlitchCnt,
    GlitchRate,
}

impl DataType {
    /// Every data type, in the order `show table` prints them.
    pub const ALL: [DataType; 27] = {
        use DataType as D;
        [
            D::ServerId,
            D::Gpt0,
            D::Gpc0,
            D::Gpc0Rate,
            D::ConnCnt,
            D::ConnRate,
            D::ConnCur,
            D::SessCnt,
            D::SessRate,
            D::HttpReqCnt,
            D::HttpReqRate,
            D::HttpErrCnt,
            D::HttpErrRate,
            D::BytesInCnt,
            D::BytesInRate,
            D::BytesOutCnt,
            D::BytesOutRate,
            D::Gpc1,
            D::Gpc1Rate,
            D::ServerKey,
            D::HttpFailCnt,
            D::HttpFailRate,
            D::Gpt,
            D::Gpc,
            D::GpcRate,
            D::GlitchCnt,
            D::GlitchRate,
        ]
    };

    /// The name in `store` and in `show table`.
    pub fn name(self) -> &'static str {
        use DataType as D;
        match self {
            D::ServerId => "server_id",
            D::Gpt0 => "gpt0",
            D::Gpc0 => "gpc0",
            D::Gpc0Rate => "gpc0_rate",
            D::ConnCnt => "conn_cnt",
            D::ConnRate => "conn_rate",
            D::ConnCur => "conn_cur",
            D::SessCnt => "sess_cnt",
            D::SessRate => "sess_rate",
            D::HttpReqCnt => "http_req_cnt",
            D::HttpReqRate => "http_req_rate",
            D::HttpErrCnt => "http_err_cnt",
            D::HttpErrRate => "http_err_rate",
            D::BytesInCnt => "bytes_in_cnt",
            D::BytesInRate => "bytes_in_rate",
            D::BytesOutCnt => "bytes_out_cnt",
            D::BytesOutRate => "bytes_out_rate",
            D::Gpc1 => "gpc1",
            D::Gpc1Rate => "gpc1_rate",
            D::ServerKey => "server_key",
            D::HttpFailCnt => "http_fail_cnt",
            D::HttpFailRate => "http_fail_rate",
            D::Gpt => "gpt",
            D::Gpc => "gpc",
            D::GpcRate => "gpc_rate",
            D::GlitchCnt => "glitch_cnt",
            D::GlitchRate => "glitch_rate",
        }
    }

    pub fn kind(self) -> Kind {
        use DataType as D;
        match self {
            D::ServerId => Kind::Sint,
            D::ServerKey => Kind::Dictionary,
            D::BytesInCnt | D::BytesOutCnt => Kind::Ull,
            D::Gpc0Rate
            | D::ConnRate
            | D::SessRate
            | D::HttpReqRate
            | D::HttpErrRate
            | D::BytesInRate
            | D::BytesOutRate
            | D::Gpc1Rate
            | D::HttpFailRate
            | D::GpcRate
            | D::GlitchRate => Kind::Rate,
            _ => Kind::Uint,
        }
    }

    /// Whether `store` gives a number of elements.
    pub fn is_array(self) -> bool {
        matches!(self, DataType::Gpt | DataType::Gpc | DataType::GpcRate)
    }
}

/// One data type a table stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Store {
    pub data: DataType,
    /// 1 but for the arrays.
    pub elements: u32,
    /// Of a rate, in milliseconds.
    pub period: u32,
}

impl Store {
    /// A single value without a period.
    pub fn one(data: DataType) -> Store {
        Store {
            data,
            elements: 1,
            period: 0,
        }
    }
}

/// How `srvkey` names the servers in entries.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ServerKeyType {
    #[default]
    Name,
    Address,
}

/// What a [`Table`](crate::Table) is made from.
#[derive(Debug, Clone)]
pub struct Settings {
    pub name: Vec<u8>,
    pub key_type: KeyType,
    /// For a string, the byte that ends it included.
    pub key_size: u64,
    /// Entries.
    pub size: u32,
    /// Milliseconds; 0 keeps entries until the table is full.
    pub expire: u32,
    pub no_purge: bool,
    pub server_key: ServerKeyType,
    pub bytes_rate_factor: u32,
    pub stores: Vec<Store>,
    /// `tune.bufsize`, which bounds keys too.
    pub bufsize: u32,
    /// About how many bytes an update takes between peers, apart from a string
    /// key (`proto_size`).
    pub message_size: u32,
}

impl Settings {
    /// A table with the default key size and no data.
    pub fn new(name: Vec<u8>, key_type: KeyType, size: u32) -> Settings {
        let (key_size, _) = key_type.size();
        Settings {
            name,
            key_type,
            key_size,
            size,
            expire: 0,
            no_purge: false,
            server_key: ServerKeyType::Name,
            bytes_rate_factor: 1,
            stores: Vec::new(),
            bufsize: 16384,
            message_size: 0,
        }
    }
}
