//! What a script can ask about the proxies and their servers. A proxy is known by its number among the
//! proxies, a server by that of its proxy and its own, neither of which is used again.

use std::sync::Arc;

/// The proxies of the process.
pub trait World: Send + Sync {
    /// A walk, a library function or a collection which gives others no turn says that it is still going.
    fn working(&self) {}
    /// Those a script can list, in the order of their declaration.
    fn proxies(&self) -> Vec<usize>;
    fn proxy(&self, proxy: usize) -> Option<ProxyInfo>;
    /// The servers of a proxy, in their order.
    fn servers(&self, proxy: usize) -> Vec<usize>;
    /// Also of a server which has been removed.
    fn server(&self, proxy: usize, server: usize) -> Option<ServerInfo>;
    /// What `email-alert` says of a proxy, if it names a `mailers` section.
    fn mailers(&self, proxy: usize) -> Option<Arc<MailersInfo>>;
    /// Where the server is, as `get_addr` writes it. `None` if this world cannot say.
    fn server_address(&self, _proxy: usize, _server: usize) -> Option<Vec<u8>> {
        None
    }
    /// The fields of `show info` which have a value, by name; `None` if this world cannot say.
    fn info(&self) -> Option<Vec<(&'static str, Stat)>> {
        None
    }
    /// The statistics of a proxy or of what belongs to it, by column; `None` if this world cannot say.
    fn stats(&self, _proxy: usize, _object: Object) -> Option<Vec<(&'static str, Stat)>> {
        None
    }
    /// The listeners of a proxy, by the names a script finds them under, and their numbers.
    fn listeners(&self, _proxy: usize) -> Vec<(Vec<u8>, usize)> {
        Vec::new()
    }
    /// The stick table of a proxy which has one of its own, and the tick it is now.
    fn stick_table(&self, _proxy: usize) -> Option<(Arc<hap_stick::Table>, u32)> {
        None
    }
    /// Pauses, resumes or stops a proxy, or ends the streams of its backup servers; `false` if this world
    /// cannot.
    fn proxy_command(&self, _proxy: usize, _command: ProxyCommand) -> bool {
        false
    }
    /// `ACME.challenge_ready`: how many challenges are still to be. The error
    /// says whether a task runs for the certificate at all.
    fn acme_challenge_ready(&self, _certificate: &[u8], _domain: &[u8]) -> Result<usize, bool> {
        Err(false)
    }
    /// A warning the last command has left to be said.
    fn take_warning(&self) -> Option<Vec<u8>> {
        None
    }
    /// Changes a server. The message is what is wrong, or what has changed. `None` where the world cannot
    /// change anything, `Some(None)` for silence.
    fn command(
        &self,
        _proxy: usize,
        _server: usize,
        _command: ServerCommand<'_>,
    ) -> Option<Option<Vec<u8>>> {
        None
    }
}

/// What the methods of `Proxy` ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyCommand {
    Pause,
    Resume,
    Stop,
    ShutBackupSessions,
}

/// What has statistics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Object {
    Proxy,
    Server(usize),
    Listener(usize),
}

/// A value of the statistics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stat {
    Signed(i64),
    Unsigned(u64),
    Text(Vec<u8>),
}

/// What the methods of `Server` ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerCommand<'a> {
    MaxConn(&'a [u8]),
    Weight(&'a [u8]),
    /// The address and the port as written.
    Address(&'a [u8], Option<&'a [u8]>),
    ShutSessions,
    Drain,
    Maintenance,
    Ready,
    CheckEnable(bool),
    CheckForce(Forced),
    AgentEnable(bool),
    /// Up or down.
    AgentForce(bool),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Forced {
    Up,
    NoLb,
    Down,
}

#[derive(Debug, Clone, Default)]
pub struct ProxyInfo {
    pub name: Vec<u8>,
    pub uuid: u32,
    pub frontend: bool,
    pub backend: bool,
    /// `proxy_mode_str`
    pub mode: &'static str,
    /// Servers in use and backup servers (`srv_act`, `srv_bck`).
    pub active: u32,
    pub backups: u32,
}

#[derive(Debug, Clone, Default)]
pub struct ServerInfo {
    pub name: Vec<u8>,
    pub puid: u32,
    pub rid: u32,
    pub backup: bool,
    pub dynamic: bool,
    pub draining: bool,
    pub sessions: u32,
    pub queued: u32,
    pub max_conn: u32,
    pub weight: u32,
    pub tracking: Option<(usize, usize)>,
    /// It has not been removed.
    pub present: bool,
}

/// What `Proxy:get_mailers()` gives.
#[derive(Debug, Clone, Default)]
pub struct MailersInfo {
    /// `option log-health-checks`
    pub track_server_health: bool,
    pub level: u8,
    /// Name and address, the last declared first.
    pub servers: Vec<(Vec<u8>, Vec<u8>)>,
    /// `timeout mail`
    pub timeout: u32,
    pub hostname: Vec<u8>,
    pub from: Vec<u8>,
    pub to: Vec<u8>,
}
