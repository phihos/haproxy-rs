//! Keeping connections to servers for later requests.

use super::Caps;
use super::keywords::{Line, Outcome, Table, alert};

pub(super) const KEYWORDS: Table = &[("http-reuse", http_reuse)];

/// `http-reuse`: which requests may go over a connection another one opened.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Reuse {
    Never,
    #[default]
    Safe,
    Aggressive,
    Always,
}

/// The settings that tie requests to connections and servers.
#[derive(Debug, Default, Clone, Copy)]
pub struct Persistence {
    pub reuse: Reuse,
}

/// C: cfgparse-listen.c: proxy_parse_be_opts()
fn http_reuse(line: &mut Line) -> Outcome {
    line.warn_without(Caps::BE, "");
    line.at_most(1)?;
    let reuse = match line.arg(1) {
        b"never" => Reuse::Never,
        b"safe" => Reuse::Safe,
        b"aggressive" => Reuse::Aggressive,
        b"always" => Reuse::Always,
        _ => {
            return Err(alert(&[
                b"'",
                line.arg(0),
                b"' only supports 'never', 'safe', 'aggressive', 'always'.",
            ]));
        }
    };
    line.proxy.persistence.reuse = reuse;
    // Connections are not reused yet: `never` is what happens and `safe` is
    // what a proxy does without a line.
    if matches!(reuse, Reuse::Aggressive | Reuse::Always) {
        line.context.not_served(b"http-reuse");
    }
    Ok(())
}
