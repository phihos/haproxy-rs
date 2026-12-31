//! The `fcgi-app` filter: what the application's rules add to a request and
//! take from it, and what a response needs before it goes to the client.
//! C: fcgi-app.c: fcgi_flt_http_headers

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use hap_config::sections::fcgi_app::{CompiledRule, FcgiFilter, RuleKind};
use hap_http::message::{Block, LineFlags, Message, NameMatch};
use hap_http::method::Method;
use hap_sample::{Direction, opt};
use smallvec::SmallVec;

use crate::filters::{Facts, Failed, Filter, Step};
use crate::http_rules::{Target, remove_headers};

struct Rules {
    config: Arc<FcgiFilter>,
}

pub(crate) fn attach(config: &Arc<FcgiFilter>) -> Box<dyn Filter> {
    Box::new(Rules {
        config: config.clone(),
    })
}

/// The rules whose condition holds, the last one of each name, in the order of
/// their names.
fn holding<'a>(
    rules: &'a [CompiledRule],
    target: &mut dyn Target,
) -> SmallVec<[(&'a [u8], &'a CompiledRule); 16]> {
    let mut chosen: SmallVec<[(&[u8], &CompiledRule); 16]> = SmallVec::new();
    for rule in rules {
        let holds = rule
            .condition
            .as_ref()
            .is_none_or(|c| c.holds(opt::DIR_REQ | opt::FINAL, &mut *target) == Some(true));
        if holds {
            let name = &rule.name[..];
            match chosen.binary_search_by_key(&name, |&(name, _)| name) {
                Ok(at) => chosen[at] = (name, rule),
                Err(at) => chosen.insert(at, (name, rule)),
            }
        }
    }
    chosen
}

/// `Sun, 06 Nov 1994 08:49:37 GMT`, of a year of four digits.
pub(super) fn date(seconds: i64) -> [u8; 29] {
    const DAYS: [&[u8; 3]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];
    const MONTHS: [&[u8; 3]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    let tm = hap_core::time::gmtime(seconds);
    let mut text = *b"Ddd, 00 Mmm 0000 00:00:00 GMT";
    text[..3].copy_from_slice(DAYS[tm.weekday as usize % 7]);
    text[8..11].copy_from_slice(MONTHS[tm.month as usize % 12]);
    let year = tm.year.rem_euclid(10_000) as u32;
    for (at, value) in [
        (5, tm.day),
        (12, year / 100),
        (14, year % 100),
        (17, tm.hour),
        (20, tm.minute),
        (23, tm.second),
    ] {
        text[at] = b'0' + (value / 10 % 10) as u8;
        text[at + 1] = b'0' + (value % 10) as u8;
    }
    text
}

fn now() -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |d| d.as_secs() as i64)
}

impl Rules {
    fn request(&self, target: &mut dyn Target) {
        let size = target.shared().global.tune.bufsize as usize;
        let params = holding(&self.config.params, target);
        let headers = holding(&self.config.headers, target);
        for (name, rule) in params {
            let Some(format) = &rule.value else {
                continue;
            };
            let value = format.render(&mut *target, size);
            if value.is_empty() {
                continue;
            }
            let message = target.message_mut(Direction::Request);
            if message.add_header(name, &value, true).is_err() {
                target.count_failed_rewrite();
                return;
            }
        }
        let message = target.message_mut(Direction::Request);
        for (name, rule) in headers {
            if rule.kind != RuleKind::PassHeader {
                remove_headers(message, NameMatch::Exact(name));
            }
        }
    }

    fn response(&self, message: &mut Message, method: Method) {
        remove_headers(message, NameMatch::Exact(b"status"));
        if message
            .find_header_matching(NameMatch::Exact(b"date"), None, true)
            .is_none()
        {
            // What there is no room for is left out.
            let _ = message.add_header(b"date", &date(now()), false);
        }
        let Some(line) = message.status_line() else {
            return;
        };
        let framing = LineFlags::XFER_LEN | LineFlags::CLEN | LineFlags::CHNK;
        let unsized_ = line.flags.0 & framing == LineFlags::XFER_LEN;
        if method == Method::Head || !unsized_ || !message.eom() {
            return;
        }
        let length: usize = message
            .blocks()
            .take_while(|b| !matches!(b, Block::Trailer(_) | Block::EndOfTrailers))
            .map(|b| match b {
                Block::Data(data) => data.len(),
                _ => 0,
            })
            .sum();
        let value = length.to_string();
        if message
            .add_header(b"content-length", value.as_bytes(), false)
            .is_ok()
        {
            message.add_line_flags(LineFlags::CLEN);
        }
    }
}

impl Filter for Rules {
    fn id(&self) -> Vec<u8> {
        b"FCGI filter".to_vec()
    }

    fn headers(
        &mut self,
        direction: Direction,
        facts: Facts,
        target: &mut dyn Target,
    ) -> Result<Step, Failed> {
        match direction {
            Direction::Request => self.request(target),
            Direction::Response => {
                self.response(target.message_mut(direction), facts.method);
            }
        }
        Ok(Step::Done)
    }

    fn wants_body(&self, _: Direction) -> bool {
        false
    }
}
