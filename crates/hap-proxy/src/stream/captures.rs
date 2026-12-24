//! What is captured of the messages: the slots of the frontend, which `capture
//! request header`, `declare capture` and the `capture` rules fill, and the
//! cookies of `capture cookie`.
//! C: http_ana.c: http_capture_headers, http_manage_client_side_cookies,
//! http_manage_server_side_cookies, http_act.c: http_action_req_capture*

use hap_config::proxy::Proxy;
use hap_config::proxy::http_rules::{Action, CaptureSlot};
use hap_config::proxy::misc::CaptureHeader;
use hap_http::message::{Block, Message};
use hap_sample::Direction;

/// One direction's slots, as many as were declared.
#[derive(Debug, Default)]
pub struct Slots(Vec<Option<Vec<u8>>>);

/// The values a stream has captured.
#[derive(Debug, Default)]
pub struct Captured {
    pub request: Slots,
    pub response: Slots,
    /// `%CC` and `%CS`
    pub client_cookie: Option<Vec<u8>>,
    pub server_cookie: Option<Vec<u8>>,
}

fn declared(frontend: &Proxy, direction: Direction) -> (&[CaptureHeader], u32) {
    match direction {
        Direction::Request => (&frontend.captures.request, frontend.request_captures),
        Direction::Response => (&frontend.captures.response, frontend.response_captures),
    }
}

/// The length of a slot, which a `capture` line or a rule with `len` declared.
fn length(frontend: &Proxy, direction: Direction, index: usize) -> Option<u32> {
    let (headers, _) = declared(frontend, direction);
    if let Some(header) = headers.iter().find(|h| h.index as usize == index) {
        return Some(header.length);
    }
    // Only request rules declare slots.
    if direction != Direction::Request {
        return None;
    }
    let inherited = frontend.rules_from.iter();
    let inherited = inherited.flat_map(|d| d.http_request.iter().chain(&d.tcp.content));
    inherited
        .chain(&frontend.http_request)
        .chain(&frontend.tcp.content)
        .find_map(|rule| match rule.action {
            Action::Capture {
                slot: CaptureSlot::New { index: i, length },
                ..
            } if i as usize == index => Some(length),
            _ => None,
        })
}

impl Slots {
    pub fn values(&self) -> Option<&[Option<Vec<u8>>]> {
        (!self.0.is_empty()).then_some(&self.0)
    }
}

impl Captured {
    /// All slots of `frontend`, empty.
    pub fn new(frontend: &Proxy) -> Captured {
        let slots = |n: u32| Slots(vec![None; n as usize]);
        Captured {
            request: slots(frontend.request_captures),
            response: slots(frontend.response_captures),
            ..Captured::default()
        }
    }

    /// Takes the cookie `capture cookie` names out of `message`.
    pub fn cookie(&mut self, frontend: &Proxy, direction: Direction, message: &Message) {
        let Some((name, length)) = &frontend.captures.cookie else {
            return;
        };
        match direction {
            Direction::Request => {
                self.client_cookie = cookie(message, b"cookie", false, (name, *length));
            }
            Direction::Response => {
                self.server_cookie = cookie(message, b"set-cookie", true, (name, *length));
            }
        }
    }

    fn slots(&mut self, direction: Direction) -> &mut Slots {
        match direction {
            Direction::Request => &mut self.request,
            Direction::Response => &mut self.response,
        }
    }

    /// Puts `value` into slot `index`, cut to the length the slot was declared
    /// with. False if `frontend` has no such slot.
    pub fn set(
        &mut self,
        frontend: &Proxy,
        direction: Direction,
        index: usize,
        value: &[u8],
    ) -> bool {
        let (_, count) = declared(frontend, direction);
        let Some(length) = length(frontend, direction, index) else {
            return false;
        };
        let slots = &mut self.slots(direction).0;
        slots.resize(count as usize, None);
        let kept = value.len().min(length as usize);
        match slots.get_mut(index) {
            Some(slot) => {
                *slot = Some(value[..kept].to_vec());
                true
            }
            None => false,
        }
    }

    /// Takes the headers `capture ... header` names; the last one of a name
    /// stays.
    pub fn headers(&mut self, frontend: &Proxy, direction: Direction, message: &Message) {
        let (headers, count) = declared(frontend, direction);
        if headers.iter().all(|h| h.name.is_empty()) {
            return;
        }
        self.slots(direction).0.resize(count as usize, None);
        for block in message.blocks() {
            match block {
                Block::EndOfHeaders => break,
                Block::Header(field) => {
                    let named = |h: &&CaptureHeader| {
                        !h.name.is_empty() && h.name.eq_ignore_ascii_case(&field.name)
                    };
                    for header in headers.iter().filter(named) {
                        self.set(frontend, direction, header.index as usize, &field.value);
                    }
                }
                _ => {}
            }
        }
    }
}

/// The name and the value of a cookie.
type Pair<'a> = (&'a [u8], &'a [u8]);

fn pair<'a>(text: &'a [u8], delimiters: &[u8]) -> (Option<Pair<'a>>, &'a [u8]) {
    let trim = |t: &'a [u8]| t.trim_ascii();
    let mut quoted = false;
    let mut equal = None;
    let mut end = text.len();
    let mut at = 0;
    while at < text.len() {
        match text[at] {
            b'\\' if quoted => at += 1,
            b'"' if equal.is_some() => quoted = !quoted,
            b'=' if equal.is_none() => equal = Some(at),
            c if !quoted && delimiters.contains(&c) => {
                end = at;
                break;
            }
            _ => {}
        }
        at += 1;
    }
    let found = equal
        .filter(|&e| e < end)
        .map(|e| (trim(&text[..e]), trim(&text[e + 1..end])));
    (found, text.get(end + 1..).unwrap_or_default())
}

/// The first cookie of the `header` lines whose name begins with `name`, as
/// `name=value` cut to `length`. Of a `Set-Cookie` line only the first pair
/// counts.
pub(crate) fn cookie(
    message: &Message,
    header: &[u8],
    set: bool,
    (name, length): (&[u8], u32),
) -> Option<Vec<u8>> {
    for block in message.blocks() {
        let Block::Header(field) = block else {
            if matches!(block, Block::EndOfHeaders) {
                break;
            }
            continue;
        };
        if !field.name.eq_ignore_ascii_case(header) {
            continue;
        }
        let mut rest = &field.value[..];
        while !rest.is_empty() {
            let (found, next) = pair(rest, if set { b";" } else { b";," });
            rest = if set { b"" } else { next };
            let Some((attribute, value)) = found else {
                continue;
            };
            let mut whole = [attribute, b"=", value].concat();
            if whole.starts_with(name) {
                whole.truncate(length as usize);
                return Some(whole);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_pairs() {
        let (first, rest) = pair(b" a = \"x;y\" ; b=2", b";,");
        assert_eq!(first, Some((&b"a"[..], &b"\"x;y\""[..])));
        let (second, rest) = pair(rest, b";,");
        assert_eq!(second, Some((&b"b"[..], &b"2"[..])));
        assert_eq!(rest, b"");
        assert_eq!(pair(b"flag; c=1", b";").0, None);
    }
}
