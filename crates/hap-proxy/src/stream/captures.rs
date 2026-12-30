//! What is captured of the messages: the slots of the frontend, which `capture
//! request header`, `declare capture` and the `capture` rules fill, and the
//! cookies of `capture cookie`, which `persistence` takes.
//! C: http_ana.c: http_capture_headers, http_act.c: http_action_req_capture*

use hap_config::proxy::Proxy;
use hap_config::proxy::http_rules::{Action, CaptureSlot};
use hap_config::proxy::misc::CaptureHeader;
use hap_http::message::{Block, Message};
use hap_sample::Direction;

/// One direction's slots, as many as were declared.
#[derive(Debug, Default)]
pub struct Slots(Box<[Option<Vec<u8>>]>);

/// The values a stream has captured. Few proxies capture, and only their
/// streams keep room for it.
#[derive(Debug, Default)]
pub struct Captured(Option<Box<Kept>>);

#[derive(Debug, Default)]
struct Kept {
    request: Slots,
    response: Slots,
    /// `%CC` and `%CS`
    client_cookie: Option<Vec<u8>>,
    server_cookie: Option<Vec<u8>>,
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
    /// As many slots as `count` says, which an upgrade may change.
    fn resize(&mut self, count: usize) {
        if self.0.len() != count {
            let mut slots = std::mem::take(&mut self.0).into_vec();
            slots.resize(count, None);
            self.0 = slots.into_boxed_slice();
        }
    }

    pub fn values(&self) -> Option<&[Option<Vec<u8>>]> {
        (!self.0.is_empty()).then_some(&self.0)
    }
}

impl Captured {
    /// All slots of `frontend`, empty.
    pub fn new(frontend: &Proxy) -> Captured {
        if frontend.request_captures == 0 && frontend.response_captures == 0 {
            return Captured(None);
        }
        let slots = |n: u32| Slots(vec![None; n as usize].into_boxed_slice());
        Captured(Some(Box::new(Kept {
            request: slots(frontend.request_captures),
            response: slots(frontend.response_captures),
            ..Kept::default()
        })))
    }

    pub fn request_values(&self) -> Option<&[Option<Vec<u8>>]> {
        self.0.as_ref()?.request.values()
    }

    pub fn response_values(&self) -> Option<&[Option<Vec<u8>>]> {
        self.0.as_ref()?.response.values()
    }

    pub fn client_cookie(&self) -> Option<&[u8]> {
        self.0.as_ref()?.client_cookie.as_deref()
    }

    pub fn server_cookie(&self) -> Option<&[u8]> {
        self.0.as_ref()?.server_cookie.as_deref()
    }

    pub fn take_client_cookie(&mut self) -> Option<Vec<u8>> {
        self.0.as_mut()?.client_cookie.take()
    }

    pub fn take_server_cookie(&mut self) -> Option<Vec<u8>> {
        self.0.as_mut()?.server_cookie.take()
    }

    pub fn set_client_cookie(&mut self, cookie: Option<Vec<u8>>) {
        if cookie.is_some() || self.0.is_some() {
            self.kept().client_cookie = cookie;
        }
    }

    pub fn set_server_cookie(&mut self, cookie: Option<Vec<u8>>) {
        if cookie.is_some() || self.0.is_some() {
            self.kept().server_cookie = cookie;
        }
    }

    fn kept(&mut self) -> &mut Kept {
        self.0.get_or_insert_default()
    }

    fn slots(&mut self, direction: Direction) -> &mut Slots {
        let kept = self.kept();
        match direction {
            Direction::Request => &mut kept.request,
            Direction::Response => &mut kept.response,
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
        let slots = self.slots(direction);
        slots.resize(count as usize);
        let kept = value.len().min(length as usize);
        match slots.0.get_mut(index) {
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
        self.slots(direction).resize(count as usize);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stream_which_captures_nothing_keeps_no_room_for_it() {
        let mut captured = Captured::default();
        assert_eq!(captured.request_values(), None);
        assert_eq!(captured.client_cookie(), None);
        captured.set_client_cookie(None);
        captured.set_server_cookie(None);
        assert!(captured.0.is_none());
        captured.set_server_cookie(Some(b"a=1".to_vec()));
        assert_eq!(captured.server_cookie(), Some(&b"a=1"[..]));
        assert_eq!(captured.take_server_cookie().as_deref(), Some(&b"a=1"[..]));
        assert_eq!(captured.server_cookie(), None);
    }
}
