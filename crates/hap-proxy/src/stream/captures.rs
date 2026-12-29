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
        let slots = |n: u32| Slots(vec![None; n as usize].into_boxed_slice());
        Captured {
            request: slots(frontend.request_captures),
            response: slots(frontend.response_captures),
            ..Captured::default()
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
