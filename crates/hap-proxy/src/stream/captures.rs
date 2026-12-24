//! The capture slots of the frontend: `capture request header`, `declare
//! capture` and the `capture` rules fill them.
//! C: http_ana.c: http_capture_headers, http_act.c: http_action_req_capture*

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
    let inherited = frontend.rules_from.iter().flat_map(|d| &d.http_request);
    inherited
        .chain(&frontend.http_request)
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
