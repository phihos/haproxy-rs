//! A script's filter on one stream: the instance its `new` made, and its callbacks.
//! C: hlua.c: hlua_filter_new, hlua_filter_callback, hlua_filter_http_payload, hlua_filter_tcp_payload

use std::sync::Arc;
use std::time::Duration;

use hap_config::filters::lua::LuaFilter as Config;
use hap_lua::api::{Callback, FilterError, FilterObject, FilterReturn, StreamContext};
use hap_sample::Direction;
use tokio::time::Instant;

use super::body::Body;
use super::{Cx, Facts, Failed, Filter, Step, Window};
use crate::http_rules::Target;
use crate::lua::FilterView;
use crate::runtime::Shared;

struct Script {
    id: Vec<u8>,
    shared: Arc<Shared>,
    config: Config,
    /// The state the filter is registered in.
    state: usize,
    object: Option<FilterObject>,
    /// What its callbacks keep, for each direction.
    contexts: [StreamContext; 2],
    /// `register_data_filter`
    data: [bool; 2],
    /// What the last payload callback of each direction had in front of it, which `input()` and `output()`
    /// still give afterwards.
    seen: [Window; 2],
    /// The body of each direction is being filtered.
    in_body: [bool; 2],
    wake: [Option<Instant>; 2],
}

fn side(direction: Direction) -> usize {
    match direction {
        Direction::Request => 0,
        Direction::Response => 1,
    }
}

/// `new` of the filter which line `at` of the filters of `proxy` declares. `Ok(None)` if it has none to
/// give; an error if the stream cannot be.
pub(super) fn attach(
    shared: &Arc<Shared>,
    (proxy, at): (usize, usize),
    config: &Config,
    target: &mut dyn Target,
) -> Result<Option<Box<dyn Filter>>, Failed> {
    let Some((state, made)) = shared.lua.new_filter((proxy, at), &config.name, target) else {
        return Ok(None);
    };
    let (object, contexts) = match made {
        Ok(made) => made,
        Err(error) => {
            let message = new_error(&config.name, &error);
            let fatal = matches!(error, FilterError::Error(_))
                && !matches!(&error, FilterError::Error(text) if text == NOT_A_FUNCTION);
            crate::lua::send_error(shared, Some(target.backend_index()), &[&message]);
            return if fatal { Err(Failed::Error) } else { Ok(None) };
        }
    };
    let Some(object) = object else {
        return Ok(None);
    };
    Ok(Some(Box::new(Script {
        id: shared.lua.filter_id(state, (proxy, at)),
        shared: shared.clone(),
        config: config.clone(),
        state,
        object: Some(object),
        contexts,
        data: [false; 2],
        seen: [Window::default(); 2],
        in_body: [false; 2],
        wake: [None; 2],
    })))
}

const NOT_A_FUNCTION: &[u8] = b"'new' field is not a function";

fn new_error(name: &[u8], error: &FilterError) -> Vec<u8> {
    let head = [b"Lua filter '", name, b"'"].concat();
    let tail: Vec<u8> = match error {
        FilterError::Error(text) if text == NOT_A_FUNCTION => [b": ", &text[..], b"."].concat(),
        FilterError::Error(text) => [b" : ", &text[..], b"."].concat(),
        FilterError::Timeout => b" : 'new' execution timeout.".to_vec(),
        FilterError::BurstTimeout => b" : 'new' burst timeout.".to_vec(),
        FilterError::OutOfMemory => b" : out of memory error.".to_vec(),
        FilterError::Yield => {
            b": yield functions like core.tcp() or core.sleep() are not allowed from 'new' function."
                .to_vec()
        }
    };
    [head, tail].concat()
}

fn call_error(name: &[u8], callback: Callback, error: &FilterError) -> Vec<u8> {
    let head = [b"Lua filter '", name, b"'"].concat();
    let callback = callback.name().as_bytes();
    let tail: Vec<u8> = match error {
        FilterError::Error(text) => [b" : ", &text[..], b"."].concat(),
        FilterError::Timeout => [b" : '", callback, b"' callback execution timeout."].concat(),
        FilterError::BurstTimeout => [b" : '", callback, b"' callback burst timeout."].concat(),
        FilterError::OutOfMemory => b" : out of memory error.".to_vec(),
        FilterError::Yield => [
            b": yield functions like core.tcp() or core.sleep() are not allowed from '",
            callback,
            b"' callback.",
        ]
        .concat(),
    };
    [head, tail].concat()
}

/// What a callback's view of the stream is made of.
struct View<'a> {
    window: Window,
    headers: usize,
    body: Option<&'a mut Body>,
    closed: bool,
    shut: bool,
}

/// What a callback left, besides its return value.
struct Ran {
    value: Option<i64>,
    window: Window,
}

impl Script {
    /// Runs the callback if the filter has it. `Ok(None)` if it has not, or if it failed in a way which lets
    /// the stream go on.
    fn call(
        &mut self,
        callback: Callback,
        direction: Direction,
        target: &mut dyn Target,
        view: View<'_>,
    ) -> Result<Option<Ran>, Failed> {
        let at = side(direction);
        let Some(object) = &self.object else {
            return Ok(None);
        };
        if !self.config.callbacks.has(callback) {
            return Ok(None);
        }
        let payload = matches!(callback, Callback::HttpPayload | Callback::TcpPayload);
        let mut window = view.window;
        let filter_view = FilterView {
            direction,
            payload,
            in_body: self.in_body,
            seen: self.seen,
            window: &mut window,
            headers: view.headers,
            body: view.body,
            closed: view.closed,
            shut: view.shut,
        };
        let ran = self.shared.lua.call_filter(
            self.state,
            object,
            (callback, direction),
            &mut self.contexts[at],
            (target, filter_view),
        );
        let Some((ran, done)) = ran else {
            return Ok(None);
        };
        // `txn:done` has its effect whatever the callback returns.
        if let Some(reply) = done {
            return Err(match reply {
                Some(message) => Failed::Reply(message),
                None if payload
                    || callback == Callback::HttpEnd && direction == Direction::Response =>
                {
                    Failed::Closed
                }
                None => Failed::Refused,
            });
        }
        match ran {
            Ok(FilterReturn { value, wake, data }) => {
                self.wake[at] =
                    wake.map(|millis| Instant::now() + Duration::from_millis(millis.max(1)));
                for (registered, data) in self.data.iter_mut().zip(data) {
                    *registered = data.unwrap_or(*registered);
                }
                Ok(Some(Ran { value, window }))
            }
            Err(error) => {
                let message = call_error(&self.config.name, callback, &error);
                crate::lua::send_error(&self.shared, Some(target.backend_index()), &[&message]);
                match error {
                    FilterError::Error(_) => Err(Failed::Error),
                    _ => Ok(None),
                }
            }
        }
    }

    /// A callback whose return value says whether to be asked again.
    fn step(
        &mut self,
        callback: Callback,
        direction: Direction,
        target: &mut dyn Target,
    ) -> Result<Step, Failed> {
        let at = side(direction);
        self.wake[at] = None;
        let view = View {
            window: self.seen[at],
            headers: 0,
            body: None,
            closed: false,
            shut: false,
        };
        let Some(ran) = self.call(callback, direction, target, view)? else {
            return Ok(Step::Done);
        };
        match ran.value {
            Some(0) => Ok(Step::Wait),
            Some(n) if n < 0 => Err(Failed::Error),
            _ => Ok(Step::Done),
        }
    }

    /// The window the payload callback leaves and the bytes of it which it passes on: what it returned, or
    /// all.
    fn passed(ran: Option<Ran>, window: Window) -> usize {
        match ran {
            Some(Ran { value, window }) => {
                let count = match value {
                    // C compares as unsigned numbers: a negative value passes all.
                    Some(value) => usize::try_from(value as i32)
                        .map_or(window.len, |value| value.min(window.len)),
                    None => window.len,
                };
                window.offset + count
            }
            None => window.end(),
        }
    }
}

impl Filter for Script {
    fn id(&self) -> Vec<u8> {
        self.id.clone()
    }

    fn start(&mut self, direction: Direction, target: &mut dyn Target) -> Result<Step, Failed> {
        let at = side(direction);
        (self.in_body[at], self.seen[at]) = (false, Window::default());
        self.step(Callback::StartAnalyze, direction, target)
    }

    fn headers(
        &mut self,
        direction: Direction,
        _: Facts,
        target: &mut dyn Target,
    ) -> Result<Step, Failed> {
        self.step(Callback::HttpHeaders, direction, target)
    }

    fn wants_body(&self, direction: Direction) -> bool {
        self.data[side(direction)]
    }

    fn payload(
        &mut self,
        direction: Direction,
        body: &mut Body,
        window: Window,
        cx: Cx<'_>,
    ) -> Result<usize, Failed> {
        let at = side(direction);
        self.wake[at] = None;
        self.in_body[at] = true;
        let Some(target) = cx.target else {
            return Ok(window.end());
        };
        // The head is counted in front of what the first call sees.
        self.seen[at] = Window {
            offset: window.offset + cx.headers,
            len: window.len,
        };
        let view = View {
            window,
            headers: cx.headers,
            body: Some(body),
            closed: cx.closed,
            shut: cx.shut,
        };
        let ran = self.call(Callback::HttpPayload, direction, target, view)?;
        if let Some(ran) = &ran {
            self.seen[at] = Window {
                offset: ran.window.offset + cx.headers,
                len: ran.window.len,
            };
        }
        Ok(Self::passed(ran, window))
    }

    fn tcp_payload(
        &mut self,
        direction: Direction,
        window: Window,
        target: &mut dyn Target,
        ended: bool,
    ) -> Result<(usize, isize), Failed> {
        let at = side(direction);
        self.wake[at] = None;
        self.in_body[at] = true;
        self.seen[at] = window;
        let held = |target: &mut dyn Target| {
            let pipe = target.tcp_pipe();
            pipe.map_or(0, |pipe| {
                pipe.received(crate::lua::pipe_side(direction)).len()
            })
        };
        let before = held(target);
        let view = View {
            window,
            headers: 0,
            body: None,
            closed: ended,
            shut: false,
        };
        let ran = self.call(Callback::TcpPayload, direction, target, view)?;
        if let Some(ran) = &ran {
            self.seen[at] = ran.window;
        }
        let delta = held(target) as isize - before as isize;
        let window_after = ran.as_ref().map_or(window, |ran| ran.window);
        Ok((Self::passed(ran, window_after), delta))
    }

    fn http_end(&mut self, direction: Direction, target: &mut dyn Target) -> Result<Step, Failed> {
        self.step(Callback::HttpEnd, direction, target)
    }

    fn end_analyze(
        &mut self,
        direction: Direction,
        target: &mut dyn Target,
    ) -> Result<Step, Failed> {
        self.data[side(direction)] = false;
        // The messages have been passed on or erased by now.
        self.in_body = [true; 2];
        self.step(Callback::EndAnalyze, direction, target)
    }

    fn wake(&self, direction: Direction) -> Option<Instant> {
        self.wake[side(direction)]
    }
}

impl Drop for Script {
    fn drop(&mut self) {
        if let Some(object) = self.object.take() {
            let contexts = std::mem::take(&mut self.contexts);
            self.shared.lua.release_filter(self.state, object, contexts);
        }
    }
}
