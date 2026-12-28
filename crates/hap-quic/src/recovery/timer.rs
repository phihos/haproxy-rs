//! The loss detection timer and probe timeouts (`qc_set_timer()`,
//! `qc_process_timer()`).

use hap_core::freq::tick;

use super::{Closing, Owner, PROBE_DATAGRAMS, Recovery, Space, Time};
use crate::Side;

/// What the connection knows when the timer fires.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Probing {
    /// The peer is validated or a full Initial datagram may still be sent
    /// (`qc_may_probe_ipktns()`).
    pub initial_allowed: bool,
    /// A client has the keys to send Initial and Handshake packets.
    pub initial_keys: bool,
    pub handshake_keys: bool,
}

/// What `qc_set_timer()` looks at, for a trace.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TimerView {
    pub ifae_packets: u64,
    /// The tick the timer is set for, 0 for never.
    pub timer: u32,
    /// The anti-amplification limit keeps it from being set.
    pub limited: bool,
    /// Nothing that asks for an ACK is in flight, so it is cancelled.
    pub cancelled: bool,
    pub spaces: [SpaceTimer; 3],
    /// The space whose loss time comes first.
    pub loss: Option<Space>,
    /// The spaces whose probe timeout was looked at.
    pub weighed: [bool; 3],
    /// The space to probe, and how long after what it sent last.
    pub probe: Option<Space>,
    pub duration: u32,
}

/// A packet number space as `qc_set_timer()` sees it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SpaceTimer {
    pub probes: u32,
    pub in_flight: u64,
    pub loss_time: u32,
    pub last_eliciting: u32,
}

/// What the expired timer asks for.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Timeout {
    /// Nothing to probe.
    #[default]
    Idle,
    /// Packets were declared lost and given back to the [`Owner`].
    Lost,
    /// A probe timeout: send what these spaces have in flight again, see
    /// [`Recovery::probe_packets`]. For the application space two probes are
    /// set; a connection with new data to send serves them with it.
    Probe {
        initial: bool,
        handshake: bool,
        application: bool,
    },
    /// A probe timeout with nothing in flight. A client before the handshake
    /// is confirmed has one probe set in each space it has keys for.
    Unblock,
}

impl<F> Recovery<F> {
    /// When [`Self::on_timeout`] is due, at once if that time is past.
    pub fn timer(&self) -> Option<u32> {
        self.woken
            .or_else(|| (self.armed != 0).then_some(self.armed))
    }

    /// The space whose loss time comes first, if any has one
    /// (`quic_loss_pktns()`).
    fn loss_space(&self) -> Option<(Space, u32)> {
        let mut best: Option<(Space, u32)> = None;
        for space in Space::ALL {
            let time = self.spaces[space as usize].loss_time;
            if time != 0 && best.is_none_or(|(_, t)| tick::is_before(time, t)) {
                best = Some((space, time));
            }
        }
        best
    }

    /// The space to probe and when (`quic_pto_pktns()`).
    fn probe_space(&self) -> Option<(Space, u32)> {
        let mut duration = self
            .rtt
            .smoothed
            .wrapping_add(self.rtt.margin().wrapping_shl(self.pto_count));
        let mut best: Option<(Space, u32)> = None;
        for space in Space::ALL {
            let s = &self.spaces[space as usize];
            if s.in_flight == 0 {
                continue;
            }
            if space == Space::Application {
                if !self.path.confirmed {
                    break;
                }
                duration =
                    duration.wrapping_add(self.path.max_ack_delay.wrapping_shl(self.pto_count));
            }
            let time = tick::add(s.last_eliciting, duration);
            if best.is_none_or(|(_, t)| tick::is_before(time, t)) {
                best = Some((space, time));
            }
        }
        best
    }

    /// Sets the timer anew (`qc_set_timer()`). Sending, ACKs and timeouts do it
    /// themselves; call it after changing [`Recovery::path`].
    pub fn set_timer(&mut self, now: u32) {
        if let Some((_, time)) = self.loss_space() {
            self.timer = time;
        } else if (!self.path.validated && self.path.amplification_reached)
            || (self.window.eliciting_in_flight == 0 && self.path.validated)
        {
            self.timer = 0;
        } else if let Some((_, time)) = self.probe_space() {
            self.timer = time;
        }
        // As the timer task takes it: one which waits is only ever moved to
        // an earlier time, and one which was woken for a time already past
        // runs, whatever is set before it does.
        if self.timer == 0 {
            self.armed = 0;
        } else if tick::is_expired(self.timer, now) {
            self.woken = self.woken.or(Some(now));
        } else if self.woken.is_none()
            && (self.armed == 0 || tick::is_before(self.timer, self.armed))
        {
            self.armed = self.timer;
        }
    }

    /// The state of the timer, which only a trace asks for.
    pub fn timer_view(&self) -> TimerView {
        let limited = !self.path.validated && self.path.amplification_reached;
        let cancelled = self.window.eliciting_in_flight == 0 && self.path.validated;
        let loss = self.loss_space().map(|(space, _)| space);
        let mut view = TimerView {
            ifae_packets: self.window.eliciting_in_flight,
            timer: self.timer,
            limited,
            cancelled,
            loss,
            duration: self
                .rtt
                .smoothed
                .wrapping_add(self.rtt.margin().wrapping_shl(self.pto_count)),
            ..TimerView::default()
        };
        for space in Space::ALL {
            let s = &self.spaces[space as usize];
            view.spaces[space as usize] = SpaceTimer {
                probes: s.probes,
                in_flight: s.in_flight,
                loss_time: s.loss_time,
                last_eliciting: s.last_eliciting,
            };
        }
        if loss.is_none() && !limited && !cancelled {
            for space in Space::ALL {
                if self.spaces[space as usize].in_flight == 0 {
                    continue;
                }
                if space == Space::Application {
                    if !self.path.confirmed {
                        break;
                    }
                    view.duration = view
                        .duration
                        .wrapping_add(self.path.max_ack_delay.wrapping_shl(self.pto_count));
                }
                view.weighed[space as usize] = true;
            }
            view.probe = self.probe_space().map(|(space, _)| space);
        }
        view
    }

    /// The timer has expired (`qc_process_timer()`).
    pub fn on_timeout(
        &mut self,
        now: Time,
        probing: Probing,
        owner: &mut impl Owner<F>,
    ) -> Result<Timeout, Closing> {
        self.armed = 0;
        self.woken = None;
        if let Some((space, _)) = self.loss_space() {
            let lost = self.detect_lost(space, now.ms);
            self.release_lost(space, lost, now.ms, owner)?;
            self.set_timer(now.ms);
            return Ok(Timeout::Lost);
        }
        let in_flight = |space: Space| self.spaces[space as usize].in_flight != 0;
        let outcome = if self.window.in_flight != 0 {
            let Some((space, _)) = self.probe_space() else {
                return Ok(Timeout::Idle);
            };
            let (mut initial, mut handshake) = (false, false);
            match space {
                Space::Initial => {
                    initial = probing.initial_allowed;
                    handshake = in_flight(Space::Handshake);
                }
                Space::Handshake => {
                    handshake = true;
                    initial = in_flight(Space::Initial) && probing.initial_allowed;
                }
                Space::Application => {
                    self.spaces[space as usize].probes = PROBE_DATAGRAMS;
                }
            }
            Timeout::Probe {
                initial,
                handshake,
                application: space == Space::Application,
            }
        } else {
            if self.side == Side::Client && !self.path.confirmed {
                if probing.handshake_keys {
                    self.spaces[Space::Handshake as usize].probes = 1;
                }
                if probing.initial_keys {
                    self.spaces[Space::Initial as usize].probes = 1;
                }
            }
            Timeout::Unblock
        };
        self.pto_count = self.pto_count.wrapping_add(1);
        Ok(outcome)
    }
}
