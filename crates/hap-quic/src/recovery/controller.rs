//! The congestion controller of a path: one of the four algorithms of
//! `quic-cc-algo` behind the calls which loss detection makes.

use super::CcState;
use std::fmt::Write as _;

use super::bbr::{Acked, Bbr};
use super::cubic::Cubic;
use super::newreno::NewReno;
use super::rtt::Rtt;
use super::window::Window;
use super::{Phase, Settings};

/// `quic-cc-algo`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Algorithm {
    NewReno,
    #[default]
    Cubic,
    Bbr,
    /// No congestion control: the window stays at its limit.
    Nocc,
}

impl Algorithm {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "newreno" => Some(Self::NewReno),
            "cubic" => Some(Self::Cubic),
            "bbr" => Some(Self::Bbr),
            "nocc" => Some(Self::Nocc),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub(super) enum Controller {
    NewReno(NewReno),
    Cubic(Cubic),
    Bbr(Box<Bbr>),
    Nocc,
}

impl Controller {
    pub(super) fn new(settings: &Settings, path: &mut Window, rtt: &Rtt, now: u32) -> Self {
        match settings.algorithm {
            Algorithm::NewReno => Self::NewReno(NewReno::new()),
            Algorithm::Cubic => {
                Self::Cubic(Cubic::new(settings.hystart, settings.cubic_min_losses))
            }
            Algorithm::Bbr => Self::Bbr(Box::new(Bbr::new(path, rtt, now, settings.random))),
            Algorithm::Nocc => {
                // Not counted in the memory limit, as in C.
                path.cwnd = path.limit_max;
                Self::Nocc
            }
        }
    }

    /// One newly acknowledged packet; BBR takes the whole frame instead.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_packet_acked(
        &mut self,
        path: &mut Window,
        rtt: &Rtt,
        acked: u64,
        pn: u64,
        time_sent: u32,
        now: u32,
    ) {
        match self {
            Self::NewReno(cc) => cc.on_ack(path, acked, time_sent),
            Self::Cubic(cc) => cc.on_ack(path, rtt, acked, pn, time_sent, now),
            Self::Bbr(_) | Self::Nocc => {}
        }
    }

    pub(super) fn on_ack(&mut self, path: &mut Window, ack: Acked, now: u32) {
        if let Self::Bbr(cc) = self {
            cc.on_ack(path, ack, now);
        }
    }

    /// `count` packets were found lost, the newest one sent at `sent`.
    pub(super) fn on_loss(&mut self, path: &mut Window, count: u32, sent: u32, now: u32) {
        match self {
            Self::NewReno(cc) => cc.on_loss(path, now),
            Self::Cubic(cc) => cc.on_loss(path, count, now),
            Self::Bbr(cc) => cc.on_congestion(path, sent, now),
            Self::Nocc => {}
        }
    }

    pub(super) fn on_persistent_congestion(&mut self, path: &mut Window) {
        match self {
            Self::NewReno(cc) => cc.slow_start(path),
            Self::Cubic(cc) => cc.slow_start(path),
            Self::Bbr(_) | Self::Nocc => {}
        }
    }

    pub(super) fn start_round(&mut self, pn: u64) {
        if let Self::Cubic(cc) = self {
            cc.start_round(pn);
        }
    }

    /// What a trace shows of newreno and cubic.
    pub(super) fn state(&self, path: &Window) -> Option<CcState> {
        let (cubic, phase, ssthresh, recovery_start) = match self {
            Self::NewReno(cc) => (false, cc.phase, cc.ssthresh, cc.recovery_start),
            Self::Cubic(cc) => (true, cc.phase, cc.ssthresh, cc.recovery_start),
            _ => return None,
        };
        Some(CcState {
            cubic,
            phase,
            cwnd: path.cwnd,
            cwnd_last_max: path.cwnd_last_max,
            ssthresh,
            recovery_start,
        })
    }

    /// The line of `show quic` about the controller, empty for those without.
    pub(super) fn cli_line(&self, path: &Window) -> String {
        let mut line = String::new();
        // Writing to a `String` cannot fail.
        let _ = match self {
            Self::Cubic(cc) => writeln!(
                line,
                "  cc: state={} ssthresh={} K={} last_w_max={} wdiff={}",
                cc.phase.name(),
                cc.ssthresh,
                cc.k,
                cc.last_w_max,
                path.cwnd.wrapping_sub(u64::from(cc.last_w_max)) as i64,
            ),
            Self::Bbr(cc) => writeln!(
                line,
                "  bbr: st={} max_bw={} min_rtt={} bw={} sq={} pacing_rate={}",
                cc.state.name(),
                cc.max_bw,
                cc.min_rtt,
                cc.bw,
                path.send_quantum,
                cc.pacing_rate,
            ),
            Self::NewReno(_) | Self::Nocc => Ok(()),
        };
        line
    }

    /// The state of slow start, avoidance and recovery, where there is one.
    pub(super) fn phase(&self) -> Option<Phase> {
        match self {
            Self::NewReno(cc) => Some(cc.phase),
            Self::Cubic(cc) => Some(cc.phase),
            Self::Bbr(_) | Self::Nocc => None,
        }
    }

    /// Nanoseconds between datagrams (`pacing_inter()`).
    pub(super) fn pacing_interval(&self, path: &Window, rtt: &Rtt) -> u64 {
        match self {
            Self::Bbr(cc) => path.mtu * 1_000_000_000 / cc.pacing_rate.max(1),
            _ => u64::from(rtt.smoothed) * 1_000_000 / (path.cwnd / path.mtu + 1) + 1,
        }
    }

    /// Datagrams of one millisecond (`pacing_burst()`).
    pub(super) fn pacing_burst(&self, path: &Window, rtt: &Rtt) -> u32 {
        match self {
            Self::Bbr(_) => (path.send_quantum / path.mtu) as u32,
            _ => {
                let interval = self.pacing_interval(path, rtt);
                (1_000_000u64.wrapping_add(interval - 1) / interval) as u32
            }
        }
    }
}
