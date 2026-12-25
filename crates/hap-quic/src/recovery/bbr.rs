//! BBR version 3 (`quic_cc_bbr.c`), after draft-ietf-ccwg-bbr, whose names the
//! methods keep. Times in milliseconds, gains in percent.

use hap_core::freq::tick;

use super::drs::{RateSampler, Sample, Snapshot};
use super::filter::MaxFilter;
use super::rtt::Rtt;
use super::window::Window;

const STARTUP_FULL_LOSS_COUNT: u64 = 6;
const STARTUP_PACING_GAIN: u64 = 277;
const DRAIN_PACING_GAIN: u64 = 35;
const DEFAULT_CWND_GAIN: u64 = 200;
const PROBE_RTT_CWND_GAIN: u64 = 50;
const MAX_BW_FILTER_LEN: u64 = 2;
const EXTRA_ACKED_FILTER_LEN: u64 = 10;
const MIN_RTT_FILTER_LEN: u32 = 10_000;
const PROBE_RTT_DURATION: u32 = 200;
const PROBE_RTT_INTERVAL: u32 = 5000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum State {
    Startup,
    Drain,
    Down,
    Cruise,
    Refill,
    Up,
    ProbeRtt,
}

impl State {
    pub(super) fn name(self) -> &'static str {
        match self {
            State::Startup => "s",
            State::Drain => "d",
            State::Down => "pbd",
            State::Cruise => "pbc",
            State::Refill => "pbf",
            State::Up => "pbu",
            State::ProbeRtt => "pr",
        }
    }

    fn is_probe_bw(self) -> bool {
        matches!(
            self,
            State::Down | State::Cruise | State::Refill | State::Up
        )
    }
}

fn is_too_high(sample: &Sample) -> bool {
    sample.lost.wrapping_mul(100) > sample.tx_in_flight.wrapping_mul(2)
}

fn min_pipe_cwnd(path: &Window) -> u64 {
    4 * path.mtu
}

/// What one ACK frame did.
#[derive(Clone, Copy, Debug)]
pub(super) struct Acked {
    /// Bytes of the newly acknowledged packets.
    pub(super) bytes: u32,
    /// The `delivered` of the last ack-eliciting one when it was sent.
    pub(super) delivered: u32,
    /// The round trip time, if this ACK gave a sample.
    pub(super) rtt: Option<u32>,
    pub(super) lost: u32,
}

#[derive(Debug)]
pub(super) struct Bbr {
    pub(super) drs: RateSampler,
    random: fn() -> u32,
    pub(super) pacing_rate: u64,
    pacing_gain: u64,
    cwnd_gain: u64,
    pub(super) state: State,
    round_count: u64,
    round_start: bool,
    next_round_delivered: u64,
    idle_restart: bool,
    pub(super) max_bw: u64,
    bw_lo: u64,
    pub(super) bw: u64,
    prior_cwnd: u64,
    pub(super) min_rtt: u32,
    extra_acked: u64,
    loss_events_in_round: u64,
    offload_budget: u64,
    probe_up_cnt: u64,
    cycle_stamp: u32,
    bw_probe_wait: u32,
    bw_probe_samples: bool,
    bw_probe_up_rounds: u32,
    bw_probe_up_acks: u64,
    max_inflight: u64,
    inflight_hi: u64,
    inflight_lo: u64,
    loss_round_start: bool,
    bw_latest: u64,
    loss_in_round: bool,
    loss_round_delivered: u64,
    rounds_since_bw_probe: u32,
    inflight_latest: u64,
    max_bw_filter: MaxFilter,
    cycle_count: u64,
    extra_acked_interval_start: u32,
    extra_acked_delivered: u64,
    extra_acked_filter: MaxFilter,
    full_bw_reached: bool,
    full_bw_now: bool,
    full_bw: u64,
    full_bw_count: u32,
    min_rtt_stamp: u32,
    probe_rtt_min_delay: u32,
    probe_rtt_min_stamp: u32,
    probe_rtt_done_stamp: u32,
    probe_rtt_round_done: bool,
    probe_rtt_expired: bool,
    round_count_at_recovery: u64,
    in_loss_recovery: bool,
    recovery_start: u32,
}

impl Bbr {
    pub(super) fn new(path: &Window, rtt: &Rtt, now: u32, random: fn() -> u32) -> Self {
        let srtt = u64::from(rtt.smoothed.max(1));
        Self {
            drs: RateSampler::new(),
            random,
            pacing_rate: 1000 * path.initial * STARTUP_PACING_GAIN / 100 / srtt,
            pacing_gain: STARTUP_PACING_GAIN,
            cwnd_gain: DEFAULT_CWND_GAIN,
            state: State::Startup,
            round_count: 0,
            round_start: false,
            next_round_delivered: 0,
            idle_restart: false,
            max_bw: 0,
            bw_lo: u64::MAX,
            bw: 0,
            prior_cwnd: 0,
            min_rtt: u32::MAX,
            extra_acked: 0,
            loss_events_in_round: 0,
            offload_budget: 0,
            probe_up_cnt: u64::MAX,
            cycle_stamp: 0,
            bw_probe_wait: 0,
            bw_probe_samples: false,
            bw_probe_up_rounds: 0,
            bw_probe_up_acks: 0,
            max_inflight: 0,
            inflight_hi: u64::MAX,
            inflight_lo: u64::MAX,
            loss_round_start: false,
            bw_latest: 0,
            loss_in_round: false,
            loss_round_delivered: u64::MAX,
            rounds_since_bw_probe: 0,
            inflight_latest: 0,
            max_bw_filter: MaxFilter::new(MAX_BW_FILTER_LEN),
            cycle_count: 0,
            extra_acked_interval_start: now,
            extra_acked_delivered: 0,
            extra_acked_filter: MaxFilter::new(EXTRA_ACKED_FILTER_LEN),
            full_bw_reached: false,
            full_bw_now: false,
            full_bw: 0,
            full_bw_count: 0,
            min_rtt_stamp: now,
            probe_rtt_min_delay: u32::MAX,
            probe_rtt_min_stamp: now,
            probe_rtt_done_stamp: 0,
            probe_rtt_round_done: false,
            probe_rtt_expired: false,
            round_count_at_recovery: u64::MAX,
            in_loss_recovery: false,
            recovery_start: 0,
        }
    }

    fn reset_full_bw(&mut self) {
        self.full_bw = 0;
        self.full_bw_count = 0;
        self.full_bw_now = false;
    }

    fn reset_lower_bounds(&mut self) {
        self.bw_lo = u64::MAX;
        self.inflight_lo = u64::MAX;
    }

    fn start_round(&mut self) {
        self.next_round_delivered = self.drs.delivered;
    }

    fn enter(&mut self, state: State, pacing_gain: u64, cwnd_gain: u64) {
        self.state = state;
        self.pacing_gain = pacing_gain;
        self.cwnd_gain = cwnd_gain;
    }

    fn enter_startup(&mut self) {
        self.enter(State::Startup, STARTUP_PACING_GAIN, DEFAULT_CWND_GAIN);
    }

    fn start_probe_bw_down(&mut self, now: u32) {
        self.loss_in_round = false;
        self.bw_latest = 0;
        self.inflight_latest = 0;
        self.probe_up_cnt = u64::MAX;
        let random = (self.random)();
        self.rounds_since_bw_probe = random & 1;
        self.bw_probe_wait = 2000 + random % 1000;
        self.cycle_stamp = now;
        self.start_round();
        self.enter(State::Down, 90, DEFAULT_CWND_GAIN);
        if !self.drs.sample.app_limited {
            self.cycle_count = self.cycle_count.wrapping_add(1);
        }
    }

    fn start_probe_bw_cruise(&mut self) {
        self.enter(State::Cruise, 100, DEFAULT_CWND_GAIN);
    }

    fn start_probe_bw_refill(&mut self) {
        self.reset_lower_bounds();
        self.bw_probe_up_rounds = 0;
        self.bw_probe_up_acks = 0;
        self.start_round();
        self.enter(State::Refill, 100, DEFAULT_CWND_GAIN);
    }

    fn start_probe_bw_up(&mut self, path: &Window) {
        self.start_round();
        self.reset_full_bw();
        self.full_bw = path.delivery_rate;
        self.enter(State::Up, 125, 225);
        self.raise_inflight_hi_slope(path);
    }

    fn save_cwnd(&mut self, path: &Window) {
        if !self.in_loss_recovery && self.state != State::ProbeRtt {
            self.prior_cwnd = path.cwnd;
        } else {
            self.prior_cwnd = self.prior_cwnd.max(path.cwnd);
        }
    }

    fn restore_cwnd(&mut self, path: &mut Window) {
        path.set(path.cwnd.max(self.prior_cwnd));
    }

    fn bdp_multiple(&self, path: &Window, bw: u64, gain: u64) -> u64 {
        if self.min_rtt == u32::MAX {
            return path.initial;
        }
        let bdp = bw.wrapping_mul(u64::from(self.min_rtt)) / 1000;
        gain.wrapping_mul(bdp) / 100
    }

    fn quantization_budget(&mut self, path: &Window, inflight: u64) -> u64 {
        self.offload_budget = path.send_quantum.wrapping_mul(3);
        let mut inflight = inflight.max(self.offload_budget).max(min_pipe_cwnd(path));
        if self.state == State::Up {
            inflight = inflight.wrapping_add(2 * path.mtu);
        }
        inflight
    }

    fn inflight(&mut self, path: &Window, bw: u64, gain: u64) -> u64 {
        let inflight = self.bdp_multiple(path, bw, gain);
        self.quantization_budget(path, inflight)
    }

    fn set_pacing_rate(&mut self, gain: u64) {
        if self.bw == 0 {
            return;
        }
        let rate = gain.wrapping_mul(self.bw).wrapping_mul(99) / 100 / 100;
        if self.full_bw_reached || rate > self.pacing_rate {
            self.pacing_rate = rate;
        }
    }

    fn probe_rtt_cwnd(&self, path: &Window) -> u64 {
        self.bdp_multiple(path, self.bw, PROBE_RTT_CWND_GAIN)
            .max(min_pipe_cwnd(path))
    }

    fn inflight_with_headroom(&self, path: &Window) -> u64 {
        if self.inflight_hi == u64::MAX {
            return u64::MAX;
        }
        let headroom = path.mtu.max(self.inflight_hi.wrapping_mul(15) / 100);
        self.inflight_hi
            .wrapping_sub(headroom)
            .max(min_pipe_cwnd(path))
    }

    fn bound_cwnd_for_model(&self, path: &Window, cwnd: u64) -> u64 {
        let cap = if self.state.is_probe_bw() && self.state != State::Cruise {
            self.inflight_hi
        } else if matches!(self.state, State::ProbeRtt | State::Cruise) {
            self.inflight_with_headroom(path)
        } else {
            u64::MAX
        };
        cwnd.min(cap.min(self.inflight_lo).max(min_pipe_cwnd(path)))
    }

    fn set_cwnd(&mut self, path: &mut Window, acked: u32) {
        let mut cwnd = path.cwnd;
        let inflight = self
            .bdp_multiple(path, self.bw, self.cwnd_gain)
            .wrapping_add(self.extra_acked);
        self.max_inflight = self.quantization_budget(path, inflight);
        let acked = u64::from(acked);
        if self.full_bw_reached {
            cwnd = cwnd.wrapping_add(acked).min(self.max_inflight);
        } else if cwnd < self.max_inflight || self.drs.delivered < path.initial {
            cwnd = cwnd.wrapping_add(acked);
        }
        cwnd = cwnd.max(min_pipe_cwnd(path));
        if self.state == State::ProbeRtt {
            cwnd = cwnd.min(self.probe_rtt_cwnd(path));
        }
        cwnd = self.bound_cwnd_for_model(path, cwnd);
        path.set(cwnd);
    }

    fn check_full_bw_reached(&mut self, path: &Window) {
        if self.full_bw_now || self.drs.sample.app_limited {
            return;
        }
        if path.delivery_rate.wrapping_mul(100) >= self.full_bw.wrapping_mul(125) {
            self.reset_full_bw();
            self.full_bw = path.delivery_rate;
            return;
        }
        if !self.round_start {
            return;
        }
        self.full_bw_count += 1;
        self.full_bw_now = self.full_bw_count >= 3;
        if self.full_bw_now {
            self.full_bw_reached = true;
        }
    }

    fn check_startup_high_loss(&mut self, path: &Window) {
        if self.full_bw_reached
            || self.loss_events_in_round < STARTUP_FULL_LOSS_COUNT
            || (self.in_loss_recovery && self.round_count <= self.round_count_at_recovery)
            || !is_too_high(&self.drs.sample)
        {
            return;
        }
        self.full_bw_reached = true;
        self.inflight_hi = self
            .bdp_multiple(path, self.bw, self.cwnd_gain)
            .max(self.inflight_latest);
    }

    fn update_round(&mut self, delivered: u32) {
        self.round_start = u64::from(delivered) >= self.next_round_delivered;
        if self.round_start {
            self.start_round();
            self.round_count += 1;
            self.rounds_since_bw_probe = self.rounds_since_bw_probe.wrapping_add(1);
            self.loss_events_in_round = 0;
            self.drs.cwnd_limited = false;
        }
    }

    fn raise_inflight_hi_slope(&mut self, path: &Window) {
        let growth = path.mtu.wrapping_shl(self.bw_probe_up_rounds);
        self.bw_probe_up_rounds = (self.bw_probe_up_rounds + 1).min(30);
        self.probe_up_cnt = (path.cwnd / growth).max(1).wrapping_mul(path.mtu);
    }

    fn target_inflight(&mut self, path: &Window) -> u64 {
        self.inflight(path, self.bw, 100).min(path.cwnd)
    }

    fn handle_inflight_too_high(
        &mut self,
        path: &Window,
        tx_in_flight: u64,
        app_limited: bool,
        now: u32,
    ) {
        self.bw_probe_samples = false;
        if !app_limited {
            let target = self.target_inflight(path).wrapping_mul(7) / 10;
            self.inflight_hi = tx_in_flight.max(target);
        }
        if self.state == State::Up {
            self.start_probe_bw_down(now);
        }
    }

    fn adapt_upper_bounds(&mut self, path: &Window, acked: u32, now: u32) {
        let sample = self.drs.sample;
        if is_too_high(&sample) {
            if self.bw_probe_samples {
                self.handle_inflight_too_high(path, sample.tx_in_flight, sample.app_limited, now);
            }
            return;
        }
        if self.inflight_hi == u64::MAX {
            return;
        }
        self.inflight_hi = self.inflight_hi.max(sample.tx_in_flight);
        if self.state != State::Up || !self.drs.cwnd_limited || path.cwnd < self.inflight_hi {
            return;
        }
        self.bw_probe_up_acks = self.bw_probe_up_acks.wrapping_add(u64::from(acked));
        if let Some(delta @ 1..) = self.bw_probe_up_acks.checked_div(self.probe_up_cnt) {
            self.bw_probe_up_acks -= delta.wrapping_mul(self.probe_up_cnt);
            self.inflight_hi = self.inflight_hi.wrapping_add(delta.wrapping_mul(path.mtu));
        }
        if self.round_start {
            self.raise_inflight_hi_slope(path);
        }
    }

    fn is_time_to_probe_bw(&mut self, path: &Window, now: u32) -> bool {
        let elapsed = tick::is_before(tick::add(self.cycle_stamp, self.bw_probe_wait), now);
        let probe = elapsed || {
            let reno_rounds = self.target_inflight(path) / path.mtu;
            u64::from(self.rounds_since_bw_probe) >= reno_rounds.min(63)
        };
        if probe {
            self.start_probe_bw_refill();
        }
        probe
    }

    fn is_time_to_cruise(&mut self, path: &Window) -> bool {
        path.in_flight <= self.inflight_with_headroom(path)
            && path.in_flight <= self.inflight(path, self.max_bw, 100)
    }

    fn is_time_to_go_down(&mut self, path: &Window) -> bool {
        if self.drs.cwnd_limited && path.cwnd >= self.inflight_hi {
            self.reset_full_bw();
            self.full_bw = path.delivery_rate;
            return false;
        }
        self.full_bw_now
    }

    fn update_probe_bw_cycle_phase(&mut self, path: &Window, acked: u32, now: u32) {
        if !self.full_bw_reached {
            return;
        }
        self.adapt_upper_bounds(path, acked, now);
        match self.state {
            State::Down => {
                if !self.is_time_to_probe_bw(path, now) && self.is_time_to_cruise(path) {
                    self.start_probe_bw_cruise();
                }
            }
            State::Cruise => {
                self.is_time_to_probe_bw(path, now);
            }
            State::Refill => {
                if self.round_start {
                    self.bw_probe_samples = true;
                    self.start_probe_bw_up(path);
                }
            }
            State::Up => {
                if self.is_time_to_go_down(path) {
                    self.start_probe_bw_down(now);
                }
            }
            State::Startup | State::Drain | State::ProbeRtt => {}
        }
    }

    fn update_min_rtt(&mut self, rtt: Option<u32>, now: u32) {
        let expired = |stamp, len| tick::is_before(tick::add(stamp, len), now);
        self.probe_rtt_expired = expired(self.probe_rtt_min_stamp, PROBE_RTT_INTERVAL);
        if let Some(rtt) = rtt
            && (rtt < self.probe_rtt_min_delay || self.probe_rtt_expired)
        {
            self.probe_rtt_min_delay = rtt;
            self.probe_rtt_min_stamp = now;
        }
        let min_expired = expired(self.min_rtt_stamp, MIN_RTT_FILTER_LEN);
        if self.probe_rtt_min_delay < self.min_rtt || min_expired {
            self.min_rtt = self.probe_rtt_min_delay;
            self.min_rtt_stamp = self.probe_rtt_min_stamp;
        }
    }

    fn check_probe_rtt_done(&mut self, path: &mut Window, now: u32) {
        if self.probe_rtt_done_stamp == 0 || !tick::is_before(self.probe_rtt_done_stamp, now) {
            return;
        }
        self.probe_rtt_min_stamp = now;
        self.restore_cwnd(path);
        self.reset_lower_bounds();
        if self.full_bw_reached {
            self.start_probe_bw_down(now);
            self.start_probe_bw_cruise();
        } else {
            self.enter_startup();
        }
    }

    fn check_probe_rtt(&mut self, path: &mut Window, now: u32) {
        if self.state != State::ProbeRtt && self.probe_rtt_expired && !self.idle_restart {
            self.enter(State::ProbeRtt, 100, PROBE_RTT_CWND_GAIN);
            self.save_cwnd(path);
            self.probe_rtt_done_stamp = 0;
            self.start_round();
        }
        if self.state == State::ProbeRtt {
            // Samples of low rates are not to count.
            self.drs.set_app_limited(path);
            if self.probe_rtt_done_stamp == 0 {
                if path.in_flight <= self.probe_rtt_cwnd(path) {
                    self.probe_rtt_done_stamp = tick::add(now, PROBE_RTT_DURATION);
                    self.probe_rtt_round_done = false;
                    self.start_round();
                }
            } else {
                if self.round_start {
                    self.probe_rtt_round_done = true;
                }
                if self.probe_rtt_round_done {
                    self.check_probe_rtt_done(path, now);
                }
            }
        }
        if self.drs.sample.delivered > 0 {
            self.idle_restart = false;
        }
    }

    fn handle_recovery(&mut self, path: &mut Window, now: u32, acked: u32) {
        if self.in_loss_recovery {
            let in_recovery =
                path.recovery_start != 0 && !tick::is_before(path.recovery_start, now);
            if now != 0 && !in_recovery {
                self.in_loss_recovery = false;
                self.round_count_at_recovery = u64::MAX;
                self.restore_cwnd(path);
            }
            return;
        }
        if self.recovery_start == 0 {
            return;
        }
        self.in_loss_recovery = true;
        self.round_count_at_recovery = self.round_count + u64::from(!self.round_start);
        self.save_cwnd(path);
        path.set(path.in_flight.wrapping_add(u64::from(acked).max(path.mtu)));
        path.recovery_start = self.recovery_start;
        self.recovery_start = 0;
    }

    /// The end of an ACK frame with news (`bbr_update_on_ack()`).
    pub(super) fn on_ack(&mut self, path: &mut Window, ack: Acked, now: u32) {
        self.handle_recovery(path, now, ack.bytes);

        // The latest delivery signals.
        self.loss_round_start = false;
        self.bw_latest = self.bw_latest.max(path.delivery_rate);
        self.inflight_latest = self.inflight_latest.max(self.drs.sample.delivered);
        if self.drs.sample.prior_delivered >= self.loss_round_delivered {
            self.loss_round_delivered = self.drs.delivered;
            self.loss_round_start = true;
        }

        // The congestion signals.
        self.update_round(ack.delivered);
        if path.delivery_rate >= self.max_bw || !self.drs.sample.app_limited {
            self.max_bw = self
                .max_bw_filter
                .update(path.delivery_rate, self.cycle_count as u32);
        }
        if ack.lost != 0 {
            self.loss_events_in_round += 1;
            self.note_loss();
        }
        if self.loss_round_start {
            self.adapt_lower_bounds(path);
            self.loss_in_round = false;
        }

        self.update_ack_aggregation(path, ack.bytes, now);
        self.check_full_bw_reached(path);
        self.check_startup_high_loss(path);
        if self.state == State::Startup && self.full_bw_reached {
            self.enter(State::Drain, DRAIN_PACING_GAIN, DEFAULT_CWND_GAIN);
        }
        if self.state == State::Drain && path.in_flight <= self.inflight(path, self.bw, 100) {
            self.start_probe_bw_down(now);
        }
        self.update_probe_bw_cycle_phase(path, ack.bytes, now);
        self.update_min_rtt(ack.rtt, now);
        self.check_probe_rtt(path, now);
        if self.loss_round_start {
            self.bw_latest = path.delivery_rate;
            self.inflight_latest = self.drs.sample.delivered;
        }
        self.bw = self.max_bw.min(self.bw_lo);

        // The control parameters.
        self.set_pacing_rate(self.pacing_gain);
        path.send_quantum = (self.pacing_rate / 1000).min(64 * 1024).max(2 * path.mtu);
        self.set_cwnd(path, ack.bytes);
    }

    /// Once per round, if not probing.
    fn adapt_lower_bounds(&mut self, path: &Window) {
        if matches!(self.state, State::Startup | State::Refill | State::Up) || !self.loss_in_round {
            return;
        }
        if self.bw_lo == u64::MAX {
            self.bw_lo = self.max_bw;
        }
        if self.inflight_lo == u64::MAX {
            self.inflight_lo = path.cwnd;
        }
        self.bw_lo = self.bw_latest.max(self.bw_lo.wrapping_mul(7) / 10);
        self.inflight_lo = self
            .inflight_latest
            .max(self.inflight_lo.wrapping_mul(7) / 10);
    }

    fn update_ack_aggregation(&mut self, path: &Window, acked: u32, now: u32) {
        let interval = now.wrapping_sub(self.extra_acked_interval_start);
        let mut expected = self.bw.wrapping_mul(u64::from(interval)) / 1000;
        if self.extra_acked_delivered <= expected {
            self.extra_acked_delivered = 0;
            self.extra_acked_interval_start = now;
            expected = 0;
        }
        self.extra_acked_delivered = self.extra_acked_delivered.wrapping_add(u64::from(acked));
        let extra = self
            .extra_acked_delivered
            .wrapping_sub(expected)
            .min(path.cwnd);
        self.extra_acked = self
            .extra_acked_filter
            .update(extra, self.round_count as u32);
    }

    fn note_loss(&mut self) {
        if !self.loss_in_round {
            self.loss_round_delivered = self.drs.delivered;
        }
        self.loss_in_round = true;
    }

    /// An ack-eliciting packet of `len` bytes is declared lost
    /// (`bbr_update_on_loss()`).
    pub(super) fn on_packet_lost(&mut self, path: &Window, len: u32, packet: &Snapshot, now: u32) {
        // Startup has its own check of the losses.
        if self.state == State::Startup {
            return;
        }
        self.note_loss();
        if !self.bw_probe_samples {
            return;
        }
        let size = u64::from(len);
        let lost = self.drs.lost.wrapping_add(size).wrapping_sub(packet.lost);
        let mut tx_in_flight = packet.tx_in_flight;
        if lost.wrapping_mul(100) <= tx_in_flight.wrapping_mul(2) {
            return;
        }
        // At what prefix of the packet did losses exceed 2%?
        let inflight_before = tx_in_flight.wrapping_sub(size);
        let lost_before = lost.wrapping_sub(size);
        let (tolerated, counted) = (
            inflight_before.wrapping_mul(2),
            lost_before.wrapping_mul(100),
        );
        tx_in_flight = inflight_before;
        if tolerated >= counted {
            tx_in_flight = tx_in_flight.wrapping_add((tolerated - counted) / 98);
        }
        self.handle_inflight_too_high(path, tx_in_flight, packet.app_limited, now);
    }

    /// Packets sent at `sent` were lost: a recovery period starts with the
    /// next ACK, unless one covers them (`bbr_congestion_event()`).
    pub(super) fn on_congestion(&mut self, path: &Window, sent: u32, now: u32) {
        let in_recovery = path.recovery_start != 0 && !tick::is_before(path.recovery_start, sent);
        if !self.in_loss_recovery && self.recovery_start == 0 && !in_recovery {
            self.recovery_start = now;
        }
    }

    /// An ack-eliciting packet is about to count as in flight.
    pub(super) fn on_transmit(&mut self, path: &mut Window, now: u32) {
        if path.in_flight != 0 || self.drs.app_limited == 0 {
            return;
        }
        self.idle_restart = true;
        self.extra_acked_interval_start = now;
        if self.state.is_probe_bw() {
            self.set_pacing_rate(100);
        } else if self.state == State::ProbeRtt {
            self.check_probe_rtt_done(path, now);
        }
    }

    /// After a paced emission of `sent` datagrams.
    pub(super) fn check_app_limited(&mut self, path: &Window, sent: u32) {
        if path.in_flight >= path.cwnd {
            self.drs.cwnd_limited = true;
        } else if sent == 0 {
            self.drs.set_app_limited(path);
        }
    }
}

/// The state as `testdata/record.py` prints C's.
#[cfg(test)]
impl Bbr {
    pub(super) fn dump(&self, out: &mut String) {
        use std::fmt::Write as _;
        let flag = u8::from;
        writeln!(
            out,
            "bbr {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} \
             {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} drs {} {} {} {} {} {} {}",
            self.state as u8,
            self.pacing_rate,
            self.pacing_gain,
            self.cwnd_gain,
            self.round_count,
            flag(self.round_start),
            self.max_bw,
            self.bw_lo,
            self.bw,
            self.prior_cwnd,
            self.min_rtt,
            self.extra_acked,
            self.loss_events_in_round,
            self.probe_up_cnt,
            self.cycle_stamp,
            self.bw_probe_wait,
            flag(self.bw_probe_samples),
            self.bw_probe_up_rounds,
            self.bw_probe_up_acks,
            self.max_inflight,
            self.inflight_hi,
            self.inflight_lo,
            flag(self.loss_in_round),
            self.bw_latest,
            self.loss_round_delivered,
            self.rounds_since_bw_probe,
            self.inflight_latest,
            self.cycle_count,
            flag(self.full_bw_reached),
            flag(self.full_bw_now),
            self.full_bw,
            self.full_bw_count,
            self.min_rtt_stamp,
            self.probe_rtt_min_delay,
            self.probe_rtt_min_stamp,
            self.probe_rtt_done_stamp,
            flag(self.probe_rtt_round_done),
            flag(self.probe_rtt_expired),
            self.round_count_at_recovery,
            flag(self.in_loss_recovery),
            self.recovery_start,
            flag(self.idle_restart),
            self.drs.delivered,
            self.drs.lost,
            self.drs.app_limited,
            flag(self.drs.cwnd_limited),
            self.drs.sample.delivered,
            self.drs.sample.prior_delivered,
            self.drs.sample.lost,
        )
        .unwrap();
    }
}
