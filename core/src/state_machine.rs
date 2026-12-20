//! Explicit per-station finite state machine, state-change event broadcasting,
//! and exponential backoff with configurable jitter (Section 4.2).

use std::time::Duration;

use chrono::{DateTime, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::broadcast;

use crate::StationState;

/// Default capacity for the per-station / global state-change broadcast channel.
pub const DEFAULT_STATE_EVENT_CAPACITY: usize = 64;

/// Event emitted every time a station performs a valid state transition.
/// Ready to be consumed by IPC / UI subscribers in Phase 4.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StationStateEvent {
    pub station_id: String,
    pub from: StationState,
    pub to: StationState,
    pub timestamp: DateTime<Utc>,
}

/// Error returned when attempting an invalid state machine transition.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("invalid state transition for station '{station_id}': {from:?} -> {to:?}")]
pub struct StateTransitionError {
    pub station_id: String,
    pub from: StationState,
    pub to: StationState,
}

/// Validated per-station finite state machine matching Section 4.2:
///
/// ```text
/// Disconnected -> Connecting
/// Connecting   -> ConnectedIdle | Error(reason) | Disconnected
/// ConnectedIdle -> TrafficActive | Error(reason) | Disconnected
/// TrafficActive -> ConnectedIdle | Error(reason) | Disconnected
/// Error(reason) -> Connecting | Disconnected
/// ```
#[derive(Debug)]
pub struct StationStateMachine {
    station_id: String,
    state: StationState,
    events: broadcast::Sender<StationStateEvent>,
}

impl StationStateMachine {
    /// Creates a new state machine starting in [`StationState::Disconnected`] with its own
    /// broadcast channel.
    pub fn new(station_id: impl Into<String>) -> Self {
        let (tx, _) = broadcast::channel(DEFAULT_STATE_EVENT_CAPACITY);
        Self::with_sender(station_id, tx)
    }

    /// Creates a new state machine emitting events onto a shared broadcast sender
    /// (useful for `MultiStationManager` to fan-in events from all stations for the UI).
    pub fn with_sender(
        station_id: impl Into<String>,
        events: broadcast::Sender<StationStateEvent>,
    ) -> Self {
        Self {
            station_id: station_id.into(),
            state: StationState::Disconnected,
            events,
        }
    }

    pub fn station_id(&self) -> &str {
        &self.station_id
    }

    pub fn state(&self) -> &StationState {
        &self.state
    }

    /// Subscribes to future [`StationStateEvent`] notifications.
    pub fn subscribe(&self) -> broadcast::Receiver<StationStateEvent> {
        self.events.subscribe()
    }

    /// Returns `true` iff `from -> to` is an allowed transition in the station lifecycle.
    pub fn is_valid_transition(from: &StationState, to: &StationState) -> bool {
        matches!(
            (from, to),
            (StationState::Disconnected, StationState::Connecting)
                | (StationState::Connecting, StationState::ConnectedIdle)
                | (StationState::Connecting, StationState::Error(_))
                | (StationState::Connecting, StationState::Disconnected)
                | (StationState::ConnectedIdle, StationState::TrafficActive)
                | (StationState::ConnectedIdle, StationState::Error(_))
                | (StationState::ConnectedIdle, StationState::Disconnected)
                | (StationState::TrafficActive, StationState::ConnectedIdle)
                | (StationState::TrafficActive, StationState::Error(_))
                | (StationState::TrafficActive, StationState::Disconnected)
                | (StationState::Error(_), StationState::Connecting)
                | (StationState::Error(_), StationState::Disconnected)
        )
    }

    /// Attempts to move to `next`, enforcing allowed transitions and broadcasting a
    /// [`StationStateEvent`] on success.
    pub fn transition(
        &mut self,
        next: StationState,
    ) -> Result<StationStateEvent, StateTransitionError> {
        if !Self::is_valid_transition(&self.state, &next) {
            return Err(StateTransitionError {
                station_id: self.station_id.clone(),
                from: self.state.clone(),
                to: next,
            });
        }

        let prev = std::mem::replace(&mut self.state, next.clone());
        let event = StationStateEvent {
            station_id: self.station_id.clone(),
            from: prev,
            to: next,
            timestamp: Utc::now(),
        };
        let _ = self.events.send(event.clone());
        Ok(event)
    }

    /// Idempotent helper for shutdown/cancellation paths: transitions to
    /// [`StationState::Disconnected`] unless already disconnected.
    pub fn force_disconnect(&mut self) -> Option<StationStateEvent> {
        if self.state == StationState::Disconnected {
            return None;
        }
        self.transition(StationState::Disconnected).ok()
    }
}

/// Configurable exponential backoff policy with jitter (`2s -> 4s -> 8s -> max 30s` default).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReconnectPolicy {
    pub initial_delay: Duration,
    pub max_delay: Duration,
    /// Relative symmetric jitter ratio in `[0.0, 1.0]`.
    /// For example, `0.2` applies uniform jitter within `[0.8x, 1.2x]` of the base delay,
    /// capped at `max_delay`.
    pub jitter_ratio: f64,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            initial_delay: Duration::from_secs(2),
            max_delay: Duration::from_secs(30),
            jitter_ratio: 0.2,
        }
    }
}

impl ReconnectPolicy {
    pub fn new(initial_delay: Duration, max_delay: Duration, jitter_ratio: f64) -> Self {
        Self {
            initial_delay,
            max_delay: max_delay.max(initial_delay),
            jitter_ratio: jitter_ratio.clamp(0.0, 1.0),
        }
    }

    pub fn into_backoff(self) -> JitteredBackoff {
        JitteredBackoff::new(self)
    }
}

/// Stateful exponential backoff calculator with configurable jitter.
#[derive(Debug, Clone, Copy)]
pub struct JitteredBackoff {
    policy: ReconnectPolicy,
    attempt: u32,
}

impl Default for JitteredBackoff {
    fn default() -> Self {
        Self::new(ReconnectPolicy::default())
    }
}

impl JitteredBackoff {
    pub const fn new(policy: ReconnectPolicy) -> Self {
        Self { policy, attempt: 0 }
    }

    /// Computes the base (un-jittered) exponential delay for the current attempt.
    pub fn base_delay_for_attempt(&self, attempt: u32) -> Duration {
        let factor = 1u32.checked_shl(attempt).unwrap_or(u32::MAX);
        self.policy
            .initial_delay
            .saturating_mul(factor)
            .min(self.policy.max_delay)
    }

    /// Advances the attempt counter and returns the next delay with configured jitter applied.
    pub fn next_delay(&mut self) -> Duration {
        let mut rng = rand::thread_rng();
        self.next_delay_with_rng(&mut rng)
    }

    /// Deterministic testable variant accepting a custom RNG.
    pub fn next_delay_with_rng<R: Rng + ?Sized>(&mut self, rng: &mut R) -> Duration {
        let base = self.base_delay_for_attempt(self.attempt);
        self.attempt = self.attempt.saturating_add(1);

        if self.policy.jitter_ratio <= 0.0 || base.is_zero() {
            return base;
        }

        let ratio = self.policy.jitter_ratio;
        let factor: f64 = rng.gen_range((1.0 - ratio)..=(1.0 + ratio));
        let jittered_secs = (base.as_secs_f64() * factor).max(0.0);
        Duration::from_secs_f64(jittered_secs).min(self.policy.max_delay)
    }

    /// Resets the attempt counter after a successful connection.
    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    pub const fn attempts(&self) -> u32 {
        self.attempt
    }
}
