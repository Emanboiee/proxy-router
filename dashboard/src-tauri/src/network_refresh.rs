//! Coalesce stale network checks without blocking status polling.
use serde_json::Value;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const RETRY_DELAY: Duration = Duration::from_secs(60);
/// #177: how long a post-connect unverified reading may present as
/// "connecting" before the UI falls back to the honest "stale" verdict.
/// The background `doctor --network` is itself bounded (4s direct + 4s routed
/// probe), so this deadline covers a normal check without letting an
/// unreachable target spin "Connecting…" forever.
pub const CONNECT_DEADLINE: Duration = Duration::from_secs(20);

#[derive(Default)]
struct RefreshState {
    running: bool,
    started: Option<Instant>,
    finished: Option<Instant>,
}

#[derive(Default)]
pub struct NetworkRefresh(Mutex<RefreshState>);

impl NetworkRefresh {
    pub fn try_start(&self, payload: &Value, now: Instant) -> bool {
        if payload.get("up").and_then(Value::as_bool) != Some(true) {
            return false;
        }
        let network = payload.get("network");
        let fresh = network.and_then(|value| value.get("stale")).and_then(Value::as_bool) == Some(false);
        let status = network.and_then(|value| value.get("status")).and_then(Value::as_str);
        if fresh && matches!(status, Some(value) if !matches!(value, "unknown" | "skipped")) {
            return false;
        }
        let Ok(mut state) = self.0.lock() else { return false; };
        if state.running || state.finished.map(|at| now.saturating_duration_since(at) < RETRY_DELAY).unwrap_or(false) {
            return false;
        }
        state.running = true;
        state.started = Some(now);
        true
    }

    pub fn finish(&self, now: Instant) {
        if let Ok(mut state) = self.0.lock() {
            state.running = false;
            state.started = None;
            state.finished = Some(now);
        }
    }

    /// #177: true while the in-flight background network check may still turn
    /// a stale reading into fresh evidence. Bounded by [`CONNECT_DEADLINE`].
    pub fn connecting(&self, now: Instant) -> bool {
        let Ok(state) = self.0.lock() else { return false; };
        state.running
            && state
                .started
                .map(|at| now.saturating_duration_since(at) < CONNECT_DEADLINE)
                .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn stale_checks_are_coalesced_and_failures_are_paced() {
        let refresh = NetworkRefresh::default();
        let stale = json!({"up":true,"network":{"stale":true,"status":"ok"}});
        let now = Instant::now();
        assert!(refresh.try_start(&stale, now));
        assert!(!refresh.try_start(&stale, now + Duration::from_secs(90)));
        refresh.finish(now + Duration::from_secs(91));
        assert!(!refresh.try_start(&stale, now + Duration::from_secs(150)));
        assert!(refresh.try_start(&stale, now + Duration::from_secs(151)));
    }

    #[test]
    fn fresh_failures_are_not_hidden_or_reprobed_on_every_poll() {
        let refresh = NetworkRefresh::default();
        let now = Instant::now();
        for status in ["ok", "unavailable"] {
            assert!(!refresh.try_start(&json!({"up":true,"network":{"stale":false,"status":status}}), now));
        }
        assert!(!refresh.try_start(&json!({"up":false}), now));
        assert!(refresh.try_start(&json!({"up":true}), now));
    }

    #[test]
    fn successful_refresh_keeps_future_polls_cheap() {
        let refresh = NetworkRefresh::default();
        let now = Instant::now();
        assert!(refresh.try_start(&json!({"up":true}), now));
        refresh.finish(now);
        assert!(!refresh.try_start(&json!({"up":true,"network":{"stale":false,"status":"ok"}}), now + Duration::from_secs(600)));
    }

    #[test]
    fn connecting_is_bounded_by_the_connect_deadline() {
        let refresh = NetworkRefresh::default();
        let now = Instant::now();
        assert!(!refresh.connecting(now));
        let stale = json!({"up":true,"network":{"stale":true,"status":"ok"}});
        assert!(refresh.try_start(&stale, now));
        assert!(refresh.connecting(now + Duration::from_secs(5)));
        assert!(refresh.connecting(now + CONNECT_DEADLINE - Duration::from_millis(1)));
        // Past the deadline the spinner is over: the caller falls back to stale.
        assert!(!refresh.connecting(now + CONNECT_DEADLINE));
        refresh.finish(now + Duration::from_secs(2));
        assert!(!refresh.connecting(now + Duration::from_secs(3)));
    }

    #[test]
    fn skipped_check_is_retried_without_claiming_fresh_health() {
        let refresh = NetworkRefresh::default();
        let payload = json!({"up":true,"network":{"stale":false,"status":"skipped"}});
        assert!(refresh.try_start(&payload, Instant::now()));
    }
}
