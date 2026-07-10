use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Once the tracking map grows past this many keys, expired windows are swept
/// on the next check to bound memory use.
const CLEANUP_THRESHOLD: usize = 10_000;

/// Fixed-window, per-key rate limiter.
///
/// This is an in-app defense-in-depth layer meant to sit behind an edge rate
/// limiter (Cloudflare); it is intentionally simple rather than perfectly
/// precise at window boundaries.
pub struct RateLimiter {
    max_requests: u32,
    window: Duration,
    state: Mutex<HashMap<IpAddr, Window>>,
}

#[derive(Clone, Copy)]
struct Window {
    started: Instant,
    count: u32,
}

impl RateLimiter {
    pub fn new(max_requests: u32, window: Duration) -> Self {
        Self {
            max_requests,
            window,
            state: Mutex::new(HashMap::new()),
        }
    }

    /// Record a request from `key` at `now`. Returns `true` when the request is
    /// within the limit, `false` when it should be rejected.
    pub fn check(&self, key: IpAddr, now: Instant) -> bool {
        // Recover the guard even if a previous holder panicked — a poisoned
        // rate limiter must not take the whole server down.
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if state.len() > CLEANUP_THRESHOLD {
            state.retain(|_, w| now.duration_since(w.started) < self.window);
        }

        let window = state.entry(key).or_insert(Window {
            started: now,
            count: 0,
        });

        if now.duration_since(window.started) >= self.window {
            *window = Window {
                started: now,
                count: 0,
            };
        }

        if window.count >= self.max_requests {
            return false;
        }

        window.count += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([203, 0, 113, last])
    }

    #[test]
    fn allows_up_to_limit_then_blocks() {
        let rl = RateLimiter::new(3, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(rl.check(ip(1), t0));
        assert!(rl.check(ip(1), t0));
        assert!(rl.check(ip(1), t0));
        assert!(!rl.check(ip(1), t0)); // fourth request in window is rejected
    }

    #[test]
    fn window_resets_after_expiry() {
        let rl = RateLimiter::new(1, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(rl.check(ip(1), t0));
        assert!(!rl.check(ip(1), t0));
        assert!(rl.check(ip(1), t0 + Duration::from_secs(61))); // fresh window
    }

    #[test]
    fn keys_are_independent() {
        let rl = RateLimiter::new(1, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(rl.check(ip(1), t0));
        assert!(!rl.check(ip(1), t0));
        assert!(rl.check(ip(2), t0)); // a different key has its own budget
    }
}
