//! Extension-relay rate limiter — sliding-window per-origin.
use std::collections::HashMap;
use std::time::Instant;

const WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
const MAX_REQUESTS: usize = 30;
const MAX_PENDING_APPROVALS: usize = 3;
/// Maximum number of origins tracked in memory. Oldest / expired entries are
/// evicted so an untrusted caller cannot grow the maps without bound.
pub const MAX_TRACKED_ORIGINS: usize = 256;

pub struct RateLimiter {
    windows: HashMap<String, Vec<Instant>>,
    pending_approvals: HashMap<String, usize>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            windows: HashMap::new(),
            pending_approvals: HashMap::new(),
        }
    }

    fn prune_expired(&mut self, now: Instant) {
        self.windows.retain(|_, entries| {
            entries
                .last()
                .is_some_and(|last| now.duration_since(*last) < WINDOW)
        });
    }

    fn evict_oldest_origin(&mut self, now: Instant) {
        if let Some(oldest) = self
            .windows
            .iter()
            .min_by_key(|(_, entries)| entries.last().copied().unwrap_or(now))
            .map(|(origin, _)| origin.clone())
        {
            self.windows.remove(&oldest);
        }
    }

    /// Returns Ok(()) if the origin can proceed, Err(msg) if rate-limited.
    pub fn check(&mut self, origin: &str) -> Result<(), String> {
        let now = Instant::now();
        self.prune_expired(now);
        if !self.windows.contains_key(origin) {
            while self.windows.len() >= MAX_TRACKED_ORIGINS {
                let before = self.windows.len();
                self.evict_oldest_origin(now);
                if self.windows.len() == before {
                    break;
                }
            }
        }
        let entries = self.windows.entry(origin.to_string()).or_default();
        entries.retain(|t| now.duration_since(*t) < WINDOW);
        if entries.len() >= MAX_REQUESTS {
            return Err(format!("Rate limited: {} req/min max", MAX_REQUESTS));
        }
        entries.push(now);
        Ok(())
    }

    pub fn reserve_approval(&mut self, origin: &str) -> Result<(), String> {
        self.pending_approvals.retain(|_, count| *count > 0);
        if !self.pending_approvals.contains_key(origin)
            && self.pending_approvals.len() >= MAX_TRACKED_ORIGINS
        {
            if let Some(oldest) = self.pending_approvals.keys().next().cloned() {
                self.pending_approvals.remove(&oldest);
            }
        }
        let count = self
            .pending_approvals
            .entry(origin.to_string())
            .or_insert(0);
        if *count >= MAX_PENDING_APPROVALS {
            return Err(format!("Max {} pending approvals", MAX_PENDING_APPROVALS));
        }
        *count += 1;
        Ok(())
    }

    pub fn release_approval(&mut self, origin: &str) {
        if let Some(c) = self.pending_approvals.get_mut(origin) {
            *c = c.saturating_sub(1);
        }
    }

    /// Number of origins currently tracked by the sliding window map.
    pub fn tracked_origins(&self) -> usize {
        self.windows.len()
    }

    /// Number of origins currently tracked by the pending-approval map.
    pub fn tracked_pending_origins(&self) -> usize {
        self.pending_approvals.len()
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_until_window_cap_then_rejects() {
        let mut limiter = RateLimiter::new();
        for _ in 0..MAX_REQUESTS {
            limiter.check("chrome-extension://testid").expect("allowed");
        }
        let err = limiter
            .check("chrome-extension://testid")
            .expect_err("over cap");
        assert!(err.contains("Rate limited"));
    }

    #[test]
    fn tracked_origin_map_is_bounded_and_evicts() {
        let mut limiter = RateLimiter::new();
        for index in 0..(MAX_TRACKED_ORIGINS + 50) {
            limiter
                .check(&format!("chrome-extension://origin-{index}"))
                .expect("within per-origin limit");
            assert!(
                limiter.tracked_origins() <= MAX_TRACKED_ORIGINS,
                "map grew past cap at {index}"
            );
        }
        assert_eq!(limiter.tracked_origins(), MAX_TRACKED_ORIGINS);
        // The earliest origin was evicted; it is accepted again fresh.
        limiter
            .check("chrome-extension://origin-0")
            .expect("evicted origin starts a fresh window");
        assert_eq!(limiter.tracked_origins(), MAX_TRACKED_ORIGINS);
    }

    #[test]
    fn pending_approval_map_stays_bounded_and_releases() {
        let mut limiter = RateLimiter::new();
        for index in 0..(MAX_TRACKED_ORIGINS + 10) {
            limiter
                .reserve_approval(&format!("https://dapp-{index}.example"))
                .expect("reserve");
            assert!(limiter.tracked_pending_origins() <= MAX_TRACKED_ORIGINS);
        }
        limiter
            .reserve_approval("https://dapp.example")
            .expect("reserve");
        limiter.release_approval("https://dapp.example");
        limiter.release_approval("https://dapp.example");
    }
}
