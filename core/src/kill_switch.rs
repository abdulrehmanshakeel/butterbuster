use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::error::CoreError;

/// Snapshot of kill-switch telemetry counters (strictly local in-memory, never exported).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KillSwitchStats {
    pub engaged: bool,
    pub blocked_requests: u64,
    pub upstream_failures: u64,
}

/// Fail-closed kill switch that blocks all proxy and DNS traffic when engaged.
///
/// By construction, `butterbuster-core` contains no OS UDP port 53 fallback path.
#[derive(Debug, Default)]
pub struct KillSwitch {
    engaged: AtomicBool,
    blocked_requests: AtomicU64,
    upstream_failures: AtomicU64,
}

impl KillSwitch {
    /// Creates a new armed-ready (unengaged) kill switch.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if the kill switch is currently blocking all traffic.
    pub fn is_engaged(&self) -> bool {
        self.engaged.load(Ordering::Acquire)
    }

    /// Manually engages the kill switch, blocking all subsequent requests.
    pub fn engage(&self) {
        self.engaged.store(true, Ordering::Release);
    }

    /// Resets the kill switch after upstream health is restored.
    pub fn reset(&self) {
        self.engaged.store(false, Ordering::Release);
    }

    /// Records an upstream/DoH failure and trips the kill switch when `trip` is true.
    pub fn record_upstream_failure(&self, trip: bool) {
        self.upstream_failures.fetch_add(1, Ordering::Relaxed);
        if trip {
            self.engage();
        }
    }

    /// Verifies traffic is permitted; increments `blocked_requests` and returns `Err` when engaged.
    pub fn check(&self) -> Result<(), CoreError> {
        if self.is_engaged() {
            self.blocked_requests.fetch_add(1, Ordering::Relaxed);
            return Err(CoreError::KillSwitchEngaged);
        }
        Ok(())
    }

    /// Returns local in-memory counters for status display or tests.
    pub fn stats(&self) -> KillSwitchStats {
        KillSwitchStats {
            engaged: self.is_engaged(),
            blocked_requests: self.blocked_requests.load(Ordering::Relaxed),
            upstream_failures: self.upstream_failures.load(Ordering::Relaxed),
        }
    }
}
