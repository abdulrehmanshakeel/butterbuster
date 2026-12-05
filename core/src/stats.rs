use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crate::blocker::BlockStats;
use crate::kill_switch::KillSwitchStats;
use crate::routing::RoutingModeKind;

/// Thread-safe runtime connection, byte-transfer, and circuit-epoch counters.
#[derive(Debug, Default)]
pub struct RuntimeCounters {
    active_connections: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    circuit_epoch: AtomicU64,
}

impl RuntimeCounters {
    /// Creates zero-initialized counters (circuit epoch starts at 1).
    pub fn new() -> Self {
        Self {
            active_connections: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            circuit_epoch: AtomicU64::new(1),
        }
    }

    /// Increments `active_connections` and returns an RAII guard that decrements on drop.
    pub fn track_connection(self: &Arc<Self>) -> ActiveConnectionGuard {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
        ActiveConnectionGuard {
            counters: Arc::clone(self),
        }
    }

    /// Records bidirectional tunnel byte counts (`bytes_in`: client->upstream, `bytes_out`: upstream->client).
    pub fn record_bytes(&self, bytes_in: u64, bytes_out: u64) {
        self.bytes_in.fetch_add(bytes_in, Ordering::Relaxed);
        self.bytes_out.fetch_add(bytes_out, Ordering::Relaxed);
    }

    /// Increments and returns the new circuit epoch counter.
    pub fn bump_circuit_epoch(&self) -> u64 {
        self.circuit_epoch.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn active_connections(&self) -> u64 {
        self.active_connections.load(Ordering::Relaxed)
    }

    pub fn bytes_in(&self) -> u64 {
        self.bytes_in.load(Ordering::Relaxed)
    }

    pub fn bytes_out(&self) -> u64 {
        self.bytes_out.load(Ordering::Relaxed)
    }

    pub fn circuit_epoch(&self) -> u64 {
        self.circuit_epoch.load(Ordering::Acquire)
    }

    /// Resets transient byte counters on full state shred (active connections remain accurate).
    pub fn reset_bytes(&self) {
        self.bytes_in.store(0, Ordering::Relaxed);
        self.bytes_out.store(0, Ordering::Relaxed);
    }
}

/// RAII guard ensuring `active_connections` decrements even on early disconnects/errors.
pub struct ActiveConnectionGuard {
    counters: Arc<RuntimeCounters>,
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.counters
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

/// Combined runtime snapshot exposed by `ButterBusterEngine`, control API, and FFI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeStats {
    pub routing_mode: RoutingModeKind,
    pub circuit_epoch: u64,
    pub kill_switch_engaged: bool,
    pub blocker_enabled: bool,
    pub active_connections: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub blocked_requests: u64,
    pub blocked_ads: u64,
    pub blocked_trackers: u64,
    pub blocked_malware: u64,
    pub total_blocked: u64,
}

impl RuntimeStats {
    pub fn from_parts(
        routing_mode: RoutingModeKind,
        counters: &RuntimeCounters,
        ks: KillSwitchStats,
        blk: BlockStats,
        blocker_enabled: bool,
    ) -> Self {
        Self {
            routing_mode,
            circuit_epoch: counters.circuit_epoch(),
            kill_switch_engaged: ks.engaged,
            blocker_enabled,
            active_connections: counters.active_connections(),
            bytes_in: counters.bytes_in(),
            bytes_out: counters.bytes_out(),
            blocked_requests: ks.blocked_requests,
            blocked_ads: blk.blocked_ads,
            blocked_trackers: blk.blocked_trackers,
            blocked_malware: blk.blocked_malware,
            total_blocked: blk.total_blocked,
        }
    }
}
