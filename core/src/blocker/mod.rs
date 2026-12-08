pub mod updater;

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::RwLock;

use crate::error::CoreError;

const STARTER_BBBL: &[u8] = include_bytes!("../../../assets/blocklists/starter.bbbl");
const BBBL_MAGIC: &[u8; 4] = b"BBBL";
const BBBL_VERSION: u8 = 1;
const MAX_RECENT_BLOCKED: usize = 20;

/// Category assigned to a blocked domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum BlockCategory {
    Ad = 0,
    Tracker = 1,
    Malware = 2,
}

impl BlockCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ad => "ad",
            Self::Tracker => "tracker",
            Self::Malware => "malware",
        }
    }

    fn from_u8(val: u8) -> Result<Self, CoreError> {
        match val {
            0 => Ok(Self::Ad),
            1 => Ok(Self::Tracker),
            2 => Ok(Self::Malware),
            _ => Err(CoreError::BlocklistError("unknown blocklist category byte")),
        }
    }
}

/// Live in-memory blocklist counters (strictly local, zero telemetry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockStats {
    pub total_checked: u64,
    pub blocked_ads: u64,
    pub blocked_trackers: u64,
    pub blocked_malware: u64,
    pub total_blocked: u64,
}

#[derive(Debug, Clone, Copy)]
struct DomainEntry {
    offset: u32,
    len: u16,
    category: BlockCategory,
}

/// Contiguous byte-arena domain table using binary search over sorted domains.
#[derive(Debug, Default)]
struct BlocklistTable {
    arena: Vec<u8>,
    entries: Vec<DomainEntry>,
}

impl BlocklistTable {
    fn from_sorted_pairs<I>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (String, BlockCategory)>,
    {
        let mut dedup: BTreeMap<String, BlockCategory> = BTreeMap::new();
        for (raw, cat) in pairs {
            if let Some(norm) = normalize_host(&raw) {
                dedup
                    .entry(norm)
                    .and_modify(|existing| {
                        if cat > *existing {
                            *existing = cat;
                        }
                    })
                    .or_insert(cat);
            }
        }

        let mut arena = Vec::with_capacity(dedup.len() * 18);
        let mut entries = Vec::with_capacity(dedup.len());
        for (domain, category) in dedup {
            let bytes = domain.as_bytes();
            if let (Ok(offset), Ok(len)) = (u32::try_from(arena.len()), u16::try_from(bytes.len()))
            {
                arena.extend_from_slice(bytes);
                entries.push(DomainEntry {
                    offset,
                    len,
                    category,
                });
            }
        }
        Self { arena, entries }
    }

    fn domain_at(&self, entry: &DomainEntry) -> &str {
        let start = entry.offset as usize;
        let end = start + (entry.len as usize);
        // SAFETY/invariant: only valid lowercase ASCII domains are inserted into `arena`.
        std::str::from_utf8(&self.arena[start..end]).unwrap_or("")
    }

    fn lookup_exact(&self, domain: &str) -> Option<BlockCategory> {
        self.entries
            .binary_search_by(|e| self.domain_at(e).cmp(domain))
            .ok()
            .map(|idx| self.entries[idx].category)
    }

    fn match_host_or_parent(&self, normalized_host: &str) -> Option<BlockCategory> {
        let mut candidate = normalized_host;
        loop {
            if let Some(cat) = self.lookup_exact(candidate) {
                return Some(cat);
            }
            match candidate.split_once('.') {
                Some((_, rest)) if !rest.is_empty() => candidate = rest,
                _ => return None,
            }
        }
    }
}

/// Memory-efficient domain blocker shared across Desktop and Android.
#[derive(Debug)]
pub struct DomainBlocker {
    table: RwLock<BlocklistTable>,
    enabled: AtomicBool,
    recent_blocked: RwLock<VecDeque<(String, BlockCategory)>>,
    total_checked: AtomicU64,
    blocked_ads: AtomicU64,
    blocked_trackers: AtomicU64,
    blocked_malware: AtomicU64,
}

impl DomainBlocker {
    fn with_table(table: BlocklistTable) -> Self {
        Self {
            table: RwLock::new(table),
            enabled: AtomicBool::new(true),
            recent_blocked: RwLock::new(VecDeque::with_capacity(MAX_RECENT_BLOCKED)),
            total_checked: AtomicU64::new(0),
            blocked_ads: AtomicU64::new(0),
            blocked_trackers: AtomicU64::new(0),
            blocked_malware: AtomicU64::new(0),
        }
    }

    /// Loads the bundled compact starter blocklist (`assets/blocklists/starter.bbbl`).
    pub fn starter() -> Result<Self, CoreError> {
        Self::from_bbbl(STARTER_BBBL)
    }

    /// Creates an empty blocker (allows everything until populated).
    pub fn empty() -> Self {
        Self::with_table(BlocklistTable::default())
    }

    /// Decodes a `BBBL` v1 compressed binary blocklist into the arena table.
    pub fn from_bbbl(blob: &[u8]) -> Result<Self, CoreError> {
        if blob.len() < 9 {
            return Err(CoreError::BlocklistError("BBBL header too short"));
        }
        if &blob[0..4] != BBBL_MAGIC {
            return Err(CoreError::BlocklistError("invalid BBBL magic"));
        }
        if blob[4] != BBBL_VERSION {
            return Err(CoreError::BlocklistError("unsupported BBBL version"));
        }
        let expected_count = u32::from_le_bytes([blob[5], blob[6], blob[7], blob[8]]) as usize;
        let raw = miniz_oxide::inflate::decompress_to_vec_zlib(&blob[9..])
            .map_err(|_| CoreError::BlocklistError("corrupt zlib blocklist payload"))?;

        let mut pairs = Vec::with_capacity(expected_count);
        let mut pos = 0usize;
        while pos < raw.len() {
            if pos + 2 > raw.len() {
                return Err(CoreError::BlocklistError("truncated BBBL entry header"));
            }
            let cat = BlockCategory::from_u8(raw[pos])?;
            let len = raw[pos + 1] as usize;
            pos += 2;
            if len == 0 || pos + len > raw.len() {
                return Err(CoreError::BlocklistError("truncated BBBL domain bytes"));
            }
            let domain = std::str::from_utf8(&raw[pos..pos + len])
                .map_err(|_| CoreError::BlocklistError("non-UTF-8 BBBL domain"))?;
            pairs.push((domain.to_string(), cat));
            pos += len;
        }

        if pairs.len() != expected_count {
            return Err(CoreError::BlocklistError("BBBL entry count mismatch"));
        }

        Ok(Self::with_table(BlocklistTable::from_sorted_pairs(pairs)))
    }

    /// Builds a blocker directly from `(domain, category)` items.
    pub fn from_domains<I>(items: I) -> Self
    where
        I: IntoIterator<Item = (String, BlockCategory)>,
    {
        Self::with_table(BlocklistTable::from_sorted_pairs(items))
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    /// Checks whether `host` (or any parent domain) is blocked and updates live counters.
    pub fn check(&self, host: &str) -> Option<BlockCategory> {
        self.total_checked.fetch_add(1, Ordering::Relaxed);
        if !self.is_enabled() {
            return None;
        }
        let normalized = normalize_host(host)?;
        let guard = self.table.read().ok()?;
        let cat = guard.match_host_or_parent(&normalized)?;
        match cat {
            BlockCategory::Ad => {
                self.blocked_ads.fetch_add(1, Ordering::Relaxed);
            }
            BlockCategory::Tracker => {
                self.blocked_trackers.fetch_add(1, Ordering::Relaxed);
            }
            BlockCategory::Malware => {
                self.blocked_malware.fetch_add(1, Ordering::Relaxed);
            }
        }
        if let Ok(mut recent) = self.recent_blocked.write() {
            if recent.len() >= MAX_RECENT_BLOCKED {
                recent.pop_front();
            }
            recent.push_back((normalized, cat));
        }
        Some(cat)
    }

    /// Returns the most recent blocked `(host, category)` entries held in RAM.
    pub fn recent_blocked(&self) -> Vec<(String, BlockCategory)> {
        self.recent_blocked
            .read()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Clears the in-memory recent blocked host ring buffer (called on `shred_state`).
    pub fn clear_recent(&self) {
        if let Ok(mut recent) = self.recent_blocked.write() {
            recent.clear();
        }
    }

    /// Atomically swaps in a validated replacement blocklist without dropping service on error.
    pub fn replace_from_domains(
        &self,
        items: Vec<(String, BlockCategory)>,
    ) -> Result<usize, CoreError> {
        let new_table = BlocklistTable::from_sorted_pairs(items);
        if new_table.entries.is_empty() {
            return Err(CoreError::BlocklistError(
                "refusing empty blocklist replacement",
            ));
        }
        let count = new_table.entries.len();
        let mut guard = self
            .table
            .write()
            .map_err(|_| CoreError::BlocklistError("blocklist lock poisoned"))?;
        *guard = new_table;
        Ok(count)
    }

    /// Returns number of distinct domains currently loaded in memory.
    pub fn domain_count(&self) -> usize {
        self.table.read().map(|g| g.entries.len()).unwrap_or(0)
    }

    /// Returns live local blocking counters.
    pub fn stats(&self) -> BlockStats {
        let ads = self.blocked_ads.load(Ordering::Relaxed);
        let trackers = self.blocked_trackers.load(Ordering::Relaxed);
        let malware = self.blocked_malware.load(Ordering::Relaxed);
        BlockStats {
            total_checked: self.total_checked.load(Ordering::Relaxed),
            blocked_ads: ads,
            blocked_trackers: trackers,
            blocked_malware: malware,
            total_blocked: ads + trackers + malware,
        }
    }
}

pub(crate) fn normalize_host(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    // Strip optional :port only if not a bare IPv6 literal
    let host_only = match trimmed.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && p.chars().all(|c| c.is_ascii_digit()) => h,
        _ => trimmed,
    };
    if host_only.is_empty()
        || host_only.len() > 253
        || host_only.parse::<IpAddr>().is_ok()
        || !host_only.contains('.')
    {
        return None;
    }
    let valid = host_only.split('.').all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && lbl
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    if !valid {
        return None;
    }
    Some(host_only.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starter_bbbl_loads_and_matches_subdomains_with_counters() {
        let blocker = DomainBlocker::starter().expect("starter.bbbl should decode");
        assert!(blocker.domain_count() >= 100);

        // Exact & nested subdomain matches
        assert_eq!(blocker.check("doubleclick.net"), Some(BlockCategory::Ad));
        assert_eq!(
            blocker.check("ad.sub.doubleclick.net"),
            Some(BlockCategory::Ad)
        );
        assert_eq!(
            blocker.check("WWW.GOOGLE-ANALYTICS.COM."),
            Some(BlockCategory::Tracker)
        );
        assert_eq!(blocker.check("coinhive.com"), Some(BlockCategory::Malware));

        // Non-matching domains & boundary safety
        assert_eq!(blocker.check("notdoubleclick.net"), None);
        assert_eq!(blocker.check("example.com"), None);
        assert_eq!(blocker.check("127.0.0.1"), None);

        let stats = blocker.stats();
        assert_eq!(stats.total_checked, 7);
        assert_eq!(stats.blocked_ads, 2);
        assert_eq!(stats.blocked_trackers, 1);
        assert_eq!(stats.blocked_malware, 1);
        assert_eq!(stats.total_blocked, 4);
    }

    #[test]
    fn starter_bbbl_blocks_eff_cover_your_tracks_simulation_domains() {
        let blocker = DomainBlocker::starter().expect("starter.bbbl should decode");
        assert_eq!(
            blocker.check("trackersimulator.org"),
            Some(BlockCategory::Ad)
        );
        assert_eq!(
            blocker.check("eviltracker.net"),
            Some(BlockCategory::Tracker)
        );
        assert_eq!(blocker.check("do-not-tracker.org"), None);
    }

    #[test]
    fn rejects_corrupt_bbbl_and_empty_replacement() {
        assert!(DomainBlocker::from_bbbl(b"BAD").is_err());
        let blocker = DomainBlocker::starter().unwrap();
        let orig = blocker.domain_count();
        assert!(blocker.replace_from_domains(Vec::new()).is_err());
        assert_eq!(blocker.domain_count(), orig);
    }
}
