use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::RwLock;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
struct CacheEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

/// Strictly in-memory DNS cache (zero disk persistence per SECURITY_SPEC.md).
#[derive(Debug)]
pub struct DnsCache {
    max_entries: usize,
    entries: RwLock<HashMap<String, CacheEntry>>,
}

impl DnsCache {
    /// Creates an empty in-memory cache capped at `max_entries`.
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            entries: RwLock::new(HashMap::new()),
        }
    }

    /// Returns cached IP addresses if present and not expired.
    pub fn get(&self, host: &str) -> Option<Vec<IpAddr>> {
        let now = Instant::now();
        let guard = self.entries.read().ok()?;
        let entry = guard.get(host)?;
        if now < entry.expires_at {
            Some(entry.ips.clone())
        } else {
            None
        }
    }

    /// Inserts or refreshes a hostname entry in RAM, evicting expired or oldest entries if full.
    pub fn insert(&self, host: String, ips: Vec<IpAddr>, ttl: Duration) {
        if ips.is_empty() {
            return;
        }
        let now = Instant::now();
        let expires_at = now + ttl;
        if let Ok(mut guard) = self.entries.write() {
            if guard.len() >= self.max_entries && !guard.contains_key(&host) {
                guard.retain(|_, v| v.expires_at > now);
                if guard.len() >= self.max_entries {
                    if let Some(oldest_key) = guard
                        .iter()
                        .min_by_key(|(_, v)| v.expires_at)
                        .map(|(k, _)| k.clone())
                    {
                        guard.remove(&oldest_key);
                    }
                }
            }
            guard.insert(host, CacheEntry { ips, expires_at });
        }
    }

    /// Purges all cached DNS entries from memory (e.g. on tab/app close).
    pub fn clear(&self) {
        if let Ok(mut guard) = self.entries.write() {
            guard.clear();
        }
    }

    /// Current count of entries stored in RAM.
    pub fn len(&self) -> usize {
        self.entries.read().map(|g| g.len()).unwrap_or(0)
    }

    /// Returns `true` when the in-memory cache has no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn caches_and_clears_in_memory() {
        let cache = DnsCache::new(2);
        let ip1 = vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))];
        cache.insert("one.test".into(), ip1.clone(), Duration::from_secs(60));
        assert_eq!(cache.get("one.test"), Some(ip1));

        cache.clear();
        assert!(cache.is_empty());
        assert_eq!(cache.get("one.test"), None);
    }

    #[test]
    fn evicts_oldest_when_at_capacity() {
        let cache = DnsCache::new(2);
        let ip = vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))];
        cache.insert("short.test".into(), ip.clone(), Duration::from_secs(5));
        cache.insert("long.test".into(), ip.clone(), Duration::from_secs(300));
        cache.insert("third.test".into(), ip, Duration::from_secs(60));

        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get("short.test"), None);
        assert!(cache.get("long.test").is_some());
        assert!(cache.get("third.test").is_some());
    }
}
