//! Small bounded, single-flight DNS cache shared by dialers so per-packet UDP
//! relays (XUDP, packetaddr, Trojan, Shadowsocks, SOCKS5, TUIC, ...) and routing
//! ACL evaluation do not call `getaddrinfo` for every datagram.

use crate::{Error, Result};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::OnceCell;

/// Default lifetime of a successful lookup (`getaddrinfo` exposes no TTL).
pub const DEFAULT_DNS_CACHE_TTL: Duration = Duration::from_secs(30);
/// Default lifetime of a failed lookup (prevents per-packet retries of a dead name).
pub const DEFAULT_DNS_NEGATIVE_TTL: Duration = Duration::from_secs(5);
/// Default maximum number of cached host names.
pub const DEFAULT_DNS_CACHE_ENTRIES: usize = 4096;

type LookupOutcome = std::result::Result<Arc<[IpAddr]>, (io::ErrorKind, String)>;

struct Entry {
    created: Instant,
    cell: OnceCell<LookupOutcome>,
}

impl Entry {
    fn is_fresh(&self, now: Instant, ttl: Duration, negative_ttl: Duration) -> bool {
        match self.cell.get() {
            // In-flight lookup: always join it (single-flight).
            None => true,
            Some(Ok(_)) => now.saturating_duration_since(self.created) < ttl,
            Some(Err(_)) => now.saturating_duration_since(self.created) < negative_ttl,
        }
    }
}

/// Bounded TTL DNS cache with single-flight coalescing of concurrent lookups.
pub struct DnsCache {
    ttl: Duration,
    negative_ttl: Duration,
    max_entries: usize,
    entries: Mutex<HashMap<String, Arc<Entry>>>,
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::new(
            DEFAULT_DNS_CACHE_TTL,
            DEFAULT_DNS_NEGATIVE_TTL,
            DEFAULT_DNS_CACHE_ENTRIES,
        )
    }
}

impl std::fmt::Debug for DnsCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsCache")
            .field("ttl", &self.ttl)
            .field("negative_ttl", &self.negative_ttl)
            .field("max_entries", &self.max_entries)
            .finish_non_exhaustive()
    }
}

impl DnsCache {
    pub fn new(ttl: Duration, negative_ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            negative_ttl,
            max_entries: max_entries.max(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Resolves `host:port`, returning cached addresses when fresh. IP literals
    /// (including bracketed IPv6) bypass the cache. `timeout` bounds a real lookup.
    pub async fn lookup(
        &self,
        host: &str,
        port: u16,
        timeout: Option<Duration>,
    ) -> Result<Vec<SocketAddr>> {
        let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let key = trimmed.trim_end_matches('.').to_ascii_lowercase();
        if key.is_empty() {
            return Err(Error::InvalidEndpoint(host.to_owned()));
        }

        let entry = self.entry_for(&key);
        let outcome = entry
            .cell
            .get_or_init(|| async {
                let fut = tokio::net::lookup_host((key.as_str(), 0u16));
                let res = match timeout {
                    Some(t) => match tokio::time::timeout(t, fut).await {
                        Ok(r) => r,
                        Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut)),
                    },
                    None => fut.await,
                };
                match res {
                    Ok(addrs) => {
                        let mut ips: Vec<IpAddr> = Vec::new();
                        for a in addrs {
                            if !ips.contains(&a.ip()) {
                                ips.push(a.ip());
                            }
                        }
                        if ips.is_empty() {
                            Err((
                                io::ErrorKind::NotFound,
                                format!("DNS returned no addresses for {key}"),
                            ))
                        } else {
                            Ok(Arc::from(ips))
                        }
                    }
                    Err(err) => Err((err.kind(), err.to_string())),
                }
            })
            .await;
        match outcome {
            Ok(ips) => Ok(ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect()),
            Err((kind, msg)) => Err(Error::Io(io::Error::new(*kind, msg.clone()))),
        }
    }

    fn entry_for(&self, key: &str) -> Arc<Entry> {
        let now = Instant::now();
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get(key)
            && existing.is_fresh(now, self.ttl, self.negative_ttl)
        {
            return Arc::clone(existing);
        }
        if map.len() >= self.max_entries && !map.contains_key(key) {
            let (ttl, neg) = (self.ttl, self.negative_ttl);
            map.retain(|_, e| e.is_fresh(now, ttl, neg));
            if map.len() >= self.max_entries {
                map.clear();
            }
        }
        let entry = Arc::new(Entry {
            created: now,
            cell: OnceCell::new(),
        });
        map.insert(key.to_owned(), Arc::clone(&entry));
        entry
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn literal_ips_bypass_cache() {
        let cache = DnsCache::default();
        let v4 = cache.lookup("192.0.2.1", 53, None).await.unwrap();
        assert_eq!(v4, vec!["192.0.2.1:53".parse().unwrap()]);
        let v6 = cache.lookup("[2001:db8::1]", 443, None).await.unwrap();
        assert_eq!(v6, vec!["[2001:db8::1]:443".parse().unwrap()]);
        assert_eq!(cache.len(), 0);
    }

    #[tokio::test]
    async fn caches_hostname_and_applies_port() {
        let cache = DnsCache::default();
        let a = cache.lookup("localhost", 1000, None).await.unwrap();
        let b = cache.lookup("LOCALHOST.", 2000, None).await.unwrap();
        assert_eq!(cache.len(), 1);
        assert!(a.iter().all(|s| s.port() == 1000));
        assert!(b.iter().all(|s| s.port() == 2000));
        let ips_a: Vec<_> = a.iter().map(|s| s.ip()).collect();
        let ips_b: Vec<_> = b.iter().map(|s| s.ip()).collect();
        assert_eq!(ips_a, ips_b);
    }

    #[tokio::test]
    async fn bounded_entries() {
        let cache = DnsCache::new(Duration::from_secs(60), Duration::from_secs(60), 2);
        for host in ["a.invalid", "b.invalid", "c.invalid"] {
            let _ = cache.lookup(host, 1, Some(Duration::from_millis(500))).await;
        }
        assert!(cache.len() <= 2);
    }
}
