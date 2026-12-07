//! Small bounded, single-flight DNS cache shared by dialers so per-packet UDP
//! relays (XUDP, packetaddr, Trojan, Shadowsocks, SOCKS5, TUIC, ...) and routing
//! ACL evaluation do not call `getaddrinfo` for every datagram.

use crate::{Error, Result};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Default lifetime of a successful lookup (`getaddrinfo` exposes no TTL).
pub const DEFAULT_DNS_CACHE_TTL: Duration = Duration::from_secs(30);
/// Default lifetime of a failed lookup (prevents per-packet retries of a dead name).
pub const DEFAULT_DNS_NEGATIVE_TTL: Duration = Duration::from_secs(5);
/// Default maximum number of cached host names.
pub const DEFAULT_DNS_CACHE_ENTRIES: usize = 4096;

/// Upper bound on one real lookup, independent of any caller's timeout: the lookup
/// runs detached, so a hung resolver must not pin the in-flight entry forever.
const LOOKUP_HARD_TIMEOUT: Duration = Duration::from_secs(30);

type LookupOutcome = std::result::Result<Arc<[IpAddr]>, (io::ErrorKind, String)>;

struct Resolved {
    outcome: LookupOutcome,
    /// When the lookup finished; TTLs count from here, not from when it started.
    at: Instant,
}

struct Entry {
    created: Instant,
    rx: watch::Receiver<Option<Arc<Resolved>>>,
}

impl Entry {
    fn is_fresh(&self, now: Instant, ttl: Duration, negative_ttl: Duration) -> bool {
        match self.rx.borrow().as_ref() {
            // In-flight lookup: join it (single-flight) unless it is overdue.
            None => now.saturating_duration_since(self.created) < LOOKUP_HARD_TIMEOUT,
            Some(r) => {
                let age = now.saturating_duration_since(r.at);
                if r.outcome.is_ok() {
                    age < ttl
                } else {
                    age < negative_ttl
                }
            }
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
        let trimmed = crate::address::strip_ip_brackets(host.trim());
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let key = trimmed.trim_end_matches('.').to_ascii_lowercase();
        if key.is_empty() {
            return Err(Error::InvalidEndpoint(host.to_owned()));
        }

        // The lookup runs in its own task; every waiter applies its own timeout, so a
        // short-timeout caller is never held hostage by (or cancels) another's lookup.
        let mut rx = self.entry_for(&key).rx.clone();
        let wait = async {
            match rx.wait_for(Option::is_some).await {
                Ok(r) => r.clone().ok_or(io::ErrorKind::Other),
                Err(_) => Err(io::ErrorKind::Interrupted),
            }
        };
        let resolved = match timeout {
            Some(t) => tokio::time::timeout(t, wait)
                .await
                .unwrap_or(Err(io::ErrorKind::TimedOut)),
            None => wait.await,
        }
        .map_err(|kind| Error::Io(io::Error::new(kind, format!("DNS lookup for {key} failed"))))?;
        match &resolved.outcome {
            Ok(ips) => Ok(ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect()),
            Err((kind, msg)) => Err(Error::Io(io::Error::new(*kind, msg.clone()))),
        }
    }

    async fn resolve(key: &str) -> LookupOutcome {
        let res = match tokio::time::timeout(LOOKUP_HARD_TIMEOUT, tokio::net::lookup_host((key, 0u16))).await {
            Ok(r) => r,
            Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut)),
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
        let (tx, rx) = watch::channel(None);
        let lookup_key = key.to_owned();
        tokio::spawn(async move {
            let outcome = Self::resolve(&lookup_key).await;
            let _ = tx.send(Some(Arc::new(Resolved {
                outcome,
                at: Instant::now(),
            })));
        });
        let entry = Arc::new(Entry { created: now, rx });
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

    #[test]
    fn brackets_are_only_stripped_in_pairs() {
        use crate::address::strip_ip_brackets;
        assert_eq!(strip_ip_brackets("[2001:db8::1]"), "2001:db8::1");
        assert_eq!(strip_ip_brackets("[::1"), "[::1");
        assert_eq!(strip_ip_brackets("::1]"), "::1]");
        assert_eq!(strip_ip_brackets("example.com"), "example.com");
    }

    #[tokio::test]
    async fn failure_ttl_counts_from_completion() {
        let cache = DnsCache::new(Duration::from_secs(60), Duration::from_millis(300), 8);
        let key = "neg-ttl.invalid";
        let started = Instant::now();
        let _ = cache.lookup(key, 1, None).await;
        let entry = cache.entries.lock().unwrap().get(key).map(Arc::clone).unwrap();
        let resolved = entry.rx.borrow().clone().unwrap();
        assert!(resolved.outcome.is_err());
        assert!(resolved.at >= started);
        assert!(entry.is_fresh(resolved.at, Duration::from_secs(60), Duration::from_millis(300)));
    }

    #[tokio::test]
    async fn waiter_timeout_does_not_cancel_shared_lookup() {
        let cache = Arc::new(DnsCache::default());
        // A zero timeout gives up immediately but the detached lookup still completes.
        let _ = cache.lookup("localhost", 1, Some(Duration::ZERO)).await;
        let full = cache.lookup("localhost", 2, Some(Duration::from_secs(5))).await.unwrap();
        assert!(full.iter().all(|a| a.port() == 2));
        assert_eq!(cache.len(), 1);
    }
}
