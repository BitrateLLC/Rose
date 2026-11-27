use crate::{Error, Result};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

/// Simple CIDR IP address pool for RFC 9484 `connect-ip` client address assignment.
pub struct IpPool {
    inner: Mutex<PoolInner>,
}

enum PoolInner {
    V4 {
        base: u32,
        host_count: u32,
        next: u32,
        allocated: HashSet<u32>,
    },
    V6 {
        base: u128,
        host_count: u64,
        next: u64,
        allocated: HashSet<u128>,
    },
}

impl IpPool {
    /// Creates an IPv4 address pool from `(network_or_gateway_ip, prefix_len)` (e.g. `10.66.0.1`, `24`).
    pub fn new_v4(gateway: Ipv4Addr, prefix_len: u8) -> Result<Self> {
        if !(8..=30).contains(&prefix_len) {
            return Err(Error::InvalidConfig(
                "IPv4 pool prefix_len must be in 8..=30".into(),
            ));
        }
        let mask = !0u32 << (32 - prefix_len);
        let base = u32::from(gateway) & mask;
        let host_count = (1u32 << (32 - prefix_len)).saturating_sub(2); // skip network & broadcast
        let mut allocated = HashSet::new();
        allocated.insert(u32::from(gateway)); // reserve gateway IP
        Ok(Self {
            inner: Mutex::new(PoolInner::V4 {
                base,
                host_count,
                next: 1,
                allocated,
            }),
        })
    }

    /// Creates an IPv6 address pool from `(gateway_ip, prefix_len)` (e.g. `fd00::1`, `64`).
    pub fn new_v6(gateway: Ipv6Addr, prefix_len: u8) -> Result<Self> {
        if !(32..=126).contains(&prefix_len) {
            return Err(Error::InvalidConfig(
                "IPv6 pool prefix_len must be in 32..=126".into(),
            ));
        }
        let shift = 128 - prefix_len;
        let mask = if shift >= 128 { 0 } else { !0u128 << shift };
        let base = u128::from(gateway) & mask;
        let host_count = if shift >= 32 {
            1u64 << 20
        } else {
            (1u64 << shift).saturating_sub(2)
        };
        let mut allocated = HashSet::new();
        allocated.insert(u128::from(gateway));
        Ok(Self {
            inner: Mutex::new(PoolInner::V6 {
                base,
                host_count,
                next: 1,
                allocated,
            }),
        })
    }

    pub fn allocate(&self) -> Result<IpAddr> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match &mut *guard {
            PoolInner::V4 {
                base,
                host_count,
                next,
                allocated,
            } => {
                for _ in 0..*host_count {
                    let cand = *base + *next;
                    *next = if *next >= *host_count { 1 } else { *next + 1 };
                    if allocated.insert(cand) {
                        return Ok(IpAddr::V4(Ipv4Addr::from(cand)));
                    }
                }
                Err(Error::PoolExhausted)
            }
            PoolInner::V6 {
                base,
                host_count,
                next,
                allocated,
            } => {
                for _ in 0..*host_count {
                    let cand = *base + (*next as u128);
                    *next = if *next >= *host_count { 1 } else { *next + 1 };
                    if allocated.insert(cand) {
                        return Ok(IpAddr::V6(Ipv6Addr::from(cand)));
                    }
                }
                Err(Error::PoolExhausted)
            }
        }
    }

    pub fn release(&self, ip: IpAddr) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match (&mut *guard, ip) {
            (PoolInner::V4 { allocated, .. }, IpAddr::V4(v4)) => {
                allocated.remove(&u32::from(v4));
            }
            (PoolInner::V6 { allocated, .. }, IpAddr::V6(v6)) => {
                allocated.remove(&u128::from(v6));
            }
            _ => {}
        }
    }
}
