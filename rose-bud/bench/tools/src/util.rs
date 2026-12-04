//! Small shared helpers: argument parsing, percentiles, clocks.

use std::collections::BTreeMap;
use std::net::{SocketAddr, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::time::Instant;

/// `--key value` / `--key=value` style arguments of one subcommand.
#[derive(Debug, Default)]
pub struct Args {
    values: BTreeMap<String, String>,
}

impl Args {
    /// Parses the arguments, accepting only the listed option names.
    pub fn parse<I: IntoIterator<Item = String>>(
        args: I,
        allowed: &[&str],
    ) -> Result<Self, String> {
        let mut values = BTreeMap::new();
        let mut iter = args.into_iter();
        while let Some(arg) = iter.next() {
            let Some(body) = arg.strip_prefix("--") else {
                return Err(format!("unexpected argument '{arg}'"));
            };
            let (key, value) = match body.split_once('=') {
                Some((k, v)) => (k.to_owned(), v.to_owned()),
                None => {
                    let v = iter
                        .next()
                        .ok_or_else(|| format!("missing value for --{body}"))?;
                    (body.to_owned(), v)
                }
            };
            if !allowed.contains(&key.as_str()) {
                return Err(format!(
                    "unknown option --{key} (allowed: {})",
                    allowed
                        .iter()
                        .map(|a| format!("--{a}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            values.insert(key, value);
        }
        Ok(Self { values })
    }

    /// Optional string option.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }

    /// Required string option.
    pub fn req(&self, key: &str) -> Result<&str, String> {
        self.get(key).ok_or_else(|| format!("--{key} is required"))
    }

    /// Numeric option with a default.
    pub fn num<T: std::str::FromStr>(&self, key: &str, default: T) -> Result<T, String> {
        match self.get(key) {
            None => Ok(default),
            Some(v) => v
                .parse::<T>()
                .map_err(|_| format!("invalid value for --{key}: '{v}'")),
        }
    }

    /// Optional socket address option.
    pub fn addr(&self, key: &str) -> Result<Option<SocketAddr>, String> {
        self.get(key).map(resolve).transpose()
    }
}

/// Resolves `host:port` to the first address.
pub fn resolve(s: &str) -> Result<SocketAddr, String> {
    s.to_socket_addrs()
        .map_err(|e| format!("cannot resolve '{s}': {e}"))?
        .next()
        .ok_or_else(|| format!("no address for '{s}'"))
}

/// Asks for a receive buffer of `bytes` on a socket (the kernel caps it at
/// `net.core.rmem_max`). The standard library has no setter for this option.
///
/// Probe replies can arrive in bursts of hundreds of datagrams when a tunnel
/// releases a backlog; with the default buffer the kernel would drop part of
/// such a burst before the reader runs, and the tool would report loss that
/// the tunnel did not cause.
pub fn set_recv_buffer(socket: &impl AsRawFd, bytes: usize) -> std::io::Result<()> {
    let value = bytes.min(libc::c_int::MAX as usize) as libc::c_int;
    // SAFETY: `value` outlives the call and its size is passed correctly;
    // the descriptor is valid for as long as `socket` is borrowed.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            std::ptr::from_ref(&value).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Receive buffer requested for UDP sockets of the tools.
pub const UDP_RECV_BUFFER: usize = 4 * 1024 * 1024;

/// Milliseconds elapsed since `since`, as a float.
pub fn ms_since(since: Instant) -> f64 {
    since.elapsed().as_secs_f64() * 1000.0
}

/// Linear-interpolated percentile (`q` in 0..=1) of an ascending-sorted slice.
pub fn percentile(sorted: &[f64], q: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let pos = q.clamp(0.0, 1.0) * (sorted.len() - 1) as f64;
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    let frac = pos - lo as f64;
    Some(sorted[lo] + (sorted[hi] - sorted[lo]) * frac)
}

/// Rounds to three decimals for compact JSON output.
pub fn r3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

/// Mean of a slice (`None` when empty).
pub fn mean(v: &[f64]) -> Option<f64> {
    if v.is_empty() {
        None
    } else {
        Some(v.iter().sum::<f64>() / v.len() as f64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles() {
        let v = [1.0, 2.0, 3.0, 4.0, 5.0];
        assert_eq!(percentile(&v, 0.5), Some(3.0));
        assert_eq!(percentile(&v, 0.0), Some(1.0));
        assert_eq!(percentile(&v, 1.0), Some(5.0));
        assert_eq!(percentile(&v, 0.9), Some(4.6));
        assert_eq!(percentile(&[], 0.5), None);
        assert_eq!(mean(&v), Some(3.0));
        assert_eq!(r3(1.23456), 1.235);
    }

    #[test]
    fn recv_buffer_can_be_raised() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        set_recv_buffer(&socket, 1 << 20).unwrap();
    }

    #[test]
    fn args() {
        let a = Args::parse(
            ["--target", "127.0.0.1:9", "--size=100"].map(String::from),
            &["target", "size", "pps"],
        )
        .unwrap();
        assert_eq!(a.req("target").unwrap(), "127.0.0.1:9");
        assert_eq!(a.num("size", 0usize).unwrap(), 100);
        assert_eq!(a.num("pps", 50u32).unwrap(), 50);
        assert!(a.req("nope").is_err());
        assert!(Args::parse(["--bogus", "1"].map(String::from), &["target"]).is_err());
        assert!(Args::parse(["--target"].map(String::from), &["target"]).is_err());
    }
}
