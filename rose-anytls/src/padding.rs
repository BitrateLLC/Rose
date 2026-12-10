use crate::{Error, Result};

/// Default AnyTLS padding scheme matching the official reference server.
pub const DEFAULT_PADDING_SCHEME: &str = "\
stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000";

/// Largest padding record size clients accept (sing-anytls `maxPaddingSize`).
pub const MAX_PADDING_SIZE: u64 = 1 << 20;

/// Checks one comma-separated item of a padding line: `c` or `min-max`.
///
/// Clients (sing-anytls) silently skip items outside these rules, so a scheme carrying them
/// would be pushed and then not applied. Refuse it here instead: the bounds may come in
/// either order, and after ordering `1 <= min <= max <= MAX_PADDING_SIZE`.
fn validate_padding_item(item: &str) -> Result<()> {
    if item == "c" {
        return Ok(());
    }
    let (min, max) = item.split_once('-').ok_or(Error::InvalidPaddingScheme)?;
    let min: u64 = min.parse().map_err(|_| Error::InvalidPaddingScheme)?;
    let max: u64 = max.parse().map_err(|_| Error::InvalidPaddingScheme)?;
    let (min, max) = if min > max { (max, min) } else { (min, max) };
    if min == 0 || max > MAX_PADDING_SIZE {
        return Err(Error::InvalidPaddingScheme);
    }
    Ok(())
}

/// Padding scheme pushed to AnyTLS clients when their `padding-md5` differs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaddingScheme {
    raw: String,
    md5_hex: String,
}

impl PaddingScheme {
    /// Creates and validates a padding scheme from its newline-separated text form.
    pub fn new(raw: impl Into<String>) -> Result<Self> {
        let normalized = raw
            .into()
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        if normalized.is_empty() || normalized.len() > u16::MAX as usize {
            return Err(Error::InvalidPaddingScheme);
        }
        let mut has_stop = false;
        for line in normalized.lines() {
            let (k, v) = line.split_once('=').ok_or(Error::InvalidPaddingScheme)?;
            if k == "stop" {
                let _: u32 = v.parse().map_err(|_| Error::InvalidPaddingScheme)?;
                has_stop = true;
            } else {
                // sing-anytls ignores keys that are not the canonical decimal form.
                let packet: u32 = k.parse().map_err(|_| Error::InvalidPaddingScheme)?;
                if packet.to_string() != k || v.is_empty() {
                    return Err(Error::InvalidPaddingScheme);
                }
                for item in v.split(',') {
                    validate_padding_item(item)?;
                }
            }
        }
        if !has_stop {
            return Err(Error::InvalidPaddingScheme);
        }
        let md5_hex = md5_hex(normalized.as_bytes());
        Ok(Self {
            raw: normalized,
            md5_hex,
        })
    }

    /// Creates a padding scheme from a slice of configuration lines.
    pub fn from_lines<S: AsRef<str>>(lines: &[S]) -> Result<Self> {
        let joined = lines
            .iter()
            .map(|s| s.as_ref())
            .collect::<Vec<_>>()
            .join("\n");
        Self::new(joined)
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.raw.as_bytes()
    }

    pub fn md5_hex(&self) -> &str {
        &self.md5_hex
    }
}

impl Default for PaddingScheme {
    fn default() -> Self {
        Self::new(DEFAULT_PADDING_SCHEME).expect("default padding scheme is valid")
    }
}

/// Pure-Rust RFC 1321 MD5 used solely for AnyTLS `padding-md5` negotiation.
pub(crate) fn md5(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }

        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

pub(crate) fn md5_hex(input: &[u8]) -> String {
    let digest = md5(input);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Items sing-anytls would silently skip are refused when the scheme is built.
    #[test]
    fn padding_items_follow_client_range_rules() {
        let scheme = |line: &str| PaddingScheme::new(format!("stop=8\n{line}"));
        for ok in [
            "0=30-30",
            "2=400-500,c,500-1000",
            "1=400-100",
            "3=1-1048576",
            "4=c",
        ] {
            assert!(scheme(ok).is_ok(), "{ok} must be accepted");
        }
        for bad in [
            "0=0-10",
            "0=10-0",
            "0=1-1048577",
            "0=-5-10",
            "0=10",
            "0=a-b",
            "0=10-20,",
            "0=10-20,x",
            "01=10-20",
            "+1=10-20",
        ] {
            assert!(
                matches!(scheme(bad), Err(Error::InvalidPaddingScheme)),
                "{bad} must be refused"
            );
        }
        assert!(PaddingScheme::new(DEFAULT_PADDING_SCHEME).is_ok());
    }

    #[test]
    fn md5_matches_rfc1321() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
    }
}
