use crate::{Error, Result};
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};

/// Xray-core mKCP UDP packet header disguise (matching `finalmask/mkcp/header`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum MkcpHeader {
    #[default]
    None,
    Srtp,
    Utp,
    WechatVideo,
    Dtls,
    Wireguard,
    Dns { domain: String },
}

pub(crate) enum HeaderCodec {
    None,
    Srtp {
        header: u16,
        seq: AtomicU16,
    },
    Utp {
        conn_id: u16,
    },
    WechatVideo {
        sn: AtomicU32,
    },
    Dtls {
        epoch: u16,
        seq: AtomicU32,
        len: AtomicU16,
    },
    Wireguard,
    Dns {
        template: Vec<u8>,
        txid: AtomicU16,
    },
}

impl HeaderCodec {
    pub(crate) fn from_config(cfg: &MkcpHeader) -> Result<Self> {
        let mut rnd = [0u8; 8];
        getrandom::getrandom(&mut rnd)
            .map_err(|e| Error::InvalidConfig(format!("OS RNG failed for mKCP header: {e}")))?;
        let r0 = u16::from_be_bytes([rnd[0], rnd[1]]);
        let r1 = u16::from_be_bytes([rnd[2], rnd[3]]);
        let r2 = u32::from_be_bytes([rnd[4], rnd[5], rnd[6], rnd[7]]);

        Ok(match cfg {
            MkcpHeader::None => Self::None,
            MkcpHeader::Srtp => Self::Srtp {
                header: r0,
                seq: AtomicU16::new(r1),
            },
            MkcpHeader::Utp => Self::Utp { conn_id: r0 },
            MkcpHeader::WechatVideo => Self::WechatVideo {
                sn: AtomicU32::new(r2),
            },
            MkcpHeader::Dtls => Self::Dtls {
                epoch: r0,
                seq: AtomicU32::new(r2 & 0x00ff_ffff),
                len: AtomicU16::new((r1 % 50) + 17),
            },
            MkcpHeader::Wireguard => Self::Wireguard,
            MkcpHeader::Dns { domain } => Self::Dns {
                template: build_dns_header(domain)?,
                txid: AtomicU16::new(r0),
            },
        })
    }

    pub(crate) fn size(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Srtp { .. } | Self::Utp { .. } | Self::Wireguard => 4,
            Self::WechatVideo { .. } | Self::Dtls { .. } => 13,
            Self::Dns { template, .. } => template.len(),
        }
    }

    pub(crate) fn prepend(&self, payload: &[u8]) -> Vec<u8> {
        let sz = self.size();
        if sz == 0 {
            return payload.to_vec();
        }
        let mut out = vec![0u8; sz + payload.len()];
        match self {
            Self::None => {}
            Self::Srtp { header, seq } => {
                let n = seq.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
                out[0..2].copy_from_slice(&header.to_be_bytes());
                out[2..4].copy_from_slice(&n.to_be_bytes());
            }
            Self::Utp { conn_id } => {
                out[0..2].copy_from_slice(&conn_id.to_be_bytes());
                out[2] = 0x01;
                out[3] = 0x00;
            }
            Self::WechatVideo { sn } => {
                let n = sn.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
                out[0] = 0xa1;
                out[1] = 0x08;
                out[2..6].copy_from_slice(&n.to_be_bytes());
                out[6..13].copy_from_slice(&[0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
            }
            Self::Dtls { epoch, seq, len } => {
                let s = seq.fetch_add(1, Ordering::Relaxed);
                let l = loop {
                    let cur = len.load(Ordering::Relaxed);
                    let mut next = cur.wrapping_add(17);
                    if next > 100 {
                        next -= 50;
                    }
                    if len
                        .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
                        .is_ok()
                    {
                        break cur;
                    }
                };
                out[0] = 23;
                out[1] = 254;
                out[2] = 253;
                out[3..5].copy_from_slice(&epoch.to_be_bytes());
                out[5] = 0;
                out[6] = 0;
                out[7..11].copy_from_slice(&s.to_be_bytes());
                out[11..13].copy_from_slice(&l.to_be_bytes());
            }
            Self::Wireguard => {
                out[0..4].copy_from_slice(&[0x04, 0x00, 0x00, 0x00]);
            }
            Self::Dns { template, txid } => {
                out[..sz].copy_from_slice(template);
                let id = txid.fetch_add(1, Ordering::Relaxed);
                out[0..2].copy_from_slice(&id.to_be_bytes());
            }
        }
        out[sz..].copy_from_slice(payload);
        out
    }

    pub(crate) fn strip<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        let sz = self.size();
        if packet.len() < sz {
            return None;
        }
        Some(&packet[sz..])
    }
}

fn build_dns_header(domain: &str) -> Result<Vec<u8>> {
    if domain.is_empty() || domain.len() > 253 {
        return Err(Error::InvalidConfig("invalid DNS disguise domain".into()));
    }
    let mut header = Vec::with_capacity(16 + domain.len() + 2);
    header.extend_from_slice(&[
        0x00, 0x00, // Transaction ID
        0x01, 0x00, // Standard query
        0x00, 0x01, // Questions: 1
        0x00, 0x00, // Answer RRs
        0x00, 0x00, // Authority RRs
        0x00, 0x00, // Additional RRs
    ]);
    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(Error::InvalidConfig("invalid DNS disguise label".into()));
        }
        header.push(label.len() as u8);
        header.extend_from_slice(label.as_bytes());
    }
    header.push(0x00);
    header.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // Type A, Class IN
    Ok(header)
}
