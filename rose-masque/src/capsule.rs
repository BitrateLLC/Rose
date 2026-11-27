//! RFC 9297 & RFC 9484 HTTP Capsule codec (`DATAGRAM`, `ADDRESS_ASSIGN`,
//! `ADDRESS_REQUEST`, `ROUTE_ADVERTISEMENT`).

use crate::h3::{decode_varint, encode_varint};
use crate::{Error, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(crate) const CAPSULE_DATAGRAM: u64 = 0x00;
pub(crate) const CAPSULE_ADDRESS_ASSIGN: u64 = 0x01;
pub(crate) const CAPSULE_ADDRESS_REQUEST: u64 = 0x02;
pub(crate) const CAPSULE_ROUTE_ADVERTISEMENT: u64 = 0x03;

const MAX_ITEMS_PER_CAPSULE: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssignedAddress {
    pub request_id: u64,
    pub ip: IpAddr,
    pub prefix_len: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IpRoute {
    pub start_ip: IpAddr,
    pub end_ip: IpAddr,
    /// IP protocol number (`0` = all protocols).
    pub ip_protocol: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Capsule {
    Datagram { context_id: u64, payload: Vec<u8> },
    AddressAssign(Vec<AssignedAddress>),
    AddressRequest(Vec<AssignedAddress>),
    RouteAdvertisement(Vec<IpRoute>),
    Unknown { capsule_type: u64, payload: Vec<u8> },
}

impl Capsule {
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        let ctype = match self {
            Self::Datagram {
                context_id,
                payload,
            } => {
                encode_varint(*context_id, &mut body);
                body.extend_from_slice(payload);
                CAPSULE_DATAGRAM
            }
            Self::AddressAssign(addrs) => {
                for a in addrs {
                    encode_assigned_addr(a, &mut body);
                }
                CAPSULE_ADDRESS_ASSIGN
            }
            Self::AddressRequest(addrs) => {
                for a in addrs {
                    encode_assigned_addr(a, &mut body);
                }
                CAPSULE_ADDRESS_REQUEST
            }
            Self::RouteAdvertisement(routes) => {
                for r in routes {
                    match (r.start_ip, r.end_ip) {
                        (IpAddr::V4(s), IpAddr::V4(e)) => {
                            body.push(4);
                            body.extend_from_slice(&s.octets());
                            body.extend_from_slice(&e.octets());
                            body.push(r.ip_protocol);
                        }
                        (IpAddr::V6(s), IpAddr::V6(e)) => {
                            body.push(6);
                            body.extend_from_slice(&s.octets());
                            body.extend_from_slice(&e.octets());
                            body.push(r.ip_protocol);
                        }
                        _ => continue,
                    }
                }
                CAPSULE_ROUTE_ADVERTISEMENT
            }
            Self::Unknown {
                capsule_type,
                payload,
            } => {
                body.extend_from_slice(payload);
                *capsule_type
            }
        };
        let mut out = Vec::with_capacity(16 + body.len());
        encode_varint(ctype, &mut out);
        encode_varint(body.len() as u64, &mut out);
        out.extend_from_slice(&body);
        out
    }

    pub fn decode(raw: &[u8]) -> Result<(Self, usize)> {
        let (ctype, n1) = decode_varint(raw)
            .ok_or_else(|| Error::Capsule("truncated capsule type".into()))?;
        let (len_u64, n2) = decode_varint(&raw[n1..])
            .ok_or_else(|| Error::Capsule("truncated capsule length".into()))?;
        let len = usize::try_from(len_u64)
            .map_err(|_| Error::Capsule("capsule length overflow".into()))?;
        let body_start = n1 + n2;
        let body_end = body_start
            .checked_add(len)
            .ok_or_else(|| Error::Capsule("capsule offset overflow".into()))?;
        if body_end > raw.len() {
            return Err(Error::Capsule("truncated capsule body".into()));
        }
        let body = &raw[body_start..body_end];
        let cap = match ctype {
            CAPSULE_DATAGRAM => {
                let (context_id, cn) = decode_varint(body)
                    .ok_or_else(|| Error::Capsule("truncated datagram context_id".into()))?;
                Self::Datagram {
                    context_id,
                    payload: body[cn..].to_vec(),
                }
            }
            CAPSULE_ADDRESS_ASSIGN => Self::AddressAssign(decode_addr_list(body, false)?),
            CAPSULE_ADDRESS_REQUEST => Self::AddressRequest(decode_addr_list(body, true)?),
            CAPSULE_ROUTE_ADVERTISEMENT => Self::RouteAdvertisement(decode_route_list(body)?),
            other => Self::Unknown {
                capsule_type: other,
                payload: body.to_vec(),
            },
        };
        Ok((cap, body_end))
    }
}

fn encode_assigned_addr(a: &AssignedAddress, out: &mut Vec<u8>) {
    encode_varint(a.request_id, out);
    match a.ip {
        IpAddr::V4(v4) => {
            out.push(4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.push(a.prefix_len);
}

fn decode_addr_list(mut body: &[u8], require_nonzero_req_id: bool) -> Result<Vec<AssignedAddress>> {
    let mut out = Vec::new();
    while !body.is_empty() {
        if out.len() >= MAX_ITEMS_PER_CAPSULE {
            return Err(Error::Capsule("too many addresses in capsule".into()));
        }
        let (request_id, n) = decode_varint(body)
            .ok_or_else(|| Error::Capsule("truncated request_id".into()))?;
        if require_nonzero_req_id && request_id == 0 {
            return Err(Error::Capsule("ADDRESS_REQUEST request_id must be non-zero".into()));
        }
        body = &body[n..];
        let ver = *body
            .first()
            .ok_or_else(|| Error::Capsule("truncated ip version".into()))?;
        body = &body[1..];
        let (ip, max_bits) = match ver {
            4 => {
                if body.len() < 5 {
                    return Err(Error::Capsule("truncated ipv4 address".into()));
                }
                let v4 = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
                body = &body[4..];
                (IpAddr::V4(v4), 32u8)
            }
            6 => {
                if body.len() < 17 {
                    return Err(Error::Capsule("truncated ipv6 address".into()));
                }
                let mut octs = [0u8; 16];
                octs.copy_from_slice(&body[..16]);
                body = &body[16..];
                (IpAddr::V6(Ipv6Addr::from(octs)), 128u8)
            }
            _ => return Err(Error::Capsule(format!("invalid ip version {ver}"))),
        };
        let prefix_len = body[0];
        body = &body[1..];
        if prefix_len > max_bits {
            return Err(Error::Capsule("prefix length exceeds address width".into()));
        }
        out.push(AssignedAddress {
            request_id,
            ip,
            prefix_len,
        });
    }
    Ok(out)
}

fn decode_route_list(mut body: &[u8]) -> Result<Vec<IpRoute>> {
    let mut out = Vec::new();
    while !body.is_empty() {
        if out.len() >= MAX_ITEMS_PER_CAPSULE {
            return Err(Error::Capsule("too many routes in capsule".into()));
        }
        let ver = body[0];
        body = &body[1..];
        match ver {
            4 => {
                if body.len() < 9 {
                    return Err(Error::Capsule("truncated ipv4 route".into()));
                }
                let s = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
                let e = Ipv4Addr::new(body[4], body[5], body[6], body[7]);
                let proto = body[8];
                body = &body[9..];
                out.push(IpRoute {
                    start_ip: IpAddr::V4(s),
                    end_ip: IpAddr::V4(e),
                    ip_protocol: proto,
                });
            }
            6 => {
                if body.len() < 33 {
                    return Err(Error::Capsule("truncated ipv6 route".into()));
                }
                let mut s = [0u8; 16];
                let mut e = [0u8; 16];
                s.copy_from_slice(&body[..16]);
                e.copy_from_slice(&body[16..32]);
                let proto = body[32];
                body = &body[33..];
                out.push(IpRoute {
                    start_ip: IpAddr::V6(Ipv6Addr::from(s)),
                    end_ip: IpAddr::V6(Ipv6Addr::from(e)),
                    ip_protocol: proto,
                });
            }
            _ => return Err(Error::Capsule(format!("invalid route ip version {ver}"))),
        }
    }
    Ok(out)
}
