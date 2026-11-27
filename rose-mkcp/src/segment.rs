use bytes::Bytes;

pub(crate) const CMD_ACK: u8 = 0;
pub(crate) const CMD_DATA: u8 = 1;
pub(crate) const CMD_TERMINATE: u8 = 2;
pub(crate) const CMD_PING: u8 = 3;

pub(crate) const OPT_CLOSE: u8 = 1;
pub(crate) const DATA_SEGMENT_OVERHEAD: usize = 18;
pub(crate) const ACK_NUMBER_LIMIT: usize = 128;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Segment {
    Data {
        conv: u16,
        opt: u8,
        timestamp: u32,
        number: u32,
        sending_next: u32,
        payload: Bytes,
    },
    Ack {
        conv: u16,
        opt: u8,
        receiving_window: u32,
        receiving_next: u32,
        timestamp: u32,
        numbers: Vec<u32>,
    },
    Terminate {
        conv: u16,
        opt: u8,
        sending_next: u32,
        receiving_next: u32,
        peer_rto: u32,
    },
    Ping {
        conv: u16,
        opt: u8,
        sending_next: u32,
        receiving_next: u32,
        peer_rto: u32,
    },
}

impl Segment {
    pub(crate) fn conv(&self) -> u16 {
        match self {
            Self::Data { conv, .. }
            | Self::Ack { conv, .. }
            | Self::Terminate { conv, .. }
            | Self::Ping { conv, .. } => *conv,
        }
    }

    pub(crate) fn is_data(&self) -> bool {
        matches!(self, Self::Data { .. })
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Data {
                conv,
                opt,
                timestamp,
                number,
                sending_next,
                payload,
            } => {
                out.extend_from_slice(&conv.to_be_bytes());
                out.push(CMD_DATA);
                out.push(*opt);
                out.extend_from_slice(&timestamp.to_be_bytes());
                out.extend_from_slice(&number.to_be_bytes());
                out.extend_from_slice(&sending_next.to_be_bytes());
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                out.extend_from_slice(payload);
            }
            Self::Ack {
                conv,
                opt,
                receiving_window,
                receiving_next,
                timestamp,
                numbers,
            } => {
                let count = numbers.len().min(ACK_NUMBER_LIMIT);
                out.extend_from_slice(&conv.to_be_bytes());
                out.push(CMD_ACK);
                out.push(*opt);
                out.extend_from_slice(&receiving_window.to_be_bytes());
                out.extend_from_slice(&receiving_next.to_be_bytes());
                out.extend_from_slice(&timestamp.to_be_bytes());
                out.push(count as u8);
                for &num in &numbers[..count] {
                    out.extend_from_slice(&num.to_be_bytes());
                }
            }
            Self::Terminate {
                conv,
                opt,
                sending_next,
                receiving_next,
                peer_rto,
            } => {
                out.extend_from_slice(&conv.to_be_bytes());
                out.push(CMD_TERMINATE);
                out.push(*opt);
                out.extend_from_slice(&sending_next.to_be_bytes());
                out.extend_from_slice(&receiving_next.to_be_bytes());
                out.extend_from_slice(&peer_rto.to_be_bytes());
            }
            Self::Ping {
                conv,
                opt,
                sending_next,
                receiving_next,
                peer_rto,
            } => {
                out.extend_from_slice(&conv.to_be_bytes());
                out.push(CMD_PING);
                out.push(*opt);
                out.extend_from_slice(&sending_next.to_be_bytes());
                out.extend_from_slice(&receiving_next.to_be_bytes());
                out.extend_from_slice(&peer_rto.to_be_bytes());
            }
        }
    }
}

/// Parses packed Xray-core mKCP segments from one decrypted UDP packet, enforcing
/// `data_len <= max_data_len` and uniform `conv` across all segments in the packet.
pub(crate) fn parse_segments(mut buf: &[u8], max_data_len: usize) -> Vec<Segment> {
    let mut out = Vec::new();
    let mut expected_conv: Option<u16> = None;
    while buf.len() >= 4 {
        let conv = u16::from_be_bytes([buf[0], buf[1]]);
        if let Some(first) = expected_conv {
            if conv != first {
                break;
            }
        } else {
            expected_conv = Some(conv);
        }
        let cmd = buf[2];
        let opt = buf[3];
        buf = &buf[4..];
        match cmd {
            CMD_DATA => {
                if buf.len() < 14 {
                    break;
                }
                let timestamp = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                let number = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
                let sending_next = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                let data_len = u16::from_be_bytes([buf[12], buf[13]]) as usize;
                buf = &buf[14..];
                if data_len > max_data_len || buf.len() < data_len {
                    break;
                }
                let payload = Bytes::copy_from_slice(&buf[..data_len]);
                buf = &buf[data_len..];
                out.push(Segment::Data {
                    conv,
                    opt,
                    timestamp,
                    number,
                    sending_next,
                    payload,
                });
            }
            CMD_ACK => {
                if buf.len() < 13 {
                    break;
                }
                let receiving_window = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                let receiving_next = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
                let timestamp = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                let count = buf[12] as usize;
                buf = &buf[13..];
                if count > ACK_NUMBER_LIMIT || buf.len() < count * 4 {
                    break;
                }
                let mut numbers = Vec::with_capacity(count);
                for _ in 0..count {
                    numbers.push(u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]));
                    buf = &buf[4..];
                }
                out.push(Segment::Ack {
                    conv,
                    opt,
                    receiving_window,
                    receiving_next,
                    timestamp,
                    numbers,
                });
            }
            CMD_TERMINATE | CMD_PING => {
                if buf.len() < 12 {
                    break;
                }
                let sending_next = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                let receiving_next = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
                let peer_rto = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                buf = &buf[12..];
                if cmd == CMD_TERMINATE {
                    out.push(Segment::Terminate {
                        conv,
                        opt,
                        sending_next,
                        receiving_next,
                        peer_rto,
                    });
                } else {
                    out.push(Segment::Ping {
                        conv,
                        opt,
                        sending_next,
                        receiving_next,
                        peer_rto,
                    });
                }
            }
            _ => break,
        }
    }
    out
}
