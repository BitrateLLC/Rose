use bytes::{BufMut, Bytes, BytesMut};

/// Encodes an unsigned integer as a Protobuf base-128 varint.
pub(crate) fn encode_varint(mut value: u64, out: &mut BytesMut) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
            out.put_u8(byte);
        } else {
            out.put_u8(byte);
            break;
        }
    }
}

/// Decodes a Protobuf base-128 varint from `buf`, returning `(value, bytes_consumed)`.
pub(crate) fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut value: u64 = 0;
    let mut shift: u32 = 0;
    for (idx, &b) in buf.iter().enumerate() {
        if shift >= 64 {
            return None;
        }
        value |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some((value, idx + 1));
        }
        shift += 7;
    }
    None
}

/// Encodes a single `Hunk` (`message Hunk { bytes data = 1; }`) into a 5-byte-prefixed gRPC frame.
pub fn encode_hunk_frame(data: &[u8]) -> Bytes {
    encode_multi_hunk_frame(&[data])
}

/// Encodes one or more byte slices as a `MultiHunk` (`repeated bytes data = 1;`) gRPC frame.
pub fn encode_multi_hunk_frame<T: AsRef<[u8]>>(chunks: &[T]) -> Bytes {
    let mut proto = BytesMut::new();
    for chunk in chunks {
        let slice = chunk.as_ref();
        if slice.is_empty() {
            continue;
        }
        // Field 1, wire type 2 (length-delimited): (1 << 3) | 2 = 0x0a
        proto.put_u8(0x0a);
        encode_varint(slice.len() as u64, &mut proto);
        proto.extend_from_slice(slice);
    }
    let mut frame = BytesMut::with_capacity(5 + proto.len());
    frame.put_u8(0); // uncompressed
    frame.put_u32(proto.len() as u32);
    frame.extend_from_slice(&proto);
    frame.freeze()
}

/// Decodes a Protobuf `Hunk` or `MultiHunk` payload (`field 1: bytes`), coalescing all
/// field-1 slices into a single `Bytes` buffer to prevent MultiHunk allocation amplification.
pub fn decode_hunk_coalesced(mut payload: &[u8]) -> std::result::Result<Bytes, &'static str> {
    let mut out = BytesMut::with_capacity(payload.len());
    while !payload.is_empty() {
        let (tag, consumed) = decode_varint(payload).ok_or("truncated protobuf tag")?;
        payload = &payload[consumed..];
        let field_number = tag >> 3;
        let wire_type = tag & 0x07;
        match wire_type {
            2 => {
                let (len, n) = decode_varint(payload).ok_or("truncated protobuf length")?;
                payload = &payload[n..];
                let len = usize::try_from(len).map_err(|_| "protobuf length overflow")?;
                if payload.len() < len {
                    return Err("truncated protobuf bytes field");
                }
                let data = &payload[..len];
                payload = &payload[len..];
                if field_number == 1 && !data.is_empty() {
                    out.extend_from_slice(data);
                }
            }
            0 => {
                let (_, n) = decode_varint(payload).ok_or("truncated protobuf varint")?;
                payload = &payload[n..];
            }
            1 => {
                if payload.len() < 8 {
                    return Err("truncated protobuf 64-bit field");
                }
                payload = &payload[8..];
            }
            5 => {
                if payload.len() < 4 {
                    return Err("truncated protobuf 32-bit field");
                }
                payload = &payload[4..];
            }
            _ => return Err("unsupported protobuf wire type"),
        }
    }
    Ok(out.freeze())
}

/// Decodes a Protobuf `Hunk` or `MultiHunk` payload (`field 1: bytes`), returning individual chunks.
pub fn decode_hunk_payload(payload: &[u8]) -> std::result::Result<Vec<Bytes>, &'static str> {
    let merged = decode_hunk_coalesced(payload)?;
    if merged.is_empty() {
        Ok(Vec::new())
    } else {
        Ok(vec![merged])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_hunk_and_multi_hunk() {
        let single = encode_hunk_frame(b"hello-grpc");
        assert_eq!(single[0], 0);
        let msg_len = u32::from_be_bytes([single[1], single[2], single[3], single[4]]) as usize;
        assert_eq!(msg_len, single.len() - 5);
        let decoded = decode_hunk_coalesced(&single[5..]).unwrap();
        assert_eq!(decoded, Bytes::from_static(b"hello-grpc"));

        let multi = encode_multi_hunk_frame(&[b"part1".as_slice(), b"part2".as_slice()]);
        let decoded_multi = decode_hunk_coalesced(&multi[5..]).unwrap();
        assert_eq!(decoded_multi, Bytes::from_static(b"part1part2"));
    }
}
