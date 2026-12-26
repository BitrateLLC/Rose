use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn hmac(key: &[u8]) -> HmacSha1 {
    HmacSha1::new(key)
}

/// Two ends that talk to each other; `wire` is what a transport moves at once.
fn pair(v3: bool, wire: usize) -> [ShadowTlsStream<tokio::io::DuplexStream>; 2] {
    let (a, b) = tokio::io::duplex(wire);
    let mode = |inbound: &[u8], outbound: &[u8]| match v3 {
        true => FrameMode::V3 {
            hmac_c: hmac(inbound),
            hmac_s: hmac(outbound),
        },
        false => FrameMode::V2PlainAppData,
    };
    [
        ShadowTlsStream::new(a, mode(b"up", b"down"), Vec::new(), Vec::new(), None, None, None),
        ShadowTlsStream::new(b, mode(b"down", b"up"), Vec::new(), Vec::new(), None, None, None),
    ]
}

#[tokio::test]
async fn long_transfers_survive_any_record_alignment() {
    let data: Vec<u8> = (0..400_000u32).map(|i| (i % 253) as u8).collect();
    // Transport sizes that split headers, tags and payloads, and that hold several records.
    for wire in [7, 1000, 16_389, 200_000] {
        for v3 in [false, true] {
            let sent = if wire == 7 { &data[..40_000] } else { &data[..] };
            let [mut near, mut far] = pair(v3, wire);
            let send = async {
                near.write_all(sent).await.unwrap();
                near.shutdown().await.unwrap();
            };
            let mut received = Vec::new();
            let (_, result) = tokio::join!(send, far.read_to_end(&mut received));
            result.unwrap();
            assert!(received == sent, "wire {wire} v3 {v3}");
        }
    }
}
