//! The client of the HTTP/3 appearance: the one request that turns a connection
//! into a tunnel.

use super::H3ClientConfig;
use super::codec::{self, FRAME_DATA, FRAME_HEADERS, Fault, MAX_FIELD_SECTION};
use super::conn::{self, FrameReader, ReadFailure};
use crate::config::MAX_SERVER_SETTINGS;
use crate::keys::{ServerPublicKey, UserKey};
use crate::noise::{self, Binding, ClientHandshake};
use crate::{Error, Result, crypto};
use quinn::Connection;

/// The longest body of a response that is read: a message 2 is shorter.
const MAX_RESPONSE_BODY: usize = 4 << 10;
/// The most that is passed over in frames of unknown types.
const MAX_UNKNOWN_FRAME_BYTES: u64 = 16 << 10;

fn malformed(failure: ReadFailure) -> Error {
    match failure {
        ReadFailure::Gone => Error::Http3("the response ended early"),
        ReadFailure::Fault(Fault::Connection(_)) => Error::Http3("a frame is malformed"),
        ReadFailure::Fault(Fault::Stream(_)) => Error::Http3("the header section is malformed"),
    }
}

/// Authenticates on `connection`, whose TLS handshake is complete: posts message 1,
/// bound to this connection and the path, and reads message 2 from the response.
/// Returns the server's settings.
///
/// The unidirectional streams HTTP/3 needs are opened here and kept for as long as
/// the connection lives; the connection is the caller's to close when this fails.
pub(crate) async fn authenticate(
    connection: &Connection,
    server_public: &ServerPublicKey,
    user_key: &UserKey,
    client_hello: &[u8],
    config: &H3ClientConfig,
) -> Result<Vec<u8>> {
    let mut ekm = [0u8; 32];
    connection
        .export_keying_material(&mut ekm, noise::H3_EXPORTER_LABEL, b"")
        .map_err(|_| Error::Http3("no keying material from the TLS connection"))?;
    let _control = conn::start_streams(connection);

    let binding = Binding::H3 {
        ekm: &ekm,
        path: config.auth_path.as_bytes(),
    };
    let (handshake, message1) = ClientHandshake::start_with(
        server_public,
        user_key,
        0,
        binding,
        client_hello,
        crypto::random_array(),
    )?;

    let (mut send, mut recv) = connection.open_bi().await?;
    let length = message1.len().to_string();
    let mut request = codec::headers_frame(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", &config.server_name),
        (":path", &config.auth_path),
        ("content-type", "application/octet-stream"),
        ("content-length", &length),
    ]);
    request.extend_from_slice(&codec::frame_header(FRAME_DATA, message1.len() as u64));
    request.extend_from_slice(&message1);
    send.write_all(&request).await.map_err(|_| {
        connection
            .close_reason()
            .map_or(Error::TunnelClosed, Error::Connection)
    })?;
    let _ = send.finish();

    let mut reader = FrameReader::new(&mut recv);
    let mut unknown = MAX_UNKNOWN_FRAME_BYTES;
    let mut status = None;
    let mut body = Vec::new();
    while let Some(frame_type) = reader.varint().await.map_err(malformed)? {
        let len = reader
            .varint()
            .await
            .map_err(malformed)?
            .ok_or(Error::Http3("a frame is cut short"))?;
        match frame_type {
            FRAME_HEADERS if len > MAX_FIELD_SECTION as u64 => {
                return Err(Error::Http3("the header section is too long"));
            }
            FRAME_HEADERS => {
                let section = reader.bytes(len as usize).await.map_err(malformed)?;
                let fields = codec::decode_field_section(&section)
                    .map_err(|fault| malformed(fault.into()))?;
                // Trailers, if a server ever sent any, say nothing here.
                if status.is_none() {
                    let code = codec::parse_status(&fields).ok_or(Error::Http3("no status"))?;
                    if code != 200 {
                        return Err(Error::Refused(code));
                    }
                    status = Some(code);
                }
            }
            FRAME_DATA if status.is_none() => {
                return Err(Error::Http3("a body before the header section"));
            }
            FRAME_DATA => {
                // As a server counts them: a body may not come in frames without end.
                unknown = unknown
                    .checked_sub(2)
                    .ok_or(Error::Http3("too many frames"))?;
                if body.len() as u64 + len > MAX_RESPONSE_BODY as u64 {
                    return Err(Error::Http3("the body is too long"));
                }
                body.extend_from_slice(&reader.bytes(len as usize).await.map_err(malformed)?);
            }
            _ => {
                unknown = unknown
                    .checked_sub(len.saturating_add(2))
                    .ok_or(Error::Http3("too many frames of unknown types"))?;
                reader.skip(len).await.map_err(malformed)?;
            }
        }
    }
    if status.is_none() {
        return Err(Error::Http3("the response ended early"));
    }
    // Message 2 proves that the other end holds the server's key and saw message 1
    // on this very TLS connection.
    let (settings, _) = handshake.finish(&body)?;
    if settings.len() > MAX_SERVER_SETTINGS {
        return Err(Error::Http3("the server settings are too long"));
    }
    Ok(settings)
}
