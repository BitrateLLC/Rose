use crate::conn::{spawn_kcp_session, ConnParams};
use crate::crypto::PacketCipher;
use crate::header::HeaderCodec;
use crate::segment::{parse_segments, Segment};
use crate::{Endpoint, Error, MkcpHeader, MkcpSecurity, MkcpStream, Result};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

const DEFAULT_MTU: usize = 1350;
const DEFAULT_TTI_MS: u64 = 20;
const DEFAULT_RCV_WND: u32 = 256;
const DEFAULT_SND_WND: u32 = 256;
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_MAX_SESSIONS: usize = 2048;

/// Configuration for [`MkcpServer`].
#[derive(Clone)]
pub struct MkcpConfig {
    pub listen: Endpoint,
    pub mtu: usize,
    pub tti: Duration,
    pub rcv_wnd: u32,
    pub snd_wnd: u32,
    pub security: MkcpSecurity,
    pub header: MkcpHeader,
    pub idle_timeout: Duration,
    pub max_sessions: usize,
}

impl MkcpConfig {
    pub fn new(listen: Endpoint) -> Self {
        Self {
            listen,
            mtu: DEFAULT_MTU,
            tti: Duration::from_millis(DEFAULT_TTI_MS),
            rcv_wnd: DEFAULT_RCV_WND,
            snd_wnd: DEFAULT_SND_WND,
            security: MkcpSecurity::Original,
            header: MkcpHeader::None,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            max_sessions: DEFAULT_MAX_SESSIONS,
        }
    }

    pub fn with_security(mut self, security: MkcpSecurity) -> Self {
        self.security = security;
        self
    }

    pub fn with_header(mut self, header: MkcpHeader) -> Self {
        self.header = header;
        self
    }
}

struct ServerState {
    listen: Endpoint,
    mtu: usize,
    tti: Duration,
    rcv_wnd: u32,
    snd_wnd: u32,
    cipher: Arc<PacketCipher>,
    header: Arc<HeaderCodec>,
    idle_timeout: Duration,
    max_sessions: usize,
}

/// 100% pure-Rust Xray-core compatible mKCP UDP stream transport server.
#[derive(Clone)]
pub struct MkcpServer {
    state: Arc<ServerState>,
}

impl MkcpServer {
    pub fn new(config: MkcpConfig) -> Result<Self> {
        let header = Arc::new(HeaderCodec::from_config(&config.header)?);
        let cipher = Arc::new(PacketCipher::from_security(&config.security));
        let min_mtu = 128 + header.size() + cipher.overhead();
        if config.mtu < min_mtu || config.mtu > 65_000 {
            return Err(Error::InvalidConfig(format!(
                "mtu {} out of valid range [{min_mtu}, 65000]",
                config.mtu
            )));
        }
        Ok(Self {
            state: Arc::new(ServerState {
                listen: config.listen,
                mtu: config.mtu - header.size() - cipher.overhead(),
                tti: config.tti.max(Duration::from_millis(10)),
                rcv_wnd: config.rcv_wnd.max(8),
                snd_wnd: config.snd_wnd.max(8),
                cipher,
                header,
                idle_timeout: config.idle_timeout,
                max_sessions: config.max_sessions.max(1),
            }),
        })
    }

    pub async fn run<F, Fut>(&self, handler: F) -> Result<()>
    where
        F: Fn(MkcpStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let sock =
            UdpSocket::bind((self.state.listen.host.as_str(), self.state.listen.port)).await?;
        self.serve_socket(Arc::new(sock), handler).await
    }

    pub async fn serve_socket<F, Fut>(&self, socket: Arc<UdpSocket>, handler: F) -> Result<()>
    where
        F: Fn(MkcpStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let handler = Arc::new(handler);
        let sessions: Arc<Mutex<HashMap<(SocketAddr, u16), (u64, mpsc::Sender<Vec<Segment>>)>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let mut next_gen: u64 = 1;

        let (udp_out_tx, mut udp_out_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(1024);
        let send_sock = Arc::clone(&socket);
        let cipher_out = Arc::clone(&self.state.cipher);
        let header_out = Arc::clone(&self.state.header);
        let writer_task = tokio::spawn(async move {
            while let Some((dst, raw_segs)) = udp_out_rx.recv().await {
                if let Some(sealed) = cipher_out.seal(&raw_segs) {
                    let wire = header_out.prepend(&sealed);
                    let _ = send_sock.send_to(&wire, dst).await;
                }
            }
        });

        let mut buf = vec![0u8; 65_535];
        let res = loop {
            let (n, peer) = match socket.recv_from(&mut buf).await {
                Ok(pair) => pair,
                Err(err) if is_transient_udp_error(&err) => continue,
                Err(err) => break Err(Error::Io(err)),
            };
            let Some(stripped) = self.state.header.strip(&buf[..n]) else {
                continue;
            };
            let Some(plain) = self.state.cipher.open(stripped) else {
                continue;
            };
            let segs = parse_segments(&plain);
            if segs.is_empty() {
                continue;
            }
            let conv = segs[0].conv();
            let key = (peer, conv);

            let tx = {
                let mut map = sessions.lock().unwrap_or_else(|e| e.into_inner());
                if let Some((_, existing)) = map.get(&key) {
                    Some(existing.clone())
                } else if segs[0].is_terminate() || map.len() >= self.state.max_sessions {
                    None
                } else {
                    let gen = next_gen;
                    next_gen = next_gen.wrapping_add(1).max(1);
                    let out_tx = udp_out_tx.clone();
                    let sessions_clone = Arc::clone(&sessions);
                    let (stream, seg_tx) = spawn_kcp_session(
                        ConnParams {
                            conv,
                            peer,
                            mtu: self.state.mtu,
                            tti: self.state.tti,
                            rcv_wnd: self.state.rcv_wnd,
                            snd_wnd: self.state.snd_wnd,
                            idle_timeout: self.state.idle_timeout,
                        },
                        move |dst, payload| {
                            let _ = out_tx.try_send((dst, payload));
                        },
                        move || {
                            let mut m = sessions_clone.lock().unwrap_or_else(|e| e.into_inner());
                            if m.get(&key).is_some_and(|(g, _)| *g == gen) {
                                m.remove(&key);
                            }
                        },
                    );
                    map.insert(key, (gen, seg_tx.clone()));
                    let h = Arc::clone(&handler);
                    tokio::spawn(async move {
                        h(stream).await;
                    });
                    Some(seg_tx)
                }
            };

            if let Some(tx) = tx {
                let _ = tx.try_send(segs);
            }
        };

        writer_task.abort();
        res
    }
}

fn is_transient_udp_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
    ) || matches!(err.raw_os_error(), Some(10054) | Some(10040))
}
