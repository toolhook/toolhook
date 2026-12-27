use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use quinn::{ClientConfig as QuinnClientConfig, Endpoint, TransportConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
};
use toolhook_wire::{
    read_frame_from_stream_with_policy, write_frame_to_stream, write_stream_ticket, Frame,
    FrameDirection, RelayEndpoint, QUIC_ALPN,
};

pub const HAPPY_EYEBALLS_FALLBACK_DELAY: Duration = Duration::from_millis(150);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    Quic,
    WebSocket,
}

pub struct FrameTunnelConn {
    pub kind: TransportKind,
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: mpsc::Receiver<Frame>,
}

#[derive(Debug)]
struct AcceptAnyCertForDev;

impl ServerCertVerifier for AcceptAnyCertForDev {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)]
fn build_quic_client_config(insecure_skip_tls_verify: bool) -> Result<QuinnClientConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut crypto = if insecure_skip_tls_verify {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertForDev))
            .with_no_client_auth()
    } else {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };
    crypto.alpn_protocols = vec![QUIC_ALPN.to_vec()];

    let quic_crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto).map_err(|e| e.to_string())?;
    let mut client_cfg = QuinnClientConfig::new(Arc::new(quic_crypto));
    let mut transport = TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(3)));
    transport.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
    client_cfg.transport_config(Arc::new(transport));
    Ok(client_cfg)
}

fn has_ambient_http_proxy() -> bool {
    ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"]
        .iter()
        .any(|k| {
            std::env::var(k)
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false)
        })
}

/// Concurrent TCP RTT probe for `region: auto` relay selection (TUN-05).
pub async fn probe_best_relay(relays: &[RelayEndpoint]) -> Option<RelayEndpoint> {
    if relays.is_empty() {
        return None;
    }
    if relays.len() == 1 {
        return Some(relays[0].clone());
    }
    let mut handles = Vec::with_capacity(relays.len());
    for relay in relays.iter().cloned() {
        handles.push(tokio::spawn(async move {
            let started = Instant::now();
            let host_port = relay
                .quic
                .clone()
                .or_else(|| {
                    relay
                        .wss
                        .strip_prefix("wss://")
                        .or_else(|| relay.wss.strip_prefix("ws://"))
                        .and_then(|s| s.split('/').next().map(str::to_owned))
                })
                .unwrap_or_default();
            let ok = timeout(
                Duration::from_millis(800),
                tokio::net::TcpStream::connect(&host_port),
            )
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false);
            let rtt = if ok {
                started.elapsed()
            } else {
                Duration::from_secs(60)
            };
            (rtt, relay)
        }));
    }
    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(item) = h.await {
            results.push(item);
        }
    }
    results.sort_by_key(|(rtt, _)| *rtt);
    results.into_iter().next().map(|(_, r)| r)
}

async fn dial_quic(
    quic_addr: &str,
    server_name: &str,
    ticket: &str,
    insecure_skip_tls_verify: bool,
) -> Result<FrameTunnelConn, String> {
    let remote: SocketAddr = tokio::net::lookup_host(quic_addr)
        .await
        .map_err(|e| format!("quic dns failed: {e}"))?
        .next()
        .ok_or_else(|| format!("quic address resolved empty: {quic_addr}"))?;
    let bind_addr: SocketAddr = if remote.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };

    let mut endpoint = Endpoint::client(bind_addr).map_err(|e| format!("quic bind: {e}"))?;
    endpoint.set_default_client_config(build_quic_client_config(insecure_skip_tls_verify)?);

    let connecting = endpoint
        .connect(remote, server_name)
        .map_err(|e| format!("quic connect: {e}"))?;
    let connection = timeout(Duration::from_secs(3), connecting)
        .await
        .map_err(|_| "quic handshake timed out".to_owned())?
        .map_err(|e| format!("quic handshake error: {e}"))?;

    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .map_err(|e| format!("quic open_bi: {e}"))?;
    write_stream_ticket(&mut send, ticket)
        .await
        .map_err(|e| format!("quic send ticket: {e}"))?;

    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
    let (in_tx, in_rx) = mpsc::channel::<Frame>(64);

    tokio::spawn(async move {
        while let Some(bytes) = out_rx.recv().await {
            if write_frame_to_stream(&mut send, &bytes).await.is_err() {
                break;
            }
        }
        let _ = send.finish();
    });

    tokio::spawn(async move {
        // Keep endpoint alive for the duration of the receive loop
        let _ep = endpoint;
        let _conn = connection;
        while let Ok(Some(frame)) =
            read_frame_from_stream_with_policy(&mut recv, FrameDirection::CloudToEdge, true).await
        {
            if in_tx.send(frame).await.is_err() {
                break;
            }
        }
    });

    Ok(FrameTunnelConn {
        kind: TransportKind::Quic,
        tx: out_tx,
        rx: in_rx,
    })
}

async fn dial_websocket(ws_url: &str, ticket: &str) -> Result<FrameTunnelConn, String> {
    let mut req = ws_url
        .into_client_request()
        .map_err(|e| format!("invalid relay ws url: {e}"))?;
    req.headers_mut().insert(
        "Authorization",
        format!("Bearer {ticket}")
            .parse()
            .map_err(|e| format!("invalid ticket header: {e}"))?,
    );

    let (ws_stream, _) = timeout(Duration::from_secs(5), connect_async(req))
        .await
        .map_err(|_| "websocket connect timed out".to_owned())?
        .map_err(|e| format!("websocket connect failed: {e}"))?;
    let (mut ws_write, mut ws_read) = ws_stream.split();

    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
    let (in_tx, in_rx) = mpsc::channel::<Frame>(64);

    tokio::spawn(async move {
        while let Some(bytes) = out_rx.recv().await {
            if ws_write.send(Message::Binary(bytes.into())).await.is_err() {
                break;
            }
        }
        let _ = ws_write.close().await;
    });

    tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_read.next().await {
            let Message::Binary(bin) = msg else {
                if matches!(msg, Message::Close(_)) {
                    break;
                }
                continue;
            };
            let Ok(frame) = Frame::decode_with_policy(&bin, FrameDirection::CloudToEdge, true)
            else {
                break;
            };
            if in_tx.send(frame).await.is_err() {
                break;
            }
        }
    });

    Ok(FrameTunnelConn {
        kind: TransportKind::WebSocket,
        tx: out_tx,
        rx: in_rx,
    })
}

/// Happy Eyeballs dual-stack dialer: races QUIC (UDP) with 150ms fallback to WebSocket (TCP).
pub async fn connect_dual_stack(
    quic_addr: Option<&str>,
    quic_server_name: &str,
    ws_url: &str,
    ticket: &str,
    insecure_skip_tls_verify: bool,
) -> Result<FrameTunnelConn, String> {
    if has_ambient_http_proxy() || quic_addr.is_none() {
        return dial_websocket(ws_url, ticket).await;
    }

    let q_addr = quic_addr.unwrap().to_owned();
    let q_sni = quic_server_name.to_owned();
    let q_ticket = ticket.to_owned();
    let w_url = ws_url.to_owned();
    let w_ticket = ticket.to_owned();

    let quic_fut = dial_quic(&q_addr, &q_sni, &q_ticket, insecure_skip_tls_verify);
    tokio::pin!(quic_fut);

    // Give QUIC a 150ms head start; fall back to WebSocket on error or timeout.
    tokio::select! {
        res = &mut quic_fut => {
            if let Ok(conn) = res {
                return Ok(conn);
            }
            dial_websocket(&w_url, &w_ticket).await
        }
        _ = tokio::time::sleep(HAPPY_EYEBALLS_FALLBACK_DELAY) => {
            let ws_fut = dial_websocket(&w_url, &w_ticket);
            tokio::pin!(ws_fut);
            tokio::select! {
                res = &mut quic_fut => match res {
                    Ok(conn) => Ok(conn),
                    Err(_) => ws_fut.await,
                },
                res = &mut ws_fut => res,
            }
        }
    }
}

/// Order relays for `preferred_region`:
/// - `None` or `"auto"`: concurrently probes TCP RTT (600ms timeout) and sorts fastest-first.
/// - Explicit region (e.g. `"us-east"`, `"us-west"`, `"eu-central"`): matching region first
///   (by priority), followed by remaining regions as automatic failover standbys.
pub async fn order_relays_for_region(
    relays: &[RelayEndpoint],
    preferred_region: Option<&str>,
) -> Vec<RelayEndpoint> {
    if relays.is_empty() {
        return Vec::new();
    }
    let pref = preferred_region
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    if let Some(region) = pref.as_deref().filter(|r| *r != "auto") {
        let mut primary: Vec<RelayEndpoint> = relays
            .iter()
            .filter(|r| r.region.eq_ignore_ascii_case(region))
            .cloned()
            .collect();
        let mut standby: Vec<RelayEndpoint> = relays
            .iter()
            .filter(|r| !r.region.eq_ignore_ascii_case(region))
            .cloned()
            .collect();
        primary.sort_by_key(|r| r.priority);
        standby.sort_by_key(|r| r.priority);
        primary.extend(standby);
        return primary;
    }

    let mut handles = Vec::with_capacity(relays.len());
    for relay in relays.iter().cloned() {
        handles.push(tokio::spawn(async move {
            let started = Instant::now();
            let host_port = relay
                .quic
                .clone()
                .or_else(|| {
                    relay
                        .wss
                        .strip_prefix("wss://")
                        .or_else(|| relay.wss.strip_prefix("ws://"))
                        .and_then(|s| s.split('/').next().map(str::to_owned))
                })
                .unwrap_or_default();
            let ok = timeout(
                Duration::from_millis(600),
                tokio::net::TcpStream::connect(&host_port),
            )
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false);
            let rtt = if ok {
                started.elapsed()
            } else {
                Duration::from_secs(60)
            };
            (rtt, relay.priority, relay)
        }));
    }
    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(item) = h.await {
            results.push(item);
        }
    }
    results.sort_by_key(|(rtt, prio, _)| (*rtt, *prio));
    results.into_iter().map(|(_, _, r)| r).collect()
}

/// Connect through ordered multi-region relays, automatically failing over to the next
/// healthy Data Plane endpoint if the primary relay is unreachable (`HA-04`, `<10s` SLA).
pub async fn connect_ordered_relays(
    relays: &[RelayEndpoint],
    preferred_region: Option<&str>,
    ticket: &str,
    insecure_skip_tls_verify: bool,
) -> Result<(RelayEndpoint, FrameTunnelConn), String> {
    let ordered = order_relays_for_region(relays, preferred_region).await;
    if ordered.is_empty() {
        return Err("no relay endpoints configured".into());
    }
    let mut last_err = String::new();
    for relay in ordered {
        let sni = relay
            .quic
            .as_deref()
            .and_then(|hp| hp.split(':').next())
            .unwrap_or("dp1.us-east.toolhook.dev");
        match connect_dual_stack(
            relay.quic.as_deref(),
            sni,
            &relay.wss,
            ticket,
            insecure_skip_tls_verify,
        )
        .await
        {
            Ok(conn) => return Ok((relay, conn)),
            Err(e) => last_err = format!("{} ({}): {e}", relay.id, relay.region),
        }
    }
    Err(format!("all relays failed; last error: {last_err}"))
}
