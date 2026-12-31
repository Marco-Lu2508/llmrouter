//! Ausgehende WebSockets mit demselben Schutz wie `public::client`: Adresse prüfen, einmal auflösen, jede IP prüfen und
//! genau zu einer geprüften Adresse verbinden. `connect_async` löst selbst auf und wäre damit an der Prüfung vorbei.
use std::time::Duration;

use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::{Error as WsErr, handshake::client::Request, protocol::WebSocketConfig};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use super::public;

pub type Stream = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Warum es keine Verbindung gibt.
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    InvalidUrl,
    /// Ziel im gesperrten Netz oder Schema nicht erlaubt.
    Blocked,
    Timeout,
    Io,
    /// Der Dienst lehnt das Upgrade mit diesem HTTP-Status ab.
    Status(u16),
    Handshake,
}

/// Verbindet zu `req` (`ws://` oder `wss://`). Nachrichten und Frames sind auf `max` Bytes begrenzt.
pub async fn connect(req: Request, max: usize) -> Result<Stream, Failure> {
    let raw = req.uri().to_string();
    let http = match raw.split_once("://") {
        Some(("wss", rest)) => format!("https://{rest}"),
        Some(("ws", rest)) => format!("http://{rest}"),
        _ => return Err(Failure::InvalidUrl),
    };
    let url = url::Url::parse(&http).map_err(|_| Failure::InvalidUrl)?;
    public::check_url(&url).map_err(|_| Failure::Blocked)?;
    let host = url.host_str().ok_or(Failure::InvalidUrl)?;
    let port = url.port_or_known_default().ok_or(Failure::InvalidUrl)?;
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let addrs: Vec<std::net::SocketAddr> =
        tokio::time::timeout(Duration::from_secs(10), tokio::net::lookup_host((bare, port))).await.map_err(|_| Failure::Timeout)?.map_err(|_| Failure::Io)?.collect();
    let free = public::host_allowed(host);
    if addrs.iter().any(|a| !public::addr_ok(a.ip(), free)) {
        return Err(Failure::Blocked);
    }
    let tcp = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(addrs.as_slice())).await.map_err(|_| Failure::Timeout)?.map_err(|_| Failure::Io)?;
    let cfg = WebSocketConfig::default().max_message_size(Some(max)).max_frame_size(Some(max));
    match tokio::time::timeout(Duration::from_secs(15), tokio_tungstenite::client_async_tls_with_config(req, tcp, Some(cfg), None)).await {
        Err(_) => Err(Failure::Timeout),
        Ok(Ok((ws, _))) => Ok(ws),
        Ok(Err(WsErr::Http(r))) => Err(Failure::Status(r.status().as_u16())),
        Ok(Err(WsErr::Io(_))) => Err(Failure::Io),
        Ok(Err(_)) => Err(Failure::Handshake),
    }
}
