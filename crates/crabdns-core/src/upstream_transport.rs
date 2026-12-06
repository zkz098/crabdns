use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::{Buf, Bytes};
use quinn::crypto::rustls::QuicClientConfig;
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig as RustlsClientConfig, RootCertStore};

use crate::error::{CoreError, Result};
pub use crate::upstream_health::UpstreamStatus;
use crate::upstream_mux_pool::{
    CONN_POOL_IDLE_TTL, CONN_POOL_MAX_IDLE, MuxCheckoutGuard, QUIC_KEEP_ALIVE_INTERVAL,
    pooled_attempt_timeout,
};
pub(crate) use crate::upstream_mux_pool::{
    ConnPool, H3Session, MuxConnPool, SharedQuicEndpoints, read_tcp_framed, send_tcp_framed,
    tcp_roundtrip,
};

#[derive(Debug, Clone)]
pub enum UpstreamEndpoint {
    Udp(SocketAddr),
    Tcp(SocketAddr),
    Dot {
        addr: String,
        server_name: String,
    },
    Doh {
        url: String,
    },
    Doq {
        addr: String,
        server_name: String,
    },
    Doh3 {
        url: String,
        host: String,
        port: u16,
    },
}

impl UpstreamEndpoint {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix("udp://") {
            let addr = parse_socket_addr(rest, 53)?;
            return Ok(Self::Udp(addr));
        }
        if let Some(rest) = trimmed.strip_prefix("tcp://") {
            let addr = parse_socket_addr(rest, 53)?;
            return Ok(Self::Tcp(addr));
        }
        if let Some(rest) = trimmed.strip_prefix("tls://") {
            let (host, port) = split_host_port(rest, 853);
            return Ok(Self::Dot {
                addr: format!("{host}:{port}"),
                server_name: host,
            });
        }
        if let Some(rest) = trimmed.strip_prefix("quic://") {
            let (host, port) = split_host_port(rest, 853);
            return Ok(Self::Doq {
                addr: format!("{host}:{port}"),
                server_name: host,
            });
        }
        if let Some(rest) = trimmed.strip_prefix("h3://") {
            let (url, host, port) = parse_h3_url(rest)?;
            return Ok(Self::Doh3 { url, host, port });
        }
        if trimmed.starts_with("https://") {
            return Ok(Self::Doh {
                url: trimmed.to_string(),
            });
        }

        let addr = parse_socket_addr(trimmed, 53)?;
        Ok(Self::Udp(addr))
    }
}

pub(crate) fn endpoint_label(endpoint: &UpstreamEndpoint) -> String {
    match endpoint {
        UpstreamEndpoint::Udp(addr) => format!("udp://{addr}"),
        UpstreamEndpoint::Tcp(addr) => format!("tcp://{addr}"),
        UpstreamEndpoint::Dot { addr, .. } => format!("tls://{addr}"),
        UpstreamEndpoint::Doh { url } => url.clone(),
        UpstreamEndpoint::Doq { addr, .. } => format!("quic://{addr}"),
        UpstreamEndpoint::Doh3 { url, .. } => url.replacen("https://", "h3://", 1),
    }
}

pub(crate) fn parse_socket_addr(input: &str, default_port: u16) -> Result<SocketAddr> {
    if let Ok(addr) = input.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(ip) = input.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    Err(CoreError::Config(format!(
        "invalid upstream socket address: {input}"
    )))
}

pub(crate) fn split_host_port(input: &str, default_port: u16) -> (String, u16) {
    if let Some((host, port_str)) = input.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return (host.to_string(), port);
    }
    if let Some(rest) = input.strip_prefix('[')
        && let Some((ipv6, suffix)) = rest.split_once(']')
    {
        if let Some(port_str) = suffix.strip_prefix(':')
            && let Ok(port) = port_str.parse::<u16>()
        {
            return (ipv6.to_string(), port);
        }
        return (ipv6.to_string(), default_port);
    }
    (input.to_string(), default_port)
}

pub(crate) fn parse_h3_url(rest: &str) -> Result<(String, String, u16)> {
    let (authority, path) = match rest.find(['/', '?']) {
        Some(idx) => {
            let (auth, tail) = rest.split_at(idx);
            let p = if tail.starts_with('?') {
                format!("/dns-query{tail}")
            } else {
                tail.to_string()
            };
            (auth, p)
        }
        None => (rest, "/dns-query".to_string()),
    };
    if authority.is_empty() {
        return Err(CoreError::Config(
            "empty host in h3:// upstream".to_string(),
        ));
    }
    let (host, port) = split_host_port(authority, 443);
    let uri = format!("https://{authority}{path}");
    Ok((uri, host, port))
}

const UDP_SOCKET_POOL_MAX_IDLE: usize = 128;
const MAX_POOLED_RETRIES: usize = 2;
const MAX_DOH_RESPONSE_BYTES: usize = 65_535;
const TCP_KEEPALIVE_TIME: Duration = Duration::from_secs(15);
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);
const HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Default)]
pub(crate) struct UdpSocketPool {
    sockets: std::sync::Mutex<Vec<UdpSocket>>,
}

impl UdpSocketPool {
    fn pop(&self) -> Option<UdpSocket> {
        self.sockets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop()
    }

    fn put(&self, sock: UdpSocket) {
        let mut guard = self
            .sockets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() < UDP_SOCKET_POOL_MAX_IDLE {
            guard.push(sock);
        }
    }
}

pub(crate) fn tx_id_matches(query: &[u8], resp: &[u8]) -> bool {
    query.len() >= 2 && resp.len() >= 2 && query[0..2] == resp[0..2]
}

pub(crate) fn is_udp_truncated(resp: &[u8]) -> bool {
    resp.len() >= 12 && (resp[2] & 0x02) != 0
}

async fn bind_connected_udp(addr: SocketAddr) -> Result<UdpSocket> {
    let bind_addr = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(addr).await?;
    Ok(sock)
}

async fn udp_roundtrip(socket: &UdpSocket, query_wire: &[u8]) -> Result<Vec<u8>> {
    socket.send(query_wire).await?;
    let mut buf = vec![0_u8; 4096];
    let n = socket.recv(&mut buf).await?;
    buf.truncate(n);
    Ok(buf)
}

pub(crate) async fn exchange_udp(
    addr: SocketAddr,
    pool: &UdpSocketPool,
    query_wire: &[u8],
) -> Result<Vec<u8>> {
    if let Some(sock) = pool.pop()
        && let Ok(resp) = udp_roundtrip(&sock, query_wire).await
        && tx_id_matches(query_wire, &resp)
    {
        pool.put(sock);
        return Ok(resp);
    }

    let fresh = bind_connected_udp(addr).await?;
    let resp = udp_roundtrip(&fresh, query_wire).await?;
    if !tx_id_matches(query_wire, &resp) {
        return Err(CoreError::Upstream(
            "UDP DNS response transaction ID mismatch".to_string(),
        ));
    }
    pool.put(fresh);
    Ok(resp)
}

fn configure_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_TIME)
        .with_interval(TCP_KEEPALIVE_INTERVAL);
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive);
}

pub(crate) async fn exchange_tcp(addr: SocketAddr, query_wire: &[u8]) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect(addr).await?;
    configure_tcp_stream(&stream);
    tcp_roundtrip(&mut stream, query_wire).await
}

pub(crate) async fn exchange_tcp_pooled(
    addr: SocketAddr,
    pool: &ConnPool<TcpStream>,
    query_wire: &[u8],
) -> Result<Vec<u8>> {
    for _ in 0..MAX_POOLED_RETRIES {
        let Some((mut stream, created_at)) = pool.pop_fresh() else {
            break;
        };
        if let Ok(resp) = tcp_roundtrip(&mut stream, query_wire).await
            && tx_id_matches(query_wire, &resp)
        {
            pool.put_with_created(stream, created_at);
            return Ok(resp);
        }
    }

    let mut stream = TcpStream::connect(addr).await?;
    configure_tcp_stream(&stream);
    let resp = tcp_roundtrip(&mut stream, query_wire).await?;
    if !tx_id_matches(query_wire, &resp) {
        return Err(CoreError::Upstream(
            "TCP DNS response transaction ID mismatch".to_string(),
        ));
    }
    pool.put(stream);
    Ok(resp)
}

pub(crate) async fn try_exchange_dot_pooled(
    pool: &ConnPool<TlsStream<TcpStream>>,
    query_wire: &[u8],
    timeout: Duration,
) -> Option<Vec<u8>> {
    let attempt_timeout = pooled_attempt_timeout(timeout);
    for _ in 0..MAX_POOLED_RETRIES {
        let (mut tls_stream, created_at) = pool.pop_fresh()?;
        match tokio::time::timeout(attempt_timeout, tcp_roundtrip(&mut tls_stream, query_wire))
            .await
        {
            Ok(Ok(resp)) if tx_id_matches(query_wire, &resp) => {
                pool.put_with_created(tls_stream, created_at);
                return Some(resp);
            }
            Ok(Ok(_) | Err(_)) => {
                // Drop stale/mismatched stream and try another pooled connection if available.
            }
            Err(_) => {
                // Drop stalled half-open stream and rebuild immediately.
                return None;
            }
        }
    }
    None
}

pub(crate) async fn exchange_dot_addrs(
    connector: &TlsConnector,
    addrs: &[SocketAddr],
    pool: &ConnPool<TlsStream<TcpStream>>,
    server_name: &str,
    query_wire: &[u8],
) -> Result<Vec<u8>> {
    let stream = TcpStream::connect(addrs).await?;
    configure_tcp_stream(&stream);
    let clean_sni = server_name.trim_start_matches('[').trim_end_matches(']');
    let name = ServerName::try_from(clean_sni.to_string())
        .map_err(|e| CoreError::Upstream(format!("invalid TLS server name: {e}")))?;
    let mut tls_stream = connector
        .connect(name, stream)
        .await
        .map_err(|e| CoreError::Upstream(format!("TLS handshake failed: {e}")))?;
    let resp = tcp_roundtrip(&mut tls_stream, query_wire).await?;
    if !tx_id_matches(query_wire, &resp) {
        return Err(CoreError::Upstream(
            "DoT DNS response transaction ID mismatch".to_string(),
        ));
    }
    pool.put(tls_stream);
    Ok(resp)
}

pub(crate) fn build_doh_http_client(
    timeout: Duration,
    dns_resolver: Option<Arc<dyn reqwest::dns::Resolve>>,
) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout)
        .pool_idle_timeout(Some(CONN_POOL_IDLE_TTL))
        .pool_max_idle_per_host(CONN_POOL_MAX_IDLE)
        .http2_keep_alive_interval(Some(HTTP2_KEEP_ALIVE_INTERVAL))
        .http2_keep_alive_timeout(HTTP2_KEEP_ALIVE_TIMEOUT)
        .http2_keep_alive_while_idle(true);
    if let Some(resolver) = dns_resolver {
        builder = builder.dns_resolver(resolver);
    }
    builder
        .build()
        .map_err(|e| CoreError::Upstream(e.to_string()))
}

async fn send_doh_post(
    client: &reqwest::Client,
    url: &str,
    query_wire: &[u8],
) -> std::result::Result<reqwest::Response, reqwest::Error> {
    client
        .post(url)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(Bytes::copy_from_slice(query_wire))
        .send()
        .await
}

pub(crate) async fn exchange_doh(
    client: &reqwest::Client,
    url: &str,
    query_wire: &[u8],
) -> Result<Vec<u8>> {
    let mut resp = match send_doh_post(client, url, query_wire).await {
        Ok(resp) => resp,
        Err(err) if !err.is_timeout() && !err.is_builder() => {
            send_doh_post(client, url, query_wire).await.map_err(|e| {
                CoreError::Upstream(format!(
                    "DoH request failed: {}",
                    crate::format_error_chain(&e)
                ))
            })?
        }
        Err(err) => {
            return Err(CoreError::Upstream(format!(
                "DoH request failed: {}",
                crate::format_error_chain(&err)
            )));
        }
    };

    if !resp.status().is_success() {
        return Err(CoreError::Upstream(format!(
            "DoH HTTP status {}",
            resp.status()
        )));
    }
    if let Some(len) = resp.content_length()
        && len > MAX_DOH_RESPONSE_BYTES as u64
    {
        return Err(CoreError::Upstream(format!(
            "DoH response exceeds {MAX_DOH_RESPONSE_BYTES} bytes limit"
        )));
    }

    let mut out = Vec::with_capacity(
        usize::try_from(resp.content_length().unwrap_or(0))
            .unwrap_or(0)
            .min(MAX_DOH_RESPONSE_BYTES),
    );
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        CoreError::Upstream(format!(
            "DoH body read failed: {}",
            crate::format_error_chain(&e)
        ))
    })? {
        if out.len().saturating_add(chunk.len()) > MAX_DOH_RESPONSE_BYTES {
            return Err(CoreError::Upstream(format!(
                "DoH response exceeds {MAX_DOH_RESPONSE_BYTES} bytes limit"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub(crate) fn build_doq_client_config() -> Result<quinn::ClientConfig> {
    build_quic_client_config(b"doq", "DoQ")
}

pub(crate) fn build_h3_client_config() -> Result<quinn::ClientConfig> {
    build_quic_client_config(b"h3", "DoH3")
}

pub(crate) fn shared_root_certs() -> Arc<RootCertStore> {
    static ROOTS: std::sync::LazyLock<Arc<RootCertStore>> = std::sync::LazyLock::new(|| {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(roots)
    });
    Arc::clone(&ROOTS)
}

fn build_quic_client_config(alpn: &[u8], proto_name: &str) -> Result<quinn::ClientConfig> {
    let mut tls_config = RustlsClientConfig::builder()
        .with_root_certificates(shared_root_certs())
        .with_no_client_auth();
    tls_config.alpn_protocols = vec![alpn.to_vec()];
    let quic_crypto = QuicClientConfig::try_from(tls_config)
        .map_err(|e| CoreError::Upstream(format!("{proto_name} TLS config error: {e}")))?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    if let Ok(idle) = quinn::IdleTimeout::try_from(CONN_POOL_IDLE_TTL) {
        transport.max_idle_timeout(Some(idle));
    }
    transport.keep_alive_interval(Some(QUIC_KEEP_ALIVE_INTERVAL));
    client_cfg.transport_config(Arc::new(transport));
    Ok(client_cfg)
}

async fn doq_roundtrip(conn: &quinn::Connection, query_wire: &[u8]) -> Result<Vec<u8>> {
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| CoreError::Upstream(format!("DoQ open_bi failed: {e}")))?;

    let mut doq_query = query_wire.to_vec();
    if doq_query.len() >= 2 {
        doq_query[0] = 0;
        doq_query[1] = 0;
    }
    let len = u16::try_from(doq_query.len())
        .map_err(|_| CoreError::Protocol("DNS message exceeds 65535 bytes".to_string()))?;
    send.write_all(&len.to_be_bytes())
        .await
        .map_err(|e| CoreError::Upstream(format!("DoQ write len failed: {e}")))?;
    send.write_all(&doq_query)
        .await
        .map_err(|e| CoreError::Upstream(format!("DoQ write body failed: {e}")))?;
    send.finish()
        .map_err(|e| CoreError::Upstream(format!("DoQ finish stream failed: {e}")))?;

    let mut len_buf = [0_u8; 2];
    recv.read_exact(&mut len_buf)
        .await
        .map_err(|e| CoreError::Upstream(format!("DoQ read len failed: {e}")))?;
    let resp_len = usize::from(u16::from_be_bytes(len_buf));
    let mut resp = vec![0_u8; resp_len];
    recv.read_exact(&mut resp)
        .await
        .map_err(|e| CoreError::Upstream(format!("DoQ read body failed: {e}")))?;

    if query_wire.len() >= 2 && resp.len() >= 2 {
        resp[0] = query_wire[0];
        resp[1] = query_wire[1];
    }
    Ok(resp)
}

pub(crate) async fn try_exchange_doq_pooled(
    pool: &MuxConnPool<quinn::Connection>,
    query_wire: &[u8],
    timeout: Duration,
) -> Option<Vec<u8>> {
    let attempt_timeout = pooled_attempt_timeout(timeout);
    for _ in 0..MAX_POOLED_RETRIES {
        let (id, conn) = pool.checkout()?;
        let mut guard = MuxCheckoutGuard::new(pool, id);
        match tokio::time::timeout(attempt_timeout, doq_roundtrip(&conn, query_wire)).await {
            Ok(Ok(resp)) => {
                guard.mark_ok();
                return Some(resp);
            }
            Ok(Err(_)) => {
                // `guard` drops and evicts the failed connection; try another if available.
            }
            Err(_) => {
                // `guard` drops and evicts the stalled connection; rebuild immediately.
                return None;
            }
        }
    }
    None
}

pub(crate) async fn exchange_doq_addrs(
    client_config: &quinn::ClientConfig,
    addrs: &[SocketAddr],
    pool: &MuxConnPool<quinn::Connection>,
    server_name: &str,
    query_wire: &[u8],
) -> Result<Vec<u8>> {
    exchange_doq_addrs_with_endpoints(None, client_config, addrs, pool, server_name, query_wire)
        .await
}

pub(crate) async fn exchange_doq_addrs_with_endpoints(
    endpoints: Option<&SharedQuicEndpoints>,
    client_config: &quinn::ClientConfig,
    addrs: &[SocketAddr],
    pool: &MuxConnPool<quinn::Connection>,
    server_name: &str,
    query_wire: &[u8],
) -> Result<Vec<u8>> {
    let mut last_err = CoreError::Upstream("no resolved socket addresses for DoQ".to_string());
    for &addr in addrs {
        match exchange_doq_one(
            endpoints,
            client_config,
            addr,
            pool,
            server_name,
            query_wire,
        )
        .await
        {
            Ok(resp) => return Ok(resp),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

async fn exchange_doq_one(
    endpoints: Option<&SharedQuicEndpoints>,
    client_config: &quinn::ClientConfig,
    addr: SocketAddr,
    pool: &MuxConnPool<quinn::Connection>,
    server_name: &str,
    query_wire: &[u8],
) -> Result<Vec<u8>> {
    let conn = if let Some(eps) = endpoints {
        let endpoint = eps.get_or_init(addr.is_ipv4()).await?;
        endpoint
            .connect_with(client_config.clone(), addr, server_name)
            .map_err(|e| CoreError::Upstream(format!("DoQ connect setup failed: {e}")))?
            .await
            .map_err(|e| CoreError::Upstream(format!("DoQ handshake failed: {e}")))?
    } else {
        let bind_addr: SocketAddr = if addr.is_ipv4() {
            "0.0.0.0:0".parse().expect("valid v4 bind")
        } else {
            "[::]:0".parse().expect("valid v6 bind")
        };
        let mut endpoint = quinn::Endpoint::client(bind_addr)
            .map_err(|e| CoreError::Upstream(format!("DoQ endpoint bind failed: {e}")))?;
        endpoint.set_default_client_config(client_config.clone());
        endpoint
            .connect(addr, server_name)
            .map_err(|e| CoreError::Upstream(format!("DoQ connect setup failed: {e}")))?
            .await
            .map_err(|e| CoreError::Upstream(format!("DoQ handshake failed: {e}")))?
    };

    let resp = doq_roundtrip(&conn, query_wire).await?;
    pool.put(conn);
    Ok(resp)
}

async fn h3_roundtrip(
    send_request: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    uri: &str,
    query_wire: &[u8],
) -> Result<Vec<u8>> {
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(())
        .map_err(|e| CoreError::Upstream(format!("DoH3 request build failed: {e}")))?;

    let mut stream = send_request
        .send_request(req)
        .await
        .map_err(|e| CoreError::Upstream(format!("DoH3 send_request failed: {e}")))?;
    stream
        .send_data(Bytes::copy_from_slice(query_wire))
        .await
        .map_err(|e| CoreError::Upstream(format!("DoH3 send_data failed: {e}")))?;
    stream
        .finish()
        .await
        .map_err(|e| CoreError::Upstream(format!("DoH3 finish failed: {e}")))?;

    let resp = stream
        .recv_response()
        .await
        .map_err(|e| CoreError::Upstream(format!("DoH3 recv_response failed: {e}")))?;
    if !resp.status().is_success() {
        return Err(CoreError::Upstream(format!(
            "DoH3 HTTP status {}",
            resp.status()
        )));
    }

    let mut out = Vec::with_capacity(512);
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .map_err(|e| CoreError::Upstream(format!("DoH3 recv_data failed: {e}")))?
    {
        let remaining = chunk.remaining();
        if out.len().saturating_add(remaining) > MAX_DOH_RESPONSE_BYTES {
            return Err(CoreError::Upstream(format!(
                "DoH3 response exceeds {MAX_DOH_RESPONSE_BYTES} bytes limit"
            )));
        }
        while chunk.has_remaining() {
            let bytes = chunk.chunk();
            out.extend_from_slice(bytes);
            let len = bytes.len();
            chunk.advance(len);
        }
    }
    Ok(out)
}

pub(crate) async fn try_exchange_h3_pooled(
    pool: &MuxConnPool<H3Session>,
    uri: &str,
    query_wire: &[u8],
    timeout: Duration,
) -> Option<Vec<u8>> {
    let attempt_timeout = pooled_attempt_timeout(timeout);
    for _ in 0..MAX_POOLED_RETRIES {
        let (id, mut session) = pool.checkout()?;
        let mut guard = MuxCheckoutGuard::new(pool, id);
        match tokio::time::timeout(
            attempt_timeout,
            h3_roundtrip(&mut session.send_request, uri, query_wire),
        )
        .await
        {
            Ok(Ok(resp)) => {
                guard.mark_ok();
                return Some(resp);
            }
            Ok(Err(_)) => {
                // `guard` drops and evicts the failed session; try another if available.
            }
            Err(_) => {
                // `guard` drops and evicts the stalled session; rebuild immediately.
                return None;
            }
        }
    }
    None
}

pub(crate) async fn exchange_h3_addrs(
    client_config: &quinn::ClientConfig,
    addrs: &[SocketAddr],
    pool: &MuxConnPool<H3Session>,
    server_name: &str,
    uri: &str,
    query_wire: &[u8],
) -> Result<Vec<u8>> {
    exchange_h3_addrs_with_endpoints(
        None,
        client_config,
        addrs,
        pool,
        server_name,
        uri,
        query_wire,
    )
    .await
}

pub(crate) async fn exchange_h3_addrs_with_endpoints(
    endpoints: Option<&SharedQuicEndpoints>,
    client_config: &quinn::ClientConfig,
    addrs: &[SocketAddr],
    pool: &MuxConnPool<H3Session>,
    server_name: &str,
    uri: &str,
    query_wire: &[u8],
) -> Result<Vec<u8>> {
    let mut last_err = CoreError::Upstream("no resolved socket addresses for DoH3".to_string());
    for &addr in addrs {
        match exchange_h3_one(
            endpoints,
            client_config,
            addr,
            pool,
            server_name,
            uri,
            query_wire,
        )
        .await
        {
            Ok(resp) => return Ok(resp),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

async fn exchange_h3_one(
    endpoints: Option<&SharedQuicEndpoints>,
    client_config: &quinn::ClientConfig,
    addr: SocketAddr,
    pool: &MuxConnPool<H3Session>,
    server_name: &str,
    uri: &str,
    query_wire: &[u8],
) -> Result<Vec<u8>> {
    let conn = if let Some(eps) = endpoints {
        let endpoint = eps.get_or_init(addr.is_ipv4()).await?;
        endpoint
            .connect_with(client_config.clone(), addr, server_name)
            .map_err(|e| CoreError::Upstream(format!("DoH3 connect setup failed: {e}")))?
            .await
            .map_err(|e| CoreError::Upstream(format!("DoH3 handshake failed: {e}")))?
    } else {
        let bind_addr: SocketAddr = if addr.is_ipv4() {
            "0.0.0.0:0".parse().expect("valid v4 bind")
        } else {
            "[::]:0".parse().expect("valid v6 bind")
        };
        let mut endpoint = quinn::Endpoint::client(bind_addr)
            .map_err(|e| CoreError::Upstream(format!("DoH3 endpoint bind failed: {e}")))?;
        endpoint.set_default_client_config(client_config.clone());
        endpoint
            .connect(addr, server_name)
            .map_err(|e| CoreError::Upstream(format!("DoH3 connect setup failed: {e}")))?
            .await
            .map_err(|e| CoreError::Upstream(format!("DoH3 handshake failed: {e}")))?
    };

    let h3_conn = h3_quinn::Connection::new(conn.clone());
    let (mut driver, mut send_request) = h3::client::new(h3_conn)
        .await
        .map_err(|e| CoreError::Upstream(format!("DoH3 client init failed: {e}")))?;
    let driver_closed = Arc::new(AtomicBool::new(false));
    let driver_closed_flag = Arc::clone(&driver_closed);
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        driver_closed_flag.store(true, Ordering::Release);
    });

    let resp = h3_roundtrip(&mut send_request, uri, query_wire).await?;
    pool.put(H3Session {
        conn,
        send_request,
        driver_closed,
    });
    Ok(resp)
}

#[cfg(test)]
#[path = "upstream_transport_tests.rs"]
mod tests;
