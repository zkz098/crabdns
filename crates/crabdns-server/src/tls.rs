use std::fmt::Write as _;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use arc_swap::ArcSwap;
use aws_lc_rs::digest::{SHA256, digest};
use axum::serve::Listener;
use chrono::Utc;
use crabdns_core::DnsPipeline;
use crabdns_web::tls_api::{TlsReloader, TlsStatusResponse};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ResolvesServerCert, ServerSessionMemoryCache, StoresServerSessions};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::ocsp::{OcspCertResolver, OcspQueryTarget, build_ocsp_query, fetch_ocsp_response};
use crate::{IpConnGuard, IpConnLimiter};

const HTTPS_MAX_HANDSHAKES: usize = 256;
const HTTPS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const TLS_SESSION_CACHE_CAPACITY: usize = 4096;

/// Shared TLS session resumption state (1-RTT session cache + rotating ticket keys)
/// reused across HTTPS, `DoT`, `DoQ`, `DoH3`, and across certificate reloads.
#[derive(Clone)]
pub(crate) struct TlsSessionState {
    pub session_storage: Arc<dyn StoresServerSessions>,
    pub ticketer: Arc<dyn rustls::server::ProducesTickets>,
}

impl TlsSessionState {
    pub fn new() -> anyhow::Result<Self> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let ticketer = rustls::crypto::aws_lc_rs::Ticketer::new()?;
        Ok(Self {
            session_storage: ServerSessionMemoryCache::new(TLS_SESSION_CACHE_CAPACITY),
            ticketer,
        })
    }
}

pub(crate) fn load_certified_key_and_meta(
    cert_path: &Path,
    key_path: &Path,
) -> anyhow::Result<(Arc<CertifiedKey>, String, usize, Option<OcspQueryTarget>)> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(cert_path)?.collect::<std::result::Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        anyhow::bail!("no certificates found in {}", cert_path.display());
    }
    let cert_count = certs.len();
    let fingerprint = sha256_hex(certs[0].as_ref());
    let ocsp_target = build_ocsp_query(&certs);

    let key = PrivateKeyDer::from_pem_file(key_path)?;
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)?;
    let certified_key = Arc::new(CertifiedKey::new(certs, signing_key));
    Ok((certified_key, fingerprint, cert_count, ocsp_target))
}

pub(crate) fn build_rustls_server_config(
    cert_resolver: Arc<dyn ResolvesServerCert>,
    alpn_protocols: Vec<Vec<u8>>,
    session_state: &TlsSessionState,
) -> ServerConfig {
    let mut server_config = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(cert_resolver);
    server_config.alpn_protocols = alpn_protocols;
    server_config.session_storage = Arc::clone(&session_state.session_storage);
    server_config.ticketer = Arc::clone(&session_state.ticketer);
    server_config
}

fn sha256_hex(bytes: &[u8]) -> String {
    let sum = digest(&SHA256, bytes);
    let mut out = String::with_capacity(sum.as_ref().len() * 2);
    for byte in sum.as_ref() {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

pub struct TlsManager {
    dot_acceptor: Option<Arc<ArcSwap<TlsAcceptor>>>,
    https_acceptor: Option<Arc<ArcSwap<TlsAcceptor>>>,
    session_state: TlsSessionState,
    cert_resolver: Option<Arc<OcspCertResolver>>,
    ocsp_target: ArcSwap<Option<OcspQueryTarget>>,
    ocsp_notify: Arc<Notify>,
    cert_path: ArcSwap<Option<PathBuf>>,
    key_path: ArcSwap<Option<PathBuf>>,
    status: ArcSwap<TlsStatusResponse>,
    reload_lock: Mutex<()>,
}

impl TlsManager {
    pub fn new(
        https_listen: Option<SocketAddr>,
        dot_listen: Option<SocketAddr>,
        quic_listen: Option<SocketAddr>,
        doh3_listen: Option<SocketAddr>,
        _doq_idle_timeout: Duration,
        cert_path: Option<&Path>,
        key_path: Option<&Path>,
    ) -> anyhow::Result<Self> {
        let session_state = TlsSessionState::new()?;
        let ocsp_notify = Arc::new(Notify::new());
        let active = https_listen.is_some()
            || dot_listen.is_some()
            || quic_listen.is_some()
            || doh3_listen.is_some();
        if !active {
            let status = TlsStatusResponse {
                https_enabled: false,
                https_listen: None,
                dot_enabled: false,
                dot_listen: None,
                doq_enabled: false,
                doq_listen: None,
                doh3_enabled: false,
                doh3_listen: None,
                cert_path: cert_path.map(|p| p.display().to_string()),
                key_path: key_path.map(|p| p.display().to_string()),
                last_loaded_at: None,
                cert_fingerprint_sha256: None,
                cert_count: 0,
                last_error: None,
            };
            return Ok(Self {
                dot_acceptor: None,
                https_acceptor: None,
                session_state,
                cert_resolver: None,
                ocsp_target: ArcSwap::from_pointee(None),
                ocsp_notify,
                cert_path: ArcSwap::from_pointee(cert_path.map(Path::to_path_buf)),
                key_path: ArcSwap::from_pointee(key_path.map(Path::to_path_buf)),
                status: ArcSwap::from_pointee(status),
                reload_lock: Mutex::new(()),
            });
        }

        let cert = cert_path.ok_or_else(|| {
            anyhow::anyhow!("TLS listener requires tls_cert_path to be configured")
        })?;
        let key = key_path.ok_or_else(|| {
            anyhow::anyhow!("TLS listener requires tls_key_path to be configured")
        })?;

        let (certified_key, fingerprint, cert_count, ocsp_target) =
            load_certified_key_and_meta(cert, key)?;
        let cert_resolver = Arc::new(OcspCertResolver::new(fingerprint.clone(), certified_key));

        let dot_acceptor = dot_listen.is_some().then(|| {
            let cfg = build_rustls_server_config(
                Arc::clone(&cert_resolver) as _,
                vec![b"dot".to_vec()],
                &session_state,
            );
            Arc::new(ArcSwap::from_pointee(TlsAcceptor::from(Arc::new(cfg))))
        });

        let https_acceptor = https_listen.is_some().then(|| {
            let cfg = build_rustls_server_config(
                Arc::clone(&cert_resolver) as _,
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                &session_state,
            );
            Arc::new(ArcSwap::from_pointee(TlsAcceptor::from(Arc::new(cfg))))
        });

        let status = TlsStatusResponse {
            https_enabled: https_listen.is_some(),
            https_listen: https_listen.map(|a| a.to_string()),
            dot_enabled: dot_listen.is_some(),
            dot_listen: dot_listen.map(|a| a.to_string()),
            doq_enabled: quic_listen.is_some(),
            doq_listen: quic_listen.map(|a| a.to_string()),
            doh3_enabled: doh3_listen.is_some(),
            doh3_listen: doh3_listen.map(|a| a.to_string()),
            cert_path: Some(cert.display().to_string()),
            key_path: Some(key.display().to_string()),
            last_loaded_at: Some(Utc::now()),
            cert_fingerprint_sha256: Some(fingerprint),
            cert_count,
            last_error: None,
        };

        Ok(Self {
            dot_acceptor,
            https_acceptor,
            session_state,
            cert_resolver: Some(cert_resolver),
            ocsp_target: ArcSwap::from_pointee(ocsp_target),
            ocsp_notify,
            cert_path: ArcSwap::from_pointee(Some(cert.to_path_buf())),
            key_path: ArcSwap::from_pointee(Some(key.to_path_buf())),
            status: ArcSwap::from_pointee(status),
            reload_lock: Mutex::new(()),
        })
    }

    pub(crate) fn session_state(&self) -> &TlsSessionState {
        &self.session_state
    }

    pub(crate) fn cert_resolver(&self) -> Option<Arc<OcspCertResolver>> {
        self.cert_resolver.clone()
    }

    pub(crate) fn ocsp_target(&self) -> Option<OcspQueryTarget> {
        self.ocsp_target.load().as_ref().clone()
    }

    pub(crate) fn ocsp_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.ocsp_notify)
    }

    pub fn dot_acceptor(&self) -> Option<Arc<ArcSwap<TlsAcceptor>>> {
        self.dot_acceptor.clone()
    }

    pub fn https_acceptor(&self) -> Option<Arc<ArcSwap<TlsAcceptor>>> {
        self.https_acceptor.clone()
    }

    pub fn update_bound_addrs(
        &self,
        https_addr: Option<SocketAddr>,
        dot_addr: Option<SocketAddr>,
        quic_addr: Option<SocketAddr>,
        doh3_addr: Option<SocketAddr>,
    ) {
        let mut next = self.status.load().as_ref().clone();
        if let Some(addr) = https_addr {
            next.https_listen = Some(addr.to_string());
        }
        if let Some(addr) = dot_addr {
            next.dot_listen = Some(addr.to_string());
        }
        if let Some(addr) = quic_addr {
            next.doq_listen = Some(addr.to_string());
        }
        if let Some(addr) = doh3_addr {
            next.doh3_listen = Some(addr.to_string());
        }
        self.status.store(Arc::new(next));
    }

    pub fn paths(&self) -> (Option<PathBuf>, Option<PathBuf>) {
        (
            self.cert_path.load().as_ref().clone(),
            self.key_path.load().as_ref().clone(),
        )
    }
}

impl TlsReloader for TlsManager {
    fn status(&self) -> TlsStatusResponse {
        self.status.load().as_ref().clone()
    }

    fn reload(
        &self,
        next_cert_path: Option<&Path>,
        next_key_path: Option<&Path>,
    ) -> std::result::Result<TlsStatusResponse, String> {
        let _guard = self
            .reload_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let Some(resolver) = &self.cert_resolver else {
            return Err("TLS listeners are not active".to_string());
        };

        let eff_cert = next_cert_path
            .map(Path::to_path_buf)
            .or_else(|| self.cert_path.load().as_ref().clone())
            .ok_or_else(|| "tls_cert_path is not configured".to_string())?;
        let eff_key = next_key_path
            .map(Path::to_path_buf)
            .or_else(|| self.key_path.load().as_ref().clone())
            .ok_or_else(|| "tls_key_path is not configured".to_string())?;

        let (certified_key, fp, count, ocsp_target) =
            match load_certified_key_and_meta(&eff_cert, &eff_key) {
                Ok(ok) => ok,
                Err(err) => {
                    let msg = err.to_string();
                    let mut failed_status = self.status.load().as_ref().clone();
                    failed_status.last_error = Some(msg.clone());
                    self.status.store(Arc::new(failed_status));
                    return Err(msg);
                }
            };

        resolver.update_key(fp.clone(), certified_key);
        self.ocsp_target.store(Arc::new(ocsp_target));
        self.ocsp_notify.notify_one();

        self.cert_path.store(Arc::new(Some(eff_cert.clone())));
        self.key_path.store(Arc::new(Some(eff_key.clone())));

        let mut updated = self.status.load().as_ref().clone();
        updated.cert_path = Some(eff_cert.display().to_string());
        updated.key_path = Some(eff_key.display().to_string());
        updated.last_loaded_at = Some(Utc::now());
        updated.cert_fingerprint_sha256 = Some(fp);
        updated.cert_count = count;
        updated.last_error = None;
        self.status.store(Arc::new(updated.clone()));

        tracing::info!(
            fingerprint = ?updated.cert_fingerprint_sha256,
            "TLS certificate reloaded"
        );
        Ok(updated)
    }
}

pub struct HttpsTlsListener {
    local_addr: SocketAddr,
    rx: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
}

impl HttpsTlsListener {
    pub fn from_tcp_listener(
        tcp_listener: TcpListener,
        acceptor: Arc<ArcSwap<TlsAcceptor>>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> std::io::Result<(Self, SocketAddr, JoinHandle<()>)> {
        let local_addr = tcp_listener.local_addr()?;
        let (tx, rx) = mpsc::channel(HTTPS_MAX_HANDSHAKES);
        let limiter = crate::listeners::IpConnLimiter::new(HTTPS_MAX_HANDSHAKES, 64);

        let accept_task = tokio::spawn(async move {
            let mut handshakes = JoinSet::new();
            loop {
                tokio::select! {
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    Some(_) = handshakes.join_next(), if !handshakes.is_empty() => {}
                    accept_res = tcp_listener.accept() => {
                        let Ok((stream, peer)) = accept_res else {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let Some(guard) = limiter.try_acquire(peer.ip()) else {
                            tracing::warn!(peer = %peer, "HTTPS TLS handshake rejected: capacity reached");
                            drop(stream);
                            continue;
                        };
                        let tls = acceptor.load_full();
                        let tx_inner = tx.clone();
                        handshakes.spawn(async move {
                            let _guard = guard;
                            let handshake_res = tokio::time::timeout(
                                HTTPS_HANDSHAKE_TIMEOUT,
                                tls.accept(stream),
                            )
                            .await;
                            match handshake_res {
                                Ok(Ok(tls_stream)) => {
                                    if tx_inner.try_send((tls_stream, peer)).is_err() {
                                        tracing::debug!(peer = %peer, "HTTPS TLS accept queue full; dropping");
                                    }
                                }
                                Ok(Err(err)) => {
                                    tracing::debug!(peer = %peer, error = %err, "HTTPS TLS handshake failed");
                                }
                                Err(_) => {
                                    tracing::debug!(peer = %peer, "HTTPS TLS handshake timed out");
                                }
                            }
                        });
                    }
                }
            }
            handshakes.shutdown().await;
        });

        Ok((Self { local_addr, rx }, local_addr, accept_task))
    }
}

impl Listener for HttpsTlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        if let Some(conn) = self.rx.recv().await {
            return conn;
        }
        std::future::pending().await
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

/// Stream wrapper holding an active-connection guard and tracking web active connection count.
pub struct PermittedStream<S> {
    inner: S,
    _guard: IpConnGuard,
    pipeline: Arc<DnsPipeline>,
}

impl<S> Drop for PermittedStream<S> {
    fn drop(&mut self) {
        self.pipeline.dec_web_active();
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PermittedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PermittedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Listener wrapper that caps global and per-IP concurrent HTTP/HTTPS connections.
pub struct PermittedListener<L> {
    inner: L,
    limiter: IpConnLimiter,
    pipeline: Arc<DnsPipeline>,
}

impl<L> PermittedListener<L> {
    pub fn new(inner: L, max_connections: usize, pipeline: Arc<DnsPipeline>) -> Self {
        let per_ip = (max_connections / 2).max(16);
        Self {
            inner,
            limiter: IpConnLimiter::new(max_connections.max(1), per_ip),
            pipeline,
        }
    }
}

impl<L> Listener for PermittedListener<L>
where
    L: Listener<Addr = SocketAddr>,
{
    type Io = PermittedStream<L::Io>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (io, addr) = self.inner.accept().await;
            if let Some(guard) = self.limiter.try_acquire(addr.ip()) {
                self.pipeline.inc_web_active();
                return (
                    PermittedStream {
                        inner: io,
                        _guard: guard,
                        pipeline: Arc::clone(&self.pipeline),
                    },
                    addr,
                );
            }
            self.pipeline.record_web_rejected();
            tracing::warn!(peer = %addr, "web connection rejected: connection limit reached");
            drop(io);
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

pub fn spawn_ocsp_refresh_task(
    tls_manager: Arc<TlsManager>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    const OCSP_REFRESH_INTERVAL: Duration = Duration::from_hours(6);
    const OCSP_RETRY_INTERVAL: Duration = Duration::from_mins(30);
    const OCSP_STARTUP_DELAY: Duration = Duration::from_secs(2);

    tokio::spawn(async move {
        let client = match reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
        {
            Ok(c) => c,
            Err(err) => {
                tracing::warn!(error = %err, "failed to build HTTP client for OCSP stapling");
                return;
            }
        };
        let notify = tls_manager.ocsp_notify();

        // Brief delay so startup is never blocked on external OCSP responder I/O.
        tokio::select! {
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    return;
                }
            }
            () = notify.notified() => {}
            () = tokio::time::sleep(OCSP_STARTUP_DELAY) => {}
        }

        loop {
            let mut next_delay = OCSP_REFRESH_INTERVAL;
            if let (Some(target), Some(resolver)) =
                (tls_manager.ocsp_target(), tls_manager.cert_resolver())
            {
                let expected_fp = resolver.current_fingerprint();
                match fetch_ocsp_response(&client, &target).await {
                    Ok(ocsp_der) => {
                        if resolver.update_ocsp(&expected_fp, ocsp_der) {
                            tracing::info!(
                                responder = %target.responder_url,
                                "OCSP stapling response refreshed"
                            );
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            responder = %target.responder_url,
                            error = %err,
                            "OCSP stapling refresh failed"
                        );
                        next_delay = OCSP_RETRY_INTERVAL;
                    }
                }
            }

            tokio::select! {
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                () = notify.notified() => {}
                () = tokio::time::sleep(next_delay) => {}
            }
        }
    })
}
