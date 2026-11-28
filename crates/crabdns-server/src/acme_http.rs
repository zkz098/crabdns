use std::time::Duration;

use crabdns_web::acme_api::{AcmeHttpChallengeStore, serve_http01_from_store};
use tokio::sync::watch;
use tokio::task::JoinHandle;

struct AcmeGuardedStream {
    inner: tokio::net::TcpStream,
    _guard: crate::listeners::IpConnGuard,
}

impl tokio::io::AsyncRead for AcmeGuardedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for AcmeGuardedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct AcmeLimitedListener {
    inner: tokio::net::TcpListener,
    limiter: crate::listeners::IpConnLimiter,
}

impl axum::serve::Listener for AcmeLimitedListener {
    type Io = AcmeGuardedStream;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((stream, addr)) => {
                    let _ = stream.set_nodelay(true);
                    if let Some(guard) = self.limiter.try_acquire(addr.ip()) {
                        return (
                            AcmeGuardedStream {
                                inner: stream,
                                _guard: guard,
                            },
                            addr,
                        );
                    }
                    tracing::warn!(peer = %addr, "ACME HTTP-01 connection rejected: limit reached");
                    drop(stream);
                }
                Err(err) => {
                    tracing::warn!(error = %err, "ACME HTTP-01 accept error; backing off");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

pub(crate) async fn shutdown_signal(mut shutdown_rx: watch::Receiver<bool>) {
    if *shutdown_rx.borrow() {
        return;
    }
    while shutdown_rx.changed().await.is_ok() {
        if *shutdown_rx.borrow() {
            break;
        }
    }
}

pub async fn start_acme_http_listener(
    addr: Option<std::net::SocketAddr>,
    store: AcmeHttpChallengeStore,
    mut shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<Option<JoinHandle<()>>> {
    let Some(bind_addr) = addr else {
        return Ok(None);
    };
    let inner = tokio::net::TcpListener::bind(bind_addr).await?;
    let listener = AcmeLimitedListener {
        inner,
        limiter: crate::listeners::IpConnLimiter::new(64, 16),
    };
    let app = axum::Router::new().route(
        "/.well-known/acme-challenge/{token}",
        axum::routing::get(
            move |axum::extract::Path(token): axum::extract::Path<String>| {
                let st = store.clone();
                async move { serve_http01_from_store(&st, &token) }
            },
        ),
    );
    let task = tokio::spawn(async move {
        let shutdown = async move {
            if *shutdown_rx.borrow() {
                return;
            }
            while shutdown_rx.changed().await.is_ok() {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        };
        if let Err(err) = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown)
            .await
        {
            tracing::error!(error = %err, "ACME HTTP-01 listener error");
        }
    });
    Ok(Some(task))
}
