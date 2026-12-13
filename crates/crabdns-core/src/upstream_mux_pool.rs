use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

use crate::error::{CoreError, Result};

const UDP_SOCKET_POOL_MAX_IDLE: usize = 128;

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
) -> Result<(Vec<u8>, Duration)> {
    if let Some(sock) = pool.pop() {
        let attempt_start = Instant::now();
        if let Ok(resp) = udp_roundtrip(&sock, query_wire).await
            && tx_id_matches(query_wire, &resp)
        {
            let elapsed = attempt_start.elapsed();
            pool.put(sock);
            return Ok((resp, elapsed));
        }
    }

    let attempt_start = Instant::now();
    let fresh = bind_connected_udp(addr).await?;
    let resp = udp_roundtrip(&fresh, query_wire).await?;
    let elapsed = attempt_start.elapsed();
    if !tx_id_matches(query_wire, &resp) {
        return Err(CoreError::Upstream(
            "UDP DNS response transaction ID mismatch".to_string(),
        ));
    }
    pool.put(fresh);
    Ok((resp, elapsed))
}

#[derive(Default)]
pub(crate) struct SharedQuicEndpoints {
    v4: tokio::sync::OnceCell<quinn::Endpoint>,
    v6: tokio::sync::OnceCell<quinn::Endpoint>,
}

impl SharedQuicEndpoints {
    pub(crate) async fn get_or_init(&self, is_ipv4: bool) -> Result<&quinn::Endpoint> {
        let cell = if is_ipv4 { &self.v4 } else { &self.v6 };
        cell.get_or_try_init(|| async move {
            let bind_addr: SocketAddr = if is_ipv4 {
                "0.0.0.0:0".parse().expect("valid v4 bind")
            } else {
                "[::]:0".parse().expect("valid v6 bind")
            };
            quinn::Endpoint::client(bind_addr)
                .map_err(|e| CoreError::Upstream(format!("QUIC endpoint bind failed: {e}")))
        })
        .await
    }
}

pub(crate) const CONN_POOL_MAX_IDLE: usize = 32;
pub(crate) const CONN_POOL_IDLE_TTL: Duration = Duration::from_secs(30);
pub(crate) const QUIC_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);
pub(crate) const QUIC_MAX_CONN_LIFETIME: Duration = Duration::from_secs(300);
pub(crate) const TCP_MAX_CONN_LIFETIME: Duration = Duration::from_secs(300);
const MIN_POOLED_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(800);

#[derive(Debug)]
struct PooledConn<S> {
    stream: S,
    created_at: Instant,
    last_used: Instant,
}

#[derive(Debug)]
pub(crate) struct ConnPool<S> {
    conns: std::sync::Mutex<Vec<PooledConn<S>>>,
}

impl<S> Default for ConnPool<S> {
    fn default() -> Self {
        Self {
            conns: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl<S> ConnPool<S> {
    fn is_fresh(item: &PooledConn<S>) -> bool {
        item.last_used.elapsed() < CONN_POOL_IDLE_TTL
            && item.created_at.elapsed() < TCP_MAX_CONN_LIFETIME
    }

    pub(crate) fn pop_fresh(&self) -> Option<(S, Instant)> {
        let mut guard = self
            .conns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while let Some(item) = guard.pop() {
            if Self::is_fresh(&item) {
                return Some((item.stream, item.created_at));
            }
        }
        None
    }

    pub(crate) fn put(&self, stream: S) {
        self.put_with_created(stream, Instant::now());
    }

    pub(crate) fn put_with_created(&self, stream: S, created_at: Instant) {
        if created_at.elapsed() >= TCP_MAX_CONN_LIFETIME {
            return;
        }
        let mut guard = self
            .conns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(Self::is_fresh);
        if guard.len() < CONN_POOL_MAX_IDLE {
            guard.push(PooledConn {
                stream,
                created_at,
                last_used: Instant::now(),
            });
        }
    }
}

pub(crate) trait MuxConn: Clone {
    fn is_alive(&self) -> bool;
    fn close_conn(&self, reason: &[u8]);
}

impl MuxConn for quinn::Connection {
    fn is_alive(&self) -> bool {
        self.close_reason().is_none()
    }

    fn close_conn(&self, reason: &[u8]) {
        self.close(0_u32.into(), reason);
    }
}

#[derive(Clone)]
pub(crate) struct H3Session {
    pub(crate) conn: quinn::Connection,
    pub(crate) send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    pub(crate) driver_closed: Arc<AtomicBool>,
}

impl MuxConn for H3Session {
    fn is_alive(&self) -> bool {
        self.conn.close_reason().is_none() && !self.driver_closed.load(Ordering::Acquire)
    }

    fn close_conn(&self, reason: &[u8]) {
        self.conn.close(0_u32.into(), reason);
    }
}

#[derive(Debug)]
struct MuxEntry<S: MuxConn> {
    id: u64,
    conn: S,
    created_at: Instant,
    last_ok: Instant,
}

#[derive(Debug)]
struct MuxPoolState<S: MuxConn> {
    next_id: u64,
    entries: Vec<MuxEntry<S>>,
}

impl<S: MuxConn> Default for MuxPoolState<S> {
    fn default() -> Self {
        Self {
            next_id: 1,
            entries: Vec::new(),
        }
    }
}

/// Pool for multiplexed QUIC/H3 connections that tracks connection health and
/// explicitly evicts failed or timed-out connections instead of refreshing TTL
/// before a roundtrip completes.
#[derive(Debug)]
pub(crate) struct MuxConnPool<S: MuxConn> {
    state: std::sync::Mutex<MuxPoolState<S>>,
}

impl<S: MuxConn> Default for MuxConnPool<S> {
    fn default() -> Self {
        Self {
            state: std::sync::Mutex::new(MuxPoolState::default()),
        }
    }
}

impl<S: MuxConn> Drop for MuxConnPool<S> {
    fn drop(&mut self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for entry in guard.entries.drain(..) {
            entry.conn.close_conn(b"pool dropped");
        }
    }
}

impl<S: MuxConn> MuxConnPool<S> {
    fn purge_stale(entries: &mut Vec<MuxEntry<S>>) {
        let mut idx = 0;
        while idx < entries.len() {
            let entry = &entries[idx];
            let expired = !entry.conn.is_alive()
                || entry.last_ok.elapsed() >= CONN_POOL_IDLE_TTL
                || entry.created_at.elapsed() >= QUIC_MAX_CONN_LIFETIME;
            if expired {
                let removed = entries.remove(idx);
                removed.conn.close_conn(b"expired");
            } else {
                idx += 1;
            }
        }
    }

    pub(crate) fn checkout(&self) -> Option<(u64, S)> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::purge_stale(&mut guard.entries);
        guard
            .entries
            .last()
            .map(|entry| (entry.id, entry.conn.clone()))
    }

    pub(crate) fn put(&self, conn: S) {
        if !conn.is_alive() {
            return;
        }
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::purge_stale(&mut guard.entries);
        while guard.entries.len() >= CONN_POOL_MAX_IDLE {
            let evicted = guard.entries.remove(0);
            evicted.conn.close_conn(b"capacity");
        }
        let id = guard.next_id;
        guard.next_id = guard.next_id.wrapping_add(1).max(1);
        let now = Instant::now();
        guard.entries.push(MuxEntry {
            id,
            conn,
            created_at: now,
            last_ok: now,
        });
    }

    fn mark_ok(&self, id: u64) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = guard.entries.iter_mut().find(|e| e.id == id) {
            entry.last_ok = Instant::now();
        }
    }

    fn evict(&self, id: u64) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pos) = guard.entries.iter().position(|e| e.id == id) {
            let removed = guard.entries.remove(pos);
            removed.conn.close_conn(b"evicted");
        }
    }
}

pub(crate) struct MuxCheckoutGuard<'a, S: MuxConn> {
    pool: &'a MuxConnPool<S>,
    id: u64,
    succeeded: bool,
}

impl<'a, S: MuxConn> MuxCheckoutGuard<'a, S> {
    pub(crate) fn new(pool: &'a MuxConnPool<S>, id: u64) -> Self {
        Self {
            pool,
            id,
            succeeded: false,
        }
    }

    pub(crate) fn mark_ok(&mut self) {
        self.succeeded = true;
        self.pool.mark_ok(self.id);
    }
}

impl<S: MuxConn> Drop for MuxCheckoutGuard<'_, S> {
    fn drop(&mut self) {
        if !self.succeeded {
            self.pool.evict(self.id);
        }
    }
}

pub(crate) fn pooled_attempt_timeout(total_timeout: Duration) -> Duration {
    (total_timeout / 2)
        .max(MIN_POOLED_ATTEMPT_TIMEOUT)
        .min(total_timeout)
}

pub(crate) async fn tcp_roundtrip<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    query_wire: &[u8],
) -> Result<Vec<u8>> {
    send_tcp_framed(stream, query_wire).await?;
    read_tcp_framed(stream).await
}

pub(crate) async fn send_tcp_framed<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<()> {
    let len = u16::try_from(payload.len())
        .map_err(|_| CoreError::Protocol("DNS message exceeds 65535 bytes".to_string()))?;
    let total = 2 + payload.len();
    if total <= 514 {
        let mut stack_buf = [0_u8; 514];
        stack_buf[..2].copy_from_slice(&len.to_be_bytes());
        stack_buf[2..total].copy_from_slice(payload);
        writer.write_all(&stack_buf[..total]).await?;
    } else {
        let mut buf = Vec::with_capacity(total);
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(payload);
        writer.write_all(&buf).await?;
    }
    writer.flush().await?;
    Ok(())
}

pub(crate) async fn read_tcp_framed<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut len_buf = [0_u8; 2];
    reader.read_exact(&mut len_buf).await?;
    let len = usize::from(u16::from_be_bytes(len_buf));
    let mut buf = vec![0_u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Clone)]
    struct MockMuxConn {
        alive: Arc<AtomicBool>,
        closed: Arc<AtomicBool>,
    }

    impl MockMuxConn {
        fn new() -> Self {
            Self {
                alive: Arc::new(AtomicBool::new(true)),
                closed: Arc::new(AtomicBool::new(false)),
            }
        }
    }

    impl MuxConn for MockMuxConn {
        fn is_alive(&self) -> bool {
            self.alive.load(Ordering::Acquire) && !self.closed.load(Ordering::Acquire)
        }

        fn close_conn(&self, _reason: &[u8]) {
            self.closed.store(true, Ordering::Release);
        }
    }

    #[test]
    fn test_mux_pool_evicts_and_closes_on_dropped_or_failed_guard() {
        let pool = MuxConnPool::default();
        let conn = MockMuxConn::new();
        pool.put(conn.clone());

        // Successful checkout keeps the connection in the pool.
        {
            let (id, _) = pool.checkout().expect("checkout 1");
            let mut guard = MuxCheckoutGuard::new(&pool, id);
            guard.mark_ok();
        }
        assert!(!conn.closed.load(Ordering::Acquire));

        // Failed or cancelled checkout (guard dropped without mark_ok) evicts and closes.
        {
            let (id, _) = pool.checkout().expect("checkout 2");
            let _guard = MuxCheckoutGuard::new(&pool, id);
        }
        assert!(conn.closed.load(Ordering::Acquire));
        assert!(pool.checkout().is_none());
    }

    #[test]
    fn test_mux_pool_purges_dead_connections_and_closes_on_drop() {
        let dead = MockMuxConn::new();
        let live = MockMuxConn::new();
        {
            let pool = MuxConnPool::default();
            pool.put(dead.clone());
            dead.alive.store(false, Ordering::Release);
            pool.put(live.clone());

            assert!(dead.closed.load(Ordering::Acquire));
            assert!(!live.closed.load(Ordering::Acquire));
            assert!(pool.checkout().is_some());
        }
        // Pool drop closes remaining live connections.
        assert!(live.closed.load(Ordering::Acquire));
    }

    #[test]
    fn test_pooled_attempt_timeout_bounds() {
        assert_eq!(
            pooled_attempt_timeout(Duration::from_millis(3000)),
            Duration::from_millis(1500)
        );
        assert_eq!(
            pooled_attempt_timeout(Duration::from_millis(5000)),
            Duration::from_millis(2500)
        );
        assert_eq!(
            pooled_attempt_timeout(Duration::from_millis(1200)),
            Duration::from_millis(800)
        );
        assert_eq!(
            pooled_attempt_timeout(Duration::from_millis(400)),
            Duration::from_millis(400)
        );
    }
}
