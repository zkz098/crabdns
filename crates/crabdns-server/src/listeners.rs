use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use crabdns_core::{DnsPipeline, QueryContext, QueryProtocol, UdpFastOutcome, build_raw_formerr};
use dashmap::DashMap;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinSet;

use crate::{GRACEFUL_DRAIN_TIMEOUT, drain_join_set};

const MAX_TCP_PIPELINE_INFLIGHT: usize = 32;
const MAX_TCP_CONN_LIFETIME: Duration = Duration::from_secs(300);
const ACCEPT_ERR_BACKOFF: Duration = Duration::from_millis(50);

pub(crate) struct ActiveConnGuard {
    pipeline: Arc<DnsPipeline>,
    is_dot: bool,
}

impl ActiveConnGuard {
    pub(crate) fn new_tcp(pipeline: Arc<DnsPipeline>) -> Self {
        pipeline.inc_tcp_active();
        Self {
            pipeline,
            is_dot: false,
        }
    }

    pub(crate) fn new_dot(pipeline: Arc<DnsPipeline>) -> Self {
        pipeline.inc_dot_active();
        Self {
            pipeline,
            is_dot: true,
        }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        if self.is_dot {
            self.pipeline.dec_dot_active();
        } else {
            self.pipeline.dec_tcp_active();
        }
    }
}

pub(crate) struct IpConnLimiter {
    global: Arc<Semaphore>,
    per_ip: Arc<DashMap<IpAddr, usize>>,
    max_per_ip: usize,
}

pub(crate) struct IpConnGuard {
    _global: OwnedSemaphorePermit,
    per_ip: Arc<DashMap<IpAddr, usize>>,
    ip: IpAddr,
}

impl Drop for IpConnGuard {
    fn drop(&mut self) {
        self.per_ip.remove_if_mut(&self.ip, |_, count| {
            *count = count.saturating_sub(1);
            *count == 0
        });
    }
}

impl IpConnLimiter {
    pub(crate) fn new(max_global: usize, max_per_ip: usize) -> Self {
        Self {
            global: Arc::new(Semaphore::new(max_global.max(1))),
            per_ip: Arc::new(DashMap::new()),
            max_per_ip: max_per_ip.max(1),
        }
    }

    pub(crate) fn try_acquire(&self, ip: IpAddr) -> Option<IpConnGuard> {
        let global = Arc::clone(&self.global).try_acquire_owned().ok()?;
        let mut entry = self.per_ip.entry(ip).or_insert(0);
        if *entry >= self.max_per_ip {
            if *entry == 0 {
                drop(entry);
                self.per_ip.remove_if(&ip, |_, v| *v == 0);
            }
            return None;
        }
        *entry += 1;
        drop(entry);
        Some(IpConnGuard {
            _global: global,
            per_ip: Arc::clone(&self.per_ip),
            ip,
        })
    }
}

pub(crate) fn bind_udp_sockets(
    addr: SocketAddr,
    count: usize,
) -> anyhow::Result<Vec<Arc<UdpSocket>>> {
    #[cfg(unix)]
    {
        let mut sockets = Vec::with_capacity(count);
        for _ in 0..count {
            let domain = socket2::Domain::for_address(addr);
            let sock =
                socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
            sock.set_reuse_address(true)?;
            sock.set_reuse_port(true)?;
            sock.set_nonblocking(true)?;
            sock.bind(&addr.into())?;
            let std_sock: std::net::UdpSocket = sock.into();
            sockets.push(Arc::new(UdpSocket::from_std(std_sock)?));
        }
        Ok(sockets)
    }
    #[cfg(not(unix))]
    {
        let _ = count;
        let sock = std::net::UdpSocket::bind(addr)?;
        sock.set_nonblocking(true)?;
        Ok(vec![Arc::new(UdpSocket::from_std(sock)?)])
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod udp_batch {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::RawFd;

    use crabdns_core::{DnsPipeline, UdpFastOutcome};

    pub const BATCH_SIZE: usize = 32;
    const BUF_CAP: usize = 4096;

    pub struct UdpBatchBuffers {
        recv_bufs: Box<[Vec<u8>]>,
        recv_iov: [libc::iovec; BATCH_SIZE],
        recv_addrs: [libc::sockaddr_storage; BATCH_SIZE],
        recv_hdrs: [libc::mmsghdr; BATCH_SIZE],
        pub send_bufs: Box<[Vec<u8>]>,
        send_iov: [libc::iovec; BATCH_SIZE],
        send_addrs: [libc::sockaddr_storage; BATCH_SIZE],
        send_hdrs: [libc::mmsghdr; BATCH_SIZE],
        pub send_peers: [SocketAddr; BATCH_SIZE],
    }

    // SAFETY: `UdpBatchBuffers` owns all backing buffers (`recv_bufs`, `send_bufs`) and only
    // writes raw pointers into `iovec`/`mmsghdr` transiently inside synchronous `recv_batch` and
    // `send_batch` calls that complete before returning.
    unsafe impl Send for UdpBatchBuffers {}

    impl UdpBatchBuffers {
        pub fn new() -> Self {
            let mut recv_bufs: Vec<Vec<u8>> =
                (0..BATCH_SIZE).map(|_| vec![0_u8; BUF_CAP]).collect();
            let send_bufs: Vec<Vec<u8>> =
                (0..BATCH_SIZE).map(|_| Vec::with_capacity(512)).collect();
            // SAFETY: C POD structs (`iovec`, `sockaddr_storage`, `mmsghdr`) are valid when zero-initialized.
            let mut recv_iov: [libc::iovec; BATCH_SIZE] = unsafe { std::mem::zeroed() };
            // SAFETY: `sockaddr_storage` is a C POD struct valid when zero-initialized.
            let recv_addrs: [libc::sockaddr_storage; BATCH_SIZE] = unsafe { std::mem::zeroed() };
            // SAFETY: `mmsghdr` is a C POD struct valid when zero-initialized.
            let recv_hdrs: [libc::mmsghdr; BATCH_SIZE] = unsafe { std::mem::zeroed() };
            // SAFETY: `iovec` is a C POD struct valid when zero-initialized.
            let send_iov: [libc::iovec; BATCH_SIZE] = unsafe { std::mem::zeroed() };
            // SAFETY: `sockaddr_storage` is a C POD struct valid when zero-initialized.
            let send_addrs: [libc::sockaddr_storage; BATCH_SIZE] = unsafe { std::mem::zeroed() };
            // SAFETY: `mmsghdr` is a C POD struct valid when zero-initialized.
            let send_hdrs: [libc::mmsghdr; BATCH_SIZE] = unsafe { std::mem::zeroed() };
            let zero_peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));

            for i in 0..BATCH_SIZE {
                recv_iov[i].iov_base = recv_bufs[i].as_mut_ptr().cast();
                recv_iov[i].iov_len = BUF_CAP;
            }

            Self {
                recv_bufs: recv_bufs.into_boxed_slice(),
                recv_iov,
                recv_addrs,
                recv_hdrs,
                send_bufs: send_bufs.into_boxed_slice(),
                send_iov,
                send_addrs,
                send_hdrs,
                send_peers: [zero_peer; BATCH_SIZE],
            }
        }

        pub fn prepare_recv_headers(&mut self) {
            for i in 0..BATCH_SIZE {
                self.recv_hdrs[i].msg_hdr.msg_name = (&raw mut self.recv_addrs[i]).cast();
                self.recv_hdrs[i].msg_hdr.msg_namelen =
                    std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                self.recv_hdrs[i].msg_hdr.msg_iov = &raw mut self.recv_iov[i];
                self.recv_hdrs[i].msg_hdr.msg_iovlen = 1;
                self.recv_hdrs[i].msg_hdr.msg_control = std::ptr::null_mut();
                self.recv_hdrs[i].msg_hdr.msg_controllen = 0;
                self.recv_hdrs[i].msg_hdr.msg_flags = 0;
                self.recv_hdrs[i].msg_len = 0;
            }
        }

        #[cfg(target_env = "musl")]
        const MMSG_DONTWAIT_FLAGS: libc::c_uint = libc::MSG_DONTWAIT.cast_unsigned();
        #[cfg(not(target_env = "musl"))]
        const MMSG_DONTWAIT_FLAGS: libc::c_int = libc::MSG_DONTWAIT;

        pub fn recv_batch(&mut self, fd: RawFd) -> std::io::Result<usize> {
            self.prepare_recv_headers();
            // SAFETY: `fd` is a valid non-blocking UDP socket fd; `recv_hdrs` points to owned
            // `recv_addrs` and `recv_iov` (which points to owned `recv_bufs` of length `BUF_CAP`).
            let n = unsafe {
                libc::recvmmsg(
                    fd,
                    self.recv_hdrs.as_mut_ptr(),
                    BATCH_SIZE as libc::c_uint,
                    Self::MMSG_DONTWAIT_FLAGS,
                    std::ptr::null_mut(),
                )
            };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(usize::try_from(n).unwrap_or(0))
        }

        #[inline]
        pub fn recv_packet_parts(&self, idx: usize) -> Option<(usize, SocketAddr)> {
            let len = (self.recv_hdrs[idx].msg_len as usize).min(BUF_CAP);
            let addr = storage_to_socket_addr(&self.recv_addrs[idx])?;
            Some((len, addr))
        }

        #[inline]
        pub fn handle_fast(
            &mut self,
            idx: usize,
            len: usize,
            peer: SocketAddr,
            send_idx: usize,
            pipeline: &DnsPipeline,
        ) -> UdpFastOutcome {
            let pkt = &self.recv_bufs[idx][..len];
            let out = &mut self.send_bufs[send_idx];
            pipeline.try_handle_udp_fast(pkt, peer, out)
        }

        #[inline]
        pub fn copy_packet(&self, idx: usize, len: usize) -> Vec<u8> {
            self.recv_bufs[idx][..len].to_vec()
        }

        pub fn prepare_send_headers(&mut self, count: usize) {
            for i in 0..count {
                let len = write_socket_addr_to_storage(self.send_peers[i], &mut self.send_addrs[i]);
                self.send_iov[i].iov_base = self.send_bufs[i].as_mut_ptr().cast();
                self.send_iov[i].iov_len = self.send_bufs[i].len();
                self.send_hdrs[i].msg_hdr.msg_name = (&raw mut self.send_addrs[i]).cast();
                self.send_hdrs[i].msg_hdr.msg_namelen = len;
                self.send_hdrs[i].msg_hdr.msg_iov = &raw mut self.send_iov[i];
                self.send_hdrs[i].msg_hdr.msg_iovlen = 1;
                self.send_hdrs[i].msg_hdr.msg_control = std::ptr::null_mut();
                self.send_hdrs[i].msg_hdr.msg_controllen = 0;
                self.send_hdrs[i].msg_hdr.msg_flags = 0;
                self.send_hdrs[i].msg_len = 0;
            }
        }

        pub fn send_batch(&mut self, fd: RawFd, count: usize) -> std::io::Result<usize> {
            self.prepare_send_headers(count);
            // SAFETY: `fd` is a valid UDP socket fd; `send_hdrs[..count]` points to owned
            // `send_addrs[..count]` and `send_iov[..count]` (pointing to `send_bufs[..count]`).
            let n = unsafe {
                libc::sendmmsg(
                    fd,
                    self.send_hdrs.as_mut_ptr(),
                    count as libc::c_uint,
                    Self::MMSG_DONTWAIT_FLAGS,
                )
            };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(usize::try_from(n).unwrap_or(0))
        }
    }

    fn storage_to_socket_addr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
        match i32::from(storage.ss_family) {
            libc::AF_INET => {
                let p: *const libc::sockaddr_in = (&raw const *storage).cast();
                // SAFETY: `ss_family == AF_INET` guarantees the storage holds a `sockaddr_in`.
                let sa = unsafe { std::ptr::read_unaligned(p) };
                let ip = Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes());
                let port = u16::from_be(sa.sin_port);
                Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
            }
            libc::AF_INET6 => {
                let p: *const libc::sockaddr_in6 = (&raw const *storage).cast();
                // SAFETY: `ss_family == AF_INET6` guarantees the storage holds a `sockaddr_in6`.
                let sa = unsafe { std::ptr::read_unaligned(p) };
                let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
                let port = u16::from_be(sa.sin6_port);
                Some(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    port,
                    sa.sin6_flowinfo,
                    sa.sin6_scope_id,
                )))
            }
            _ => None,
        }
    }

    fn write_socket_addr_to_storage(
        addr: SocketAddr,
        storage: &mut libc::sockaddr_storage,
    ) -> libc::socklen_t {
        // SAFETY: `storage` is a valid mutable `sockaddr_storage` reference.
        unsafe {
            std::ptr::write_bytes(storage, 0, 1);
        }
        match addr {
            SocketAddr::V4(v4) => {
                let sa = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: v4.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4.ip().octets()),
                    },
                    sin_zero: [0; 8],
                };
                // SAFETY: `sockaddr_storage` is at least as large as `sockaddr_in`.
                unsafe {
                    std::ptr::write_unaligned((&raw mut *storage).cast(), sa);
                }
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
            }
            SocketAddr::V6(v6) => {
                let sa = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.ip().octets(),
                    },
                    sin6_scope_id: v6.scope_id(),
                };
                // SAFETY: `sockaddr_storage` is at least as large as `sockaddr_in6`.
                unsafe {
                    std::ptr::write_unaligned((&raw mut *storage).cast(), sa);
                }
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn test_sockaddr_storage_roundtrip_v4_v6() {
            // SAFETY: zeroed `sockaddr_storage` is valid POD.
            let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };

            let v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 5353));
            let len4 = write_socket_addr_to_storage(v4, &mut storage);
            assert_eq!(len4 as usize, std::mem::size_of::<libc::sockaddr_in>());
            assert_eq!(storage_to_socket_addr(&storage), Some(v4));

            let v6 = SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
                853,
                0x1234,
                7,
            ));
            let len6 = write_socket_addr_to_storage(v6, &mut storage);
            assert_eq!(len6 as usize, std::mem::size_of::<libc::sockaddr_in6>());
            assert_eq!(storage_to_socket_addr(&storage), Some(v6));

            storage.ss_family = libc::AF_UNSPEC as libc::sa_family_t;
            assert_eq!(storage_to_socket_addr(&storage), None);
        }

        #[test]
        fn test_udp_batch_prepare_headers_and_iov_miri() {
            let mut batch = UdpBatchBuffers::new();
            batch.prepare_recv_headers();

            // Simulate kernel writing 12 bytes from an IPv4 peer into slot 0 and 16 bytes from IPv6 into slot 1.
            let peer0 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40001));
            let peer1 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 40002, 0, 0));
            write_socket_addr_to_storage(peer0, &mut batch.recv_addrs[0]);
            write_socket_addr_to_storage(peer1, &mut batch.recv_addrs[1]);
            batch.recv_bufs[0][..12].copy_from_slice(&[0xAB; 12]);
            batch.recv_bufs[1][..16].copy_from_slice(&[0xCD; 16]);
            batch.recv_hdrs[0].msg_len = 12;
            batch.recv_hdrs[1].msg_len = 16;

            assert_eq!(batch.recv_packet_parts(0), Some((12, peer0)));
            assert_eq!(batch.recv_packet_parts(1), Some((16, peer1)));
            assert_eq!(batch.copy_packet(0, 12), vec![0xAB; 12]);
            assert_eq!(batch.copy_packet(1, 16), vec![0xCD; 16]);

            // Prepare 2 outbound responses and verify iov/name pointers.
            batch.send_bufs[0].extend_from_slice(b"resp0");
            batch.send_bufs[1].extend_from_slice(b"resp11");
            batch.send_peers[0] = peer0;
            batch.send_peers[1] = peer1;
            batch.prepare_send_headers(2);

            assert_eq!(batch.send_iov[0].iov_len, 5);
            assert_eq!(batch.send_iov[1].iov_len, 6);
            assert_eq!(storage_to_socket_addr(&batch.send_addrs[0]), Some(peer0));
            assert_eq!(storage_to_socket_addr(&batch.send_addrs[1]), Some(peer1));
        }
    }
}

pub(crate) async fn run_udp_server(
    socket: Arc<UdpSocket>,
    pipeline: Arc<DnsPipeline>,
    limiter: Arc<Semaphore>,
    shutdown_rx: watch::Receiver<bool>,
) {
    #[cfg(target_os = "linux")]
    {
        run_udp_server_batched(socket, pipeline, limiter, shutdown_rx).await;
    }
    #[cfg(not(target_os = "linux"))]
    {
        run_udp_server_single(socket, pipeline, limiter, shutdown_rx).await;
    }
}

#[cfg(target_os = "linux")]
async fn run_udp_server_batched(
    socket: Arc<UdpSocket>,
    pipeline: Arc<DnsPipeline>,
    limiter: Arc<Semaphore>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    use std::os::fd::AsRawFd;

    let mut batch = udp_batch::UdpBatchBuffers::new();
    let mut tasks = JoinSet::new();
    let fd = socket.as_raw_fd();
    loop {
        tokio::select! {
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            ready = socket.readable() => {
                if let Err(err) = ready {
                    tracing::warn!(error = %err, "UDP DNS readable error; backing off");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
                let count = match socket.try_io(tokio::io::Interest::READABLE, || batch.recv_batch(fd)) {
                    Ok(n) => n,
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(err) => {
                        tracing::warn!(error = %err, "UDP DNS recvmmsg error; backing off");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                let mut send_count = 0_usize;
                for i in 0..count {
                    let Some((len, peer)) = batch.recv_packet_parts(i) else {
                        continue;
                    };
                    if batch.handle_fast(i, len, peer, send_count, &pipeline)
                        == UdpFastOutcome::Handled
                    {
                        if !batch.send_bufs[send_count].is_empty() {
                            batch.send_peers[send_count] = peer;
                            send_count += 1;
                        }
                        continue;
                    }
                    let Ok(permit) = Arc::clone(&limiter).try_acquire_owned() else {
                        pipeline.record_udp_dropped();
                        tracing::warn!(peer = %peer, "UDP DNS query dropped: max inflight reached");
                        continue;
                    };
                    let packet = batch.copy_packet(i, len);
                    let sock = Arc::clone(&socket);
                    let pipe = Arc::clone(&pipeline);
                    tasks.spawn(async move {
                        let _permit = permit;
                        match pipe.handle_packet(&packet, peer).await {
                            Ok(resp) => {
                                if !resp.is_empty() {
                                    let _ = sock.send_to(&resp, peer).await;
                                }
                            }
                            Err(err) => {
                                tracing::debug!(peer = %peer, error = %err, "failed to handle UDP DNS query");
                            }
                        }
                    });
                }
                if send_count > 0 {
                    let sent = socket
                        .try_io(tokio::io::Interest::WRITABLE, || batch.send_batch(fd, send_count))
                        .unwrap_or(0);
                    for i in sent..send_count {
                        let _ = socket.send_to(&batch.send_bufs[i], batch.send_peers[i]).await;
                    }
                }
            }
        }
    }
    drain_join_set(&mut tasks, GRACEFUL_DRAIN_TIMEOUT).await;
}

#[cfg(not(target_os = "linux"))]
async fn run_udp_server_single(
    socket: Arc<UdpSocket>,
    pipeline: Arc<DnsPipeline>,
    limiter: Arc<Semaphore>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut buf = vec![0_u8; 4096];
    let mut fast_resp = Vec::with_capacity(512);
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            recv_res = socket.recv_from(&mut buf) => {
                let (len, peer) = match recv_res {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(error = %err, "UDP DNS recv error; backing off");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                if pipeline.try_handle_udp_fast(&buf[..len], peer, &mut fast_resp)
                    == UdpFastOutcome::Handled
                {
                    if !fast_resp.is_empty()
                        && let Err(err) = socket.try_send_to(&fast_resp, peer)
                        && err.kind() == std::io::ErrorKind::WouldBlock
                    {
                        let _ = socket.send_to(&fast_resp, peer).await;
                    }
                    continue;
                }
                let Ok(permit) = Arc::clone(&limiter).try_acquire_owned() else {
                    pipeline.record_udp_dropped();
                    tracing::warn!(peer = %peer, "UDP DNS query dropped: max inflight reached");
                    continue;
                };
                let packet = buf[..len].to_vec();
                let sock = Arc::clone(&socket);
                let pipe = Arc::clone(&pipeline);
                tasks.spawn(async move {
                    let _permit = permit;
                    match pipe.handle_packet(&packet, peer).await {
                        Ok(resp) => {
                            if !resp.is_empty() {
                                let _ = sock.send_to(&resp, peer).await;
                            }
                        }
                        Err(err) => {
                            tracing::debug!(peer = %peer, error = %err, "failed to handle UDP DNS query");
                        }
                    }
                });
            }
        }
    }
    drain_join_set(&mut tasks, GRACEFUL_DRAIN_TIMEOUT).await;
}

pub(crate) async fn run_tcp_server(
    listener: TcpListener,
    pipeline: Arc<DnsPipeline>,
    max_connections: usize,
    idle_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let per_ip_limit = (max_connections / 2).max(8);
    let limiter = IpConnLimiter::new(max_connections.max(1), per_ip_limit);
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            accept_res = listener.accept() => {
                let (stream, peer) = match accept_res {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(error = %err, "TCP DNS accept error; backing off");
                        tokio::time::sleep(ACCEPT_ERR_BACKOFF).await;
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);
                let Some(guard) = limiter.try_acquire(peer.ip()) else {
                    pipeline.record_tcp_rejected();
                    tracing::warn!(peer = %peer, "TCP DNS connection rejected: connection limit reached");
                    drop(stream);
                    continue;
                };
                let pipe = Arc::clone(&pipeline);
                let conn_shutdown = shutdown_rx.clone();
                tasks.spawn(async move {
                    let _guard = guard;
                    let _active = ActiveConnGuard::new_tcp(Arc::clone(&pipe));
                    if let Err(err) = handle_dns_stream_with_context(
                        stream,
                        peer,
                        pipe,
                        idle_timeout,
                        QueryProtocol::Tcp,
                        None,
                        conn_shutdown,
                    )
                    .await
                    {
                        tracing::debug!(peer = %peer, error = %err, "TCP DNS connection closed");
                    }
                });
            }
        }
    }
    drain_join_set(&mut tasks, GRACEFUL_DRAIN_TIMEOUT).await;
}

pub(crate) async fn handle_dns_stream_with_context<S>(
    stream: S,
    peer: SocketAddr,
    pipeline: Arc<DnsPipeline>,
    idle_timeout: Duration,
    protocol: QueryProtocol,
    client_id: Option<String>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, writer) = tokio::io::split(stream);
    let (resp_tx, resp_rx) = mpsc::channel::<Vec<u8>>(MAX_TCP_PIPELINE_INFLIGHT);
    let (write_err_tx, mut write_err_rx) = watch::channel(false);

    let reader_fut = async {
        let mut len_buf = [0_u8; 2];
        let mut len_read = 0_usize;
        let mut query_buf = Vec::with_capacity(512);
        let mut fast_resp = Vec::with_capacity(512);
        let fast_ctx = QueryContext {
            client_addr: peer,
            protocol,
            client_id: client_id.clone(),
        };
        let mut inflight = JoinSet::new();
        let inflight_sem = Arc::new(Semaphore::new(MAX_TCP_PIPELINE_INFLIGHT));
        let conn_deadline = tokio::time::Instant::now() + MAX_TCP_CONN_LIFETIME;

        loop {
            while len_read < 2 {
                let read_res = tokio::select! {
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            return;
                        }
                        continue;
                    }
                    res = write_err_rx.changed() => {
                        if res.is_err() || *write_err_rx.borrow() {
                            return;
                        }
                        continue;
                    }
                    () = tokio::time::sleep_until(conn_deadline) => return,
                    Some(_) = inflight.join_next(), if !inflight.is_empty() => continue,
                    res = tokio::time::timeout(idle_timeout, reader.read(&mut len_buf[len_read..])) => res,
                };
                match read_res {
                    Ok(Ok(0) | Err(_)) | Err(_) => return,
                    Ok(Ok(n)) => len_read += n,
                }
            }
            len_read = 0;
            let len = usize::from(u16::from_be_bytes(len_buf));
            if len == 0 || len > 65_535 {
                break;
            }
            query_buf.resize(len, 0);
            if !matches!(
                tokio::time::timeout(idle_timeout, reader.read_exact(&mut query_buf)).await,
                Ok(Ok(_))
            ) {
                break;
            }

            if pipeline.try_handle_fast_with_context(&query_buf, &fast_ctx, &mut fast_resp)
                == UdpFastOutcome::Handled
            {
                if !fast_resp.is_empty() {
                    let resp = std::mem::replace(&mut fast_resp, Vec::with_capacity(512));
                    if resp_tx.send(resp).await.is_err() {
                        break;
                    }
                }
                continue;
            }

            let permit_res = tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = write_err_rx.changed() => break,
                res = tokio::time::timeout(idle_timeout, Arc::clone(&inflight_sem).acquire_owned()) => res,
            };
            let Ok(Ok(permit)) = permit_res else {
                break;
            };

            let pipe = Arc::clone(&pipeline);
            let tx = resp_tx.clone();
            let cid = client_id.clone();
            let query = query_buf.clone();
            inflight.spawn(async move {
                let _permit = permit;
                let ctx = QueryContext {
                    client_addr: peer,
                    protocol,
                    client_id: cid,
                };
                let resp_opt = match pipe.handle_packet_with_context(&query, ctx).await {
                    Ok(resp) => Some(resp),
                    Err(_) => build_raw_formerr(&query),
                };
                if let Some(resp) = resp_opt {
                    let _ = tx.send(resp).await;
                }
            });
        }
        drop(resp_tx);
        drain_join_set(&mut inflight, GRACEFUL_DRAIN_TIMEOUT).await;
    };

    let writer_fut = write_dns_stream_responses(writer, resp_rx, write_err_tx, idle_timeout);

    tokio::join!(reader_fut, writer_fut);
    Ok(())
}

async fn write_dns_stream_responses<W>(
    mut writer: W,
    mut resp_rx: mpsc::Receiver<Vec<u8>>,
    write_err_tx: watch::Sender<bool>,
    idle_timeout: Duration,
) where
    W: AsyncWrite + Unpin,
{
    let mut write_buf = Vec::with_capacity(514);
    while let Some(resp) = resp_rx.recv().await {
        let Ok(resp_len) = u16::try_from(resp.len()) else {
            continue;
        };
        write_buf.clear();
        write_buf.extend_from_slice(&resp_len.to_be_bytes());
        write_buf.extend_from_slice(&resp);
        let write_res = tokio::time::timeout(idle_timeout, async {
            writer.write_all(&write_buf).await?;
            writer.flush().await
        })
        .await;
        if !matches!(write_res, Ok(Ok(()))) {
            let _ = write_err_tx.send(true);
            break;
        }
    }
}
