use super::*;
use hickory_proto::op::OpCode;
use hickory_proto::rr::rdata::SOA;
use hickory_proto::rr::{Name, RecordType};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[test]
fn test_builtin_recursor_initializes() {
    let cfg = RecursiveConfig {
        enabled: true,
        qname_minimization: RecursiveQnameMinimization::Strict,
        dnssec_validate: true,
        case_randomization: true,
        opportunistic_encryption: Some(true),
        ipv6_mode: Some(RecursiveIpMode::Ipv4Only),
        edns_payload_len: Some(1232),
        recursion_limit: Some(16),
        ns_recursion_limit: Some(16),
        ns_cache_size: Some(1024),
        response_cache_size: Some(0),
        min_ttl_secs: Some(30),
        max_ttl_secs: Some(3600),
        custom_root_hints: None,
        allow_server: None,
        deny_server: Some(vec!["192.0.2.0/24".to_string()]),
        deny_answers: Some(vec!["198.51.100.0/24".to_string()]),
        ..RecursiveConfig::default()
    };
    let recursor = BuiltinRecursor::new(&cfg, 5000).expect("recursor should initialize");
    assert!(!recursor.is_ipv6_active());
    assert_eq!(recursor.timeout(), Duration::from_millis(8000));
    let stats = recursor.stats();
    assert_eq!(stats.queries_total, 0);
    assert!(!stats.ipv6_active);
}

#[test]
fn test_invalid_cidr_rejected() {
    let cfg = RecursiveConfig {
        enabled: true,
        deny_server: Some(vec!["not-a-cidr".to_string()]),
        ..RecursiveConfig::default()
    };
    assert!(BuiltinRecursor::new(&cfg, 5000).is_err());
}

#[test]
fn test_negative_response_preserves_soa_and_authorities() {
    let qname = Name::from_str("missing.example.com.").unwrap();
    let mut req = Message::new(42, MessageType::Query, OpCode::Query);
    req.add_query(Query::query(qname.clone(), RecordType::A));

    let soa_name = Name::from_str("example.com.").unwrap();
    let soa = Record::from_rdata(
        soa_name.clone(),
        300,
        SOA::new(
            Name::from_str("ns1.example.com.").unwrap(),
            Name::from_str("hostmaster.example.com.").unwrap(),
            1,
            3600,
            900,
            604_800,
            300,
        ),
    );
    let ns = Record::from_rdata(
        soa_name,
        300,
        RData::NS(hickory_proto::rr::rdata::NS(
            Name::from_str("ns1.example.com.").unwrap(),
        )),
    );
    let mut no_records = hickory_resolver::net::NoRecords::new(
        Query::query(qname, RecordType::A),
        ResponseCode::NXDomain,
    );
    no_records.soa = Some(Box::new(soa));
    no_records.authorities = Some(Arc::from(vec![ns]));
    let wire = build_negative_response(
        &req,
        ResponseCode::NXDomain,
        RecursorError::from(NetError::from(no_records)),
    )
    .unwrap();
    let parsed = Message::from_vec(&wire).unwrap();
    assert_eq!(parsed.response_code, ResponseCode::NXDomain);
    assert_eq!(parsed.authorities.len(), 2);
    assert!(
        parsed
            .authorities
            .iter()
            .any(|r| r.record_type() == RecordType::SOA)
    );
    assert!(
        parsed
            .authorities
            .iter()
            .any(|r| r.record_type() == RecordType::NS)
    );
}

#[test]
fn test_custom_root_hints_and_ip_mode_filtering() {
    let cfg = RecursiveConfig {
        enabled: true,
        ipv6_mode: Some(RecursiveIpMode::Ipv4Only),
        custom_root_hints: Some(vec!["2001:db8::1".to_string()]),
        ..RecursiveConfig::default()
    };
    assert!(BuiltinRecursor::new(&cfg, 5000).is_err());

    let cfg_v4 = RecursiveConfig {
        enabled: true,
        ipv6_mode: Some(RecursiveIpMode::Ipv4Only),
        custom_root_hints: Some(vec!["198.41.0.4".to_string()]),
        allow_server: Some(vec!["127.0.0.1/32".to_string()]),
        ..RecursiveConfig::default()
    };
    assert!(BuiltinRecursor::new(&cfg_v4, 5000).is_ok());
}

#[tokio::test]
async fn test_query_message_missing_question_and_nta_wiring() {
    let cfg = RecursiveConfig {
        enabled: true,
        dnssec_validate: true,
        ipv6_mode: Some(RecursiveIpMode::Ipv4Only),
        ..RecursiveConfig::default()
    };
    let ntas = vec![crate::dnssec_anchors::DnssecNta {
        domain: "broken.example".to_string(),
        expires_at_unix_secs: None,
        reason: "test".to_string(),
    }];
    let recursor = BuiltinRecursor::new_with_dnssec_config(&cfg, 2000, &[], &ntas)
        .expect("recursor with NTA should initialize");
    assert!(recursor.primary.validating.is_some());
    assert!(
        recursor
            .ntas
            .is_covered("sub.broken.example.", 1_800_000_000)
    );

    let empty_msg = Message::new(1, MessageType::Query, OpCode::Query);
    let err = recursor.query_message(&empty_msg).await.unwrap_err();
    assert!(matches!(err, RecursorQueryError::Protocol(_)));
    assert_eq!(recursor.stats().queries_total, 0);
}

#[derive(Clone)]
struct PortRedirectRuntime {
    inner: hickory_resolver::net::runtime::TokioRuntimeProvider,
    forward: Arc<std::collections::HashMap<IpAddr, u16>>,
    reverse: Arc<std::collections::HashMap<u16, IpAddr>>,
}

impl PortRedirectRuntime {
    fn new(mappings: &[(IpAddr, u16)]) -> Self {
        let mut forward = std::collections::HashMap::new();
        let mut reverse = std::collections::HashMap::new();
        for &(ip, port) in mappings {
            forward.insert(ip, port);
            reverse.insert(port, ip);
        }
        Self {
            inner: hickory_resolver::net::runtime::TokioRuntimeProvider::default(),
            forward: Arc::new(forward),
            reverse: Arc::new(reverse),
        }
    }

    fn map_target(&self, addr: SocketAddr) -> SocketAddr {
        if let Some(&port) = self.forward.get(&addr.ip()) {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
        } else {
            addr
        }
    }
}

struct RedirectUdpSocket {
    inner: tokio::net::UdpSocket,
    forward: Arc<std::collections::HashMap<IpAddr, u16>>,
    reverse: Arc<std::collections::HashMap<u16, IpAddr>>,
}

impl hickory_resolver::net::runtime::DnsUdpSocket for RedirectUdpSocket {
    type Time = <hickory_resolver::net::runtime::TokioRuntimeProvider as hickory_resolver::net::runtime::RuntimeProvider>::Timer;

    fn poll_recv_from(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> std::task::Poll<std::io::Result<(usize, SocketAddr)>> {
        let mut read_buf = tokio::io::ReadBuf::new(buf);
        match self.inner.poll_recv_from(cx, &mut read_buf) {
            std::task::Poll::Ready(Ok(src)) => {
                let mapped_src = self
                    .reverse
                    .get(&src.port())
                    .map_or(src, |&ip| SocketAddr::new(ip, 53));
                std::task::Poll::Ready(Ok((read_buf.filled().len(), mapped_src)))
            }
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }

    fn poll_send_to(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
        target: SocketAddr,
    ) -> std::task::Poll<std::io::Result<usize>> {
        let mapped = self.forward.get(&target.ip()).map_or(target, |&port| {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
        });
        self.inner.poll_send_to(cx, buf, mapped)
    }
}

impl hickory_resolver::net::runtime::RuntimeProvider for PortRedirectRuntime {
    type Handle = <hickory_resolver::net::runtime::TokioRuntimeProvider as hickory_resolver::net::runtime::RuntimeProvider>::Handle;
    type Timer = <hickory_resolver::net::runtime::TokioRuntimeProvider as hickory_resolver::net::runtime::RuntimeProvider>::Timer;
    type Udp = RedirectUdpSocket;
    type Tcp = <hickory_resolver::net::runtime::TokioRuntimeProvider as hickory_resolver::net::runtime::RuntimeProvider>::Tcp;

    fn create_handle(&self) -> Self::Handle {
        self.inner.create_handle()
    }

    fn connect_tcp(
        &self,
        server_addr: SocketAddr,
        bind_addr: Option<SocketAddr>,
        wait_for: Option<Duration>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<Self::Tcp>> + Send>>
    {
        self.inner
            .connect_tcp(self.map_target(server_addr), bind_addr, wait_for)
    }

    fn bind_udp(
        &self,
        local_addr: SocketAddr,
        _server_addr: SocketAddr,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<Self::Udp>> + Send>>
    {
        let forward = Arc::clone(&self.forward);
        let reverse = Arc::clone(&self.reverse);
        Box::pin(async move {
            let bind_ip = if local_addr.is_ipv6() {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
            };
            let inner = tokio::net::UdpSocket::bind(bind_ip).await?;
            Ok(RedirectUdpSocket {
                inner,
                forward,
                reverse,
            })
        })
    }
}

fn referral_response(req: &Message, zone: &str, ns_host: &str, glue_ip: Ipv4Addr) -> Vec<u8> {
    use hickory_proto::rr::Name;
    use hickory_proto::rr::rdata::{A, NS};

    let mut resp = Message::new(req.id, MessageType::Response, OpCode::Query);
    resp.metadata.recursion_desired = req.recursion_desired;
    resp.metadata.response_code = ResponseCode::NoError;
    resp.queries.clone_from(&req.queries);
    let ns_name = Name::from_ascii(ns_host).unwrap();
    resp.add_authority(Record::from_rdata(
        Name::from_ascii(zone).unwrap(),
        172_800,
        RData::NS(NS(ns_name.clone())),
    ));
    resp.add_additional(Record::from_rdata(ns_name, 172_800, RData::A(A(glue_ip))));
    resp.to_vec().unwrap()
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn test_multi_hop_iterative_sandbox_tcp_fallback_and_breaker() {
    use hickory_proto::op::OpCode;
    use hickory_proto::rr::rdata::{A, TXT};
    use hickory_proto::rr::{Name, RecordType};
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let root_ip = Ipv4Addr::new(198, 41, 0, 4);
    let tld_ip = Ipv4Addr::new(192, 5, 6, 30);
    let auth_ip = Ipv4Addr::new(192, 0, 2, 50);

    let root_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let root_port = root_sock.local_addr().unwrap().port();
    let root_hits = Arc::new(AtomicUsize::new(0));
    let root_saw_full_qname = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let hits = Arc::clone(&root_hits);
        let saw_full = Arc::clone(&root_saw_full_qname);
        tokio::spawn(async move {
            let mut buf = [0_u8; 4096];
            while let Ok((len, peer)) = root_sock.recv_from(&mut buf).await {
                let Ok(req) = Message::from_vec(&buf[..len]) else {
                    continue;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                if let Some(q) = req.queries.first()
                    && q.name().to_ascii().eq_ignore_ascii_case("www.example.com.")
                {
                    saw_full.store(true, Ordering::SeqCst);
                }
                let wire = referral_response(&req, "com.", "a.gtld-servers.net.", tld_ip);
                let _ = root_sock.send_to(&wire, peer).await;
            }
        });
    }

    let tld_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tld_port = tld_sock.local_addr().unwrap().port();
    let tld_hits = Arc::new(AtomicUsize::new(0));
    {
        let hits = Arc::clone(&tld_hits);
        tokio::spawn(async move {
            let mut buf = [0_u8; 4096];
            while let Ok((len, peer)) = tld_sock.recv_from(&mut buf).await {
                let Ok(req) = Message::from_vec(&buf[..len]) else {
                    continue;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                let wire = referral_response(&req, "example.com.", "ns1.example.com.", auth_ip);
                let _ = tld_sock.send_to(&wire, peer).await;
            }
        });
    }

    let auth_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let auth_port = auth_udp.local_addr().unwrap().port();
    let auth_tcp = tokio::net::TcpListener::bind(("127.0.0.1", auth_port))
        .await
        .unwrap();
    let auth_hits = Arc::new(AtomicUsize::new(0));
    {
        let hits = Arc::clone(&auth_hits);
        tokio::spawn(async move {
            let mut buf = [0_u8; 4096];
            while let Ok((len, peer)) = auth_udp.recv_from(&mut buf).await {
                let Ok(req) = Message::from_vec(&buf[..len]) else {
                    continue;
                };
                let Some(q) = req.queries.first().cloned() else {
                    continue;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                let qname = q.name().to_ascii().to_ascii_lowercase();
                let mut resp = Message::new(req.id, MessageType::Response, OpCode::Query);
                resp.metadata.authoritative = true;
                resp.queries.clone_from(&req.queries);
                if qname == "www.example.com." {
                    resp.metadata.response_code = ResponseCode::NoError;
                    if q.query_type() == RecordType::A {
                        resp.add_answer(Record::from_rdata(
                            q.name().clone(),
                            300,
                            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
                        ));
                    }
                } else if qname == "big.example.com." {
                    resp.metadata.response_code = ResponseCode::NoError;
                    if q.query_type() == RecordType::TXT {
                        resp.metadata.truncation = true;
                    }
                } else if qname == "broken.example.com." {
                    if q.query_type() == RecordType::A {
                        resp.metadata.response_code = ResponseCode::ServFail;
                    } else {
                        resp.metadata.response_code = ResponseCode::NoError;
                    }
                } else {
                    resp.metadata.response_code = ResponseCode::NXDomain;
                }
                if let Ok(wire) = resp.to_vec() {
                    let _ = auth_udp.send_to(&wire, peer).await;
                }
            }
        });
    }
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = auth_tcp.accept().await {
            tokio::spawn(async move {
                let mut len_buf = [0_u8; 2];
                while stream.read_exact(&mut len_buf).await.is_ok() {
                    let qlen = usize::from(u16::from_be_bytes(len_buf));
                    let mut qbuf = vec![0_u8; qlen];
                    if stream.read_exact(&mut qbuf).await.is_err() {
                        break;
                    }
                    let Ok(req) = Message::from_vec(&qbuf) else {
                        break;
                    };
                    let Some(q) = req.queries.first().cloned() else {
                        break;
                    };
                    let mut resp = Message::new(req.id, MessageType::Response, OpCode::Query);
                    resp.metadata.authoritative = true;
                    resp.metadata.response_code = ResponseCode::NoError;
                    resp.queries.clone_from(&req.queries);
                    resp.add_answer(Record::from_rdata(
                        q.name().clone(),
                        300,
                        RData::TXT(
                            TXT::try_new(std::iter::once(b"tcp-fallback-ok".as_slice())).unwrap(),
                        ),
                    ));
                    let wire = resp.to_vec().unwrap();
                    let prefix = u16::try_from(wire.len()).unwrap().to_be_bytes();
                    if stream.write_all(&prefix).await.is_err()
                        || stream.write_all(&wire).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });

    let provider = PortRedirectRuntime::new(&[
        (IpAddr::V4(root_ip), root_port),
        (IpAddr::V4(tld_ip), tld_port),
        (IpAddr::V4(auth_ip), auth_port),
    ]);
    let cfg = RecursiveConfig {
        enabled: true,
        qname_minimization: RecursiveQnameMinimization::Strict,
        ipv6_mode: Some(RecursiveIpMode::Ipv4Only),
        custom_root_hints: Some(vec![root_ip.to_string()]),
        allow_server: Some(vec![
            "127.0.0.0/8".to_string(),
            "192.0.2.0/24".to_string(),
            "192.5.6.0/24".to_string(),
            "198.41.0.0/24".to_string(),
        ]),
        warmup_enabled: Some(false),
        ..RecursiveConfig::default()
    };
    let recursor = BuiltinRecursor::new_with_runtime(
        &cfg,
        8_000,
        None,
        Arc::new(NtaList::default()),
        None,
        provider,
    )
    .unwrap();

    // 1. 3-hop iterative resolution with QNAME minimization
    let mut req = Message::new(100, MessageType::Query, OpCode::Query);
    req.metadata.recursion_desired = true;
    req.add_query(Query::query(
        Name::from_ascii("www.example.com.").unwrap(),
        RecordType::A,
    ));
    let (wire, _) = recursor.query_message(&req).await.unwrap();
    let resp = Message::from_vec(&wire).unwrap();
    assert_eq!(resp.response_code, ResponseCode::NoError);
    assert_eq!(resp.answers.len(), 1);
    assert!(root_hits.load(Ordering::SeqCst) >= 1);
    assert!(tld_hits.load(Ordering::SeqCst) >= 1);
    assert!(auth_hits.load(Ordering::SeqCst) >= 1);
    assert!(
        !root_saw_full_qname.load(Ordering::SeqCst),
        "QNAME minimization must not leak full QNAME to root server"
    );

    // 2. UDP TC=1 truncation falls back to TCP on the same authoritative endpoint
    let mut txt_req = Message::new(101, MessageType::Query, OpCode::Query);
    txt_req.metadata.recursion_desired = true;
    txt_req.add_query(Query::query(
        Name::from_ascii("big.example.com.").unwrap(),
        RecordType::TXT,
    ));
    let (txt_wire, _) = recursor.query_message(&txt_req).await.unwrap();
    let txt_resp = Message::from_vec(&txt_wire).unwrap();
    assert_eq!(txt_resp.response_code, ResponseCode::NoError);
    assert_eq!(txt_resp.answers.len(), 1);
    assert_eq!(txt_resp.answers[0].record_type(), RecordType::TXT);

    // 3. Repeated SERVFAILs trip the zone circuit breaker (4th query fails fast with CircuitOpen)
    let mut broken_req = Message::new(102, MessageType::Query, OpCode::Query);
    broken_req.metadata.recursion_desired = true;
    broken_req.add_query(Query::query(
        Name::from_ascii("broken.example.com.").unwrap(),
        RecordType::A,
    ));
    for _ in 0..3 {
        let err = recursor.query_message(&broken_req).await.unwrap_err();
        assert!(matches!(err, RecursorQueryError::Upstream(_)));
    }
    let hits_before_open = auth_hits.load(Ordering::SeqCst);
    let err = recursor.query_message(&broken_req).await.unwrap_err();
    assert!(matches!(err, RecursorQueryError::CircuitOpen));
    assert_eq!(auth_hits.load(Ordering::SeqCst), hits_before_open);
}
