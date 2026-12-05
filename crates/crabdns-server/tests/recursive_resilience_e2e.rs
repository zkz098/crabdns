use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use crabdns_core::Config;
use crabdns_server::spawn_server;
use hickory_proto::dnssec::crypto::Ed25519SigningKey;
use hickory_proto::dnssec::rdata::{DNSKEY, DNSSECRData, NSEC, RRSIG, SigInput};
use hickory_proto::dnssec::{Algorithm, SigningKey, TBS};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::rdata::{A, NS, SOA};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, SerialNumber};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

fn build_query(id: u16, domain: &str, qtype: RecordType, dnssec_ok: bool) -> Vec<u8> {
    let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(Name::from_ascii(domain).unwrap(), qtype));
    if dnssec_ok {
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        msg.set_edns(edns);
    } else {
        msg.set_edns(Edns::new());
    }
    msg.to_vec().unwrap()
}

async fn send_udp_query(server_addr: SocketAddr, query: &[u8]) -> Message {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(query, server_addr).await.unwrap();
    let mut buf = [0_u8; 4096];
    let (len, _) = tokio::time::timeout(Duration::from_secs(12), sock.recv_from(&mut buf))
        .await
        .expect("udp response timeout")
        .unwrap();
    Message::from_vec(&buf[..len]).unwrap()
}

async fn wait_for_local_root_loaded(client: &reqwest::Client, base_url: &str, min_tlds: u64) {
    let mut last_st = Value::Null;
    for _ in 0..80 {
        let resp = client
            .get(format!("{base_url}/api/recursive/stats"))
            .send()
            .await
            .unwrap();
        let bytes = resp.bytes().await.unwrap();
        let st: Value = serde_json::from_slice(&bytes).unwrap();
        if st["enabled"].as_bool() == Some(true)
            && st["local_root"]["tld_count"].as_u64().unwrap_or(0) >= min_tlds
        {
            return;
        }
        last_st = st;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("local_root did not load >= {min_tlds} TLDs within timeout; last={last_st}");
}

#[allow(clippy::too_many_lines)]
fn build_signed_root_records() -> (Vec<Record>, String, String) {
    let ksk_pkcs8 = Ed25519SigningKey::generate_pkcs8().unwrap();
    let ksk_signer = Ed25519SigningKey::from_pkcs8(&ksk_pkcs8).unwrap();
    let ksk_dnskey = DNSKEY::new(true, true, false, ksk_signer.to_public_key().unwrap());
    let ksk_tag = ksk_dnskey.calculate_key_tag().unwrap();

    let zsk_pkcs8 = Ed25519SigningKey::generate_pkcs8().unwrap();
    let zsk_signer = Ed25519SigningKey::from_pkcs8(&zsk_pkcs8).unwrap();
    let zsk_dnskey = DNSKEY::new(true, false, false, zsk_signer.to_public_key().unwrap());
    let zsk_tag = zsk_dnskey.calculate_key_tag().unwrap();

    let root_name = Name::root();
    let ksk_rec = Record::from_rdata(
        root_name.clone(),
        172_800,
        RData::DNSSEC(DNSSECRData::DNSKEY(ksk_dnskey)),
    );
    let zsk_rec = Record::from_rdata(
        root_name.clone(),
        172_800,
        RData::DNSSEC(DNSSECRData::DNSKEY(zsk_dnskey)),
    );
    let soa_rec = Record::from_rdata(
        root_name.clone(),
        86_400,
        RData::SOA(SOA::new(
            Name::from_str("a.root-servers.net.").unwrap(),
            Name::from_str("nstld.verisign-grs.com.").unwrap(),
            20_261_205,
            1800,
            900,
            604_800,
            86_400,
        )),
    );
    let ns_rec = Record::from_rdata(
        root_name.clone(),
        518_400,
        RData::NS(NS(Name::from_str("a.root-servers.net.").unwrap())),
    );

    let now_secs = u32::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let inception = SerialNumber::new(now_secs.saturating_sub(3600));
    let expiration = SerialNumber::new(now_secs.saturating_add(86_400));

    let dnskey_sig_input = SigInput {
        type_covered: RecordType::DNSKEY,
        algorithm: Algorithm::ED25519,
        num_labels: 0,
        original_ttl: 172_800,
        sig_expiration: expiration,
        sig_inception: inception,
        key_tag: ksk_tag,
        signer_name: root_name.clone(),
    };
    let dnskey_rrset = [&ksk_rec, &zsk_rec];
    let dnskey_tbs = TBS::from_input(
        &root_name,
        DNSClass::IN,
        &dnskey_sig_input,
        dnskey_rrset.iter().copied(),
    )
    .unwrap();
    let dnskey_rrsig = Record::from_rdata(
        root_name.clone(),
        172_800,
        RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
            dnskey_sig_input,
            ksk_signer.sign(&dnskey_tbs).unwrap(),
        ))),
    );

    let soa_sig_input = SigInput {
        type_covered: RecordType::SOA,
        algorithm: Algorithm::ED25519,
        num_labels: 0,
        original_ttl: 86_400,
        sig_expiration: expiration,
        sig_inception: inception,
        key_tag: zsk_tag,
        signer_name: root_name.clone(),
    };
    let soa_rrset = [&soa_rec];
    let soa_tbs = TBS::from_input(
        &root_name,
        DNSClass::IN,
        &soa_sig_input,
        soa_rrset.iter().copied(),
    )
    .unwrap();
    let soa_rrsig = Record::from_rdata(
        root_name.clone(),
        86_400,
        RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
            soa_sig_input,
            zsk_signer.sign(&soa_tbs).unwrap(),
        ))),
    );

    let mut records = vec![
        soa_rec.clone(),
        soa_rrsig,
        ns_rec,
        ksk_rec.clone(),
        zsk_rec,
        dnskey_rrsig,
        Record::from_rdata(
            root_name,
            86_400,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                Name::from_str("com.").unwrap(),
                vec![RecordType::SOA, RecordType::NS, RecordType::DNSKEY],
            ))),
        ),
    ];

    let total_tlds = 105;
    let mut tld_names = vec!["com.".to_string()];
    for i in 0..total_tlds {
        tld_names.push(format!("tld{i:03}."));
    }
    tld_names.sort();

    for (idx, tld) in tld_names.iter().enumerate() {
        let name = Name::from_str(tld).unwrap();
        let next = tld_names
            .get(idx + 1)
            .map_or_else(Name::root, |n| Name::from_str(n).unwrap());
        records.push(Record::from_rdata(
            name.clone(),
            172_800,
            RData::NS(NS(Name::from_str(&format!("ns1.{tld}")).unwrap())),
        ));
        records.push(Record::from_rdata(
            name,
            86_400,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                next,
                vec![RecordType::NS, RecordType::NSEC],
            ))),
        ));
    }

    let mut zone_text = String::new();
    for rec in &records {
        let _ = writeln!(zone_text, "{rec}");
    }
    records.push(soa_rec);
    (records, ksk_rec.to_string(), zone_text)
}

async fn spawn_mock_axfr_server(records: Vec<Record>) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let records = records.clone();
            let hits = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let mut len_buf = [0_u8; 2];
                if stream.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let qlen = usize::from(u16::from_be_bytes(len_buf));
                let mut qbuf = vec![0_u8; qlen];
                if stream.read_exact(&mut qbuf).await.is_err() {
                    return;
                }
                let Ok(req) = Message::from_vec(&qbuf) else {
                    return;
                };
                let Some(q) = req.queries.first() else {
                    return;
                };
                if q.query_type() != RecordType::AXFR {
                    return;
                }
                hits.fetch_add(1, Ordering::SeqCst);

                // Split into two frames to verify multi-frame RFC 5936 AXFR reassembly.
                let split_at = records.len().saturating_sub(1);
                for chunk in [&records[..split_at], &records[split_at..]] {
                    let mut resp = Message::new(req.id, MessageType::Response, OpCode::Query);
                    resp.metadata.authoritative = true;
                    resp.metadata.response_code = ResponseCode::NoError;
                    resp.add_query(q.clone());
                    for rec in chunk {
                        resp.add_answer(rec.clone());
                    }
                    let wire = resp.to_vec().unwrap();
                    let prefix = u16::try_from(wire.len()).unwrap().to_be_bytes();
                    if stream.write_all(&prefix).await.is_err()
                        || stream.write_all(&wire).await.is_err()
                    {
                        return;
                    }
                }
                let _ = stream.flush().await;
            });
        }
    });

    (addr, hits)
}

async fn spawn_mock_http_root(body: String) -> (SocketAddr, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let app = Router::new()
        .route(
            "/root.zone",
            get(
                move |State((text, count)): State<(Arc<String>, Arc<AtomicUsize>)>| async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, (*text).clone())
                },
            ),
        )
        .with_state((Arc::new(body), hits_clone));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, hits)
}

async fn spawn_mock_forwarder() -> (SocketAddr, Arc<AtomicUsize>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    tokio::spawn(async move {
        let mut buf = [0_u8; 4096];
        while let Ok((len, peer)) = sock.recv_from(&mut buf).await {
            let Ok(req) = Message::from_vec(&buf[..len]) else {
                continue;
            };
            let Some(q) = req.queries.first().cloned() else {
                continue;
            };
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let mut resp = Message::new(req.id, MessageType::Response, OpCode::Query);
            resp.metadata.recursion_desired = req.recursion_desired;
            resp.metadata.recursion_available = true;
            resp.metadata.response_code = ResponseCode::NoError;
            resp.add_query(q.clone());
            if q.query_type() == RecordType::A {
                resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(203, 0, 113, 42))),
                ));
            }
            if let Ok(wire) = resp.to_vec() {
                let _ = sock.send_to(&wire, peer).await;
            }
        }
    });
    (addr, hits)
}

#[tokio::test]
async fn test_axfr_root_zone_sync_and_offline_reload() {
    let (records, ksk_anchor, zone_text) = build_signed_root_records();
    let (axfr_addr, axfr_hits) = spawn_mock_axfr_server(records).await;
    let (http_addr, http_hits) = spawn_mock_http_root(zone_text).await;
    let data_dir = tempfile::tempdir().unwrap();

    let mut config = Config::default();
    config.bootstrap.listen_dns = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    config.bootstrap.listen_web = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    config.bootstrap.data_dir = data_dir.path().to_path_buf();
    config.dnssec_trust_anchors = vec![ksk_anchor];
    config.recursive.enabled = true;
    config.recursive.dnssec_validate = true;
    config.recursive.local_root_zone = Some(true);
    config.recursive.root_zone_xfr_servers = Some(vec![axfr_addr.to_string()]);
    config.recursive.root_zone_url = Some(format!("http://{http_addr}/root.zone"));
    config.recursive.custom_root_hints = Some(vec!["127.0.0.99".to_string()]);
    config.recursive.allow_server = Some(vec!["127.0.0.0/8".to_string()]);

    let server = spawn_server(config.clone()).await.unwrap();
    let http_client = reqwest::Client::new();
    let base_url = format!("http://{}", server.web_addr);

    wait_for_local_root_loaded(&http_client, &base_url, 106).await;
    assert!(axfr_hits.load(Ordering::SeqCst) >= 1);
    assert_eq!(http_hits.load(Ordering::SeqCst), 0);
    assert!(data_dir.path().join("root.zone").exists());

    // Query . DNSKEY and unknown TLD NXDOMAIN served from AXFR-synced root zone.
    let dnskey_resp = send_udp_query(
        server.dns_addr,
        &build_query(1, ".", RecordType::DNSKEY, true),
    )
    .await;
    assert_eq!(dnskey_resp.response_code, ResponseCode::NoError);
    assert!(
        dnskey_resp
            .answers
            .iter()
            .any(|r| r.record_type() == RecordType::DNSKEY)
    );

    server.shutdown().await;

    // Restart in offline mode: must reload persisted AXFR root.zone (with mnemonic ED25519 RRSIGs)
    // and pass DNSSEC signature verification without touching network.
    let axfr_before_restart = axfr_hits.load(Ordering::SeqCst);
    config.bootstrap.listen_dns = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    config.bootstrap.listen_web = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    config.recursive.root_zone_xfr_servers = None;
    config.recursive.root_zone_offline = Some(true);

    let restarted = spawn_server(config).await.unwrap();
    let restart_base = format!("http://{}", restarted.web_addr);
    wait_for_local_root_loaded(&http_client, &restart_base, 106).await;
    assert_eq!(axfr_hits.load(Ordering::SeqCst), axfr_before_restart);
    assert_eq!(http_hits.load(Ordering::SeqCst), 0);

    let nx_resp = send_udp_query(
        restarted.dns_addr,
        &build_query(2, "foo.missingtld.", RecordType::A, true),
    )
    .await;
    assert_eq!(nx_resp.response_code, ResponseCode::NXDomain);
    restarted.shutdown().await;
}

#[tokio::test]
async fn test_axfr_failure_falls_back_to_https_mirror() {
    let (_records, ksk_anchor, zone_text) = build_signed_root_records();
    let (http_addr, http_hits) = spawn_mock_http_root(zone_text).await;
    // Bind and drop to obtain a guaranteed-closed TCP port.
    let closed_port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let data_dir = tempfile::tempdir().unwrap();

    let mut config = Config::default();
    config.bootstrap.listen_dns = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    config.bootstrap.listen_web = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    config.bootstrap.data_dir = data_dir.path().to_path_buf();
    config.dnssec_trust_anchors = vec![ksk_anchor];
    config.recursive.enabled = true;
    config.recursive.local_root_zone = Some(true);
    config.recursive.root_zone_xfr_servers = Some(vec![format!("127.0.0.1:{closed_port}")]);
    config.recursive.root_zone_url = Some(format!("http://{http_addr}/root.zone"));
    config.recursive.custom_root_hints = Some(vec!["127.0.0.99".to_string()]);
    config.recursive.allow_server = Some(vec!["127.0.0.0/8".to_string()]);

    let server = spawn_server(config).await.unwrap();
    let http_client = reqwest::Client::new();
    let base_url = format!("http://{}", server.web_addr);

    wait_for_local_root_loaded(&http_client, &base_url, 106).await;
    assert!(http_hits.load(Ordering::SeqCst) >= 1);
    server.shutdown().await;
}

#[tokio::test]
async fn test_recursive_ede_propagation_and_relay_fallback() {
    let (forwarder_addr, forwarder_hits) = spawn_mock_forwarder().await;
    let data_dir = tempfile::tempdir().unwrap();

    let mut config = Config::default();
    config.bootstrap.listen_dns = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    config.bootstrap.listen_web = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    config.bootstrap.data_dir = data_dir.path().to_path_buf();
    config.upstreams = vec![format!("udp://{forwarder_addr}")];
    config.recursive.enabled = true;
    config.recursive.local_root_zone = Some(false);
    config.recursive.relay_fallback_on_failure = Some(false);
    // 127.0.0.99:53 has no listener -> immediate ECONNREFUSED failure in recursor.
    config.recursive.custom_root_hints = Some(vec!["127.0.0.99".to_string()]);
    config.recursive.allow_server = Some(vec!["127.0.0.0/8".to_string()]);
    config.upstream_timeout_ms = 500;

    let server = spawn_server(config).await.unwrap();
    let http_client = reqwest::Client::new();
    let base_url = format!("http://{}", server.web_addr);

    // 1. With relay_fallback_on_failure=false, client gets SERVFAIL with RFC 8914 EDE option.
    let fail_resp = send_udp_query(
        server.dns_addr,
        &build_query(10, "ede-fail.example.", RecordType::A, false),
    )
    .await;
    assert_eq!(fail_resp.response_code, ResponseCode::ServFail);
    assert_eq!(forwarder_hits.load(Ordering::SeqCst), 0);
    let ede_codes: Vec<u16> = fail_resp
        .edns
        .as_ref()
        .and_then(|opt| opt.option(EdnsCode::Unknown(15)))
        .into_iter()
        .filter_map(|opt| match opt {
            EdnsOption::Unknown(_, data) if data.len() >= 2 => {
                Some(u16::from_be_bytes([data[0], data[1]]))
            }
            _ => None,
        })
        .collect();
    assert!(
        ede_codes.contains(&22) || ede_codes.contains(&23),
        "expected EDE 22 or 23 in SERVFAIL response, got {ede_codes:?}"
    );

    // 2. Enable relay_fallback_on_failure=true via API and verify transparent fallback.
    let cfg_bytes = http_client
        .get(format!("{base_url}/api/config"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let mut next_cfg: Config = serde_json::from_slice(&cfg_bytes).unwrap();
    next_cfg.recursive.relay_fallback_on_failure = Some(true);
    let payload = serde_json::to_vec(&next_cfg).unwrap();
    let put_resp = http_client
        .put(format!("{base_url}/api/config"))
        .header("content-type", "application/json")
        .body(payload)
        .send()
        .await
        .unwrap();
    assert_eq!(put_resp.status(), reqwest::StatusCode::OK);

    let ok_resp = send_udp_query(
        server.dns_addr,
        &build_query(11, "relay-fallback.example.", RecordType::A, false),
    )
    .await;
    assert_eq!(ok_resp.response_code, ResponseCode::NoError);
    assert_eq!(ok_resp.answers.len(), 1);
    assert_eq!(forwarder_hits.load(Ordering::SeqCst), 1);

    server.shutdown().await;
}
