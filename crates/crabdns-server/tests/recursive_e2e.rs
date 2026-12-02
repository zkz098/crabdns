use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use crabdns_core::Config;
use crabdns_server::spawn_server;
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use serde_json::Value;
use tokio::net::{TcpListener, UdpSocket};

fn build_synthetic_root_zone() -> String {
    let mut zone = String::from(
        "\
. 86400 IN SOA a.root-servers.net. nstld.verisign-grs.com. 2026120200 1800 900 604800 86400
. 86400 IN RRSIG SOA 8 0 86400 20261215050000 20261202040000 8763 . AQIDBA==
. 518400 IN NS a.root-servers.net.
. 518400 IN RRSIG NS 8 0 518400 20261215050000 20261202040000 8763 . AQIDBA==
. 86400 IN ZONEMD 2026120200 1 241 AABBCCDDEEFF
. 86400 IN RRSIG ZONEMD 8 0 86400 20261215050000 20261202040000 8763 . AQIDBA==
. 86400 IN NSEC com. NS SOA RRSIG NSEC DNSKEY ZONEMD
. 86400 IN RRSIG NSEC 8 0 86400 20261215050000 20261202040000 8763 . AQIDBA==
com. 172800 IN NS a.gtld-servers.net.
com. 86400 IN DS 19718 13 2 8ACBB0CD28F41250A80A491389424D341522D946B0DA0C0291F2D3D771D7805A
com. 86400 IN RRSIG DS 8 1 86400 20261215050000 20261202040000 8763 . AQIDBA==
com. 86400 IN NSEC org. NS DS RRSIG NSEC
com. 86400 IN RRSIG NSEC 8 1 86400 20261215050000 20261202040000 8763 . AQIDBA==
org. 172800 IN NS a0.org.afilias-nst.info.
org. 86400 IN NSEC tld000. NS DS RRSIG NSEC
org. 86400 IN RRSIG NSEC 8 1 86400 20261215050000 20261202040000 8763 . AQIDBA==
",
    );

    let total_extra = 105;
    for i in 0..total_extra {
        let tld = format!("tld{i:03}.");
        let next = if i + 1 < total_extra {
            format!("tld{:03}.", i + 1)
        } else {
            ".".to_string()
        };
        let _ = writeln!(zone, "{tld} 172800 IN NS ns1.{tld}");
        let _ = writeln!(zone, "{tld} 86400 IN NSEC {next} NS RRSIG NSEC");
        let _ = writeln!(
            zone,
            "{tld} 86400 IN RRSIG NSEC 8 1 86400 20261215050000 20261202040000 8763 . AQIDBA=="
        );
    }

    zone
}

fn build_query(id: u16, domain: &str, qtype: RecordType, dnssec_ok: bool) -> Vec<u8> {
    let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    let name = Name::from_ascii(domain).expect("valid domain");
    msg.add_query(Query::query(name, qtype));
    if dnssec_ok {
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        msg.set_edns(edns);
    }
    msg.to_vec().expect("encode query")
}

async fn send_udp_query(server_addr: SocketAddr, query: &[u8]) -> Message {
    let sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind client udp");
    sock.send_to(query, server_addr).await.expect("send udp");
    let mut buf = [0_u8; 4096];
    let (len, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .expect("udp response timeout")
        .expect("recv udp");
    Message::from_vec(&buf[..len]).expect("decode dns response")
}

async fn spawn_mock_bootstrap_dns() -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind mock bootstrap dns");
    let addr = socket.local_addr().expect("bootstrap dns addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    tokio::spawn(async move {
        let mut buf = [0_u8; 4096];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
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
                    RData::A(A(Ipv4Addr::LOCALHOST)),
                ));
            }
            if let Ok(wire) = resp.to_vec() {
                let _ = socket.send_to(&wire, peer).await;
            }
        }
    });

    (addr, hits)
}

#[derive(Clone)]
struct MockRootHttpState {
    zone_body: Arc<String>,
    hits: Arc<AtomicUsize>,
}

async fn serve_mock_root_zone(
    State(state): State<MockRootHttpState>,
    headers: HeaderMap,
) -> (StatusCode, String) {
    let has_ua = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !v.trim().is_empty());
    if !has_ua {
        return (
            StatusCode::FORBIDDEN,
            "Forbidden: missing User-Agent".into(),
        );
    }
    state.hits.fetch_add(1, Ordering::SeqCst);
    (StatusCode::OK, (*state.zone_body).clone())
}

async fn spawn_mock_root_http_server(zone_body: String) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock root http");
    let addr = listener.local_addr().expect("mock root http addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let state = MockRootHttpState {
        zone_body: Arc::new(zone_body),
        hits: Arc::clone(&hits),
    };
    let app = Router::new()
        .route("/root.zone", get(serve_mock_root_zone))
        .with_state(state);

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    (addr, hits)
}

async fn spawn_mock_forwarder() -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind mock forwarder");
    let addr = socket.local_addr().expect("mock forwarder addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    tokio::spawn(async move {
        let mut buf = [0_u8; 4096];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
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
                    RData::A(A(Ipv4Addr::new(9, 9, 9, 9))),
                ));
            }
            if let Ok(wire) = resp.to_vec() {
                let _ = socket.send_to(&wire, peer).await;
            }
        }
    });

    (addr, hits)
}

async fn get_json(client: &reqwest::Client, url: &str) -> Value {
    let resp = client.get(url).send().await.expect("http get");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let bytes = resp.bytes().await.expect("http body bytes");
    serde_json::from_slice(&bytes).expect("decode json")
}

async fn wait_for_local_root_loaded(client: &reqwest::Client, base_url: &str, min_tlds: u64) {
    for _ in 0..30 {
        let st = get_json(client, &format!("{base_url}/api/recursive/stats")).await;
        if st["enabled"].as_bool() == Some(true)
            && st["local_root"]["tld_count"].as_u64().unwrap_or(0) >= min_tlds
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("local_root did not load >= {min_tlds} TLDs within timeout");
}

async fn assert_local_root_dns_queries(dns_addr: SocketAddr) {
    let apex_resp = send_udp_query(dns_addr, &build_query(1, ".", RecordType::NS, true)).await;
    assert_eq!(apex_resp.response_code, ResponseCode::NoError);
    assert!(
        apex_resp
            .answers
            .iter()
            .any(|r| r.record_type() == RecordType::NS)
    );
    assert!(
        apex_resp
            .answers
            .iter()
            .any(|r| r.record_type() == RecordType::RRSIG)
    );

    let ds_resp = send_udp_query(dns_addr, &build_query(2, "com.", RecordType::DS, true)).await;
    assert_eq!(ds_resp.response_code, ResponseCode::NoError);
    assert!(
        ds_resp
            .answers
            .iter()
            .any(|r| r.record_type() == RecordType::DS)
    );
    assert!(
        ds_resp
            .answers
            .iter()
            .any(|r| r.record_type() == RecordType::RRSIG)
    );

    let nx_resp = send_udp_query(
        dns_addr,
        &build_query(3, "foo.invalidtld.", RecordType::A, true),
    )
    .await;
    assert_eq!(nx_resp.response_code, ResponseCode::NXDomain);
    assert!(nx_resp.metadata.authentic_data);
    assert!(
        nx_resp
            .authorities
            .iter()
            .any(|r| r.record_type() == RecordType::NSEC)
    );
}

#[tokio::test]
async fn test_recursive_mode_root_zone_bootstrap_refresh_and_dns_serving() {
    let zone_text = build_synthetic_root_zone();
    let (bootstrap_addr, bootstrap_hits) = spawn_mock_bootstrap_dns().await;
    let (http_addr, http_hits) = spawn_mock_root_http_server(zone_text).await;
    let (forwarder_addr, forwarder_hits) = spawn_mock_forwarder().await;
    let data_dir = tempfile::tempdir().expect("tempdir");

    let mut config = Config::default();
    config.bootstrap.listen_dns = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    config.bootstrap.listen_web = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    config.bootstrap.data_dir = data_dir.path().to_path_buf();
    config.upstreams = vec![format!("udp://{forwarder_addr}")];
    config.bootstrap_dns = vec![bootstrap_addr.to_string()];
    config.recursive.enabled = true;
    config.recursive.local_root_zone = Some(true);
    config.recursive.root_zone_url =
        Some(format!("http://localhost:{}/root.zone", http_addr.port()));
    config.recursive.custom_root_hints = Some(vec!["127.0.0.1".to_string()]);
    config.recursive.allow_server = Some(vec!["127.0.0.0/8".to_string()]);
    config.upstream_timeout_ms = 500;

    let server = spawn_server(config)
        .await
        .expect("spawn server in recursive mode");
    let dns_addr = server.dns_addr;
    let base_url = format!("http://{}", server.web_addr);
    let http_client = reqwest::Client::new();

    // Trigger manual root zone refresh via Web API: must use bootstrap DNS,
    // send User-Agent, parse RRSIG/NSEC/DS/NS/SOA, and skip ZONEMD.
    let refresh_resp = http_client
        .post(format!("{base_url}/api/recursive/root-zone/refresh"))
        .send()
        .await
        .expect("post root-zone/refresh");
    let refresh_status = refresh_resp.status();
    let refresh_bytes = refresh_resp.bytes().await.expect("refresh body bytes");
    assert_eq!(
        refresh_status,
        reqwest::StatusCode::OK,
        "refresh-root failed: {}",
        String::from_utf8_lossy(&refresh_bytes)
    );
    let refresh_json: Value = serde_json::from_slice(&refresh_bytes).expect("decode refresh json");
    assert!(
        refresh_json["tld_count"].as_u64().unwrap_or(0) >= 107,
        "expected >= 107 TLDs in local root stats: {refresh_json}"
    );
    assert!(bootstrap_hits.load(Ordering::SeqCst) >= 1);
    assert!(http_hits.load(Ordering::SeqCst) >= 1);
    assert!(data_dir.path().join("root.zone").exists());

    assert_local_root_dns_queries(dns_addr).await;

    // Verify recursive stats and diagnostics counters.
    let rec_status = get_json(&http_client, &format!("{base_url}/api/recursive/stats")).await;
    assert_eq!(rec_status["enabled"].as_bool(), Some(true));
    assert_eq!(rec_status["local_root"]["apex_hits"].as_u64(), Some(1));
    assert_eq!(rec_status["local_root"]["ds_hits"].as_u64(), Some(1));
    assert_eq!(
        rec_status["local_root"]["nsec_nxdomain_hits"].as_u64(),
        Some(1)
    );
    assert_eq!(forwarder_hits.load(Ordering::SeqCst), 0);

    let diag_resp = http_client
        .post(format!("{base_url}/api/system/diagnostics"))
        .send()
        .await
        .expect("post system diagnostics");
    assert_eq!(diag_resp.status(), reqwest::StatusCode::OK);
    let diag_bytes = diag_resp.bytes().await.expect("diag bytes");
    let diag: Value = serde_json::from_slice(&diag_bytes).expect("decode diag json");
    assert_eq!(diag["metrics"]["recursive_enabled"].as_bool(), Some(true));
    assert_eq!(diag["metrics"]["local_root"]["ds_hits"].as_u64(), Some(1));

    let probe_resp = http_client
        .post(format!("{base_url}/api/recursive/probe"))
        .send()
        .await
        .expect("post recursive probe");
    assert_eq!(probe_resp.status(), reqwest::StatusCode::OK);
    let probe_bytes = probe_resp.bytes().await.expect("probe bytes");
    let probe: Value = serde_json::from_slice(&probe_bytes).expect("decode probe json");
    assert_eq!(probe["total"].as_u64(), Some(26));
    assert_eq!(
        probe["results"].as_array().map(Vec::len),
        Some(26),
        "probe should return all 26 root server endpoints (13 v4 + 13 v6)"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn test_recursive_mode_config_switching_and_cached_root_zone_reload() {
    let (forwarder_addr, forwarder_hits) = spawn_mock_forwarder().await;
    let data_dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        data_dir.path().join("root.zone"),
        build_synthetic_root_zone(),
    )
    .expect("write cached root.zone");

    let mut config = Config::default();
    config.bootstrap.listen_dns = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    config.bootstrap.listen_web = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    config.bootstrap.data_dir = data_dir.path().to_path_buf();
    config.upstreams = vec![format!("udp://{forwarder_addr}")];
    config.recursive.enabled = false;
    config.upstream_timeout_ms = 500;

    let server = spawn_server(config.clone())
        .await
        .expect("spawn server in forwarder mode");
    let base_url = format!("http://{}", server.web_addr);
    let http_client = reqwest::Client::new();

    let fwd_resp = send_udp_query(
        server.dns_addr,
        &build_query(10, "example.com.", RecordType::A, false),
    )
    .await;
    assert_eq!(fwd_resp.response_code, ResponseCode::NoError);
    assert_eq!(forwarder_hits.load(Ordering::SeqCst), 1);

    let status_before = get_json(&http_client, &format!("{base_url}/api/recursive/stats")).await;
    assert_eq!(status_before["enabled"].as_bool(), Some(false));

    // Switch to recursive mode at runtime via PUT /api/config.
    let mut next_cfg: Config =
        serde_json::from_value(get_json(&http_client, &format!("{base_url}/api/config")).await)
            .expect("decode config");
    next_cfg.recursive.enabled = true;
    next_cfg.recursive.local_root_zone = Some(true);
    next_cfg.recursive.custom_root_hints = Some(vec!["127.0.0.1".to_string()]);
    next_cfg.recursive.allow_server = Some(vec!["127.0.0.0/8".to_string()]);

    let payload = serde_json::to_vec(&next_cfg).expect("encode config json");
    let put_resp = http_client
        .put(format!("{base_url}/api/config"))
        .header("content-type", "application/json")
        .body(payload)
        .send()
        .await
        .expect("put config");
    assert_eq!(put_resp.status(), reqwest::StatusCode::OK);

    wait_for_local_root_loaded(&http_client, &base_url, 107).await;

    // Query TLD DS -> answered by local root zone without hitting forwarder.
    let ds_resp = send_udp_query(
        server.dns_addr,
        &build_query(11, "com.", RecordType::DS, true),
    )
    .await;
    assert_eq!(ds_resp.response_code, ResponseCode::NoError);
    assert_eq!(forwarder_hits.load(Ordering::SeqCst), 1);

    server.shutdown().await;

    // Restart server directly in recursive mode using the persisted root.zone cache.
    next_cfg.bootstrap.listen_dns = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    next_cfg.bootstrap.listen_web = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let restarted = spawn_server(next_cfg)
        .await
        .expect("restart server in recursive mode");
    let restart_base = format!("http://{}", restarted.web_addr);
    wait_for_local_root_loaded(&http_client, &restart_base, 107).await;

    let restart_ds = send_udp_query(
        restarted.dns_addr,
        &build_query(12, "com.", RecordType::DS, true),
    )
    .await;
    assert_eq!(restart_ds.response_code, ResponseCode::NoError);
    assert!(
        restart_ds
            .answers
            .iter()
            .any(|r| r.record_type() == RecordType::DS)
    );
    restarted.shutdown().await;
}
