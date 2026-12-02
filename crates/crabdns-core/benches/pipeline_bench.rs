use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use crabdns_core::cache::CacheKey;
use crabdns_core::{
    ClientProfile, DnsCache, DnsPipeline, FilterEngine, SplitDnsRule, UpstreamPolicy, UpstreamPool,
    UpstreamStrategy,
};
use criterion::{Criterion, criterion_group, criterion_main};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};

fn build_query(domain: &str, qtype: RecordType) -> Vec<u8> {
    let mut msg = Message::new(0x1234, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    let name = Name::from_ascii(domain).expect("valid domain");
    msg.add_query(Query::query(name, qtype));
    msg.to_vec().expect("encode query")
}

fn build_cached_response(domain: &str) -> Vec<u8> {
    let mut msg = Message::new(0x1234, MessageType::Response, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.metadata.recursion_available = true;
    msg.metadata.response_code = ResponseCode::NoError;
    let name = Name::from_ascii(domain).expect("valid domain");
    msg.add_query(Query::query(name.clone(), RecordType::A));
    msg.add_answer(Record::from_rdata(
        name,
        300,
        RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
    ));
    msg.to_vec().expect("encode response")
}

fn bench_pipeline_handle_packet(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let rules = vec![
        "||ads.blocked.example.com^".to_string(),
        "||rewrite.example.com^$dnsrewrite=10.10.10.10".to_string(),
    ];
    let filter = Arc::new(FilterEngine::new(&rules));
    let cache = Arc::new(DnsCache::new(10_000, true));
    cache.insert(
        CacheKey {
            qname: "cached.example.com.".to_string(),
            qtype: u16::from(RecordType::A),
            qclass: 1,
            ecs_subnet: None,
            dnssec_do: false,
            upstream_scope: None,
        },
        build_cached_response("cached.example.com."),
        300,
    );

    let upstream =
        Arc::new(UpstreamPool::new(&["127.0.0.1:59999".to_string()], 500).expect("upstream"));
    let pipeline = Arc::new(DnsPipeline::new(filter, cache, upstream, None));
    let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53000);

    let blocked_pkt = build_query("sub.ads.blocked.example.com.", RecordType::A);
    let cached_pkt = build_query("cached.example.com.", RecordType::A);
    let rewrite_pkt = build_query("rewrite.example.com.", RecordType::A);

    let mut group = c.benchmark_group("pipeline_handle_packet");
    group.bench_function("blocked_zero_ip", |b| {
        b.to_async(&rt).iter(|| async {
            black_box(
                pipeline
                    .handle_packet(black_box(&blocked_pkt), client)
                    .await
                    .expect("blocked packet"),
            )
        });
    });
    group.bench_function("cache_hit_a", |b| {
        b.to_async(&rt).iter(|| async {
            black_box(
                pipeline
                    .handle_packet(black_box(&cached_pkt), client)
                    .await
                    .expect("cached packet"),
            )
        });
    });
    group.bench_function("rewrite_a", |b| {
        b.to_async(&rt).iter(|| async {
            black_box(
                pipeline
                    .handle_packet(black_box(&rewrite_pkt), client)
                    .await
                    .expect("rewrite packet"),
            )
        });
    });
    group.finish();
}

fn setup_fast_pipeline_with_log(
    filter: Arc<FilterEngine>,
    cache: Arc<DnsCache>,
    upstream: Arc<UpstreamPool>,
) -> (
    Arc<DnsPipeline>,
    tokio::sync::mpsc::Receiver<crabdns_core::QueryEvent>,
) {
    let (log_tx, log_rx) = tokio::sync::mpsc::channel(4096);
    let pipeline = Arc::new(DnsPipeline::new(filter, cache, upstream, Some(log_tx)));
    let _ = pipeline.reload_clients(
        &[ClientProfile {
            id: "alice".to_string(),
            name: "Alice".to_string(),
            identifiers: vec!["127.0.0.1".to_string()],
            group_id: None,
            blocking_enabled: Some(true),
            use_global_rules: Some(true),
            custom_rules: String::new(),
            upstreams: Vec::new(),
            block_mode: None,
            safesearch_enabled: None,
            blocked_services: None,
            upstream_policy: UpstreamPolicy {
                dns_rebinding_protection: Some(true),
                ..Default::default()
            },
            tags: Vec::new(),
        }],
        &[],
        500,
        UpstreamStrategy::Failover,
        &[],
    );
    let _ = pipeline.reload_split_dns(
        &[SplitDnsRule {
            domain: "corp.internal".to_string(),
            upstreams: vec!["127.0.0.1:59998".to_string()],
            fallback_to_default: false,
            ..Default::default()
        }],
        500,
        UpstreamStrategy::Failover,
    );
    (pipeline, log_rx)
}

fn bench_pipeline_udp_fast(c: &mut Criterion) {
    let rules = vec!["||ads.blocked.example.com^".to_string()];
    let filter = Arc::new(FilterEngine::new(&rules));
    let cache = Arc::new(DnsCache::new(10_000, true));
    cache.insert(
        CacheKey {
            qname: "cached.example.com.".to_string(),
            qtype: u16::from(RecordType::A),
            qclass: 1,
            ecs_subnet: None,
            dnssec_do: false,
            upstream_scope: None,
        },
        build_cached_response("cached.example.com."),
        300,
    );
    cache.insert(
        CacheKey {
            qname: "corp.internal.".to_string(),
            qtype: u16::from(RecordType::A),
            qclass: 1,
            ecs_subnet: None,
            dnssec_do: false,
            upstream_scope: Some("split:corp.internal:client:alice".to_string()),
        },
        build_cached_response("corp.internal."),
        300,
    );

    let upstream =
        Arc::new(UpstreamPool::new(&["127.0.0.1:59999".to_string()], 500).expect("upstream"));
    let pipeline_no_log = Arc::new(DnsPipeline::new(
        Arc::clone(&filter),
        Arc::clone(&cache),
        Arc::clone(&upstream),
        None,
    ));
    let (pipeline_with_log, mut log_rx) = setup_fast_pipeline_with_log(filter, cache, upstream);

    let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53000);
    let blocked_pkt = build_query("sub.ads.blocked.example.com.", RecordType::A);
    let cached_pkt = build_query("cached.example.com.", RecordType::A);
    let split_pkt = build_query("corp.internal.", RecordType::A);
    let mut out = Vec::with_capacity(512);

    let mut group = c.benchmark_group("pipeline_udp_fast");
    group.bench_function("blocked_zero_ip", |b| {
        b.iter(|| {
            let outcome = pipeline_no_log.try_handle_udp_fast(
                black_box(&blocked_pkt),
                client,
                black_box(&mut out),
            );
            black_box(outcome);
        });
    });
    group.bench_function("cache_hit_a", |b| {
        b.iter(|| {
            let outcome = pipeline_no_log.try_handle_udp_fast(
                black_box(&cached_pkt),
                client,
                black_box(&mut out),
            );
            black_box(outcome);
        });
    });
    group.bench_function("cache_hit_a_with_log", |b| {
        b.iter(|| {
            while log_rx.try_recv().is_ok() {}
            let outcome = pipeline_with_log.try_handle_udp_fast(
                black_box(&cached_pkt),
                client,
                black_box(&mut out),
            );
            black_box(outcome);
        });
    });
    group.bench_function("cache_hit_split_client_policy", |b| {
        b.iter(|| {
            while log_rx.try_recv().is_ok() {}
            let outcome = pipeline_with_log.try_handle_udp_fast(
                black_box(&split_pkt),
                client,
                black_box(&mut out),
            );
            black_box(outcome);
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_pipeline_handle_packet,
    bench_pipeline_udp_fast
);
criterion_main!(benches);
