use super::*;

#[test]
fn test_cache_hit_and_tx_id_patch() {
    let cache = DnsCache::new(100, true);
    let key = CacheKey {
        qname: "example.com.".to_string(),
        qtype: 1,
        qclass: 1,
        ecs_subnet: None,
        dnssec_do: false,
        upstream_scope: None,
    };
    cache.insert(key.clone(), vec![0x00, 0x01, 0x81, 0x80], 60);

    let hit = cache.get(&key, 0xABCD).expect("cache hit");
    assert!(!hit.is_stale);
    assert!(!hit.needs_refresh);
    assert_eq!(&hit.wire_bytes[0..2], &[0xAB, 0xCD]);
    assert!(cache.entry_count() <= 1);
}

#[test]
fn test_cache_stale_optimistic_vs_strict() {
    let key = CacheKey {
        qname: "stale.example.".to_string(),
        qtype: 1,
        qclass: 1,
        ecs_subnet: None,
        dnssec_do: false,
        upstream_scope: None,
    };
    let expired = Arc::new(CachedEntry {
        wire_bytes: vec![0x00, 0x01, 0x81, 0x80].into_boxed_slice(),
        inserted_at: Instant::now()
            .checked_sub(Duration::from_secs(120))
            .expect("valid instant"),
        ttl: Duration::from_secs(30),
        ttl_offsets: Box::from([]),
        answer_summaries: Box::from([]),
        cname_targets: Box::from([]),
        rcode_str: "NOERROR",
        has_rebinding_ip: false,
        hit_count: AtomicU32::new(0),
        refresh_inflight: AtomicBool::new(false),
    });

    let ikey = InternalCacheKey::from_cache_key(&key);
    let opt_cache = DnsCache::new(10, true);
    opt_cache.inner.insert(ikey.clone(), Arc::clone(&expired));
    let hit1 = opt_cache.get(&key, 0x1122).expect("optimistic stale hit");
    assert!(hit1.is_stale);
    assert!(hit1.needs_refresh);
    assert_eq!(&hit1.wire_bytes[0..2], &[0x11, 0x22]);

    // Second stale hit while refresh is inflight should deduplicate refresh
    let hit2 = opt_cache.get(&key, 0x3344).expect("optimistic stale hit 2");
    assert!(hit2.is_stale);
    assert!(!hit2.needs_refresh);

    let strict_cache = DnsCache::new(10, false);
    strict_cache.inner.insert(ikey, expired);
    assert!(strict_cache.get(&key, 0x1122).is_none());
}

#[test]
fn test_cache_ttl_clamping_and_prefetch() {
    let cache = DnsCache::with_options(100, true, 30, 120, true);
    let key = CacheKey {
        qname: "hot.example.".to_string(),
        qtype: 1,
        qclass: 1,
        ecs_subnet: None,
        dnssec_do: false,
        upstream_scope: None,
    };
    // TTL below min (5s -> clamped to 30s)
    let ikey = InternalCacheKey::from_cache_key(&key);
    cache.insert(key.clone(), vec![0x00, 0x01, 0x81, 0x80], 5);
    let entry = cache.inner.get(&ikey).unwrap();
    assert_eq!(entry.ttl, Duration::from_secs(30));

    // Simulate 90% elapsed (27s of 30s)
    cache.inner.insert(
        ikey,
        Arc::new(CachedEntry {
            wire_bytes: vec![0x00, 0x01, 0x81, 0x80].into_boxed_slice(),
            inserted_at: Instant::now()
                .checked_sub(Duration::from_secs(27))
                .expect("valid instant"),
            ttl: Duration::from_secs(30),
            ttl_offsets: Box::from([]),
            answer_summaries: Box::from([]),
            cname_targets: Box::from([]),
            rcode_str: "NOERROR",
            has_rebinding_ip: false,
            hit_count: AtomicU32::new(1),
            refresh_inflight: AtomicBool::new(false),
        }),
    );

    let hit1 = cache.get(&key, 0x0002).expect("prefetch hit");
    assert!(!hit1.is_stale);
    assert!(hit1.needs_refresh);
    assert_eq!(cache.stats().prefetches, 1);

    // Next hit while inflight does not re-trigger prefetch
    let hit2 = cache.get(&key, 0x0003).expect("dedup hit");
    assert!(!hit2.needs_refresh);
}

#[test]
fn test_cache_persist_export_import_roundtrip() {
    let cache1 = DnsCache::new(100, true);
    let key = CacheKey {
        qname: "persist.example.".to_string(),
        qtype: 1,
        qclass: 1,
        ecs_subnet: None,
        dnssec_do: false,
        upstream_scope: None,
    };
    cache1.insert(key.clone(), vec![0x12, 0x34, 0x81, 0x80], 120);
    let exported = cache1.export_persisted(1_700_000_000);
    assert_eq!(exported.len(), 1);

    let cache2 = DnsCache::new(100, true);
    let imported = cache2.import_persisted(exported, 1_700_000_010);
    assert_eq!(imported, 1);
    let hit = cache2.get(&key, 0x9999).expect("restored hit");
    assert!(!hit.is_stale);
    assert_eq!(&hit.wire_bytes[0..2], &[0x99, 0x99]);
}

#[test]
fn test_cache_ttl_decrement_opt_preservation_and_soa_negative_ttl() {
    use std::net::Ipv4Addr;

    use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    let name = Name::from_ascii("ttl.example.com.").unwrap();
    let mut msg = Message::new(0x1111, MessageType::Response, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.metadata.recursion_available = true;
    msg.add_query(Query::query(name.clone(), RecordType::A));
    msg.add_answer(Record::from_rdata(
        name.clone(),
        120,
        RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
    ));
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.set_dnssec_ok(true);
    msg.edns = Some(edns);
    let wire = msg.to_vec().unwrap();

    let cache = DnsCache::with_options(64, true, 10, 86_400, false);
    let key = CacheKey {
        qname: "ttl.example.com.".to_string(),
        qtype: 1,
        qclass: 1,
        ecs_subnet: None,
        dnssec_do: true,
        upstream_scope: None,
    };
    let offsets: Box<[(usize, u32)]> = scan_rr_ttl_offsets(&wire, 10, 86_400).into_boxed_slice();
    assert_eq!(offsets.len(), 1);
    let ikey = InternalCacheKey::from_cache_key(&key);
    cache.inner.insert(
        ikey.clone(),
        Arc::new(CachedEntry {
            wire_bytes: wire.clone().into_boxed_slice(),
            inserted_at: Instant::now().checked_sub(Duration::from_secs(40)).unwrap(),
            ttl: Duration::from_secs(120),
            ttl_offsets: offsets.clone(),
            answer_summaries: Box::from([]),
            cname_targets: Box::from([]),
            rcode_str: "NOERROR",
            has_rebinding_ip: false,
            hit_count: AtomicU32::new(0),
            refresh_inflight: AtomicBool::new(false),
        }),
    );

    let hit = cache.get(&key, 0x2222).unwrap();
    assert!(!hit.is_stale);
    let parsed_hit = Message::from_vec(&hit.wire_bytes).unwrap();
    assert_eq!(parsed_hit.id, 0x2222);
    assert!(parsed_hit.answers[0].ttl <= 80 && parsed_hit.answers[0].ttl >= 79);
    assert!(
        parsed_hit
            .edns
            .as_ref()
            .is_some_and(|e| e.flags().dnssec_ok)
    );

    // Stale hit returns RFC 8767 fixed stale TTL = 30
    let ikey = InternalCacheKey::from_cache_key(&key);
    cache.inner.insert(
        ikey.clone(),
        Arc::new(CachedEntry {
            wire_bytes: wire.into_boxed_slice(),
            inserted_at: Instant::now()
                .checked_sub(Duration::from_secs(200))
                .unwrap(),
            ttl: Duration::from_secs(120),
            ttl_offsets: offsets,
            answer_summaries: Box::from([]),
            cname_targets: Box::from([]),
            rcode_str: "NOERROR",
            has_rebinding_ip: false,
            hit_count: AtomicU32::new(0),
            refresh_inflight: AtomicBool::new(false),
        }),
    );
    let stale_hit = cache.get(&key, 0x3333).unwrap();
    assert!(stale_hit.is_stale);
    let parsed_stale = Message::from_vec(&stale_hit.wire_bytes).unwrap();
    assert_eq!(parsed_stale.answers[0].ttl, 30);
}

#[test]
fn test_cache_soa_negative_ttl() {
    use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
    use hickory_proto::rr::rdata::SOA;
    use hickory_proto::rr::{Name, RData, Record};

    use crate::wire::compute_response_cache_ttl;

    // RFC 2308 negative caching SOA minimum TTL
    let mut nx_msg = Message::new(1, MessageType::Response, OpCode::Query);
    nx_msg.metadata.response_code = ResponseCode::NXDomain;
    nx_msg.add_authority(Record::from_rdata(
        Name::from_ascii("example.com.").unwrap(),
        300,
        RData::SOA(SOA::new(
            Name::from_ascii("ns1.example.com.").unwrap(),
            Name::from_ascii("hostmaster.example.com.").unwrap(),
            1,
            3600,
            600,
            86400,
            45,
        )),
    ));
    assert_eq!(compute_response_cache_ttl(&nx_msg), Some(45));

    let mut nodata_msg = Message::new(2, MessageType::Response, OpCode::Query);
    nodata_msg.metadata.response_code = ResponseCode::NoError;
    nodata_msg.add_authority(Record::from_rdata(
        Name::from_ascii("example.com.").unwrap(),
        25,
        RData::SOA(SOA::new(
            Name::from_ascii("ns1.example.com.").unwrap(),
            Name::from_ascii("hostmaster.example.com.").unwrap(),
            1,
            3600,
            600,
            86400,
            90,
        )),
    ));
    assert_eq!(compute_response_cache_ttl(&nodata_msg), Some(25));
}

#[test]
fn test_serve_stale_fallback_when_optimistic_disabled() {
    use hickory_proto::op::{MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    let cache = DnsCache::with_options(16, false, 1, 300, false);
    let key = CacheKey {
        qname: "fallback.example.".to_string(),
        qtype: 1,
        qclass: 1,
        ecs_subnet: None,
        dnssec_do: false,
        upstream_scope: None,
    };

    let mut msg = Message::new(0x1111, MessageType::Response, OpCode::Query);
    let name = Name::from_ascii("fallback.example.").unwrap();
    msg.add_query(Query::query(name.clone(), RecordType::A));
    msg.add_answer(Record::from_rdata(
        name,
        1,
        RData::A(A(std::net::Ipv4Addr::new(93, 184, 216, 34))),
    ));
    let wire = msg.to_vec().unwrap();
    cache.insert(key.clone(), wire, 1);

    std::thread::sleep(Duration::from_millis(1150));
    // Strict cache lookup returns None when optimistic is false
    assert!(cache.get(&key, 0x4444).is_none());
    // RFC 8767 serve-stale fallback still serves the entry with STALE_RESPONSE_TTL_SECS (30)
    let stale_wire = cache
        .get_stale_fallback(&key, 0x5555)
        .expect("stale fallback should exist within grace window");
    let parsed = Message::from_vec(&stale_wire).unwrap();
    assert_eq!(parsed.id, 0x5555);
    assert_eq!(parsed.answers[0].ttl, 30);
}
