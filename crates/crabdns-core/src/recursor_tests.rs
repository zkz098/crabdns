use super::*;
use hickory_proto::op::OpCode;
use hickory_proto::rr::rdata::SOA;
use hickory_proto::rr::{Name, RecordType};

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
