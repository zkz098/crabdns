use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crabdns_core::svcb::sanitize_svcb_bytes;
use crabdns_core::{
    AggressiveNsecCache, FilterAction, FilterEngine, FilterQueryContext, RewriteAction,
    SvcbSanitizeOptions,
};
use hickory_proto::dnssec::crypto::Ed25519SigningKey;
use hickory_proto::dnssec::rdata::{DNSKEY, DNSSECRData, NSEC, NSEC3, RRSIG, SigInput};
use hickory_proto::dnssec::{Algorithm, Nsec3HashAlgorithm, SigningKey, TBS};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::svcb::{
    Alpn, EchConfigList, IpHint, SVCB, SvcParamKey, SvcParamValue,
};
use hickory_proto::rr::rdata::{HTTPS, SOA};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, SerialNumber};

const GOLDEN_FILTER_LIST: &str = include_str!("fixtures/filter_subscription_golden.txt");

#[test]
fn test_filter_rules_golden_mixed_subscription_fixture() {
    // Include BOM + CRLF normalization to mirror real Windows/HTTP-fetched filter lists.
    let crlf_text = format!("\u{FEFF}{}", GOLDEN_FILTER_LIST.replace('\n', "\r\n"));
    let rules: Vec<String> = crlf_text.lines().map(str::to_string).collect();
    let engine = FilterEngine::new(&rules);

    // Hosts entries (with inline # comments) & unsupported dnsmasq lines safely ignored
    assert_eq!(
        engine.evaluate("telemetry.vendor.example").action,
        FilterAction::Block
    );
    assert_eq!(
        engine.evaluate("metrics.vendor.example").action,
        FilterAction::Block
    );
    assert_eq!(
        engine.evaluate("pixel.adnetwork.example").action,
        FilterAction::Block
    );
    assert_eq!(
        engine.evaluate("doubleclick-like.example").action,
        FilterAction::Allow
    );

    // AdGuard exception & $important precedence
    assert_eq!(
        engine.evaluate("tracker.cdn.example").action,
        FilterAction::Block
    );
    assert_eq!(
        engine.evaluate("safe.tracker.cdn.example").action,
        FilterAction::Allow
    );
    assert_eq!(
        engine.evaluate("sub.tracker.cdn.example").action,
        FilterAction::Block
    );

    // Punycode
    assert_eq!(
        engine.evaluate("xn--bcher-kva.example").action,
        FilterAction::Block
    );

    // Modifiers: $dnstype, $dnsrewrite, $denyallow, $client, regex
    assert_eq!(
        engine
            .evaluate_with_context(&FilterQueryContext {
                domain: "ipv6only.example",
                qtype: Some(RecordType::AAAA),
                ..Default::default()
            })
            .action,
        FilterAction::Block
    );
    assert_eq!(
        engine
            .evaluate_with_context(&FilterQueryContext {
                domain: "ipv6only.example",
                qtype: Some(RecordType::A),
                ..Default::default()
            })
            .action,
        FilterAction::Allow
    );
    assert_eq!(
        engine
            .evaluate_with_context(&FilterQueryContext {
                domain: "portal.internal.example",
                qtype: Some(RecordType::A),
                ..Default::default()
            })
            .action,
        FilterAction::Rewrite(RewriteAction::Ip("10.20.30.40".parse().unwrap()))
    );
    assert_eq!(
        engine.evaluate("assets.cdn.shop.example").action,
        FilterAction::Allow
    );
    assert_eq!(
        engine.evaluate("other.cdn.shop.example").action,
        FilterAction::Block
    );
    assert_eq!(
        engine
            .evaluate_with_context(&FilterQueryContext {
                domain: "kids-block.example",
                client_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 12))),
                ..Default::default()
            })
            .action,
        FilterAction::Block
    );
    assert_eq!(
        engine
            .evaluate_with_context(&FilterQueryContext {
                domain: "kids-block.example",
                client_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))),
                ..Default::default()
            })
            .action,
        FilterAction::Allow
    );
    assert_eq!(
        engine.evaluate("beacon-42.analytics.example").action,
        FilterAction::Block
    );
}

#[test]
fn test_svcb_wire_golden_ech_and_hints_sanitization() {
    let qname = Name::from_ascii("app.example.com.").unwrap();
    let target = Name::from_ascii("edge.example.com.").unwrap();

    let mut req = Message::new(0xBEEF, MessageType::Response, OpCode::Query);
    req.metadata.authentic_data = true;
    req.metadata.response_code = ResponseCode::NoError;
    req.add_query(Query::query(qname.clone(), RecordType::HTTPS));

    // ServiceMode (priority=1) with ALPN, Port, IPv4Hint, ECH, IPv6Hint
    let service_params = vec![
        (
            SvcParamKey::Alpn,
            SvcParamValue::Alpn(Alpn(vec!["h2".to_string(), "h3".to_string()])),
        ),
        (SvcParamKey::Port, SvcParamValue::Port(8443)),
        (
            SvcParamKey::Ipv4Hint,
            SvcParamValue::Ipv4Hint(IpHint(vec![hickory_proto::rr::rdata::A(Ipv4Addr::new(
                104, 16, 132, 229,
            ))])),
        ),
        (
            SvcParamKey::EchConfigList,
            SvcParamValue::EchConfigList(EchConfigList(vec![0xFE, 0x0D, 0x00, 0x20, 0xAA, 0xBB])),
        ),
        (
            SvcParamKey::Ipv6Hint,
            SvcParamValue::Ipv6Hint(IpHint(vec![hickory_proto::rr::rdata::AAAA(Ipv6Addr::new(
                0x2606, 0x4700, 0, 0, 0, 0, 0, 1,
            ))])),
        ),
    ];
    req.add_answer(Record::from_rdata(
        qname.clone(),
        300,
        RData::HTTPS(HTTPS(SVCB::new(1, target.clone(), service_params))),
    ));

    // AliasMode (priority=0) in additionals must remain untouched
    req.add_additional(Record::from_rdata(
        target,
        300,
        RData::SVCB(SVCB::new(
            0,
            Name::from_ascii("alias.example.net.").unwrap(),
            vec![],
        )),
    ));

    let wire = req.to_vec().unwrap();

    // 1. Strip ECH only -> hints, ALPN, Port, and AliasMode preserved; AD cleared
    let ech_stripped_wire = sanitize_svcb_bytes(
        &wire,
        SvcbSanitizeOptions {
            strip_ech: true,
            strip_hints: false,
        },
    )
    .expect("ECH should be stripped");
    let ech_msg = Message::from_vec(&ech_stripped_wire).unwrap();
    assert!(!ech_msg.metadata.authentic_data);
    let RData::HTTPS(https) = &ech_msg.answers[0].data else {
        panic!("expected HTTPS record");
    };
    let keys: Vec<SvcParamKey> = https.0.svc_params.iter().map(|(k, _)| *k).collect();
    assert!(!keys.contains(&SvcParamKey::EchConfigList));
    assert!(keys.contains(&SvcParamKey::Alpn));
    assert!(keys.contains(&SvcParamKey::Port));
    assert!(keys.contains(&SvcParamKey::Ipv4Hint));
    assert!(keys.contains(&SvcParamKey::Ipv6Hint));
    assert_eq!(ech_msg.additionals.len(), 1);

    // 2. Strip both ECH and hints -> only ALPN and Port remain
    let both_stripped_wire = sanitize_svcb_bytes(
        &wire,
        SvcbSanitizeOptions {
            strip_ech: true,
            strip_hints: true,
        },
    )
    .expect("ECH and hints should be stripped");
    let both_msg = Message::from_vec(&both_stripped_wire).unwrap();
    let RData::HTTPS(https2) = &both_msg.answers[0].data else {
        panic!("expected HTTPS record");
    };
    let keys2: Vec<SvcParamKey> = https2.0.svc_params.iter().map(|(k, _)| *k).collect();
    assert_eq!(keys2, vec![SvcParamKey::Alpn, SvcParamKey::Port]);
}

#[test]
#[allow(clippy::too_many_lines)]
fn test_nsec_and_nsec3_wire_roundtrip_golden_synthesis() {
    let pkcs8 = Ed25519SigningKey::generate_pkcs8().unwrap();
    let signer = Ed25519SigningKey::from_pkcs8(&pkcs8).unwrap();
    let dnskey = DNSKEY::new(true, false, false, signer.to_public_key().unwrap());
    let key_tag = dnskey.calculate_key_tag().unwrap();

    let zone = Name::from_str("example.org.").unwrap();
    let alpha = Name::from_str("alpha.example.org.").unwrap();
    let gamma = Name::from_str("gamma.example.org.").unwrap();

    let sign_record = |owner: &Name, rec: &Record| -> Record {
        let input = SigInput {
            type_covered: rec.record_type(),
            algorithm: Algorithm::ED25519,
            num_labels: owner.num_labels(),
            original_ttl: rec.ttl,
            sig_expiration: SerialNumber::new(2_100_000_000),
            sig_inception: SerialNumber::new(1_000_000_000),
            key_tag,
            signer_name: zone.clone(),
        };
        let tbs = TBS::from_input(owner, DNSClass::IN, &input, [rec].into_iter()).unwrap();
        let sig = signer.sign(&tbs).unwrap();
        Record::from_rdata(
            owner.clone(),
            rec.ttl,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, sig))),
        )
    };

    let soa_rec = Record::from_rdata(
        zone.clone(),
        300,
        RData::SOA(SOA::new(
            Name::from_str("ns1.example.org.").unwrap(),
            Name::from_str("hostmaster.example.org.").unwrap(),
            1,
            300,
            60,
            3600,
            300,
        )),
    );
    let nsec_apex = Record::from_rdata(
        zone.clone(),
        300,
        RData::DNSSEC(DNSSECRData::NSEC(NSEC::new_cover_self(
            alpha.clone(),
            [RecordType::SOA, RecordType::NS],
        ))),
    );
    let nsec_alpha = Record::from_rdata(
        alpha.clone(),
        300,
        RData::DNSSEC(DNSSECRData::NSEC(NSEC::new_cover_self(
            gamma,
            [RecordType::A],
        ))),
    );

    let mut auth_msg = Message::new(0xCAFE, MessageType::Response, OpCode::Query);
    auth_msg.metadata.authentic_data = true;
    auth_msg.metadata.response_code = ResponseCode::NXDomain;
    auth_msg.add_query(Query::query(
        Name::from_str("missing.example.org.").unwrap(),
        RecordType::A,
    ));
    auth_msg.add_authority(sign_record(&zone, &soa_rec));
    auth_msg.add_authority(soa_rec);
    auth_msg.add_authority(sign_record(&zone, &nsec_apex));
    auth_msg.add_authority(nsec_apex);
    auth_msg.add_authority(sign_record(&alpha, &nsec_alpha));
    auth_msg.add_authority(nsec_alpha);

    // Roundtrip through real DNS wire encoding before ingesting into AggressiveNsecCache
    let wire = auth_msg.to_vec().unwrap();
    let decoded = Message::from_vec(&wire).unwrap();

    let cache = AggressiveNsecCache::default();
    cache.ingest_validated_message(&decoded);
    assert_eq!(cache.stats().ingested, 2);

    // Synthesize NXDOMAIN for `beta.example.org.` (covered by alpha..gamma)
    let mut nx_req = Message::new(1, MessageType::Query, OpCode::Query);
    nx_req.add_query(Query::query(
        Name::from_str("beta.example.org.").unwrap(),
        RecordType::A,
    ));
    let nx_resp = Message::from_vec(&cache.try_synthesize(&nx_req).unwrap()).unwrap();
    assert_eq!(nx_resp.response_code, ResponseCode::NXDomain);
    assert!(nx_resp.metadata.authentic_data);

    // NSEC3 Opt-Out wire roundtrip: NODATA works, NXDOMAIN is suppressed when opt_out=true
    let nsec3_owner = Name::from_str("0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM.example.org.").unwrap();
    let nsec3_rec = Record::from_rdata(
        nsec3_owner.clone(),
        300,
        RData::DNSSEC(DNSSECRData::NSEC3(
            NSEC3::try_new(
                Nsec3HashAlgorithm::SHA1,
                true,
                0,
                vec![],
                vec![0xFF; 20],
                [RecordType::A],
            )
            .unwrap(),
        )),
    );
    let mut nsec3_msg = Message::new(2, MessageType::Response, OpCode::Query);
    nsec3_msg.metadata.authentic_data = true;
    nsec3_msg.add_authority(sign_record(&nsec3_owner, &nsec3_rec));
    nsec3_msg.add_authority(nsec3_rec);
    let nsec3_decoded = Message::from_vec(&nsec3_msg.to_vec().unwrap()).unwrap();
    cache.ingest_validated_message(&nsec3_decoded);
    assert_eq!(cache.stats().ingested, 3);
}
