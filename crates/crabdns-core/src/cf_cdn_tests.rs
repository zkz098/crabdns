use super::*;
use hickory_proto::op::{MessageType, OpCode, Query};
use hickory_proto::rr::Name;
use hickory_proto::rr::rdata::svcb::IpHint;

#[test]
fn cidr_parsing_and_matching_v4_and_v6() {
    let v4 = Ipv4Cidr::parse("104.16.0.0/13").unwrap();
    assert!(v4.contains(Ipv4Addr::new(104, 16, 0, 1)));
    assert!(v4.contains(Ipv4Addr::new(104, 23, 255, 254)));
    assert!(!v4.contains(Ipv4Addr::new(1, 1, 1, 1)));

    let v6 = Ipv6Cidr::parse("2606:4700::/32").unwrap();
    assert!(v6.contains("2606:4700::1".parse().unwrap()));
    assert!(v6.contains("2606:4700:4700::1111".parse().unwrap()));
    assert!(!v6.contains("2001:4860:4860::8888".parse().unwrap()));

    assert_eq!(v4.sample(3).len(), 3);
    assert_eq!(v6.sample(3).len(), 3);
}

#[test]
fn rewrite_a_and_aaaa_replaces_cf_ips_and_preserves_non_cf() {
    let mgr = CfCdnManager::new();
    let mut rt = CfCdnRuntime::default();
    rt.config.enabled = true;
    rt.config.ipv6_enabled = true;
    rt.config.ttl_secs = 45;
    rt.excluded_domains = vec!["workers.dev".to_string()];
    rt.best_ipv4 = Some(Ipv4Addr::new(104, 16, 123, 45));
    rt.best_ipv6 = Some("2606:4700::9999".parse().unwrap());
    mgr.runtime.store(Arc::new(rt));

    // 1. A record with two Cloudflare IPs -> collapsed to best_ipv4
    let name = Name::from_ascii("example.com.").unwrap();
    let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
    msg.add_query(Query::query(name.clone(), RecordType::A));
    msg.add_answer(Record::from_rdata(
        name.clone(),
        300,
        RData::A(A(Ipv4Addr::new(104, 21, 1, 1))),
    ));
    msg.add_answer(Record::from_rdata(
        name.clone(),
        300,
        RData::A(A(Ipv4Addr::new(172, 67, 1, 2))),
    ));
    assert!(mgr.rewrite_message_if_cloudflare("example.com", &mut msg));
    assert_eq!(msg.answers.len(), 1);
    assert_eq!(msg.answers[0].ttl, 45);
    assert_eq!(
        msg.answers[0].data,
        RData::A(A(Ipv4Addr::new(104, 16, 123, 45)))
    );

    // 2. AAAA record with Cloudflare IPv6 -> replaced with best_ipv6
    let mut msg_v6 = Message::new(2, MessageType::Response, OpCode::Query);
    msg_v6.add_query(Query::query(name.clone(), RecordType::AAAA));
    msg_v6.add_answer(Record::from_rdata(
        name.clone(),
        300,
        RData::AAAA(AAAA("2606:4700:3031::6815:101".parse().unwrap())),
    ));
    assert!(mgr.rewrite_message_if_cloudflare("example.com", &mut msg_v6));
    assert_eq!(msg_v6.answers.len(), 1);
    assert_eq!(
        msg_v6.answers[0].data,
        RData::AAAA(AAAA("2606:4700::9999".parse().unwrap()))
    );

    // 3. Excluded domain -> untouched
    let mut msg_excl = Message::new(3, MessageType::Response, OpCode::Query);
    let excl_name = Name::from_ascii("app.workers.dev.").unwrap();
    msg_excl.add_answer(Record::from_rdata(
        excl_name,
        300,
        RData::A(A(Ipv4Addr::new(104, 21, 1, 1))),
    ));
    assert!(!mgr.rewrite_message_if_cloudflare("app.workers.dev", &mut msg_excl));
    assert_eq!(
        msg_excl.answers[0].data,
        RData::A(A(Ipv4Addr::new(104, 21, 1, 1)))
    );

    // 4. Non-Cloudflare IP -> untouched
    let mut msg_other = Message::new(4, MessageType::Response, OpCode::Query);
    msg_other.add_answer(Record::from_rdata(
        name,
        300,
        RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
    ));
    assert!(!mgr.rewrite_message_if_cloudflare("example.com", &mut msg_other));
}

#[test]
fn rewrite_https_hints_updates_v4_and_v6() {
    let mgr = CfCdnManager::new();
    let mut rt = CfCdnRuntime::default();
    rt.config.enabled = true;
    rt.config.ipv6_enabled = true;
    rt.best_ipv4 = Some(Ipv4Addr::new(104, 16, 123, 45));
    rt.best_ipv6 = Some("2606:4700::9999".parse().unwrap());
    mgr.runtime.store(Arc::new(rt));

    let name = Name::from_ascii("example.com.").unwrap();
    let mut msg = Message::new(5, MessageType::Response, OpCode::Query);
    msg.add_answer(Record::from_rdata(
        name,
        300,
        RData::HTTPS(HTTPS(SVCB::new(
            1,
            Name::root(),
            vec![
                (
                    SvcParamKey::Ipv4Hint,
                    SvcParamValue::Ipv4Hint(IpHint(vec![A(Ipv4Addr::new(104, 21, 1, 1))])),
                ),
                (
                    SvcParamKey::Ipv6Hint,
                    SvcParamValue::Ipv6Hint(IpHint(vec![AAAA(
                        "2606:4700:3031::1".parse().unwrap(),
                    )])),
                ),
            ],
        ))),
    ));

    assert!(mgr.rewrite_message_if_cloudflare("example.com", &mut msg));
    let RData::HTTPS(https) = &msg.answers[0].data else {
        panic!("expected HTTPS record");
    };
    assert_eq!(
        https.0.svc_params[0],
        (
            SvcParamKey::Ipv4Hint,
            SvcParamValue::Ipv4Hint(IpHint(vec![A(Ipv4Addr::new(104, 16, 123, 45))])),
        )
    );
    assert_eq!(
        https.0.svc_params[1],
        (
            SvcParamKey::Ipv6Hint,
            SvcParamValue::Ipv6Hint(IpHint(vec![AAAA("2606:4700::9999".parse().unwrap())])),
        )
    );
}
