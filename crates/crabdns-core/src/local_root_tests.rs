use super::*;
use hickory_proto::op::Query;
use std::str::FromStr;

const SAMPLE_ROOT_ZONE: &str = "\
. 86400 IN SOA a.root-servers.net. nstld.verisign-grs.com. 2026120200 1800 900 604800 86400
. 86400 IN NS a.root-servers.net.
. 86400 IN NSEC com. NS SOA RRSIG NSEC DNSKEY
com. 172800 IN NS a.gtld-servers.net.
com. 86400 IN DS 19718 13 2 8ACBB0CD28F41250A80A491389424D341522D946B0DA0C0291F2D3D771D7805A
com. 86400 IN NSEC org. NS DS RRSIG NSEC
org. 172800 IN NS a0.org.afilias-nst.info.
org. 86400 IN NSEC . NS DS RRSIG NSEC
";

#[test]
fn test_local_root_zone_apex_ds_and_aggressive_nxdomain() {
    let root = LocalRootZone::from_zone_text(SAMPLE_ROOT_ZONE).unwrap();

    // 1. Root apex NS query
    let mut apex_req = Message::new(1, MessageType::Query, OpCode::Query);
    apex_req.add_query(Query::query(Name::root(), RecordType::NS));
    let apex_resp = Message::from_vec(&root.try_answer(&apex_req).unwrap()).unwrap();
    assert_eq!(apex_resp.response_code, ResponseCode::NoError);
    assert_eq!(apex_resp.answers.len(), 1);

    // 2. TLD DS query
    let mut ds_req = Message::new(2, MessageType::Query, OpCode::Query);
    ds_req.add_query(Query::query(
        Name::from_str("com.").unwrap(),
        RecordType::DS,
    ));
    let ds_resp = Message::from_vec(&root.try_answer(&ds_req).unwrap()).unwrap();
    assert_eq!(ds_resp.response_code, ResponseCode::NoError);
    assert_eq!(ds_resp.answers.len(), 1);
    assert_eq!(ds_resp.answers[0].record_type(), RecordType::DS);

    // 3. Non-existent TLD between `com.` and `org.` -> NXDOMAIN via NSEC
    let mut nx_req = Message::new(3, MessageType::Query, OpCode::Query);
    nx_req.add_query(Query::query(
        Name::from_str("foo.invalidtld.").unwrap(),
        RecordType::A,
    ));
    let nx_resp = Message::from_vec(&root.try_answer(&nx_req).unwrap()).unwrap();
    assert_eq!(nx_resp.response_code, ResponseCode::NXDomain);
    assert!(nx_resp.metadata.authentic_data);

    // 4. Existing TLD subdomain -> None (needs normal recursion)
    let mut req_com = Message::new(4, MessageType::Query, OpCode::Query);
    req_com.add_query(Query::query(
        Name::from_str("example.com.").unwrap(),
        RecordType::A,
    ));
    assert!(root.try_answer(&req_com).is_none());

    let stats = root.stats();
    assert_eq!(stats.apex_hits, 1);
    assert_eq!(stats.ds_hits, 1);
    assert_eq!(stats.nsec_nxdomain_hits, 1);
    assert_eq!(stats.tld_count, 2);
}

#[test]
fn test_local_root_zone_parses_rrsig_and_skips_zonemd() {
    let zone_with_rrsig = "\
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
org. 86400 IN NSEC . NS DS RRSIG NSEC
";
    let root = LocalRootZone::from_zone_text(zone_with_rrsig).unwrap();

    let mut ds_req = Message::new(10, MessageType::Query, OpCode::Query);
    ds_req.add_query(Query::query(
        Name::from_str("com.").unwrap(),
        RecordType::DS,
    ));
    let mut edns = hickory_proto::op::Edns::new();
    edns.set_dnssec_ok(true);
    ds_req.set_edns(edns);

    let ds_resp = Message::from_vec(&root.try_answer(&ds_req).unwrap()).unwrap();
    assert_eq!(ds_resp.response_code, ResponseCode::NoError);
    assert_eq!(ds_resp.answers.len(), 2);
    assert!(
        ds_resp
            .answers
            .iter()
            .any(|r| r.record_type() == RecordType::RRSIG)
    );
}

#[test]
fn test_local_root_zone_parses_dnskey_lines() {
    let zone = "\
. 86400 IN SOA a.root-servers.net. nstld.verisign-grs.com. 2026032900 1800 900 604800 86400
. 518400 IN NS a.root-servers.net.
. 172800 IN DNSKEY 257 3 8 AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=
com. 172800 IN NS a.gtld-servers.net.
";
    let root = LocalRootZone::from_zone_text(zone).unwrap();
    assert_eq!(root.root_dnskey.len(), 1);

    let mut req = Message::new(11, MessageType::Query, OpCode::Query);
    req.add_query(Query::query(Name::root(), RecordType::DNSKEY));
    let resp = Message::from_vec(&root.try_answer(&req).unwrap()).unwrap();
    assert_eq!(resp.response_code, ResponseCode::NoError);
    assert_eq!(resp.answers.len(), 1);
    assert_eq!(resp.answers[0].record_type(), RecordType::DNSKEY);
}
