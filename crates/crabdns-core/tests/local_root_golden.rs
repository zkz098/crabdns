use std::str::FromStr;

use crabdns_core::LocalRootZone;
use hickory_proto::dnssec::crypto::Ed25519SigningKey;
use hickory_proto::dnssec::rdata::{DNSKEY, DNSSECRData, RRSIG, SigInput};
use hickory_proto::dnssec::{Algorithm, SigningKey, TBS, TrustAnchors};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{NS, SOA};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, SerialNumber};

const GOLDEN_ROOT_ZONE: &str = include_str!("fixtures/root_zone_golden.txt");

fn build_query(id: u16, qname: &str, qtype: RecordType, want_do: bool) -> Message {
    let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(Name::from_str(qname).unwrap(), qtype));
    if want_do {
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        msg.set_edns(edns);
    }
    msg
}

#[test]
fn test_golden_root_zone_parses_all_real_record_types_and_serves_queries() {
    let root = LocalRootZone::from_zone_text(GOLDEN_ROOT_ZONE)
        .expect("golden root zone with DNSKEY/ZONEMD/CDS/CDNSKEY/NSEC/RRSIG should parse");
    let stats = root.stats();
    assert_eq!(stats.tld_count, 3);
    assert_eq!(stats.nsec_count, 4);

    // 1. Root apex DNSKEY query (with DO=1) returns both ZSK & KSK + RRSIG
    let dnskey_req = build_query(1, ".", RecordType::DNSKEY, true);
    let dnskey_resp = Message::from_vec(&root.try_answer(&dnskey_req).unwrap()).unwrap();
    assert_eq!(dnskey_resp.response_code, ResponseCode::NoError);
    let dnskey_count = dnskey_resp
        .answers
        .iter()
        .filter(|r| r.record_type() == RecordType::DNSKEY)
        .count();
    assert_eq!(dnskey_count, 2);
    assert!(
        dnskey_resp
            .answers
            .iter()
            .any(|r| r.record_type() == RecordType::RRSIG)
    );

    // 2. Root apex NS query
    let ns_req = build_query(2, ".", RecordType::NS, true);
    let ns_resp = Message::from_vec(&root.try_answer(&ns_req).unwrap()).unwrap();
    assert_eq!(ns_resp.response_code, ResponseCode::NoError);
    assert_eq!(
        ns_resp
            .answers
            .iter()
            .filter(|r| r.record_type() == RecordType::NS)
            .count(),
        2
    );

    // 3. TLD DS query
    let ds_req = build_query(3, "net.", RecordType::DS, true);
    let ds_resp = Message::from_vec(&root.try_answer(&ds_req).unwrap()).unwrap();
    assert_eq!(ds_resp.response_code, ResponseCode::NoError);
    assert!(
        ds_resp
            .answers
            .iter()
            .any(|r| r.record_type() == RecordType::DS)
    );

    // 4. Unknown TLD NXDOMAIN synthesis via covering NSEC
    let nxdomain_req = build_query(4, "test.nonexistenttld.", RecordType::A, true);
    let nxdomain_resp = Message::from_vec(&root.try_answer(&nxdomain_req).unwrap()).unwrap();
    assert_eq!(nxdomain_resp.response_code, ResponseCode::NXDomain);
    assert!(nxdomain_resp.metadata.authentic_data);
}

#[test]
#[allow(clippy::too_many_lines)]
fn test_signed_local_root_zone_cryptographic_verification_and_tamper_rejection() {
    let ksk_pkcs8 = Ed25519SigningKey::generate_pkcs8().unwrap();
    let ksk_signer = Ed25519SigningKey::from_pkcs8(&ksk_pkcs8).unwrap();
    let ksk_pub = ksk_signer.to_public_key().unwrap();
    let ksk_dnskey = DNSKEY::new(true, true, false, ksk_pub);
    let ksk_tag = ksk_dnskey.calculate_key_tag().unwrap();

    let zsk_pkcs8 = Ed25519SigningKey::generate_pkcs8().unwrap();
    let zsk_signer = Ed25519SigningKey::from_pkcs8(&zsk_pkcs8).unwrap();
    let zsk_pub = zsk_signer.to_public_key().unwrap();
    let zsk_dnskey = DNSKEY::new(true, false, false, zsk_pub);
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
    let com_ns_rec = Record::from_rdata(
        Name::from_str("com.").unwrap(),
        172_800,
        RData::NS(NS(Name::from_str("a.gtld-servers.net.").unwrap())),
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
        root_name,
        86_400,
        RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
            soa_sig_input,
            zsk_signer.sign(&soa_tbs).unwrap(),
        ))),
    );

    let trust_anchors = TrustAnchors::from_str(&ksk_rec.to_string()).unwrap();

    // 1. Verify from master-file text roundtrip
    let zone_text = format!(
        "{soa_rec}\n{soa_rrsig}\n{ns_rec}\n{ksk_rec}\n{zsk_rec}\n{dnskey_rrsig}\n{com_ns_rec}\n"
    );
    let parsed_text_zone = LocalRootZone::from_zone_text(&zone_text).unwrap();
    parsed_text_zone
        .verify_signatures(&trust_anchors, true)
        .expect("signed root zone text must pass verification");

    // 2. Verify from AXFR-style records list
    let parsed_axfr_zone = LocalRootZone::from_records(&[
        soa_rec,
        soa_rrsig.clone(),
        ns_rec.clone(),
        ksk_rec.clone(),
        zsk_rec.clone(),
        dnskey_rrsig.clone(),
        com_ns_rec.clone(),
    ])
    .unwrap();
    parsed_axfr_zone
        .verify_signatures(&trust_anchors, true)
        .expect("signed AXFR root zone must pass verification");

    // 3. Mismatched trust anchor must fail
    let wrong_anchors = TrustAnchors::default();
    assert!(
        parsed_text_zone
            .verify_signatures(&wrong_anchors, true)
            .is_err()
    );

    // 4. Tampered SOA serial must fail verification
    let tampered_soa = Record::from_rdata(
        Name::root(),
        86_400,
        RData::SOA(SOA::new(
            Name::from_str("a.root-servers.net.").unwrap(),
            Name::from_str("nstld.verisign-grs.com.").unwrap(),
            99_999_999,
            1800,
            900,
            604_800,
            86_400,
        )),
    );
    let tampered_zone = LocalRootZone::from_records(&[
        tampered_soa,
        soa_rrsig,
        ns_rec,
        ksk_rec,
        zsk_rec,
        dnskey_rrsig,
        com_ns_rec,
    ])
    .unwrap();
    assert!(
        tampered_zone
            .verify_signatures(&trust_anchors, true)
            .is_err()
    );

    // 5. Unsigned zone fails when require_dnssec=true, passes when require_dnssec=false
    let unsigned_zone = LocalRootZone::from_zone_text(
        ". 86400 IN SOA a.root-servers.net. nstld.verisign-grs.com. 1 1800 900 604800 86400\n. 518400 IN NS a.root-servers.net.\ncom. 172800 IN NS a.gtld-servers.net.\n",
    )
    .unwrap();
    assert!(
        unsigned_zone
            .verify_signatures(&trust_anchors, true)
            .is_err()
    );
    assert!(
        unsigned_zone
            .verify_signatures(&trust_anchors, false)
            .is_ok()
    );
}
