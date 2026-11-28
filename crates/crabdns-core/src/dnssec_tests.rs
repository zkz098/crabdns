use super::*;
use hickory_proto::dnssec::crypto::Ed25519SigningKey;
use hickory_proto::dnssec::rdata::{DNSKEY, RRSIG};
use hickory_proto::dnssec::{Algorithm, SigningKey, TBS};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, SerialNumber};
use std::net::Ipv4Addr;

#[test]
fn test_build_zone_chain() {
    assert_eq!(build_zone_chain("."), vec!["."]);
    assert_eq!(
        build_zone_chain("sub.example.com"),
        vec![".", "com.", "example.com.", "sub.example.com."]
    );
}

#[test]
fn test_sign_and_verify_rrset_roundtrip() {
    use hickory_proto::dnssec::rdata::sig::SigInput;

    let pkcs8 = Ed25519SigningKey::generate_pkcs8().unwrap();
    let signing_key = Ed25519SigningKey::from_pkcs8(&pkcs8).unwrap();
    let pub_key = signing_key.to_public_key().unwrap();
    let dnskey = DNSKEY::new(true, true, false, pub_key);
    let key_tag = dnskey.calculate_key_tag().unwrap();

    let owner = Name::from_ascii("www.example.com.").unwrap();
    let signer_name = Name::from_ascii("example.com.").unwrap();
    let a_rec = Record::from_rdata(
        owner.clone(),
        300,
        RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
    );
    let records = [&a_rec];

    let sig_input = SigInput {
        type_covered: RecordType::A,
        algorithm: Algorithm::ED25519,
        num_labels: 3,
        original_ttl: 300,
        sig_expiration: SerialNumber::new(2_000_000_000),
        sig_inception: SerialNumber::new(1_000_000_000),
        key_tag,
        signer_name,
    };
    let tbs = TBS::from_input(&owner, DNSClass::IN, &sig_input, records.iter().copied()).unwrap();
    let sig_bytes = signing_key.sign(&tbs).unwrap();
    let rrsig = RRSIG::from_sig(sig_input, sig_bytes);

    // Valid within window
    assert!(verify_rrset_with_keys(
        &owner,
        DNSClass::IN,
        &rrsig,
        &records,
        std::slice::from_ref(&dnskey),
        1_500_000_000,
    ));

    // Expired
    assert!(!verify_rrset_with_keys(
        &owner,
        DNSClass::IN,
        &rrsig,
        &records,
        std::slice::from_ref(&dnskey),
        2_100_000_000,
    ));

    // Tampered record
    let tampered_rec =
        Record::from_rdata(owner.clone(), 300, RData::A(A(Ipv4Addr::new(1, 2, 3, 4))));
    assert!(!verify_rrset_with_keys(
        &owner,
        DNSClass::IN,
        &rrsig,
        &[&tampered_rec],
        &[dnskey],
        1_500_000_000,
    ));
}

#[tokio::test]
async fn test_nta_bypasses_validation_until_expiry() {
    let validator = DnssecValidator::default();
    validator
        .reload_anchors(
            &[],
            &[DnssecNta {
                domain: "broken.example".to_string(),
                expires_at_unix_secs: Some(1_900_000_000),
                reason: "signing outage".to_string(),
            }],
        )
        .expect("reload nta");

    let mut msg = Message::new(0x1234, MessageType::Response, OpCode::Query);
    let qname = Name::from_ascii("www.broken.example.").unwrap();
    msg.add_query(Query::query(qname.clone(), RecordType::A));
    msg.add_answer(Record::from_rdata(
        qname,
        60,
        RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
    ));

    // Dead upstream ensures validation would fail (Bogus) if NTA did not short-circuit.
    let dead_upstream = UpstreamPool::new(&["udp://127.0.0.1:1".to_string()], 50).unwrap();
    assert_eq!(
        validator
            .validate_message_at(&msg, &dead_upstream, 1_800_000_000, 1_800_000_000)
            .await,
        ValidationOutcome::Insecure
    );
    // Once expired, NTA no longer bypasses and dead upstream yields Bogus.
    assert_eq!(
        validator
            .validate_message_at(&msg, &dead_upstream, 1_950_000_000, 1_950_000_000)
            .await,
        ValidationOutcome::Bogus
    );
}
