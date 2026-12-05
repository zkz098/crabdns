#![no_main]

use std::str::FromStr;

use crabdns_core::LocalRootZone;
use hickory_proto::dnssec::TrustAnchors;
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RecordType};
use libfuzzer_sys::fuzz_target;

fn make_query(qname: &str, qtype: RecordType) -> Message {
    let mut msg = Message::new(1, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(Name::from_str(qname).unwrap(), qtype));
    let mut edns = Edns::new();
    edns.set_dnssec_ok(true);
    msg.set_edns(edns);
    msg
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(zone) = LocalRootZone::from_zone_text(text) {
        let _ = zone.verify_signatures(&TrustAnchors::default(), false);
        let _ = zone.stats();
        for (qname, qtype) in [
            (".", RecordType::NS),
            (".", RecordType::DNSKEY),
            (".", RecordType::SOA),
            ("com.", RecordType::DS),
            ("missing.invalidtld.", RecordType::A),
        ] {
            let req = make_query(qname, qtype);
            let _ = zone.try_answer(&req);
        }
    }
});
