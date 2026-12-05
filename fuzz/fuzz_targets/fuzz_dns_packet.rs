#![no_main]

use std::net::{IpAddr, Ipv4Addr};

use crabdns_core::AggressiveNsecCache;
use crabdns_core::cache::patch_tx_id;
use crabdns_core::cookies::DnsCookieEngine;
use crabdns_core::edns::{
    extract_edns_client_ip, extract_edns_mac, has_private_ecs, strip_forwarder_edns_options,
    truncate_dns_response,
};
use crabdns_core::svcb::{SvcbSanitizeOptions, sanitize_svcb_bytes};
use crabdns_core::wire::{build_raw_formerr, compute_response_cache_ttl, extract_answer_summaries};
use crabdns_core::wire_fast::parse_fast_query;
use hickory_proto::op::Message;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(fq) = parse_fast_query(data) {
        let _ = fq.clean_domain();
        let _ = fq.qname_fqdn();
    }

    let _ = build_raw_formerr(data);
    let _ = extract_answer_summaries(data);
    let _ = sanitize_svcb_bytes(
        data,
        SvcbSanitizeOptions {
            strip_ech: true,
            strip_hints: true,
        },
    );

    let mut copy = data.to_vec();
    patch_tx_id(&mut copy, 0x1234);
    if let Ok(mut msg) = Message::from_vec(&copy) {
        let _ = extract_edns_mac(&msg);
        let _ = extract_edns_client_ip(&msg);
        let _ = has_private_ecs(&msg);
        let _ = compute_response_cache_ttl(&msg);
        let _ = DnsCookieEngine::new().check_request(&msg, IpAddr::V4(Ipv4Addr::LOCALHOST));
        strip_forwarder_edns_options(&mut msg, true);
        let _ = truncate_dns_response(&msg, copy, 1232, false);

        let nsec_cache = AggressiveNsecCache::new(64);
        nsec_cache.ingest_validated_message(&msg);
        let _ = nsec_cache.try_synthesize(&msg);
    }
});
