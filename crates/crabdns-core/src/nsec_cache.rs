use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use foldhash::fast::RandomState;
use hickory_proto::dnssec::rdata::{DNSSECRData, NSEC};
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use moka::sync::Cache;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::edns::has_dnssec_ok;
use crate::nsec3_cache::Nsec3Store;

const NSEC_CACHE_CAPACITY: u64 = 4_096;
const MAX_NSEC_TTL_SECS: u32 = 3_600;
const MAX_ZONE_NSEC_ENTRIES: usize = 1_024;
pub const NSEC_CACHE_UPSTREAM_LABEL: &str = "cache://rfc8198-nsec";

#[derive(Debug, Clone)]
struct CachedNsecEntry {
    owner: Name,
    nsec: NSEC,
    record: Record,
    rrsig: Record,
    expires_at: Instant,
}

/// Snapshot of runtime counters for [`AggressiveNsecCache`].
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct NsecCacheStats {
    #[ts(type = "number")]
    pub ingested: u64,
    #[ts(type = "number")]
    pub nodata_hits: u64,
    #[ts(type = "number")]
    pub nxdomain_hits: u64,
    #[ts(type = "number")]
    pub nsec_entries: u64,
    #[ts(type = "number")]
    pub nsec3_zone_entries: u64,
    #[ts(type = "number")]
    pub zone_entries: u64,
}

#[derive(Debug, Default)]
struct NsecCacheCounters {
    ingested: AtomicU64,
    nodata_hits: AtomicU64,
    nxdomain_hits: AtomicU64,
}

/// RFC 8198 aggressive DNSSEC negative cache for `NSEC` records.
///
/// Only stores `NSEC` records extracted from DNSSEC-validated (`AD=1`) responses
/// with a matching `RRSIG` whose `signer_name` identifies the authoritative zone.
pub struct AggressiveNsecCache {
    by_owner: Cache<String, CachedNsecEntry, RandomState>,
    by_zone: Cache<String, Arc<BTreeMap<Name, CachedNsecEntry>>, RandomState>,
    nsec3: Nsec3Store,
    counters: NsecCacheCounters,
}

impl Default for AggressiveNsecCache {
    fn default() -> Self {
        Self::new(NSEC_CACHE_CAPACITY)
    }
}

impl AggressiveNsecCache {
    /// Creates an [`AggressiveNsecCache`] with the given maximum entry capacity.
    pub fn new(capacity: u64) -> Self {
        let cap = capacity.max(64);
        let by_owner = Cache::builder()
            .max_capacity(cap)
            .time_to_live(Duration::from_secs(u64::from(MAX_NSEC_TTL_SECS)))
            .build_with_hasher(RandomState::default());
        let by_zone = Cache::builder()
            .max_capacity(cap / 4)
            .time_to_live(Duration::from_secs(u64::from(MAX_NSEC_TTL_SECS)))
            .build_with_hasher(RandomState::default());
        Self {
            by_owner,
            by_zone,
            nsec3: Nsec3Store::new(cap / 4),
            counters: NsecCacheCounters::default(),
        }
    }

    /// Clears all cached `NSEC` and `NSEC3` entries.
    pub fn clear(&self) {
        self.by_owner.invalidate_all();
        self.by_zone.invalidate_all();
        self.nsec3.clear();
    }

    /// Returns a snapshot of runtime counters.
    pub fn stats(&self) -> NsecCacheStats {
        NsecCacheStats {
            ingested: self.counters.ingested.load(Ordering::Relaxed),
            nodata_hits: self.counters.nodata_hits.load(Ordering::Relaxed),
            nxdomain_hits: self.counters.nxdomain_hits.load(Ordering::Relaxed),
            nsec_entries: self.by_owner.entry_count(),
            nsec3_zone_entries: self.nsec3.zone_count(),
            zone_entries: self.by_zone.entry_count(),
        }
    }

    /// Ingests validated `NSEC` records from a DNSSEC-authenticated (`AD=1`) response.
    pub fn ingest_validated_message(&self, msg: &Message) {
        if !msg.metadata.authentic_data || msg.authorities.is_empty() {
            return;
        }
        let now = Instant::now();
        let nsec3_count = self.nsec3.ingest(msg, now);
        if nsec3_count > 0 {
            self.counters
                .ingested
                .fetch_add(nsec3_count, Ordering::Relaxed);
        }

        for rec in &msg.authorities {
            let RData::DNSSEC(DNSSECRData::NSEC(nsec)) = &rec.data else {
                continue;
            };
            if nsec.is_ancestor_delegation() {
                continue;
            }
            let mut owner = rec.name.clone();
            owner.set_fqdn(true);
            let Some(rrsig_rec) = find_nsec_rrsig(&msg.authorities, &owner) else {
                continue;
            };
            let RData::DNSSEC(DNSSECRData::RRSIG(rrsig)) = &rrsig_rec.data else {
                continue;
            };
            let mut signer = rrsig.input().signer_name.clone();
            signer.set_fqdn(true);
            if !signer.zone_of(&owner) {
                continue;
            }
            let ttl_secs = rec.ttl.min(MAX_NSEC_TTL_SECS);
            if ttl_secs == 0 {
                continue;
            }
            let entry = CachedNsecEntry {
                owner: owner.clone(),
                nsec: nsec.clone(),
                record: rec.clone(),
                rrsig: rrsig_rec.clone(),
                expires_at: now + Duration::from_secs(u64::from(ttl_secs)),
            };
            let owner_key = owner.to_ascii().to_ascii_lowercase();
            self.by_owner.insert(owner_key, entry.clone());

            let zone_key = signer.to_ascii().to_ascii_lowercase();
            let mut updated = self.by_zone.get(&zone_key).map_or_default(|m| (*m).clone());
            updated.retain(|_, v| v.expires_at > now);
            if updated.len() >= MAX_ZONE_NSEC_ENTRIES && !updated.contains_key(&owner) {
                updated.pop_first();
            }
            updated.insert(owner, entry);
            self.by_zone.insert(zone_key, Arc::new(updated));
            self.counters.ingested.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Attempts to synthesize an RFC 8198 `NODATA` or `NXDOMAIN` response from
    /// cached DNSSEC-validated `NSEC` records.
    pub fn try_synthesize(&self, request: &Message) -> Option<Vec<u8>> {
        if request.checking_disabled {
            return None;
        }
        let question = request.queries.first()?;
        let qtype = question.query_type();
        if qtype == RecordType::ANY {
            return None;
        }
        let mut qname = question.name().clone();
        qname.set_fqdn(true);
        let now = Instant::now();
        let want_do = has_dnssec_ok(request);

        // 1. Exact owner match -> NODATA (RFC 8198 §5.2)
        let owner_key = qname.to_ascii().to_ascii_lowercase();
        if let Some(entry) = self.by_owner.get(&owner_key)
            && entry.expires_at > now
            && !entry.nsec.is_ancestor_delegation()
        {
            let types = entry.nsec.type_set();
            if !types.contains(qtype) && !types.contains(RecordType::CNAME) {
                let wire = build_nsec_response(
                    request,
                    ResponseCode::NoError,
                    &entry,
                    None,
                    want_do,
                    now,
                )?;
                self.counters.nodata_hits.fetch_add(1, Ordering::Relaxed);
                return Some(wire);
            }
            return None;
        }

        // 2. Covering NSEC range in ancestor zone -> NXDOMAIN (RFC 8198 §5.1)
        let mut zone = qname.base_name();
        while !zone.is_root() {
            let zone_key = zone.to_ascii().to_ascii_lowercase();
            if let Some(map) = self.by_zone.get(&zone_key)
                && let Some(covering) = find_covering_in_zone(&map, &zone, &qname, now)
            {
                let wildcard_ok = verify_wildcard_nonexistence(&map, &zone, &qname, now);
                if let Some(wc_entry) = wildcard_ok {
                    let extra = (wc_entry.owner != covering.owner).then_some(wc_entry);
                    let wire = build_nsec_response(
                        request,
                        ResponseCode::NXDomain,
                        covering,
                        extra,
                        want_do,
                        now,
                    )?;
                    self.counters.nxdomain_hits.fetch_add(1, Ordering::Relaxed);
                    return Some(wire);
                }
            }
            zone = zone.base_name();
        }

        // 3. NSEC3 NODATA / NXDOMAIN synthesis (RFC 8198 §5)
        if let Some((is_nxdomain, records)) = self.nsec3.try_match(&qname, qtype, now) {
            let rcode = if is_nxdomain {
                ResponseCode::NXDomain
            } else {
                ResponseCode::NoError
            };
            let wire = build_nsec3_response(request, rcode, &records, want_do, now)?;
            if is_nxdomain {
                self.counters.nxdomain_hits.fetch_add(1, Ordering::Relaxed);
            } else {
                self.counters.nodata_hits.fetch_add(1, Ordering::Relaxed);
            }
            return Some(wire);
        }

        None
    }
}

fn build_nsec3_response(
    request: &Message,
    rcode: ResponseCode,
    records: &[(Record, Record, Instant)],
    want_do: bool,
    now: Instant,
) -> Option<Vec<u8>> {
    let mut resp = Message::new(request.id, MessageType::Response, OpCode::Query);
    resp.metadata.recursion_desired = request.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.metadata.authentic_data = true;
    resp.metadata.response_code = rcode;
    resp.queries.clone_from(&request.queries);

    if want_do {
        for (nsec3_rec, sig_rec, exp) in records {
            let ttl = remaining_ttl(*exp, now);
            let mut n = nsec3_rec.clone();
            n.ttl = ttl;
            resp.add_authority(n);
            let mut s = sig_rec.clone();
            s.ttl = ttl;
            resp.add_authority(s);
        }
    }

    resp.to_vec().ok()
}

fn find_nsec_rrsig<'a>(authorities: &'a [Record], owner: &Name) -> Option<&'a Record> {
    authorities.iter().find(|rec| {
        if rec.record_type() != RecordType::RRSIG {
            return false;
        }
        let mut rec_name = rec.name.clone();
        rec_name.set_fqdn(true);
        if &rec_name != owner {
            return false;
        }
        matches!(
            &rec.data,
            RData::DNSSEC(DNSSECRData::RRSIG(r)) if r.input().type_covered == RecordType::NSEC
        )
    })
}

fn find_covering_in_zone<'a>(
    map: &'a BTreeMap<Name, CachedNsecEntry>,
    zone: &Name,
    target: &Name,
    now: Instant,
) -> Option<&'a CachedNsecEntry> {
    if map.is_empty() || !zone.zone_of(target) {
        return None;
    }
    let entry = match map.range(..=target.clone()).next_back() {
        Some((_, e)) => e,
        None => map.values().next_back()?,
    };
    if entry.expires_at <= now || entry.owner == *target || entry.nsec.is_ancestor_delegation() {
        return None;
    }
    let next = entry.nsec.next_domain_name();
    let covers = if next > &entry.owner {
        target > &entry.owner && target < next
    } else {
        target > &entry.owner || target < next
    };
    covers.then_some(entry)
}

/// Verifies RFC 8198 §5.1 wildcard non-existence for `target` within `zone`.
fn verify_wildcard_nonexistence<'a>(
    map: &'a BTreeMap<Name, CachedNsecEntry>,
    zone: &Name,
    target: &Name,
    now: Instant,
) -> Option<&'a CachedNsecEntry> {
    let parent = target.base_name();
    let wc = Name::from_labels([b"*".as_slice()])
        .ok()?
        .append_name(&parent)
        .ok()?;
    find_covering_in_zone(map, zone, &wc, now)
}

fn build_nsec_response(
    request: &Message,
    rcode: ResponseCode,
    primary: &CachedNsecEntry,
    extra: Option<&CachedNsecEntry>,
    want_do: bool,
    now: Instant,
) -> Option<Vec<u8>> {
    let mut resp = Message::new(request.id, MessageType::Response, OpCode::Query);
    resp.metadata.recursion_desired = request.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.metadata.authentic_data = true;
    resp.metadata.response_code = rcode;
    resp.queries.clone_from(&request.queries);

    if want_do {
        let mut nsec_rec = primary.record.clone();
        nsec_rec.ttl = remaining_ttl(primary.expires_at, now);
        resp.add_authority(nsec_rec);

        let mut sig_rec = primary.rrsig.clone();
        sig_rec.ttl = remaining_ttl(primary.expires_at, now);
        resp.add_authority(sig_rec);

        if let Some(ex) = extra {
            let mut ex_nsec = ex.record.clone();
            ex_nsec.ttl = remaining_ttl(ex.expires_at, now);
            resp.add_authority(ex_nsec);

            let mut ex_sig = ex.rrsig.clone();
            ex_sig.ttl = remaining_ttl(ex.expires_at, now);
            resp.add_authority(ex_sig);
        }
    }

    resp.to_vec().ok()
}

fn remaining_ttl(expires_at: Instant, now: Instant) -> u32 {
    let secs = expires_at.saturating_duration_since(now).as_secs();
    u32::try_from(secs).unwrap_or(MAX_NSEC_TTL_SECS).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::dnssec::Algorithm;
    use hickory_proto::dnssec::rdata::{DNSSECRData, RRSIG, sig::SigInput};
    use hickory_proto::op::Query;
    use hickory_proto::rr::SerialNumber;
    use std::str::FromStr;

    fn make_dummy_rrsig(owner: &Name, signer: &Name, ttl: u32) -> Record {
        let rrsig = RRSIG::from_sig(
            SigInput {
                type_covered: RecordType::NSEC,
                algorithm: Algorithm::ECDSAP256SHA256,
                num_labels: owner.num_labels(),
                original_ttl: ttl,
                sig_expiration: SerialNumber::new(1_900_000_000),
                sig_inception: SerialNumber::new(1_700_000_000),
                key_tag: 12345,
                signer_name: signer.clone(),
            },
            vec![1, 2, 3, 4],
        );
        Record::from_rdata(owner.clone(), ttl, RData::DNSSEC(DNSSECRData::RRSIG(rrsig)))
    }

    #[test]
    fn test_aggressive_nsec_nodata_and_nxdomain() {
        let cache = AggressiveNsecCache::default();
        let zone = Name::from_str("example.com.").unwrap();
        let owner_a = Name::from_str("alpha.example.com.").unwrap();
        let owner_z = Name::from_str("zeta.example.com.").unwrap();

        let nsec_a = NSEC::new_cover_self(owner_z.clone(), [RecordType::A]);
        let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
        msg.metadata.authentic_data = true;
        msg.add_authority(Record::from_rdata(
            owner_a.clone(),
            300,
            RData::DNSSEC(DNSSECRData::NSEC(nsec_a)),
        ));
        msg.add_authority(make_dummy_rrsig(&owner_a, &zone, 300));

        // Also insert an NSEC covering wildcard `*.example.com.` -> `alpha.example.com.`
        let nsec_apex = NSEC::new_cover_self(owner_a.clone(), [RecordType::SOA, RecordType::NS]);
        msg.add_authority(Record::from_rdata(
            zone.clone(),
            300,
            RData::DNSSEC(DNSSECRData::NSEC(nsec_apex)),
        ));
        msg.add_authority(make_dummy_rrsig(&zone, &zone, 300));

        cache.ingest_validated_message(&msg);
        assert_eq!(cache.stats().ingested, 2);

        // 1. NODATA for alpha.example.com AAAA
        let mut req_nodata = Message::new(10, MessageType::Query, OpCode::Query);
        req_nodata.add_query(Query::query(owner_a.clone(), RecordType::AAAA));
        let resp_nodata = Message::from_vec(&cache.try_synthesize(&req_nodata).unwrap()).unwrap();
        assert_eq!(resp_nodata.response_code, ResponseCode::NoError);
        assert_eq!(resp_nodata.answers.len(), 0);

        // 2. Existing type A should NOT synthesize
        let mut req_a = Message::new(11, MessageType::Query, OpCode::Query);
        req_a.add_query(Query::query(owner_a, RecordType::A));
        assert!(cache.try_synthesize(&req_a).is_none());

        // 3. NXDOMAIN for beta.example.com (between alpha and zeta, wildcard *.example.com proven absent)
        let mut req_nx = Message::new(12, MessageType::Query, OpCode::Query);
        req_nx.add_query(Query::query(
            Name::from_str("beta.example.com.").unwrap(),
            RecordType::A,
        ));
        let resp_nx = Message::from_vec(&cache.try_synthesize(&req_nx).unwrap()).unwrap();
        assert_eq!(resp_nx.response_code, ResponseCode::NXDomain);
        assert!(resp_nx.metadata.authentic_data);

        // 4. CD=1 must bypass synthesis
        let mut req_cd = Message::new(13, MessageType::Query, OpCode::Query);
        req_cd.metadata.checking_disabled = true;
        req_cd.add_query(Query::query(
            Name::from_str("beta.example.com.").unwrap(),
            RecordType::A,
        ));
        assert!(cache.try_synthesize(&req_cd).is_none());

        let stats = cache.stats();
        assert_eq!(stats.nodata_hits, 1);
        assert_eq!(stats.nxdomain_hits, 1);
    }

    #[test]
    fn test_aggressive_nsec3_nodata_nxdomain_and_opt_out() {
        use hickory_proto::dnssec::Nsec3HashAlgorithm;
        use hickory_proto::dnssec::rdata::NSEC3;

        let cache = AggressiveNsecCache::default();
        let zone = Name::from_str("example.org.").unwrap();
        let host_a = Name::from_str("a.example.org.").unwrap();
        let missing = Name::from_str("nonexistent.example.org.").unwrap();
        let wildcard = Name::from_str("*.example.org.").unwrap();

        let alg = Nsec3HashAlgorithm::SHA1;
        let salt: Vec<u8> = vec![0xab, 0xcd];
        let iter = 1_u16;

        let h_zone = alg.hash(&salt, &zone, iter).unwrap();
        let h_host = alg.hash(&salt, &host_a, iter).unwrap();
        let h_missing = alg.hash(&salt, &missing, iter).unwrap();
        let h_wc = alg.hash(&salt, &wildcard, iter).unwrap();

        let b32_zone = crate::nsec3_cache::encode_base32hex_lower(h_zone.as_ref());
        let b32_host = crate::nsec3_cache::encode_base32hex_lower(h_host.as_ref());
        let b32_missing = crate::nsec3_cache::encode_base32hex_lower(h_missing.as_ref());
        let b32_wc = crate::nsec3_cache::encode_base32hex_lower(h_wc.as_ref());

        // Sort hashes to build a valid closed NSEC3 ring covering zone, host_a, missing, and wildcard
        let mut ring = [
            (
                b32_zone.clone(),
                h_zone.as_ref().to_vec(),
                vec![RecordType::SOA, RecordType::NS],
            ),
            (
                b32_host.clone(),
                h_host.as_ref().to_vec(),
                vec![RecordType::A],
            ),
        ];
        ring.sort_by(|a, b| a.0.cmp(&b.0));

        let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
        msg.metadata.authentic_data = true;
        for i in 0..ring.len() {
            let next_idx = (i + 1) % ring.len();
            let owner = Name::from_ascii(format!("{}.example.org.", ring[i].0)).unwrap();
            let nsec3 = NSEC3::try_new(
                alg,
                false, // opt_out = false
                iter,
                salt.clone(),
                ring[next_idx].1.clone(),
                ring[i].2.clone(),
            )
            .unwrap();
            msg.add_authority(Record::from_rdata(
                owner.clone(),
                300,
                RData::DNSSEC(DNSSECRData::NSEC3(nsec3)),
            ));
            let sig = RRSIG::from_sig(
                SigInput {
                    type_covered: RecordType::NSEC3,
                    algorithm: Algorithm::ECDSAP256SHA256,
                    num_labels: owner.num_labels(),
                    original_ttl: 300,
                    sig_expiration: SerialNumber::new(1_900_000_000),
                    sig_inception: SerialNumber::new(1_700_000_000),
                    key_tag: 12345,
                    signer_name: zone.clone(),
                },
                vec![1, 2, 3, 4],
            );
            msg.add_authority(Record::from_rdata(
                owner,
                300,
                RData::DNSSEC(DNSSECRData::RRSIG(sig)),
            ));
        }

        cache.ingest_validated_message(&msg);
        assert_eq!(cache.stats().ingested, 2);

        // 1. NSEC3 NODATA for a.example.org AAAA
        let mut nodata_req = Message::new(20, MessageType::Query, OpCode::Query);
        nodata_req.add_query(Query::query(host_a, RecordType::AAAA));
        let nodata_resp = Message::from_vec(&cache.try_synthesize(&nodata_req).unwrap()).unwrap();
        assert_eq!(nodata_resp.response_code, ResponseCode::NoError);
        assert_eq!(nodata_resp.answers.len(), 0);

        // 2. NSEC3 NXDOMAIN for nonexistent.example.org (both missing and wildcard are covered by the 2-node ring)
        assert_ne!(b32_missing, b32_zone);
        assert_ne!(b32_missing, b32_host);
        assert_ne!(b32_wc, b32_zone);
        assert_ne!(b32_wc, b32_host);
        let mut nx_req = Message::new(21, MessageType::Query, OpCode::Query);
        nx_req.add_query(Query::query(missing, RecordType::A));
        let nx_resp = Message::from_vec(&cache.try_synthesize(&nx_req).unwrap()).unwrap();
        assert_eq!(nx_resp.response_code, ResponseCode::NXDomain);
        assert!(nx_resp.metadata.authentic_data);
    }

    #[test]
    fn test_aggressive_nsec3_rejects_high_iterations_and_opt_out_nxdomain() {
        use hickory_proto::dnssec::Nsec3HashAlgorithm;
        use hickory_proto::dnssec::rdata::NSEC3;

        let cache = AggressiveNsecCache::default();
        let zone = Name::from_str("optout.org.").unwrap();
        let alg = Nsec3HashAlgorithm::SHA1;
        let h_zone = alg.hash(&[], &zone, 1).unwrap();
        let b32_zone = crate::nsec3_cache::encode_base32hex_lower(h_zone.as_ref());
        let owner = Name::from_ascii(format!("{b32_zone}.optout.org.")).unwrap();

        let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
        msg.metadata.authentic_data = true;
        // Opt-Out NSEC3 covering the entire zone
        let nsec3_optout = NSEC3::try_new(
            alg,
            true,
            1,
            vec![],
            h_zone.as_ref().to_vec(),
            [RecordType::SOA, RecordType::NS],
        )
        .unwrap();
        msg.add_authority(Record::from_rdata(
            owner.clone(),
            300,
            RData::DNSSEC(DNSSECRData::NSEC3(nsec3_optout)),
        ));
        let sig = RRSIG::from_sig(
            SigInput {
                type_covered: RecordType::NSEC3,
                algorithm: Algorithm::ECDSAP256SHA256,
                num_labels: owner.num_labels(),
                original_ttl: 300,
                sig_expiration: SerialNumber::new(1_900_000_000),
                sig_inception: SerialNumber::new(1_700_000_000),
                key_tag: 1,
                signer_name: zone.clone(),
            },
            vec![1],
        );
        msg.add_authority(Record::from_rdata(
            owner,
            300,
            RData::DNSSEC(DNSSECRData::RRSIG(sig)),
        ));

        // High-iteration (>100) NSEC3 must be ignored
        let high_iter_owner =
            Name::from_ascii("00000000000000000000000000000000.optout.org.").unwrap();
        let high_iter_nsec3 = NSEC3::try_new(
            alg,
            false,
            150,
            vec![],
            h_zone.as_ref().to_vec(),
            [RecordType::A],
        )
        .unwrap();
        msg.add_authority(Record::from_rdata(
            high_iter_owner,
            300,
            RData::DNSSEC(DNSSECRData::NSEC3(high_iter_nsec3)),
        ));

        cache.ingest_validated_message(&msg);
        assert_eq!(cache.stats().ingested, 1);

        // Opt-Out NSEC3 MUST NOT synthesize NXDOMAIN
        let mut nx_req = Message::new(2, MessageType::Query, OpCode::Query);
        nx_req.add_query(Query::query(
            Name::from_str("unsigned-delegation.optout.org.").unwrap(),
            RecordType::A,
        ));
        assert!(cache.try_synthesize(&nx_req).is_none());
    }
}
