use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use foldhash::fast::RandomState;
use hickory_proto::dnssec::Nsec3HashAlgorithm;
use hickory_proto::dnssec::rdata::{DNSSECRData, NSEC3};
use hickory_proto::op::Message;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use moka::sync::Cache;

const MAX_NSEC3_ITERATIONS: u16 = 100;
const MAX_NSEC3_TTL_SECS: u32 = 3_600;
const MAX_ZONE_NSEC3_ENTRIES: usize = 1_024;
const BASE32HEX_LOWER: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";

pub(crate) type Nsec3Match = (bool, Vec<(Record, Record, Instant)>);

#[derive(Debug, Clone)]
pub(crate) struct CachedNsec3Entry {
    pub owner_hash: String,
    pub next_hash: String,
    pub nsec3: NSEC3,
    pub record: Record,
    pub rrsig: Record,
    pub expires_at: Instant,
}

#[derive(Debug, Clone)]
pub(crate) struct ZoneNsec3Chain {
    pub algorithm: Nsec3HashAlgorithm,
    pub iterations: u16,
    pub salt: Vec<u8>,
    pub entries: BTreeMap<String, CachedNsec3Entry>,
}

/// RFC 8198 NSEC3 store indexed by authoritative zone apex (`signer_name`).
pub(crate) struct Nsec3Store {
    by_zone: Cache<String, Arc<ZoneNsec3Chain>, RandomState>,
}

impl Nsec3Store {
    pub fn new(capacity: u64) -> Self {
        let by_zone = Cache::builder()
            .max_capacity(capacity.max(64))
            .time_to_live(Duration::from_secs(u64::from(MAX_NSEC3_TTL_SECS)))
            .build_with_hasher(RandomState::default());
        Self { by_zone }
    }

    pub fn clear(&self) {
        self.by_zone.invalidate_all();
    }

    pub fn zone_count(&self) -> u64 {
        self.by_zone.entry_count()
    }

    /// Ingests validated `NSEC3` records from an `AD=1` response; returns count ingested.
    pub fn ingest(&self, msg: &Message, now: Instant) -> u64 {
        let mut count = 0_u64;
        for rec in &msg.authorities {
            let RData::DNSSEC(DNSSECRData::NSEC3(nsec3)) = &rec.data else {
                continue;
            };
            if nsec3.iterations() > MAX_NSEC3_ITERATIONS {
                continue;
            }
            let Some(next_label) = nsec3.next_hashed_owner_name_base32() else {
                continue;
            };
            let mut owner = rec.name.clone();
            owner.set_fqdn(true);
            let Some(rrsig_rec) = find_nsec3_rrsig(&msg.authorities, &owner) else {
                continue;
            };
            let RData::DNSSEC(DNSSECRData::RRSIG(rrsig)) = &rrsig_rec.data else {
                continue;
            };
            let mut signer = rrsig.input().signer_name.clone();
            signer.set_fqdn(true);
            if !signer.zone_of(&owner) || owner.num_labels() != signer.num_labels() + 1 {
                continue;
            }
            let Some(first_label) = owner.iter().next() else {
                continue;
            };
            let owner_hash = String::from_utf8_lossy(first_label).to_ascii_lowercase();
            let next_hash = next_label.to_ascii().to_ascii_lowercase();
            if owner_hash.is_empty() || next_hash.is_empty() {
                continue;
            }
            let ttl_secs = rec.ttl.min(MAX_NSEC3_TTL_SECS);
            if ttl_secs == 0 {
                continue;
            }
            let entry = CachedNsec3Entry {
                owner_hash: owner_hash.clone(),
                next_hash,
                nsec3: nsec3.clone(),
                record: rec.clone(),
                rrsig: rrsig_rec.clone(),
                expires_at: now + Duration::from_secs(u64::from(ttl_secs)),
            };
            let zone_key = signer.to_ascii().to_ascii_lowercase();
            let chain = self.updated_chain(&zone_key, nsec3, owner_hash, entry, now);
            self.by_zone.insert(zone_key, Arc::new(chain));
            count += 1;
        }
        count
    }

    fn updated_chain(
        &self,
        zone_key: &str,
        nsec3: &NSEC3,
        owner_hash: String,
        entry: CachedNsec3Entry,
        now: Instant,
    ) -> ZoneNsec3Chain {
        if let Some(existing) = self.by_zone.get(zone_key)
            && existing.algorithm == nsec3.hash_algorithm()
            && existing.iterations == nsec3.iterations()
            && existing.salt == nsec3.salt()
        {
            let mut cloned = (*existing).clone();
            cloned.entries.retain(|_, v| v.expires_at > now);
            if cloned.entries.len() >= MAX_ZONE_NSEC3_ENTRIES
                && !cloned.entries.contains_key(&owner_hash)
            {
                cloned.entries.pop_first();
            }
            cloned.entries.insert(owner_hash, entry);
            return cloned;
        }
        let mut entries = BTreeMap::new();
        entries.insert(owner_hash, entry);
        ZoneNsec3Chain {
            algorithm: nsec3.hash_algorithm(),
            iterations: nsec3.iterations(),
            salt: nsec3.salt().to_vec(),
            entries,
        }
    }

    /// Attempts RFC 8198 NSEC3 NODATA or NXDOMAIN synthesis.
    /// Returns `(is_nxdomain, records_to_attach)` on hit.
    pub fn try_match(&self, qname: &Name, qtype: RecordType, now: Instant) -> Option<Nsec3Match> {
        let mut zone = qname.base_name();
        while !zone.is_root() {
            let zone_key = zone.to_ascii().to_ascii_lowercase();
            if let Some(chain) = self.by_zone.get(&zone_key)
                && let Some(res) = try_match_in_chain(&chain, &zone, qname, qtype, now)
            {
                return Some(res);
            }
            zone = zone.base_name();
        }
        None
    }
}

fn try_match_in_chain(
    chain: &ZoneNsec3Chain,
    zone: &Name,
    qname: &Name,
    qtype: RecordType,
    now: Instant,
) -> Option<Nsec3Match> {
    let qhash = compute_nsec3_hash(chain, qname)?;
    // 1. Exact hash match -> NODATA (RFC 8198 §5.2)
    if let Some(exact) = chain.entries.get(&qhash)
        && exact.expires_at > now
    {
        let types = exact.nsec3.type_set();
        let is_delegation = types.contains(RecordType::NS) && !types.contains(RecordType::SOA);
        if !is_delegation && !types.contains(qtype) && !types.contains(RecordType::CNAME) {
            return Some((
                false,
                vec![(exact.record.clone(), exact.rrsig.clone(), exact.expires_at)],
            ));
        }
        return None;
    }

    // 2. NXDOMAIN synthesis (RFC 8198 §5.1): find closest encloser + next closer + wildcard
    let (closest_encloser, next_closer) = find_closest_encloser(chain, zone, qname, now)?;
    let ce_hash = compute_nsec3_hash(chain, &closest_encloser)?;
    let ce_entry = chain.entries.get(&ce_hash)?;
    if ce_entry.expires_at <= now {
        return None;
    }

    let nc_hash = compute_nsec3_hash(chain, &next_closer)?;
    let nc_entry = find_covering_nsec3(chain, &nc_hash, now)?;
    if nc_entry.nsec3.opt_out() {
        return None;
    }

    let wc_name = Name::from_labels([b"*".as_slice()])
        .ok()?
        .append_name(&closest_encloser)
        .ok()?;
    let wc_hash = compute_nsec3_hash(chain, &wc_name)?;
    let wc_entry = find_covering_nsec3(chain, &wc_hash, now)?;
    if wc_entry.nsec3.opt_out() {
        return None;
    }

    let mut out = vec![(
        ce_entry.record.clone(),
        ce_entry.rrsig.clone(),
        ce_entry.expires_at,
    )];
    if nc_entry.owner_hash != ce_entry.owner_hash {
        out.push((
            nc_entry.record.clone(),
            nc_entry.rrsig.clone(),
            nc_entry.expires_at,
        ));
    }
    if wc_entry.owner_hash != ce_entry.owner_hash && wc_entry.owner_hash != nc_entry.owner_hash {
        out.push((
            wc_entry.record.clone(),
            wc_entry.rrsig.clone(),
            wc_entry.expires_at,
        ));
    }
    Some((true, out))
}

fn find_closest_encloser(
    chain: &ZoneNsec3Chain,
    zone: &Name,
    qname: &Name,
    now: Instant,
) -> Option<(Name, Name)> {
    let mut child = qname.clone();
    while child.num_labels() > zone.num_labels() {
        let parent = child.base_name();
        let parent_hash = compute_nsec3_hash(chain, &parent)?;
        if let Some(entry) = chain.entries.get(&parent_hash)
            && entry.expires_at > now
        {
            let types = entry.nsec3.type_set();
            let is_cut = types.contains(RecordType::NS) && !types.contains(RecordType::SOA);
            if !is_cut && !types.contains(RecordType::DNAME) {
                return Some((parent, child));
            }
            return None;
        }
        child = parent;
    }
    None
}

fn find_covering_nsec3<'a>(
    chain: &'a ZoneNsec3Chain,
    target_hash: &str,
    now: Instant,
) -> Option<&'a CachedNsec3Entry> {
    if chain.entries.is_empty() {
        return None;
    }
    let entry = match chain.entries.range(..=target_hash.to_string()).next_back() {
        Some((_, e)) => e,
        None => chain.entries.values().next_back()?,
    };
    if entry.expires_at <= now || entry.owner_hash == target_hash {
        return None;
    }
    let covers = if entry.next_hash > entry.owner_hash {
        target_hash > entry.owner_hash.as_str() && target_hash < entry.next_hash.as_str()
    } else {
        target_hash > entry.owner_hash.as_str() || target_hash < entry.next_hash.as_str()
    };
    covers.then_some(entry)
}

fn find_nsec3_rrsig<'a>(authorities: &'a [Record], owner: &Name) -> Option<&'a Record> {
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
            RData::DNSSEC(DNSSECRData::RRSIG(r)) if r.input().type_covered == RecordType::NSEC3
        )
    })
}

pub(crate) fn compute_nsec3_hash(chain: &ZoneNsec3Chain, name: &Name) -> Option<String> {
    let digest = chain
        .algorithm
        .hash(&chain.salt, name, chain.iterations)
        .ok()?;
    Some(encode_base32hex_lower(digest.as_ref()))
}

pub(crate) fn encode_base32hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1f) as usize;
            out.push(BASE32HEX_LOWER[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1f) as usize;
        out.push(BASE32HEX_LOWER[idx] as char);
    }
    out
}
