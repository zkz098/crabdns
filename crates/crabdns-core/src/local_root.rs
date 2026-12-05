use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use chrono::NaiveDateTime;
use hickory_proto::dnssec::rdata::{DNSKEY, DNSSECRData, NSEC, RRSIG, SigInput};
use hickory_proto::dnssec::{Algorithm, PublicKeyBuf, TrustAnchors};
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, SerialNumber};
use hickory_proto::serialize::txt::{Parser, parse_ttl};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::dnssec_nsec::{extract_dnskeys, verify_any_rrsig};
use crate::edns::has_dnssec_ok;
use crate::error::{CoreError, Result};

pub const DEFAULT_ROOT_ZONE_URL: &str = "https://www.internic.net/domain/root.zone";
pub const FALLBACK_ROOT_ZONE_URLS: &[&str] = &[
    DEFAULT_ROOT_ZONE_URL,
    "https://www.iana.org/domains/root/files/root.zone",
];
pub const LOCAL_ROOT_UPSTREAM_LABEL: &str = "local-root://rfc8806";
const DEFAULT_ROOT_EXPIRE_SECS: u64 = 604_800; // 7 days
const MIN_ROOT_EXPIRE_SECS: u64 = 86_400; // 1 day
const MAX_ROOT_EXPIRE_SECS: u64 = 30 * 86_400; // 30 days

#[derive(Debug, Clone)]
struct RootNsecEntry {
    owner: Name,
    nsec: NSEC,
    record: Record,
    rrsig: Option<Record>,
}

/// Snapshot of runtime counters for [`LocalRootZone`].
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct LocalRootStats {
    #[ts(type = "number")]
    pub apex_hits: u64,
    #[ts(type = "number")]
    pub ds_hits: u64,
    #[ts(type = "number")]
    pub nsec_nxdomain_hits: u64,
    pub tld_count: usize,
    pub nsec_count: usize,
    pub soa_serial: Option<u32>,
    #[ts(type = "number")]
    pub age_secs: u64,
    #[ts(type = "number")]
    pub expires_in_secs: u64,
    pub is_expired: bool,
}

#[derive(Debug, Default)]
#[allow(clippy::struct_field_names)]
struct LocalRootCounters {
    apex_hits: AtomicU64,
    ds_hits: AtomicU64,
    nsec_nxdomain_hits: AtomicU64,
}

/// In-memory RFC 8806 local copy of the DNS root zone.
///
/// Serves root apex queries (`.` SOA/NS/DNSKEY/NSEC), TLD `DS` queries, and
/// RFC 8198 aggressive `NXDOMAIN` synthesis for non-existent TLDs covered by
/// root-zone `NSEC` records.
pub struct LocalRootZone {
    root_soa: Option<Record>,
    root_ns: Vec<Record>,
    root_dnskey: Vec<Record>,
    root_rrsigs: Vec<Record>,
    tld_ds: HashMap<String, (Vec<Record>, Option<Record>)>,
    known_tlds: HashSet<String>,
    nsecs: Vec<RootNsecEntry>,
    counters: LocalRootCounters,
    loaded_at: Instant,
    expire_after: Duration,
}

impl LocalRootZone {
    /// Parses a master-file format root zone (e.g. `root.zone` from `InterNIC`).
    pub fn from_zone_text(zone_text: &str) -> Result<Self> {
        let mut filtered = String::with_capacity(zone_text.len());
        let mut nsec_by_owner: BTreeMap<Name, (NSEC, Record, Option<Record>)> = BTreeMap::new();
        let mut parsed_dnskeys: Vec<(Name, Record)> = Vec::new();
        let mut parsed_rrsigs: Vec<(Name, Record)> = Vec::new();
        for line in zone_text.lines() {
            if let Some((owner, nsec, rec)) = try_parse_nsec_line(line) {
                nsec_by_owner.insert(owner, (nsec, rec, None));
            } else if let Some((owner, rec)) = try_parse_dnskey_line(line) {
                parsed_dnskeys.push((owner, rec));
            } else if let Some((owner, rec)) = try_parse_rrsig_line(line) {
                parsed_rrsigs.push((owner, rec));
            } else if !is_ignored_zone_line(line) {
                filtered.push_str(line);
                filtered.push('\n');
            }
        }

        let (_origin, records_map) = Parser::new(&filtered, None, Some(Name::root()))
            .parse()
            .map_err(|e| CoreError::Config(format!("failed to parse root zone: {e}")))?;

        let mut acc = RootZoneAccumulator::default();
        acc.collect_records(records_map);
        for (owner, rec) in &parsed_dnskeys {
            acc.ingest_record(owner, owner.is_root(), rec);
        }
        for (owner, rec) in &parsed_rrsigs {
            acc.ingest_record(owner, owner.is_root(), rec);
        }

        if acc.root_ns.is_empty() && acc.known_tlds.is_empty() {
            return Err(CoreError::Config(
                "parsed root zone contains no root NS or TLD delegations".to_string(),
            ));
        }

        acc.attach_ds_rrsigs();
        let nsecs = acc.build_sorted_nsecs(nsec_by_owner);

        let expire_secs = acc
            .root_soa
            .as_ref()
            .and_then(|rec| match &rec.data {
                RData::SOA(soa) => u64::try_from(soa.expire).ok(),
                _ => None,
            })
            .unwrap_or(DEFAULT_ROOT_EXPIRE_SECS)
            .clamp(MIN_ROOT_EXPIRE_SECS, MAX_ROOT_EXPIRE_SECS);

        Ok(Self {
            root_soa: acc.root_soa,
            root_ns: acc.root_ns,
            root_dnskey: acc.root_dnskey,
            root_rrsigs: acc.root_rrsigs,
            tld_ds: acc.tld_ds,
            known_tlds: acc.known_tlds,
            nsecs,
            counters: LocalRootCounters::default(),
            loaded_at: Instant::now(),
            expire_after: Duration::from_secs(expire_secs),
        })
    }

    /// Builds a [`LocalRootZone`] directly from parsed DNS records (e.g. from AXFR).
    pub fn from_records(records: &[Record]) -> Result<Self> {
        let mut acc = RootZoneAccumulator::default();
        let mut nsec_by_owner: BTreeMap<Name, (NSEC, Record, Option<Record>)> = BTreeMap::new();
        for rec in records {
            let mut owner = rec.name.clone();
            owner.set_fqdn(true);
            if let RData::DNSSEC(DNSSECRData::NSEC(nsec)) = &rec.data {
                nsec_by_owner.insert(owner, (nsec.clone(), rec.clone(), None));
            } else {
                acc.ingest_record(&owner, owner.is_root(), rec);
            }
        }
        if acc.root_ns.is_empty() && acc.known_tlds.is_empty() {
            return Err(CoreError::Config(
                "AXFR root zone contains no root NS or TLD delegations".to_string(),
            ));
        }
        acc.attach_ds_rrsigs();
        let nsecs = acc.build_sorted_nsecs(nsec_by_owner);
        let expire_secs = acc
            .root_soa
            .as_ref()
            .and_then(|rec| match &rec.data {
                RData::SOA(soa) => u64::try_from(soa.expire).ok(),
                _ => None,
            })
            .unwrap_or(DEFAULT_ROOT_EXPIRE_SECS)
            .clamp(MIN_ROOT_EXPIRE_SECS, MAX_ROOT_EXPIRE_SECS);

        Ok(Self {
            root_soa: acc.root_soa,
            root_ns: acc.root_ns,
            root_dnskey: acc.root_dnskey,
            root_rrsigs: acc.root_rrsigs,
            tld_ds: acc.tld_ds,
            known_tlds: acc.known_tlds,
            nsecs,
            counters: LocalRootCounters::default(),
            loaded_at: Instant::now(),
            expire_after: Duration::from_secs(expire_secs),
        })
    }

    /// Cryptographically verifies the root zone's `DNSKEY` and `SOA` `RRSIG`s against
    /// `trust_anchors` (and checks signature validity window against current wall-clock time).
    ///
    /// When `require_dnssec` is `false` and the zone contains no `DNSKEY` records (e.g.
    /// synthetic test zones or unsigned private roots), only `SOA` presence is enforced;
    /// if `DNSKEY` records are present, full signature verification always runs.
    pub fn verify_signatures(
        &self,
        trust_anchors: &TrustAnchors,
        require_dnssec: bool,
    ) -> Result<()> {
        let Some(ref soa_rec) = self.root_soa else {
            return Err(CoreError::Config(
                "root zone integrity check failed: missing root SOA".to_string(),
            ));
        };
        if self.root_dnskey.is_empty() {
            if require_dnssec {
                return Err(CoreError::Config(
                    "root zone integrity check failed: missing root DNSKEY".to_string(),
                ));
            }
            return Ok(());
        }
        let root_name = Name::root();
        let keys = extract_dnskeys(&self.root_dnskey, &root_name);
        let trusted_ksks: Vec<DNSKEY> = keys
            .iter()
            .filter(|k| !k.revoke() && trust_anchors.contains(k.public_key()))
            .cloned()
            .collect();
        if trusted_ksks.is_empty() {
            return Err(CoreError::Config(
                "root zone integrity check failed: no root DNSKEY matches trust anchor".to_string(),
            ));
        }
        let now_secs = u32::try_from(
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        )
        .unwrap_or(u32::MAX);
        let key_refs: Vec<&Record> = self.root_dnskey.iter().collect();
        if !verify_any_rrsig(
            &root_name,
            DNSClass::IN,
            &self.root_rrsigs,
            &key_refs,
            &trusted_ksks,
            now_secs,
        ) {
            return Err(CoreError::Config(
                "root zone integrity check failed: root DNSKEY RRSIG verification failed"
                    .to_string(),
            ));
        }
        let soa_refs = [soa_rec];
        if !verify_any_rrsig(
            &root_name,
            DNSClass::IN,
            &self.root_rrsigs,
            &soa_refs,
            &keys,
            now_secs,
        ) {
            return Err(CoreError::Config(
                "root zone integrity check failed: root SOA RRSIG verification failed".to_string(),
            ));
        }
        Ok(())
    }

    /// Loads a root zone from disk, rejecting files older than the zone's SOA `expire`.
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let modified_age = std::fs::metadata(path)
            .and_then(|meta| meta.modified())
            .ok()
            .and_then(|mtime| SystemTime::now().duration_since(mtime).ok());
        let content = std::fs::read_to_string(path).map_err(|e| {
            CoreError::Config(format!("failed to read root zone {}: {e}", path.display()))
        })?;
        let zone = Self::from_zone_text(&content)?;
        if let Some(age) = modified_age
            && age > zone.expire_after
        {
            return Err(CoreError::Config(format!(
                "cached root zone {} has expired ({}s > {}s)",
                path.display(),
                age.as_secs(),
                zone.expire_after.as_secs()
            )));
        }
        Ok(zone)
    }

    /// Returns `true` if this in-memory root zone has exceeded its SOA `expire` lifetime.
    pub fn is_expired(&self) -> bool {
        self.loaded_at.elapsed() > self.expire_after
    }

    /// Returns a snapshot of runtime counters.
    pub fn stats(&self) -> LocalRootStats {
        let elapsed = self.loaded_at.elapsed();
        let age_secs = elapsed.as_secs();
        let expires_in_secs = self.expire_after.saturating_sub(elapsed).as_secs();
        let soa_serial = self.root_soa.as_ref().and_then(|rec| match &rec.data {
            RData::SOA(soa) => Some(soa.serial),
            _ => None,
        });
        LocalRootStats {
            apex_hits: self.counters.apex_hits.load(Ordering::Relaxed),
            ds_hits: self.counters.ds_hits.load(Ordering::Relaxed),
            nsec_nxdomain_hits: self.counters.nsec_nxdomain_hits.load(Ordering::Relaxed),
            tld_count: self.known_tlds.len(),
            nsec_count: self.nsecs.len(),
            soa_serial,
            age_secs,
            expires_in_secs,
            is_expired: self.is_expired(),
        }
    }

    /// Attempts to answer a DNS query locally using the RFC 8806 root zone.
    ///
    /// Returns `Some(wire_bytes)` when the query is answered authoritatively
    /// (root apex, TLD `DS`, or RFC 8198 NSEC-synthesized `NXDOMAIN` for an
    /// unknown TLD), or `None` when normal iterative resolution should proceed.
    pub fn try_answer(&self, request: &Message) -> Option<Vec<u8>> {
        if self.is_expired() {
            return None;
        }
        let question = request.queries.first()?;
        let mut qname = question.name().clone();
        qname.set_fqdn(true);
        let qtype = question.query_type();
        let want_do = has_dnssec_ok(request);

        if qname.is_root() {
            return self.answer_root_apex(request, qtype, want_do);
        }
        if qname.num_labels() == 1 && qtype == RecordType::DS {
            return self.answer_tld_ds(request, &qname, want_do);
        }
        self.answer_unknown_tld_nxdomain(request, &qname, want_do)
    }

    fn answer_tld_ds(&self, request: &Message, qname: &Name, want_do: bool) -> Option<Vec<u8>> {
        let key = qname.to_ascii().to_ascii_lowercase();
        let (ds_recs, ds_sig) = self.tld_ds.get(&key)?;
        if ds_recs.is_empty() {
            return None;
        }
        let mut resp = base_authoritative_response(request, ResponseCode::NoError);
        for rec in ds_recs {
            resp.add_answer(rec.clone());
        }
        if want_do && let Some(sig) = ds_sig {
            resp.add_answer(sig.clone());
        }
        let wire = resp.to_vec().ok()?;
        self.counters.ds_hits.fetch_add(1, Ordering::Relaxed);
        Some(wire)
    }

    fn answer_unknown_tld_nxdomain(
        &self,
        request: &Message,
        qname: &Name,
        want_do: bool,
    ) -> Option<Vec<u8>> {
        let tld = extract_tld(qname)?;
        let tld_key = tld.to_ascii().to_ascii_lowercase();
        if self.known_tlds.contains(&tld_key) {
            return None;
        }
        let entry = self.find_covering_nsec(&tld)?;
        let mut resp = base_authoritative_response(request, ResponseCode::NXDomain);
        if let Some(ref soa) = self.root_soa {
            resp.add_authority(soa.clone());
        }
        if want_do {
            add_matching_authority_rrsigs(&mut resp, &self.root_rrsigs, RecordType::SOA);
            resp.add_authority(entry.record.clone());
            if let Some(ref sig) = entry.rrsig {
                resp.add_authority(sig.clone());
            }
        }
        let wire = resp.to_vec().ok()?;
        self.counters
            .nsec_nxdomain_hits
            .fetch_add(1, Ordering::Relaxed);
        Some(wire)
    }

    fn answer_root_apex(
        &self,
        request: &Message,
        qtype: RecordType,
        want_do: bool,
    ) -> Option<Vec<u8>> {
        let answers: &[Record] = match qtype {
            RecordType::NS if !self.root_ns.is_empty() => &self.root_ns,
            RecordType::DNSKEY if !self.root_dnskey.is_empty() => &self.root_dnskey,
            RecordType::SOA => {
                if let Some(ref soa) = self.root_soa {
                    let mut resp = base_authoritative_response(request, ResponseCode::NoError);
                    resp.add_answer(soa.clone());
                    if want_do {
                        add_matching_rrsigs(&mut resp, &self.root_rrsigs, RecordType::SOA);
                    }
                    if let Ok(wire) = resp.to_vec() {
                        self.counters.apex_hits.fetch_add(1, Ordering::Relaxed);
                        return Some(wire);
                    }
                }
                return None;
            }
            _ => return None,
        };

        let mut resp = base_authoritative_response(request, ResponseCode::NoError);
        for rec in answers {
            resp.add_answer(rec.clone());
        }
        if want_do {
            add_matching_rrsigs(&mut resp, &self.root_rrsigs, qtype);
        }
        let wire = resp.to_vec().ok()?;
        self.counters.apex_hits.fetch_add(1, Ordering::Relaxed);
        Some(wire)
    }

    fn find_covering_nsec(&self, tld: &Name) -> Option<&RootNsecEntry> {
        if self.nsecs.is_empty() {
            return None;
        }
        let idx = match self.nsecs.binary_search_by(|e| e.owner.cmp(tld)) {
            Ok(_) => return None, // TLD itself exists
            Err(0) => self.nsecs.len() - 1,
            Err(i) => i - 1,
        };
        let candidate = &self.nsecs[idx];
        let next = candidate.nsec.next_domain_name();
        let covers = if next > &candidate.owner {
            tld > &candidate.owner && tld < next
        } else {
            // Wrap-around NSEC at end of root zone (next == `.`).
            tld > &candidate.owner || tld < next
        };
        covers.then_some(candidate)
    }
}

#[derive(Default)]
struct RootZoneAccumulator {
    root_soa: Option<Record>,
    root_ns: Vec<Record>,
    root_dnskey: Vec<Record>,
    root_rrsigs: Vec<Record>,
    tld_ds: HashMap<String, (Vec<Record>, Option<Record>)>,
    known_tlds: HashSet<String>,
    rrsigs_by_owner: HashMap<(Name, RecordType), Record>,
}

impl RootZoneAccumulator {
    fn collect_records(
        &mut self,
        records_map: BTreeMap<hickory_proto::rr::RrKey, hickory_proto::rr::RecordSet>,
    ) {
        for (rr_key, rrset) in records_map {
            let mut owner: Name = rr_key.name().clone().into();
            owner.set_fqdn(true);
            let is_root = owner.is_root();
            for rec in rrset.records_without_rrsigs() {
                self.ingest_record(&owner, is_root, rec);
            }
        }
    }

    fn ingest_record(&mut self, owner: &Name, is_root: bool, rec: &Record) {
        if let RData::DNSSEC(DNSSECRData::RRSIG(rrsig)) = &rec.data {
            self.rrsigs_by_owner
                .insert((owner.clone(), rrsig.input().type_covered), rec.clone());
            if is_root {
                self.root_rrsigs.push(rec.clone());
            }
            return;
        }
        match rec.record_type() {
            RecordType::SOA if is_root => self.root_soa = Some(rec.clone()),
            RecordType::NS if is_root => self.root_ns.push(rec.clone()),
            RecordType::DNSKEY if is_root => self.root_dnskey.push(rec.clone()),
            RecordType::NS if owner.num_labels() == 1 => {
                self.known_tlds
                    .insert(owner.to_ascii().to_ascii_lowercase());
            }
            RecordType::DS if owner.num_labels() == 1 => {
                let key = owner.to_ascii().to_ascii_lowercase();
                self.tld_ds.entry(key).or_default().0.push(rec.clone());
            }
            _ => {}
        }
    }

    fn attach_ds_rrsigs(&mut self) {
        for (tld, (_ds_recs, sig_slot)) in &mut self.tld_ds {
            if let Ok(name) = Name::from_ascii(tld)
                && let Some(sig) = self.rrsigs_by_owner.get(&(name, RecordType::DS))
            {
                *sig_slot = Some(sig.clone());
            }
        }
    }

    fn build_sorted_nsecs(
        &self,
        nsec_by_owner: BTreeMap<Name, (NSEC, Record, Option<Record>)>,
    ) -> Vec<RootNsecEntry> {
        let mut nsecs: Vec<RootNsecEntry> = nsec_by_owner
            .into_iter()
            .map(|(owner, (nsec, record, _))| {
                let rrsig = self
                    .rrsigs_by_owner
                    .get(&(owner.clone(), RecordType::NSEC))
                    .cloned();
                RootNsecEntry {
                    owner,
                    nsec,
                    record,
                    rrsig,
                }
            })
            .collect();
        nsecs.sort_by(|a, b| a.owner.cmp(&b.owner));
        nsecs
    }
}

fn add_matching_authority_rrsigs(resp: &mut Message, rrsigs: &[Record], covered: RecordType) {
    for sig in rrsigs {
        if let RData::DNSSEC(DNSSECRData::RRSIG(r)) = &sig.data
            && r.input().type_covered == covered
        {
            resp.add_authority(sig.clone());
        }
    }
}

fn split_zone_line_header(line: &str) -> Option<(Name, u32, &str, std::str::SplitWhitespace<'_>)> {
    let trimmed = line.split(';').next()?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.split_whitespace();
    let owner_str = parts.next()?;
    let tok2 = parts.next()?;
    let (ttl, class_or_type) = if let Ok(ttl) = parse_ttl(tok2) {
        (ttl, parts.next()?)
    } else {
        (86_400, tok2)
    };
    let rtype_str = if class_or_type.eq_ignore_ascii_case("IN") {
        parts.next()?
    } else {
        class_or_type
    };
    let mut owner = Name::from_ascii(owner_str).ok()?;
    owner.set_fqdn(true);
    Some((owner, ttl, rtype_str, parts))
}

fn is_ignored_zone_line(line: &str) -> bool {
    let Some((_, _, rtype_str, _)) = split_zone_line_header(line) else {
        return false;
    };
    rtype_str.eq_ignore_ascii_case("ZONEMD")
        || rtype_str.eq_ignore_ascii_case("NSEC3")
        || rtype_str.eq_ignore_ascii_case("NSEC3PARAM")
        || rtype_str.eq_ignore_ascii_case("CDS")
        || rtype_str.eq_ignore_ascii_case("CDNSKEY")
        || rtype_str.eq_ignore_ascii_case("KEY")
}

fn try_parse_nsec_line(line: &str) -> Option<(Name, NSEC, Record)> {
    let (owner, ttl, rtype_str, mut parts) = split_zone_line_header(line)?;
    if !rtype_str.eq_ignore_ascii_case("NSEC") {
        return None;
    }
    let next_str = parts.next()?;
    let mut next_domain = Name::from_ascii(next_str).ok()?;
    next_domain.set_fqdn(true);

    let mut types = Vec::new();
    for t in parts {
        if let Ok(rt) = RecordType::from_str(t) {
            types.push(rt);
        }
    }
    let nsec = NSEC::new(next_domain, types);
    let rec = Record::from_rdata(
        owner.clone(),
        ttl,
        RData::DNSSEC(DNSSECRData::NSEC(nsec.clone())),
    );
    Some((owner, nsec, rec))
}

fn parse_covered_type(token: &str) -> Option<RecordType> {
    if token.eq_ignore_ascii_case("ZONEMD") {
        return Some(RecordType::Unknown(63));
    }
    RecordType::from_str(token).ok()
}

fn parse_dnssec_timestamp(token: &str) -> Option<SerialNumber> {
    if token.len() == 14
        && let Ok(dt) = NaiveDateTime::parse_from_str(token, "%Y%m%d%H%M%S")
        && let Ok(secs) = u32::try_from(dt.and_utc().timestamp())
    {
        return Some(SerialNumber::new(secs));
    }
    token.parse::<u32>().ok().map(SerialNumber::new)
}

fn decode_base64_std(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for byte in input.bytes() {
        let val = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ if byte.is_ascii_whitespace() => continue,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn parse_dnssec_algorithm(token: &str) -> Option<Algorithm> {
    if let Ok(num) = token.parse::<u8>() {
        return Some(Algorithm::from_u8(num));
    }
    match token.to_ascii_uppercase().as_str() {
        "RSASHA1" => Some(Algorithm::from_u8(5)),
        "RSASHA1-NSEC3-SHA1" => Some(Algorithm::from_u8(7)),
        "RSASHA256" => Some(Algorithm::RSASHA256),
        "RSASHA512" => Some(Algorithm::RSASHA512),
        "ECDSAP256SHA256" => Some(Algorithm::ECDSAP256SHA256),
        "ECDSAP384SHA384" => Some(Algorithm::ECDSAP384SHA384),
        "ED25519" => Some(Algorithm::ED25519),
        _ => None,
    }
}

fn try_parse_dnskey_line(line: &str) -> Option<(Name, Record)> {
    let (owner, ttl, rtype_str, mut parts) = split_zone_line_header(line)?;
    if !rtype_str.eq_ignore_ascii_case("DNSKEY") {
        return None;
    }
    let flags = parts.next()?.parse::<u16>().ok()?;
    let protocol = parts.next()?.parse::<u8>().ok()?;
    if protocol != 3 {
        return None;
    }
    let algorithm = parse_dnssec_algorithm(parts.next()?)?;
    let key_b64: String = parts.collect();
    if key_b64.is_empty() {
        return None;
    }
    let key_bytes = decode_base64_std(&key_b64)?;
    let pub_key = PublicKeyBuf::new(key_bytes, algorithm);
    let zone_key = (flags & 0x0100) != 0;
    let revoke = (flags & 0x0080) != 0;
    let secure_entry_point = (flags & 0x0001) != 0;
    let dnskey = DNSKEY::new(zone_key, secure_entry_point, revoke, pub_key);
    let rec = Record::from_rdata(
        owner.clone(),
        ttl,
        RData::DNSSEC(DNSSECRData::DNSKEY(dnskey)),
    );
    Some((owner, rec))
}

fn try_parse_rrsig_line(line: &str) -> Option<(Name, Record)> {
    let (owner, ttl, rtype_str, mut parts) = split_zone_line_header(line)?;
    if !rtype_str.eq_ignore_ascii_case("RRSIG") {
        return None;
    }
    let type_covered = parse_covered_type(parts.next()?)?;
    let algorithm = parse_dnssec_algorithm(parts.next()?)?;
    let num_labels = parts.next()?.parse::<u8>().ok()?;
    let original_ttl = parse_ttl(parts.next()?).ok()?;
    let sig_expiration = parse_dnssec_timestamp(parts.next()?)?;
    let sig_inception = parse_dnssec_timestamp(parts.next()?)?;
    let key_tag = parts.next()?.parse::<u16>().ok()?;
    let mut signer_name = Name::from_ascii(parts.next()?).ok()?;
    signer_name.set_fqdn(true);
    let sig_b64: String = parts.collect();
    if sig_b64.is_empty() {
        return None;
    }
    let sig = decode_base64_std(&sig_b64)?;

    let input = SigInput {
        type_covered,
        algorithm,
        num_labels,
        original_ttl,
        sig_expiration,
        sig_inception,
        key_tag,
        signer_name,
    };
    let rec = Record::from_rdata(
        owner.clone(),
        ttl,
        RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, sig))),
    );
    Some((owner, rec))
}

fn extract_tld(name: &Name) -> Option<Name> {
    let labels: Vec<&[u8]> = name.iter().collect();
    let last = *labels.last()?;
    Name::from_labels([last]).ok().map(|mut n| {
        n.set_fqdn(true);
        n
    })
}

fn base_authoritative_response(request: &Message, rcode: ResponseCode) -> Message {
    let mut resp = Message::new(request.id, MessageType::Response, OpCode::Query);
    resp.metadata.recursion_desired = request.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.metadata.authoritative = false;
    resp.metadata.authentic_data = true;
    resp.metadata.response_code = rcode;
    resp.queries.clone_from(&request.queries);
    resp
}

fn add_matching_rrsigs(resp: &mut Message, rrsigs: &[Record], covered: RecordType) {
    for sig in rrsigs {
        if let RData::DNSSEC(DNSSECRData::RRSIG(r)) = &sig.data
            && r.input().type_covered == covered
        {
            resp.add_answer(sig.clone());
        }
    }
}

#[path = "local_root_fetch.rs"]
mod fetch;
pub use fetch::{
    RootZoneDownloadProgress, fetch_and_store_root_zone, fetch_and_store_root_zone_axfr,
    fetch_and_store_root_zone_with_anchors, fetch_and_store_root_zone_with_bootstrap,
    fetch_and_store_root_zone_with_progress, load_root_zone_from_path_verified,
};

#[cfg(test)]
#[path = "local_root_tests.rs"]
mod tests;
