use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::NaiveDateTime;
use hickory_proto::dnssec::Algorithm;
use hickory_proto::dnssec::rdata::{DNSSECRData, NSEC, RRSIG, SigInput};
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType, SerialNumber};
use hickory_proto::serialize::txt::{Parser, parse_ttl};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::edns::has_dnssec_ok;
use crate::error::{CoreError, Result};

pub const DEFAULT_ROOT_ZONE_URL: &str = "https://www.internic.net/domain/root.zone";
pub const LOCAL_ROOT_UPSTREAM_LABEL: &str = "local-root://rfc8806";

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
}

impl LocalRootZone {
    /// Parses a master-file format root zone (e.g. `root.zone` from `InterNIC`).
    pub fn from_zone_text(zone_text: &str) -> Result<Self> {
        let mut filtered = String::with_capacity(zone_text.len());
        let mut nsec_by_owner: BTreeMap<Name, (NSEC, Record, Option<Record>)> = BTreeMap::new();
        let mut parsed_rrsigs: Vec<(Name, Record)> = Vec::new();
        for line in zone_text.lines() {
            if let Some((owner, nsec, rec)) = try_parse_nsec_line(line) {
                nsec_by_owner.insert(owner, (nsec, rec, None));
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

        Ok(Self {
            root_soa: acc.root_soa,
            root_ns: acc.root_ns,
            root_dnskey: acc.root_dnskey,
            root_rrsigs: acc.root_rrsigs,
            tld_ds: acc.tld_ds,
            known_tlds: acc.known_tlds,
            nsecs,
            counters: LocalRootCounters::default(),
        })
    }

    /// Loads a root zone from disk.
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path).map_err(|e| {
            CoreError::Config(format!("failed to read root zone {}: {e}", path.display()))
        })?;
        Self::from_zone_text(&content)
    }

    /// Returns a snapshot of runtime counters.
    pub fn stats(&self) -> LocalRootStats {
        LocalRootStats {
            apex_hits: self.counters.apex_hits.load(Ordering::Relaxed),
            ds_hits: self.counters.ds_hits.load(Ordering::Relaxed),
            nsec_nxdomain_hits: self.counters.nsec_nxdomain_hits.load(Ordering::Relaxed),
            tld_count: self.known_tlds.len(),
            nsec_count: self.nsecs.len(),
        }
    }

    /// Attempts to answer a DNS query locally using the RFC 8806 root zone.
    ///
    /// Returns `Some(wire_bytes)` when the query is answered authoritatively
    /// (root apex, TLD `DS`, or RFC 8198 NSEC-synthesized `NXDOMAIN` for an
    /// unknown TLD), or `None` when normal iterative resolution should proceed.
    pub fn try_answer(&self, request: &Message) -> Option<Vec<u8>> {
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

fn try_parse_rrsig_line(line: &str) -> Option<(Name, Record)> {
    let (owner, ttl, rtype_str, mut parts) = split_zone_line_header(line)?;
    if !rtype_str.eq_ignore_ascii_case("RRSIG") {
        return None;
    }
    let type_covered = parse_covered_type(parts.next()?)?;
    let alg_num = parts.next()?.parse::<u8>().ok()?;
    let algorithm = Algorithm::from_u8(alg_num);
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

/// Fetches the root zone over HTTPS from `url`, validates it by parsing, and
/// atomically writes it to `cache_path`.
pub async fn fetch_and_store_root_zone(url: &str, cache_path: &Path) -> Result<Arc<LocalRootZone>> {
    fetch_and_store_root_zone_with_bootstrap(url, cache_path, &[]).await
}

/// Fetches the root zone over HTTPS using `bootstrap_dns` (falling back to public
/// bootstrap IPs when empty) to avoid self-referential DNS loops when system DNS
/// points to `CrabDNS` itself.
pub async fn fetch_and_store_root_zone_with_bootstrap(
    url: &str,
    cache_path: &Path,
    bootstrap_dns: &[String],
) -> Result<Arc<LocalRootZone>> {
    let fallback_specs = [
        "1.1.1.1".to_string(),
        "8.8.8.8".to_string(),
        "223.5.5.5".to_string(),
    ];
    let specs = if bootstrap_dns.is_empty() {
        &fallback_specs[..]
    } else {
        bootstrap_dns
    };
    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .user_agent(concat!("CrabDNS/", env!("CARGO_PKG_VERSION")));
    if let Ok(resolver) =
        crate::upstream::BootstrapResolver::new(specs, std::time::Duration::from_secs(5))
        && !resolver.is_empty()
    {
        builder = builder.dns_resolver(Arc::new(resolver));
    }
    let client = builder
        .build()
        .map_err(|e| CoreError::Upstream(format!("failed to build HTTP client: {e}")))?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| CoreError::Upstream(format!("failed to download root zone: {e}")))?;
    if !resp.status().is_success() {
        return Err(CoreError::Upstream(format!(
            "root zone download returned HTTP {}",
            resp.status()
        )));
    }
    let body = resp
        .text()
        .await
        .map_err(|e| CoreError::Upstream(format!("failed to read root zone body: {e}")))?;
    let parsed = Arc::new(LocalRootZone::from_zone_text(&body)?);
    if parsed.root_soa.is_none() || parsed.known_tlds.len() < 100 {
        return Err(CoreError::Config(
            "downloaded root zone failed sanity check (missing SOA or insufficient TLDs)"
                .to_string(),
        ));
    }
    if let Some(parent) = cache_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = cache_path.with_extension("zone.tmp");
    if std::fs::write(&tmp, &body).is_ok() {
        let _ = std::fs::rename(&tmp, cache_path);
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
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
}
