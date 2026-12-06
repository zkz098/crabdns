use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::Arc;

use foldhash::fast::RandomState;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::svcb::{Alpn, IpHint, SVCB, SvcParamKey, SvcParamValue, Unknown};
use hickory_proto::rr::rdata::{A, AAAA, PTR};
use hickory_proto::rr::{Name, RData, Record, RecordType};

use crate::config::UpstreamStrategy;
use crate::error::{CoreError, Result};
use crate::security::is_private_or_special_ip;
use crate::upstream::UpstreamPool;
use crate::wire::base_response;

type FastMap<K, V> = HashMap<K, V, RandomState>;

#[derive(Debug, Clone, Default)]
pub struct HostsTable {
    v4: FastMap<String, Vec<Ipv4Addr>>,
    v6: FastMap<String, Vec<Ipv6Addr>>,
    ptr: FastMap<IpAddr, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostsMatch {
    V4(Vec<Ipv4Addr>),
    V6(Vec<Ipv6Addr>),
    Ptr(String),
}

impl HostsTable {
    pub fn from_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Ok(Self::parse(&content))
    }

    pub fn parse(content: &str) -> Self {
        let mut table = Self::default();
        for raw_line in content.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(ip_str) = parts.next() else {
                continue;
            };
            let Ok(ip) = ip_str.parse::<IpAddr>() else {
                continue;
            };
            for host in parts {
                let norm = host.trim_end_matches('.').to_ascii_lowercase();
                if norm.is_empty() {
                    continue;
                }
                match ip {
                    IpAddr::V4(v4) => {
                        let list = table.v4.entry(norm.clone()).or_default();
                        if !list.contains(&v4) {
                            list.push(v4);
                        }
                    }
                    IpAddr::V6(v6) => {
                        let list = table.v6.entry(norm.clone()).or_default();
                        if !list.contains(&v6) {
                            list.push(v6);
                        }
                    }
                }
                table.ptr.entry(ip).or_insert(norm);
            }
        }
        table
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn len_entries(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    pub fn lookup(&self, clean_domain: &str, qtype: RecordType) -> Option<HostsMatch> {
        let norm = clean_domain.trim_end_matches('.').to_ascii_lowercase();
        match qtype {
            RecordType::A => self.v4.get(&norm).cloned().map(HostsMatch::V4),
            RecordType::AAAA => self.v6.get(&norm).cloned().map(HostsMatch::V6),
            RecordType::PTR => parse_ptr_ip(&norm)
                .and_then(|ip| self.ptr.get(&ip).cloned())
                .map(HostsMatch::Ptr),
            _ => None,
        }
    }
}

pub fn build_hosts_response(request: &Message, matched: &HostsMatch) -> Result<Vec<u8>> {
    let mut resp = base_response(request, ResponseCode::NoError);
    if let Some(q) = request.queries.first() {
        let name = q.name().clone();
        match matched {
            HostsMatch::V4(ips) => {
                for ip in ips {
                    resp.add_answer(Record::from_rdata(name.clone(), 60, RData::A(A(*ip))));
                }
            }
            HostsMatch::V6(ips) => {
                for ip in ips {
                    resp.add_answer(Record::from_rdata(name.clone(), 60, RData::AAAA(AAAA(*ip))));
                }
            }
            HostsMatch::Ptr(hostname) => {
                let fqdn = format!("{}.", hostname.trim_end_matches('.'));
                if let Ok(ptr_name) = Name::from_ascii(&fqdn) {
                    resp.add_answer(Record::from_rdata(name, 60, RData::PTR(PTR(ptr_name))));
                }
            }
        }
    }
    resp.to_vec()
        .map_err(|e| CoreError::Protocol(e.to_string()))
}

/// Parses an `in-addr.arpa` or `ip6.arpa` domain name into its corresponding `IpAddr`.
pub fn parse_ptr_ip(clean_domain: &str) -> Option<IpAddr> {
    let lower = clean_domain.trim_end_matches('.').to_ascii_lowercase();
    if let Some(prefix) = lower.strip_suffix(".in-addr.arpa") {
        let mut octets = [0_u8; 4];
        let parts: Vec<&str> = prefix.split('.').collect();
        if parts.len() != 4 {
            return None;
        }
        for (i, part) in parts.iter().rev().enumerate() {
            octets[i] = part.parse::<u8>().ok()?;
        }
        return Some(IpAddr::V4(Ipv4Addr::from(octets)));
    }
    if let Some(prefix) = lower.strip_suffix(".ip6.arpa") {
        let nibbles: Vec<&str> = prefix.split('.').collect();
        if nibbles.len() != 32 {
            return None;
        }
        let mut addr_val: u128 = 0;
        for nibble in nibbles.iter().rev() {
            if nibble.len() != 1 {
                return None;
            }
            let val = u8::from_str_radix(nibble, 16).ok()?;
            addr_val = (addr_val << 4) | u128::from(val);
        }
        return Some(IpAddr::V6(Ipv6Addr::from(addr_val)));
    }
    None
}

/// Returns `true` if `clean_domain` is a reverse PTR lookup for a private or special-use IP.
pub fn is_private_ptr_domain(clean_domain: &str) -> bool {
    parse_ptr_ip(clean_domain).is_some_and(is_private_or_special_ip)
}

/// Returns `true` if `clean_domain` is in the RFC 6762 `.local` mDNS reserved TLD.
pub fn is_local_domain(clean_domain: &str) -> bool {
    let trimmed = clean_domain.trim_end_matches('.');
    trimmed.eq_ignore_ascii_case("local")
        || trimmed
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.eq_ignore_ascii_case("local"))
}

#[derive(Default)]
pub struct PrivatePtrRouter {
    pub enabled: bool,
    pub pool: Option<Arc<UpstreamPool>>,
}

impl PrivatePtrRouter {
    pub fn new(
        enabled: bool,
        upstreams: &[String],
        timeout_ms: u64,
        strategy: UpstreamStrategy,
        bootstrap_dns: &[String],
    ) -> Result<Self> {
        if !enabled || upstreams.is_empty() {
            return Ok(Self {
                enabled,
                pool: None,
            });
        }
        let pool =
            UpstreamPool::new_with_bootstrap(upstreams, timeout_ms, strategy, bootstrap_dns)?;
        Ok(Self {
            enabled,
            pool: Some(Arc::new(pool)),
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct DdrConfig {
    pub enabled: bool,
    pub hostname: Option<String>,
    pub dot_port: Option<u16>,
    pub doq_port: Option<u16>,
    pub doh_enabled: bool,
    pub doh_port: Option<u16>,
    pub ipv4_hints: Vec<Ipv4Addr>,
    pub ipv6_hints: Vec<Ipv6Addr>,
}

impl DdrConfig {
    /// Builds a [`DdrConfig`] from runtime listener ports and bootstrap addresses,
    /// collecting `ipv4hint` / `ipv6hint` addresses from bound listeners or the host's
    /// primary network interfaces when listeners bind to wildcard addresses.
    #[allow(clippy::similar_names)]
    pub fn from_listeners(
        enabled: bool,
        hostname: Option<String>,
        doh_enabled: bool,
        dot_port: Option<u16>,
        doq_port: Option<u16>,
        doh_port: Option<u16>,
        listen_addrs: &[SocketAddr],
    ) -> Self {
        let (ipv4_hints, ipv6_hints) = collect_ddr_ip_hints(listen_addrs);
        Self {
            enabled,
            hostname,
            dot_port,
            doq_port,
            doh_enabled,
            doh_port,
            ipv4_hints,
            ipv6_hints,
        }
    }
}

fn collect_ddr_ip_hints(listen_addrs: &[SocketAddr]) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let mut has_wildcard_v4 = false;
    let mut has_wildcard_v6 = false;

    for addr in listen_addrs {
        match addr.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => has_wildcard_v4 = true,
            IpAddr::V4(ip) if !ip.is_loopback() && !v4.contains(&ip) => v4.push(ip),
            // Dual-stack [::] listeners also accept IPv4 traffic on Linux/Unix.
            IpAddr::V6(ip) if ip.is_unspecified() => {
                has_wildcard_v4 = true;
                has_wildcard_v6 = true;
            }
            IpAddr::V6(ip) if !ip.is_loopback() && !v6.contains(&ip) => v6.push(ip),
            _ => {}
        }
    }

    if v4.is_empty() && has_wildcard_v4 {
        fill_wildcard_v4_hints(&mut v4);
    }
    if v6.is_empty() && has_wildcard_v6 {
        fill_wildcard_v6_hints(&mut v6);
    }

    (v4, v6)
}

fn fill_wildcard_v4_hints(v4: &mut Vec<Ipv4Addr>) {
    if let Ok(content) = std::fs::read_to_string("/proc/net/fib_trie") {
        for ip in parse_proc_fib_trie_local_v4(&content) {
            if !v4.contains(&ip) {
                v4.push(ip);
            }
        }
    }
    if v4.is_empty()
        && let Some(ip) = probe_primary_local_v4()
    {
        v4.push(ip);
    }
}

fn fill_wildcard_v6_hints(v6: &mut Vec<Ipv6Addr>) {
    if let Ok(content) = std::fs::read_to_string("/proc/net/if_inet6") {
        for ip in parse_proc_if_inet6_local_v6(&content) {
            if !v6.contains(&ip) {
                v6.push(ip);
            }
        }
    }
    if v6.is_empty()
        && let Some(ip) = probe_primary_local_v6()
    {
        v6.push(ip);
    }
}

fn parse_proc_fib_trie_local_v4(content: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let mut prev_ip: Option<Ipv4Addr> = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("/32 host LOCAL")
            && let Some(ip) = prev_ip.take()
            && !ip.is_unspecified()
            && !ip.is_loopback()
            && !ip.is_link_local()
            && !out.contains(&ip)
        {
            out.push(ip);
        } else {
            prev_ip = trimmed
                .strip_prefix("|-- ")
                .and_then(|s| s.trim().parse::<Ipv4Addr>().ok());
        }
    }
    out
}

fn parse_proc_if_inet6_local_v6(content: &str) -> Vec<Ipv6Addr> {
    let mut out = Vec::new();
    for line in content.lines() {
        let Some(hex) = line.split_whitespace().next() else {
            continue;
        };
        if hex.len() != 32 {
            continue;
        }
        let Ok(raw) = u128::from_str_radix(hex, 16) else {
            continue;
        };
        let ip = Ipv6Addr::from(raw);
        if !ip.is_unspecified()
            && !ip.is_loopback()
            && !ip.is_unicast_link_local()
            && !out.contains(&ip)
        {
            out.push(ip);
        }
    }
    out
}

fn probe_primary_local_v4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_unspecified() && !ip.is_loopback() => Some(ip),
        _ => None,
    }
}

fn probe_primary_local_v6() -> Option<Ipv6Addr> {
    let sock = UdpSocket::bind("[::]:0").ok()?;
    sock.connect("[2606:4700:4700::1111]:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V6(ip) if !ip.is_unspecified() && !ip.is_loopback() => Some(ip),
        _ => None,
    }
}

fn push_ddr_ip_hints(params: &mut Vec<(SvcParamKey, SvcParamValue)>, cfg: &DdrConfig) {
    if !cfg.ipv4_hints.is_empty() {
        params.push((
            SvcParamKey::Ipv4Hint,
            SvcParamValue::Ipv4Hint(IpHint(cfg.ipv4_hints.iter().copied().map(A).collect())),
        ));
    }
    if !cfg.ipv6_hints.is_empty() {
        params.push((
            SvcParamKey::Ipv6Hint,
            SvcParamValue::Ipv6Hint(IpHint(cfg.ipv6_hints.iter().copied().map(AAAA).collect())),
        ));
    }
}

/// Returns `true` if the query is an RFC 9462 DDR lookup (`_dns.resolver.arpa` SVCB/HTTPS).
pub fn is_ddr_query(clean_domain: &str, qtype: RecordType) -> bool {
    clean_domain.eq_ignore_ascii_case("_dns.resolver.arpa")
        && matches!(qtype, RecordType::SVCB | RecordType::HTTPS)
}

/// Builds an RFC 9462 DDR `SVCB` response advertising configured DoT/DoH endpoints.
pub fn build_ddr_response(request: &Message, cfg: &DdrConfig) -> Result<Vec<u8>> {
    let mut resp = base_response(request, ResponseCode::NoError);
    let Some(q) = request.queries.first() else {
        return resp
            .to_vec()
            .map_err(|e| CoreError::Protocol(e.to_string()));
    };
    let Some(host) = cfg
        .hostname
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return resp
            .to_vec()
            .map_err(|e| CoreError::Protocol(e.to_string()));
    };
    let fqdn = format!("{}.", host.trim_end_matches('.'));
    let target = Name::from_ascii(&fqdn).map_err(|e| CoreError::Config(e.to_string()))?;
    let owner = q.name().clone();

    if let Some(dot_port) = cfg.dot_port {
        let mut params = vec![(
            SvcParamKey::Alpn,
            SvcParamValue::Alpn(Alpn(vec!["dot".to_string()])),
        )];
        if dot_port != 853 {
            params.push((SvcParamKey::Port, SvcParamValue::Port(dot_port)));
        }
        push_ddr_ip_hints(&mut params, cfg);
        let svcb = SVCB::new(1, target.clone(), params);
        resp.add_answer(Record::from_rdata(owner.clone(), 300, RData::SVCB(svcb)));
    }

    if let Some(doq_port) = cfg.doq_port {
        let mut params = vec![(
            SvcParamKey::Alpn,
            SvcParamValue::Alpn(Alpn(vec!["doq".to_string()])),
        )];
        if doq_port != 853 {
            params.push((SvcParamKey::Port, SvcParamValue::Port(doq_port)));
        }
        push_ddr_ip_hints(&mut params, cfg);
        let svcb = SVCB::new(2, target.clone(), params);
        resp.add_answer(Record::from_rdata(owner.clone(), 300, RData::SVCB(svcb)));
    }

    if cfg.doh_enabled
        && let Some(doh_port) = cfg.doh_port
    {
        // RFC 9460 requires SvcParams in strictly ascending key order:
        // alpn(1), port(3), ipv4hint(4), ipv6hint(6), dohpath(7).
        let mut params = vec![(
            SvcParamKey::Alpn,
            SvcParamValue::Alpn(Alpn(vec!["h2".to_string()])),
        )];
        if doh_port != 443 {
            params.push((SvcParamKey::Port, SvcParamValue::Port(doh_port)));
        }
        push_ddr_ip_hints(&mut params, cfg);
        params.push((
            SvcParamKey::Unknown(7),
            SvcParamValue::Unknown(Unknown(b"/dns-query{?dns}".to_vec())),
        ));
        let svcb = SVCB::new(3, target, params);
        resp.add_answer(Record::from_rdata(owner, 300, RData::SVCB(svcb)));
    }

    resp.to_vec()
        .map_err(|e| CoreError::Protocol(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{MessageType, OpCode, Query};

    #[test]
    fn test_hosts_parse_and_lookup() {
        let content = r"
# comment
127.0.0.1 localhost
192.168.1.50 nas.local nas
::1 localhost
fd00::50 nas.local
";
        let table = HostsTable::parse(content);
        assert_eq!(
            table.lookup("nas.local", RecordType::A),
            Some(HostsMatch::V4(vec![Ipv4Addr::new(192, 168, 1, 50)]))
        );
        assert_eq!(
            table.lookup("NAS", RecordType::A),
            Some(HostsMatch::V4(vec![Ipv4Addr::new(192, 168, 1, 50)]))
        );
        assert_eq!(
            table.lookup("nas.local", RecordType::AAAA),
            Some(HostsMatch::V6(vec!["fd00::50".parse().unwrap()]))
        );
        assert_eq!(
            table.lookup("50.1.168.192.in-addr.arpa", RecordType::PTR),
            Some(HostsMatch::Ptr("nas.local".to_string()))
        );
    }

    #[test]
    fn test_private_ptr_detection() {
        assert!(is_private_ptr_domain("1.1.168.192.in-addr.arpa"));
        assert!(is_private_ptr_domain("1.0.0.10.in-addr.arpa"));
        assert!(is_private_ptr_domain("1.0.0.127.in-addr.arpa"));
        assert!(!is_private_ptr_domain("8.8.8.8.in-addr.arpa"));

        assert!(is_private_ptr_domain(
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa"
        ));
    }

    #[test]
    fn test_ddr_response() {
        let mut req = Message::new(7, MessageType::Query, OpCode::Query);
        req.add_query(Query::query(
            Name::from_ascii("_dns.resolver.arpa.").unwrap(),
            RecordType::SVCB,
        ));
        let cfg = DdrConfig {
            enabled: true,
            hostname: Some("dns.home.arpa".to_string()),
            dot_port: Some(853),
            doq_port: None,
            doh_enabled: true,
            doh_port: Some(443),
            ipv4_hints: vec![Ipv4Addr::new(192, 168, 1, 10)],
            ipv6_hints: vec!["fd00::10".parse().unwrap()],
        };
        let wire = build_ddr_response(&req, &cfg).unwrap();
        let resp = Message::from_vec(&wire).unwrap();
        assert_eq!(resp.answers.len(), 2);
        for ans in &resp.answers {
            assert_eq!(ans.record_type(), RecordType::SVCB);
            let RData::SVCB(svcb) = &ans.data else {
                panic!("expected SVCB");
            };
            let keys: Vec<SvcParamKey> = svcb.svc_params.iter().map(|(k, _)| *k).collect();
            assert!(keys.contains(&SvcParamKey::Ipv4Hint));
            assert!(keys.contains(&SvcParamKey::Ipv6Hint));
        }
    }

    #[test]
    fn test_ddr_response_custom_ports() {
        let mut req = Message::new(8, MessageType::Query, OpCode::Query);
        req.add_query(Query::query(
            Name::from_ascii("_dns.resolver.arpa.").unwrap(),
            RecordType::SVCB,
        ));
        let cfg = DdrConfig {
            enabled: true,
            hostname: Some("dns.home.zkz098.cn".to_string()),
            dot_port: Some(8853),
            doq_port: Some(8853),
            doh_enabled: true,
            doh_port: Some(8443),
            ipv4_hints: vec![Ipv4Addr::new(10, 0, 0, 2)],
            ipv6_hints: Vec::new(),
        };
        let wire = build_ddr_response(&req, &cfg).unwrap();
        let resp = Message::from_vec(&wire).unwrap();
        assert_eq!(resp.answers.len(), 3);
        for ans in &resp.answers {
            assert_eq!(ans.record_type(), RecordType::SVCB);
        }
    }

    #[test]
    fn test_ddr_skips_doh_without_tls_port() {
        let mut req = Message::new(9, MessageType::Query, OpCode::Query);
        req.add_query(Query::query(
            Name::from_ascii("_dns.resolver.arpa.").unwrap(),
            RecordType::SVCB,
        ));
        let cfg = DdrConfig {
            enabled: true,
            hostname: Some("dns.home.arpa".to_string()),
            dot_port: Some(853),
            doq_port: None,
            doh_enabled: true,
            doh_port: None,
            ipv4_hints: vec![Ipv4Addr::new(192, 168, 1, 10)],
            ipv6_hints: Vec::new(),
        };
        let wire = build_ddr_response(&req, &cfg).unwrap();
        let resp = Message::from_vec(&wire).unwrap();
        assert_eq!(resp.answers.len(), 1);
    }

    #[test]
    fn test_ddr_from_listeners_collects_specific_ips() {
        let cfg = DdrConfig::from_listeners(
            true,
            Some("dns.home.arpa".to_string()),
            true,
            Some(853),
            None,
            Some(443),
            &[
                "192.168.50.2:443".parse().unwrap(),
                "[fd00::2]:53".parse().unwrap(),
            ],
        );
        assert_eq!(cfg.ipv4_hints, vec![Ipv4Addr::new(192, 168, 50, 2)]);
        assert_eq!(cfg.ipv6_hints, vec!["fd00::2".parse::<Ipv6Addr>().unwrap()]);
    }

    #[test]
    fn test_parse_proc_ddr_ip_hints() {
        let fib = r"
     |-- 192.168.100.1
        /32 host LOCAL
     |-- 127.0.0.1
        /32 host LOCAL
     |-- 169.254.1.1
        /32 host LOCAL
";
        assert_eq!(
            parse_proc_fib_trie_local_v4(fib),
            vec![Ipv4Addr::new(192, 168, 100, 1)]
        );

        let if_inet6 = r"
fd445406622300000000000000000001 02 40 00 80 br-lan
fe800000000000000000000000000001 02 40 20 80 br-lan
00000000000000000000000000000001 01 80 10 80 lo
";
        assert_eq!(
            parse_proc_if_inet6_local_v6(if_inet6),
            vec!["fd44:5406:6223::1".parse::<Ipv6Addr>().unwrap()]
        );
    }

    #[test]
    fn test_is_local_domain() {
        assert!(is_local_domain("local"));
        assert!(is_local_domain("Apple-Vision-Pro.local"));
        assert!(is_local_domain("_lyra-mdns._udp.local"));
        assert!(is_local_domain("_services._dns-sd._udp.LOCAL."));
        assert!(!is_local_domain("localhost"));
        assert!(!is_local_domain("local.example.com"));
        assert!(!is_local_domain("example.com"));
        assert!(!is_local_domain(""));
    }
}
