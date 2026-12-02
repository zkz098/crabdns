use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use futures_util::future::join_all;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RecordType};
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use ts_rs::TS;

use crate::recursor::ROOT_SERVERS;
use crate::upstream::next_tx_id;

/// Reachability and latency result for a single root server endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct RootServerProbeResult {
    pub name: String,
    pub ip: String,
    pub family: String,
    pub reachable: bool,
    #[ts(type = "number | null")]
    pub latency_ms: Option<u64>,
    pub rcode: Option<String>,
    pub error: Option<String>,
}

/// Aggregated reachability report across all 13 IANA root servers (IPv4 + IPv6).
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct RootProbeReport {
    pub total: usize,
    pub reachable_count: usize,
    pub ipv4_reachable: usize,
    pub ipv6_reachable: usize,
    pub results: Vec<RootServerProbeResult>,
}

/// Probes reachability and UDP RTT latency for all 13 IANA root servers (IPv4 + IPv6).
pub async fn probe_root_servers(timeout_ms: u64) -> RootProbeReport {
    let timeout = Duration::from_millis(timeout_ms.clamp(300, 5_000));
    let mut tasks = Vec::with_capacity(ROOT_SERVERS.len() * 2);
    for &(name, v4, v6) in ROOT_SERVERS {
        tasks.push(probe_single_root(name, IpAddr::V4(v4), timeout));
        tasks.push(probe_single_root(name, IpAddr::V6(v6), timeout));
    }

    let results = join_all(tasks).await;
    let total = results.len();
    let reachable_count = results.iter().filter(|r| r.reachable).count();
    let ipv4_reachable = results
        .iter()
        .filter(|r| r.reachable && r.family == "ipv4")
        .count();
    let ipv6_reachable = results
        .iter()
        .filter(|r| r.reachable && r.family == "ipv6")
        .count();

    RootProbeReport {
        total,
        reachable_count,
        ipv4_reachable,
        ipv6_reachable,
        results,
    }
}

fn root_probe_err(
    name: &str,
    ip: IpAddr,
    family: &str,
    error: impl Into<String>,
) -> RootServerProbeResult {
    RootServerProbeResult {
        name: name.to_string(),
        ip: ip.to_string(),
        family: family.to_string(),
        reachable: false,
        latency_ms: None,
        rcode: None,
        error: Some(error.into()),
    }
}

async fn probe_single_root(
    name: &'static str,
    ip: IpAddr,
    timeout: Duration,
) -> RootServerProbeResult {
    let family = if ip.is_ipv4() { "ipv4" } else { "ipv6" };
    let bind_addr: SocketAddr = match ip {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };

    let tx_id = next_tx_id();
    let mut msg = Message::new(tx_id, MessageType::Query, OpCode::Query);
    msg.add_query(Query::query(Name::root(), RecordType::NS));
    let Ok(wire) = msg.to_vec() else {
        return root_probe_err(name, ip, family, "failed to encode probe query");
    };

    let sock = match UdpSocket::bind(bind_addr).await {
        Ok(s) => s,
        Err(err) => return root_probe_err(name, ip, family, err.to_string()),
    };

    let start = Instant::now();
    if let Err(err) = sock.send_to(&wire, SocketAddr::new(ip, 53)).await {
        return root_probe_err(name, ip, family, err.to_string());
    }

    let mut buf = [0_u8; 1500];
    let recv = match tokio::time::timeout(timeout, sock.recv_from(&mut buf)).await {
        Ok(Ok((len, _))) => len,
        Ok(Err(err)) => return root_probe_err(name, ip, family, err.to_string()),
        Err(_) => return root_probe_err(name, ip, family, "timeout"),
    };

    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    match Message::from_vec(&buf[..recv]) {
        Ok(resp) if resp.id == tx_id && resp.message_type == MessageType::Response => {
            RootServerProbeResult {
                name: name.to_string(),
                ip: ip.to_string(),
                family: family.to_string(),
                reachable: true,
                latency_ms: Some(elapsed_ms),
                rcode: Some(resp.response_code.to_string()),
                error: None,
            }
        }
        Ok(_) => root_probe_err(name, ip, family, "mismatched DNS response"),
        Err(err) => root_probe_err(name, ip, family, err.to_string()),
    }
}
