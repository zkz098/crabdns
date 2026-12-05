use super::types::{DiagnosticCategory, DiagnosticItem, DiagnosticStatus};
use crate::RouterState;

#[allow(clippy::too_many_lines)]
pub(crate) fn check_recursive_resolver(
    state: &RouterState,
    cfg: &crabdns_core::Config,
) -> DiagnosticItem {
    if !cfg.recursive.enabled {
        return DiagnosticItem {
            id: "recursive_resolver".to_string(),
            category: DiagnosticCategory::Upstream,
            status: DiagnosticStatus::Ok,
            summary: "Built-in recursive resolver disabled (Relay mode)".to_string(),
            detail: None,
            hint: None,
            action_tab: None,
        };
    }

    let (rec_opt, root_opt, nsec) = state.app.pipeline.recursive_status();
    let Some(rec) = rec_opt else {
        return DiagnosticItem {
            id: "recursive_resolver".to_string(),
            category: DiagnosticCategory::Upstream,
            status: DiagnosticStatus::Error,
            summary: "Recursive mode enabled but recursor is not initialized".to_string(),
            detail: None,
            hint: Some("Save recursive settings or restart the service.".to_string()),
            action_tab: Some("settings".to_string()),
        };
    };

    let root_summary = root_opt.map_or_else(
        || "RFC 8806 root: unloaded".to_string(),
        |r| {
            let serial_part = r
                .soa_serial
                .map_or_else(String::new, |s| format!(", serial {s}"));
            format!(
                "RFC 8806 root: {} TLDs ({} hits{}, age {}s{})",
                r.tld_count,
                r.apex_hits + r.ds_hits + r.nsec_nxdomain_hits,
                serial_part,
                r.age_secs,
                if r.is_expired { ", EXPIRED" } else { "" }
            )
        },
    );
    let nsec_hits = nsec.nodata_hits + nsec.nxdomain_hits;
    let open_zones = state.app.pipeline.recursor_open_zones();
    let open_zones_part = if open_zones.is_empty() {
        String::new()
    } else {
        format!("; Open breakers: {}", open_zones.join(", "))
    };
    let v6_part = if rec.v6_suppressed {
        format!(
            "; IPv6 suppressed ({}s left)",
            rec.v6_suppress_remaining_secs
        )
    } else {
        String::new()
    };
    let fallback_part = if rec.relay_fallback_triggered > 0 {
        format!(
            "; Relay fallback: {}/{}",
            rec.relay_fallback_succeeded, rec.relay_fallback_triggered
        )
    } else {
        String::new()
    };
    let avg_ms_part = rec
        .avg_latency_ms
        .map_or_else(String::new, |ms| format!("; Avg RTT: {ms:.1} ms"));
    let detail = Some(format!(
        "Queries: {} (ok {}, nx {}, nodata {}, bogus {}, timeout {}, fail {}); {}; RFC 8198 NSEC/3: {} cached ({} hits){}{}{}{}",
        rec.queries_total,
        rec.queries_succeeded,
        rec.queries_nxdomain,
        rec.queries_nodata,
        rec.queries_dnssec_bogus,
        rec.queries_timeout,
        rec.queries_failed,
        root_summary,
        nsec.ingested,
        nsec_hits,
        avg_ms_part,
        v6_part,
        fallback_part,
        open_zones_part,
    ));

    let failed = rec.queries_timeout.saturating_add(rec.queries_failed);
    if rec.queries_total >= 10 && failed.saturating_mul(100) / rec.queries_total >= 20 {
        return DiagnosticItem {
            id: "recursive_resolver".to_string(),
            category: DiagnosticCategory::Upstream,
            status: DiagnosticStatus::Warn,
            summary: format!(
                "High recursive failure/timeout rate ({failed}/{})",
                rec.queries_total
            ),
            detail,
            hint: Some(
                "Check root server reachability and IPv4/IPv6 policy in Recursive settings."
                    .to_string(),
            ),
            action_tab: Some("settings".to_string()),
        };
    }

    if rec.open_zones_count > 0 || rec.circuit_breaker_rejects > 0 {
        return DiagnosticItem {
            id: "recursive_resolver".to_string(),
            category: DiagnosticCategory::Upstream,
            status: DiagnosticStatus::Warn,
            summary: format!(
                "Recursive zone circuit breaker active ({} open zone(s), {} rejected)",
                rec.open_zones_count, rec.circuit_breaker_rejects
            ),
            detail,
            hint: Some(
                "Some authoritative zones are failing or timing out; check network reachability or enable relay fallback."
                    .to_string(),
            ),
            action_tab: Some("settings".to_string()),
        };
    }

    if rec.concurrency_rejects > 0 {
        return DiagnosticItem {
            id: "recursive_resolver".to_string(),
            category: DiagnosticCategory::Upstream,
            status: DiagnosticStatus::Warn,
            summary: format!(
                "Recursive concurrency limit reached ({} rejected)",
                rec.concurrency_rejects
            ),
            detail,
            hint: Some(
                "Increase recursive max_inflight or permit_wait_ms in Settings if traffic is legitimate."
                    .to_string(),
            ),
            action_tab: Some("settings".to_string()),
        };
    }

    if cfg.recursive.local_root_zone.unwrap_or(true) && root_opt.is_some_and(|r| r.is_expired) {
        return DiagnosticItem {
            id: "recursive_resolver".to_string(),
            category: DiagnosticCategory::Upstream,
            status: DiagnosticStatus::Warn,
            summary: "RFC 8806 local root zone has expired".to_string(),
            detail,
            hint: Some(
                "Refresh the local root zone in Settings or check outbound AXFR/HTTP connectivity."
                    .to_string(),
            ),
            action_tab: Some("settings".to_string()),
        };
    }

    if cfg.recursive.relay_fallback_on_failure.unwrap_or(false)
        && !state.app.pipeline.upstream().has_healthy_endpoint()
    {
        return DiagnosticItem {
            id: "recursive_resolver".to_string(),
            category: DiagnosticCategory::Upstream,
            status: DiagnosticStatus::Warn,
            summary: "Recursive relay fallback enabled without healthy relay upstreams".to_string(),
            detail,
            hint: Some(
                "Configure at least one healthy fallback upstream or disable relay_fallback_on_failure."
                    .to_string(),
            ),
            action_tab: Some("settings".to_string()),
        };
    }

    if cfg.recursive.edns_payload_len.is_some_and(|len| len > 1232) {
        return DiagnosticItem {
            id: "recursive_resolver".to_string(),
            category: DiagnosticCategory::Upstream,
            status: DiagnosticStatus::Warn,
            summary: format!(
                "Recursive EDNS payload size ({}) exceeds 1232 bytes",
                cfg.recursive.edns_payload_len.unwrap_or(1232)
            ),
            detail,
            hint: Some(
                "Values above 1232 may cause UDP IP fragmentation and timeouts on some networks."
                    .to_string(),
            ),
            action_tab: Some("settings".to_string()),
        };
    }

    if rec.v6_suppressed {
        return DiagnosticItem {
            id: "recursive_resolver".to_string(),
            category: DiagnosticCategory::Upstream,
            status: DiagnosticStatus::Warn,
            summary: format!(
                "Recursive IPv6 temporarily suppressed ({}s remaining)",
                rec.v6_suppress_remaining_secs
            ),
            detail,
            hint: Some(
                "Consecutive IPv6 timeouts triggered Auto fallback to IPv4; switch to ipv4_only if IPv6 is unavailable."
                    .to_string(),
            ),
            action_tab: Some("settings".to_string()),
        };
    }

    DiagnosticItem {
        id: "recursive_resolver".to_string(),
        category: DiagnosticCategory::Upstream,
        status: DiagnosticStatus::Ok,
        summary: format!(
            "Built-in recursor active (IPv6: {})",
            if rec.ipv6_active { "on" } else { "off" }
        ),
        detail,
        hint: None,
        action_tab: None,
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn check_recursive_root_reachability(
    cfg: &crabdns_core::Config,
) -> DiagnosticItem {
    if !cfg.recursive.enabled {
        return DiagnosticItem {
            id: "recursive_root_reachability".to_string(),
            category: DiagnosticCategory::Upstream,
            status: DiagnosticStatus::Ok,
            summary: "Root reachability check skipped (Relay mode)".to_string(),
            detail: None,
            hint: None,
            action_tab: None,
        };
    }

    if cfg.recursive.root_zone_offline.unwrap_or(false) {
        return DiagnosticItem {
            id: "recursive_root_reachability".to_string(),
            category: DiagnosticCategory::Upstream,
            status: DiagnosticStatus::Ok,
            summary: "Root reachability check skipped (offline root zone mode)".to_string(),
            detail: None,
            hint: None,
            action_tab: None,
        };
    }

    if cfg
        .recursive
        .custom_root_hints
        .as_ref()
        .is_some_and(|h| !h.is_empty())
    {
        return DiagnosticItem {
            id: "recursive_root_reachability".to_string(),
            category: DiagnosticCategory::Upstream,
            status: DiagnosticStatus::Ok,
            summary: "Using custom root hints".to_string(),
            detail: Some(format!(
                "{} custom root hint IP(s) configured",
                cfg.recursive.custom_root_hints.as_ref().map_or(0, Vec::len)
            )),
            hint: None,
            action_tab: None,
        };
    }

    let report = crabdns_core::probe_root_servers(800).await;
    let avg_rtt_ms = {
        let rtts: Vec<u64> = report.results.iter().filter_map(|r| r.latency_ms).collect();
        if rtts.is_empty() {
            None
        } else {
            Some(rtts.iter().sum::<u64>() / u64::try_from(rtts.len()).unwrap_or(1))
        }
    };
    let detail = Some(format!(
        "Reachable: {}/{} (IPv4 {}/13, IPv6 {}/13){}",
        report.reachable_count,
        report.total,
        report.ipv4_reachable,
        report.ipv6_reachable,
        avg_rtt_ms.map_or_else(String::new, |ms| format!(", avg RTT {ms} ms"))
    ));

    if report.reachable_count == 0 {
        return DiagnosticItem {
            id: "recursive_root_reachability".to_string(),
            category: DiagnosticCategory::Upstream,
            status: DiagnosticStatus::Warn,
            summary: "No IANA root servers reachable over UDP/53".to_string(),
            detail,
            hint: Some(
                "Check outbound UDP/53 firewall rules or enable relay_fallback_on_failure."
                    .to_string(),
            ),
            action_tab: Some("settings".to_string()),
        };
    }

    let ip_mode = cfg
        .recursive
        .ipv6_mode
        .unwrap_or(crabdns_core::RecursiveIpMode::Auto);
    if matches!(
        ip_mode,
        crabdns_core::RecursiveIpMode::Auto | crabdns_core::RecursiveIpMode::DualStack
    ) && report.ipv6_reachable == 0
        && report.ipv4_reachable > 0
    {
        return DiagnosticItem {
            id: "recursive_root_reachability".to_string(),
            category: DiagnosticCategory::Upstream,
            status: DiagnosticStatus::Warn,
            summary: format!(
                "Root servers reachable via IPv4 only ({}/13); IPv6 unreachable",
                report.ipv4_reachable
            ),
            detail,
            hint: Some(
                "Set recursive ipv6_mode to ipv4_only to avoid IPv6 timeout delays.".to_string(),
            ),
            action_tab: Some("settings".to_string()),
        };
    }

    DiagnosticItem {
        id: "recursive_root_reachability".to_string(),
        category: DiagnosticCategory::Upstream,
        status: DiagnosticStatus::Ok,
        summary: format!(
            "Root servers reachable ({}/{})",
            report.reachable_count, report.total
        ),
        detail,
        hint: None,
        action_tab: None,
    }
}
