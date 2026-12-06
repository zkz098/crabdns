use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use chrono::Utc;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{RData, RecordType};

use crate::cache::{CacheKey, DnsCache, patch_tx_id};
use crate::clients::{ClientRegistry, ResolvedClientPolicy};
use crate::config::BlockMode;
use crate::edns::{
    EDE_DNSSEC_BOGUS, EDE_NO_REACHABLE_AUTHORITY, EDE_PROHIBITED, EDE_STALE_ANSWER, EcsConfig,
};
use crate::error::Result;
use crate::filter::{FilterAction, FilterDecision};
use crate::filter_rules::FilterQueryContext;
use crate::pipeline::{DnsPipeline, QueryEvent, QueryOutcome};
use crate::pipeline_types::{ExchangeError, FastLogMeta, LogMeta, PolicyFlags};
use crate::security::contains_rebinding_ip_msg;
use crate::singleflight::{FlightGuard, FlightReceiver, wait_follower};
use crate::split_dns_exec::ResolvedUpstreamRoute;
use crate::upstream::UpstreamPool;
use crate::wire::{
    blocked_answer_summaries, build_blocked_response, build_error_response,
    compute_response_cache_ttl,
};

pub(crate) struct CnameBlock {
    pub bytes: Vec<u8>,
    pub rule: String,
    pub list: Option<String>,
    pub rcode: &'static str,
}

impl DnsPipeline {
    pub(crate) fn check_cname_cloaking_msg(
        &self,
        policy: Option<&ResolvedClientPolicy>,
        meta: &LogMeta,
        request: &Message,
        resp_msg: &Message,
        block_mode: BlockMode,
    ) -> Result<Option<CnameBlock>> {
        let qtype = request
            .queries
            .first()
            .map_or(RecordType::A, hickory_proto::op::Query::query_type);
        let empty_tags: &[String] = &[];
        for answer in &resp_msg.answers {
            if let RData::CNAME(cname) = &answer.data {
                let target = cname.to_utf8();
                let target_clean = target.trim_end_matches('.');
                let ctx = FilterQueryContext {
                    domain: target_clean,
                    qtype: Some(qtype),
                    client_ip: Some(meta.client_addr.ip()),
                    client_id: meta.client_id.as_deref(),
                    client_name: meta.client_name.as_deref(),
                    client_tags: policy.map_or(empty_tags, |p| p.tags.as_slice()),
                };
                let decision =
                    ClientRegistry::evaluate_domain_with_context(policy, &self.filter, &ctx);
                if decision.action == FilterAction::Block {
                    let (bytes, rcode) = build_blocked_response(request, qtype, block_mode)?;
                    let rule = decision
                        .matched_rule
                        .unwrap_or_else(|| format!("cname:{target_clean}"));
                    return Ok(Some(CnameBlock {
                        bytes,
                        rule,
                        list: decision.matched_list,
                        rcode,
                    }));
                }
            }
        }
        Ok(None)
    }

    pub(crate) fn spawn_background_refresh(
        &self,
        upstream: Arc<UpstreamPool>,
        recursor: Option<Arc<crate::recursor::BuiltinRecursor>>,
        query_wire: Vec<u8>,
        key: CacheKey,
        dnssec_on: bool,
        client_wants_do: bool,
    ) {
        self.spawn_background_refresh_inner(
            upstream,
            recursor,
            query_wire,
            None,
            key,
            dnssec_on,
            client_wants_do,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn_background_refresh_raw_ecs(
        &self,
        upstream: Arc<UpstreamPool>,
        recursor: Option<Arc<crate::recursor::BuiltinRecursor>>,
        raw_query: Vec<u8>,
        ecs_subnet: Option<(std::net::IpAddr, u8)>,
        key: CacheKey,
    ) {
        self.spawn_background_refresh_inner(
            upstream, recursor, raw_query, ecs_subnet, key, false, false,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_background_refresh_inner(
        &self,
        upstream: Arc<UpstreamPool>,
        recursor: Option<Arc<crate::recursor::BuiltinRecursor>>,
        mut query_wire: Vec<u8>,
        ecs_subnet_for_raw: Option<(std::net::IpAddr, u8)>,
        key: CacheKey,
        dnssec_on: bool,
        client_wants_do: bool,
    ) {
        let cache = self.cache.load_full();
        let Ok(permit) = Arc::clone(&self.refresh_limiter).try_acquire_owned() else {
            cache.clear_refresh_inflight(&key);
            return;
        };
        let validator = Arc::clone(&self.dnssec_validator);
        let nsec_cache = self
            .aggressive_nsec_enabled
            .load(Ordering::Relaxed)
            .then(|| Arc::clone(&self.nsec_cache));
        let budget = recursor.as_ref().map_or_else(
            || upstream.query_budget(),
            |r| r.timeout().saturating_add(Duration::from_millis(250)),
        );
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(subnet) = ecs_subnet_for_raw
                && let Ok(req) = Message::from_vec(&query_wire)
            {
                query_wire = Self::build_upstream_query(&req, &query_wire, Some(subnet), dnssec_on);
            }
            let mut guard = RefreshGuard {
                cache,
                key,
                inserted: false,
            };
            if let Some(rec) = recursor {
                let Ok(Ok((resp_bytes, _))) =
                    tokio::time::timeout(budget, rec.query_raw_background(&query_wire)).await
                else {
                    return;
                };
                if let Ok(msg) = Message::from_vec(&resp_bytes) {
                    if let Some(nc) = nsec_cache {
                        nc.ingest_validated_message(&msg);
                    }
                    guard.inserted = cache_upstream_response_msg(
                        &guard.cache,
                        guard.key.clone(),
                        &resp_bytes,
                        &msg,
                    );
                }
                return;
            }
            let Ok(Ok((mut resp_bytes, _))) =
                tokio::time::timeout(budget, upstream.exchange(&query_wire)).await
            else {
                return;
            };
            if dnssec_on {
                let Ok(Ok(processed)) = tokio::time::timeout(
                    budget,
                    validator.validate_and_process(&resp_bytes, &upstream, client_wants_do),
                )
                .await
                else {
                    return;
                };
                resp_bytes = processed;
            }
            guard.inserted = cache_upstream_response(&guard.cache, guard.key.clone(), &resp_bytes);
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn emit_log(
        &self,
        meta: &LogMeta,
        outcome: QueryOutcome,
        matched_rule: Option<String>,
        matched_list: Option<String>,
        upstream: Option<String>,
        rcode: &str,
        answers: Vec<String>,
    ) {
        let Some(tx) = &self.log_tx else {
            return;
        };
        if tx.capacity() == 0 {
            self.log_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let elapsed_us = u64::try_from(meta.start.elapsed().as_micros()).unwrap_or(u64::MAX);
        let event = QueryEvent {
            timestamp: Utc::now(),
            client_ip: meta.client_addr.ip().to_string(),
            client_name: meta.client_name.clone(),
            client_id: meta.client_id.clone(),
            profile_id: meta.profile_id.clone(),
            protocol: meta.protocol,
            domain: meta.domain.clone(),
            qtype: qtype_to_string(meta.qtype),
            outcome,
            matched_rule,
            matched_list,
            upstream,
            elapsed_us,
            rcode: rcode.to_string(),
            answers,
        };
        if tx.try_send(event).is_err() {
            self.log_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn emit_fast_log(
        &self,
        meta: &FastLogMeta<'_>,
        outcome: QueryOutcome,
        matched_rule: Option<String>,
        matched_list: Option<String>,
        upstream: Option<&str>,
        rcode: &str,
        answers: &[String],
        elapsed_us: u64,
    ) {
        let Some(tx) = &self.log_tx else {
            return;
        };
        if tx.capacity() == 0 {
            self.log_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let event = QueryEvent {
            timestamp: Utc::now(),
            client_ip: meta.client_addr.ip().to_string(),
            client_name: meta.client_name.map(str::to_string),
            client_id: meta.client_id.map(str::to_string),
            profile_id: meta.profile_id.map(str::to_string),
            protocol: meta.protocol,
            domain: meta.domain.to_string(),
            qtype: qtype_to_string(meta.qtype),
            outcome,
            matched_rule,
            matched_list,
            upstream: upstream.map(str::to_string),
            elapsed_us,
            rcode: rcode.to_string(),
            answers: answers.to_vec(),
        };
        if tx.try_send(event).is_err() {
            self.log_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[inline]
fn qtype_to_string(qtype: RecordType) -> String {
    let s = match qtype {
        RecordType::A => "A",
        RecordType::AAAA => "AAAA",
        RecordType::HTTPS => "HTTPS",
        RecordType::SVCB => "SVCB",
        RecordType::PTR => "PTR",
        RecordType::TXT => "TXT",
        RecordType::CNAME => "CNAME",
        RecordType::MX => "MX",
        RecordType::NS => "NS",
        RecordType::SOA => "SOA",
        RecordType::SRV => "SRV",
        RecordType::ANY => "ANY",
        _ => return qtype.to_string(),
    };
    s.to_string()
}

struct RefreshGuard {
    cache: Arc<DnsCache>,
    key: CacheKey,
    inserted: bool,
}

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        if !self.inserted {
            self.cache.clear_refresh_inflight(&self.key);
        }
    }
}

pub(crate) fn cache_upstream_response(cache: &DnsCache, key: CacheKey, resp_bytes: &[u8]) -> bool {
    let Ok(msg) = Message::from_vec(resp_bytes) else {
        return false;
    };
    cache_upstream_response_msg(cache, key, resp_bytes, &msg)
}

pub(crate) fn cache_upstream_response_msg(
    cache: &DnsCache,
    key: CacheKey,
    resp_bytes: &[u8],
    msg: &Message,
) -> bool {
    if let Some(ttl) = compute_response_cache_ttl(msg) {
        cache.insert_with_msg(key, resp_bytes.to_vec(), msg, ttl);
        true
    } else {
        false
    }
}

impl DnsPipeline {
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(crate) async fn run_singleflight_leader(
        &self,
        guard: FlightGuard<CacheKey, (Arc<[u8]>, Arc<str>)>,
        request: &Message,
        raw_query: &[u8],
        upstream_query: &[u8],
        meta: &LogMeta,
        policy: Option<&ResolvedClientPolicy>,
        route: &ResolvedUpstreamRoute,
        cache_key: CacheKey,
        base_flags: PolicyFlags,
        flags: PolicyFlags,
        global_ecs: &EcsConfig,
        query_budget: Duration,
    ) -> std::result::Result<(Vec<u8>, String, Option<Message>), Result<Vec<u8>>> {
        let exchange_res = match tokio::time::timeout(
            query_budget,
            self.execute_route_exchange(
                route,
                request,
                raw_query,
                upstream_query,
                meta,
                base_flags,
                flags,
                global_ecs,
            ),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => Err(ExchangeError::UpstreamFailed(
                "upstream query deadline exceeded".to_string(),
            )),
        };

        match exchange_res {
            Ok((resp_bytes, upstream_label)) => {
                let parsed = Message::from_vec(&resp_bytes).ok();
                let rebinding_hit = !flags.blocking_disabled
                    && !flags.explicitly_allowed
                    && flags.dns_rebinding_on
                    && parsed.as_ref().is_some_and(contains_rebinding_ip_msg);
                let cname_hit = if !flags.blocking_disabled
                    && !flags.explicitly_allowed
                    && flags.cname_cloaking_on
                    && let Some(ref msg) = parsed
                {
                    match self.check_cname_cloaking_msg(
                        policy,
                        meta,
                        request,
                        msg,
                        flags.block_mode,
                    ) {
                        Ok(hit) => hit.is_some(),
                        Err(err) => return Err(Err(err)),
                    }
                } else {
                    false
                };
                if !(rebinding_hit || cname_hit || flags.dnssec_on && flags.client_cd)
                    && let Some(ref msg) = parsed
                {
                    if self.aggressive_nsec_enabled.load(Ordering::Relaxed)
                        && !flags.client_cd
                        && upstream_label != crate::local_root::LOCAL_ROOT_UPSTREAM_LABEL
                        && upstream_label != crate::nsec_cache::NSEC_CACHE_UPSTREAM_LABEL
                    {
                        self.nsec_cache.ingest_validated_message(msg);
                    }
                    let cache = self.cache.load();
                    let _ = cache_upstream_response_msg(&cache, cache_key, &resp_bytes, msg);
                }
                guard.complete(Ok((
                    Arc::from(resp_bytes.as_slice()),
                    Arc::from(upstream_label.as_str()),
                )));
                Ok((resp_bytes, upstream_label, parsed))
            }
            Err(ExchangeError::DnssecBogus(label)) => {
                guard.complete(Err(format!("dnssec:bogus:{label}")));
                self.emit_log(
                    meta,
                    QueryOutcome::Error,
                    Some("dnssec:bogus".to_string()),
                    Some("dnssec".to_string()),
                    Some(label),
                    "SERVFAIL",
                    Vec::new(),
                );
                let resp = build_error_response(request, ResponseCode::ServFail).map(|bytes| {
                    self.maybe_attach_ede(
                        request,
                        bytes,
                        EDE_DNSSEC_BOGUS,
                        Some("DNSSEC validation failed"),
                    )
                });
                Err(resp)
            }
            Err(ExchangeError::UpstreamFailed(err)) => self.handle_upstream_failed_with_ede(
                guard,
                request,
                meta,
                &cache_key,
                err,
                EDE_NO_REACHABLE_AUTHORITY,
                "All upstream servers failed",
            ),
            Err(ExchangeError::UpstreamFailedWithEde {
                message,
                ede_code,
                ede_text,
            }) => self.handle_upstream_failed_with_ede(
                guard, request, meta, &cache_key, message, ede_code, &ede_text,
            ),
        }
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn handle_upstream_failed_with_ede(
        &self,
        guard: FlightGuard<CacheKey, (Arc<[u8]>, Arc<str>)>,
        request: &Message,
        meta: &LogMeta,
        cache_key: &CacheKey,
        err: String,
        ede_code: u16,
        ede_text: &str,
    ) -> std::result::Result<(Vec<u8>, String, Option<Message>), Result<Vec<u8>>> {
        if self.serve_stale_enabled.load(Ordering::Relaxed)
            && let Some(stale_bytes) = self.cache.load().get_stale_fallback(cache_key, request.id)
        {
            tracing::warn!(domain = %meta.domain, error = %err, "all upstreams failed; serving RFC 8767 stale answer");
            let resp_with_ede = self.maybe_attach_ede(
                request,
                stale_bytes,
                EDE_STALE_ANSWER,
                Some("Stale answer served after upstream failure"),
            );
            let parsed = Message::from_vec(&resp_with_ede).ok();
            guard.complete(Ok((
                Arc::from(resp_with_ede.as_slice()),
                Arc::from("cache:stale"),
            )));
            return Ok((resp_with_ede, "cache:stale".to_string(), parsed));
        }
        tracing::warn!(domain = %meta.domain, error = %err, "all upstreams failed");
        guard.complete(Err(err));
        self.emit_log(
            meta,
            QueryOutcome::Error,
            None,
            None,
            None,
            "SERVFAIL",
            Vec::new(),
        );
        let resp = build_error_response(request, ResponseCode::ServFail)
            .map(|bytes| self.maybe_attach_ede(request, bytes, ede_code, Some(ede_text)));
        Err(resp)
    }

    pub(crate) async fn await_singleflight_follower(
        &self,
        request: &Message,
        meta: &LogMeta,
        rx: FlightReceiver<(Arc<[u8]>, Arc<str>)>,
        query_budget: Duration,
    ) -> std::result::Result<(Vec<u8>, String, Option<Message>), Result<Vec<u8>>> {
        let wait_budget = query_budget.saturating_add(Duration::from_secs(1));
        let wait_res = match tokio::time::timeout(wait_budget, wait_follower(rx)).await {
            Ok(res) => res,
            Err(_) => Err("singleflight wait deadline exceeded".to_string()),
        };
        match wait_res {
            Ok((bytes_arc, label_arc)) => {
                let mut bytes = bytes_arc.to_vec();
                patch_tx_id(&mut bytes, request.id);
                let parsed = Message::from_vec(&bytes).ok();
                Ok((bytes, label_arc.to_string(), parsed))
            }
            Err(err_msg) => {
                let (matched_rule, matched_list, upstream_opt) =
                    if let Some(label) = err_msg.strip_prefix("dnssec:bogus:") {
                        (
                            Some("dnssec:bogus".to_string()),
                            Some("dnssec".to_string()),
                            Some(label.to_string()),
                        )
                    } else {
                        (None, None, None)
                    };
                self.emit_log(
                    meta,
                    QueryOutcome::Error,
                    matched_rule,
                    matched_list,
                    upstream_opt,
                    "SERVFAIL",
                    Vec::new(),
                );
                Err(build_error_response(request, ResponseCode::ServFail))
            }
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(crate) async fn try_serve_from_cache(
        &self,
        request: &Message,
        raw_query: &[u8],
        meta: &LogMeta,
        policy: Option<&ResolvedClientPolicy>,
        upstream: &Arc<UpstreamPool>,
        use_recursor: bool,
        cache_key: &CacheKey,
        decision: &FilterDecision,
        flags: PolicyFlags,
    ) -> Result<Option<Vec<u8>>> {
        let cache = self.cache.load();
        let mut wire_bytes = Vec::new();
        let Some((entry, _is_stale, needs_refresh)) =
            cache.get_entry_into(cache_key, request.id, &mut wire_bytes)
        else {
            return Ok(None);
        };

        if needs_refresh {
            let refresh_wire = Self::build_upstream_query(
                request,
                raw_query,
                cache_key.ecs_subnet,
                flags.dnssec_on,
            );
            let recursor = if use_recursor {
                self.recursor.load_full()
            } else {
                None
            };
            self.spawn_background_refresh(
                Arc::clone(upstream),
                recursor,
                refresh_wire,
                cache_key.clone(),
                flags.dnssec_on,
                flags.client_wants_do,
            );
        }

        if !flags.blocking_disabled
            && !flags.explicitly_allowed
            && flags.dns_rebinding_on
            && entry.has_rebinding_ip
        {
            let (blocked_bytes, rcode) =
                build_blocked_response(request, meta.qtype, flags.block_mode)?;
            let blocked_bytes = self.maybe_attach_ede(
                request,
                blocked_bytes,
                EDE_PROHIBITED,
                Some("DNS rebinding protection"),
            );
            self.emit_log(
                meta,
                QueryOutcome::Blocked,
                Some("security:dns-rebinding".to_string()),
                Some("security".to_string()),
                Some("cache".to_string()),
                rcode,
                blocked_answer_summaries(flags.block_mode, meta.qtype),
            );
            return Ok(Some(blocked_bytes));
        }

        if !flags.blocking_disabled
            && !flags.explicitly_allowed
            && flags.cname_cloaking_on
            && !entry.cname_targets.is_empty()
        {
            let empty_tags: &[String] = &[];
            for target in &entry.cname_targets {
                let ctx = FilterQueryContext {
                    domain: target,
                    qtype: Some(meta.qtype),
                    client_ip: Some(meta.client_addr.ip()),
                    client_id: meta.client_id.as_deref(),
                    client_name: meta.client_name.as_deref(),
                    client_tags: policy.map_or(empty_tags, |p| p.tags.as_slice()),
                };
                let dec = ClientRegistry::evaluate_domain_with_context(policy, &self.filter, &ctx);
                if dec.action == FilterAction::Block {
                    let (bytes, rcode) =
                        build_blocked_response(request, meta.qtype, flags.block_mode)?;
                    let rule = dec
                        .matched_rule
                        .unwrap_or_else(|| format!("cname:{target}"));
                    self.emit_log(
                        meta,
                        QueryOutcome::Blocked,
                        Some(rule),
                        dec.matched_list,
                        Some("cache".to_string()),
                        rcode,
                        blocked_answer_summaries(flags.block_mode, meta.qtype),
                    );
                    return Ok(Some(bytes));
                }
            }
        }

        let needs_post_parse = flags.cf_cdn_on
            || flags.svcb_strip_ech
            || flags.svcb_strip_hints
            || (flags.dns64_on && meta.qtype == RecordType::AAAA);
        if !needs_post_parse {
            self.emit_log(
                meta,
                QueryOutcome::Cached,
                decision.matched_rule.clone(),
                decision.matched_list.clone(),
                Some("cache".to_string()),
                entry.rcode_str,
                entry.answer_summaries.to_vec(),
            );
            return Ok(Some(wire_bytes));
        }

        let parsed_hit = Message::from_vec(&wire_bytes).ok();
        let resp = self
            .post_process_and_log(
                request,
                meta,
                upstream,
                use_recursor,
                flags,
                wire_bytes,
                parsed_hit,
                QueryOutcome::Cached,
                decision.matched_rule.clone(),
                decision.matched_list.clone(),
                "cache".to_string(),
            )
            .await?;
        Ok(Some(resp))
    }
}
