use std::fmt::Write as _;
use std::time::Duration;

use aws_lc_rs::{digest, hmac};
use chrono::Utc;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use serde_json::Value;

const CLOUDFLARE_API_BASE: &str = "https://api.cloudflare.com/client/v4";
const DNSPOD_ENDPOINT: &str = "https://dnspod.tencentcloudapi.com";
const DNSPOD_HOST: &str = "dnspod.tencentcloudapi.com";
const DNSPOD_SERVICE: &str = "dnspod";
const DNSPOD_VERSION: &str = "2021-03-23";
const API_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dns01RecordHandle {
    Cloudflare { zone_id: String, record_id: String },
    Dnspod { domain: String, record_id: u64 },
}

#[derive(Debug, Clone)]
pub enum Dns01Provider {
    Cloudflare(CloudflareDns01),
    Dnspod(DnspodDns01),
}

impl Dns01Provider {
    pub async fn create_txt(&self, fqdn: &str, value: &str) -> Result<Dns01RecordHandle, String> {
        match self {
            Self::Cloudflare(cf) => cf.create_txt(fqdn, value).await,
            Self::Dnspod(dp) => dp.create_txt(fqdn, value).await,
        }
    }

    pub async fn delete_txt(&self, handle: &Dns01RecordHandle) -> Result<(), String> {
        match (self, handle) {
            (Self::Cloudflare(cf), Dns01RecordHandle::Cloudflare { zone_id, record_id }) => {
                cf.delete_txt(zone_id, record_id).await
            }
            (Self::Dnspod(dp), Dns01RecordHandle::Dnspod { domain, record_id }) => {
                dp.delete_txt(domain, *record_id).await
            }
            _ => Err("DNS-01 provider/handle mismatch".to_string()),
        }
    }
}

pub fn clean_challenge_fqdn(identifier: &str) -> String {
    let clean = identifier
        .trim()
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    format!("_acme-challenge.{clean}")
}

fn candidate_parent_domains(domain: &str) -> Vec<&str> {
    let trimmed = domain.trim_end_matches('.');
    let mut out = Vec::new();
    let mut current = trimmed;
    loop {
        if current.is_empty() {
            break;
        }
        out.push(current);
        let Some((_, rest)) = current.split_once('.') else {
            break;
        };
        if !rest.contains('.') {
            break;
        }
        current = rest;
    }
    out
}

fn build_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(API_TIMEOUT)
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))
}

#[derive(Debug, Clone)]
pub struct CloudflareDns01 {
    api_base: String,
    api_token: String,
    zone_id: Option<String>,
    client: reqwest::Client,
}

impl CloudflareDns01 {
    pub fn new(api_token: &str, zone_id: Option<String>) -> Result<Self, String> {
        Self::with_base(CLOUDFLARE_API_BASE, api_token, zone_id)
    }

    pub fn with_base(
        api_base: &str,
        api_token: &str,
        zone_id: Option<String>,
    ) -> Result<Self, String> {
        let token = api_token.trim().to_string();
        if token.is_empty() {
            return Err("Cloudflare API token is required".to_string());
        }
        let zone = zone_id
            .map(|z| z.trim().to_string())
            .filter(|z| !z.is_empty());
        Ok(Self {
            api_base: api_base.trim_end_matches('/').to_string(),
            api_token: token,
            zone_id: zone,
            client: build_http_client()?,
        })
    }

    async fn resolve_zone_id(&self, clean_ident: &str) -> Result<String, String> {
        if let Some(zone_id) = &self.zone_id {
            return Ok(zone_id.clone());
        }
        for candidate in candidate_parent_domains(clean_ident) {
            let url = format!("{}/zones?name={candidate}&status=active", self.api_base);
            let resp = self
                .client
                .get(&url)
                .header(AUTHORIZATION, format!("Bearer {}", self.api_token))
                .send()
                .await
                .map_err(|e| format!("Cloudflare zone lookup failed: {e}"))?;
            let status = resp.status();
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| format!("Cloudflare zone response read failed: {e}"))?;
            let json: Value = serde_json::from_slice(&bytes)
                .map_err(|e| format!("Cloudflare zone response JSON error ({status}): {e}"))?;
            if json.get("success").and_then(Value::as_bool) == Some(true)
                && let Some(id) = json
                    .get("result")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(|item| item.get("id"))
                    .and_then(Value::as_str)
            {
                return Ok(id.to_string());
            }
        }
        Err(format!(
            "Cloudflare zone not found for domain '{clean_ident}'"
        ))
    }

    pub async fn create_txt(&self, fqdn: &str, value: &str) -> Result<Dns01RecordHandle, String> {
        let clean_ident = fqdn.strip_prefix("_acme-challenge.").unwrap_or(fqdn);
        let zone_id = self.resolve_zone_id(clean_ident).await?;
        let url = format!("{}/zones/{zone_id}/dns_records", self.api_base);
        let body = serde_json::json!({
            "type": "TXT",
            "name": fqdn,
            "content": value,
            "ttl": 60,
        });
        let payload = serde_json::to_vec(&body)
            .map_err(|e| format!("Cloudflare request serialize failed: {e}"))?;
        let resp = self
            .client
            .post(&url)
            .header(AUTHORIZATION, format!("Bearer {}", self.api_token))
            .header(CONTENT_TYPE, "application/json")
            .body(payload)
            .send()
            .await
            .map_err(|e| format!("Cloudflare CreateRecord request failed: {e}"))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("Cloudflare CreateRecord read failed: {e}"))?;
        let json: Value = serde_json::from_slice(&bytes)
            .map_err(|e| format!("Cloudflare CreateRecord JSON error ({status}): {e}"))?;
        if json.get("success").and_then(Value::as_bool) != Some(true) {
            if let Ok(Some(existing_id)) = self.find_existing_txt(&zone_id, fqdn, value).await {
                return Ok(Dns01RecordHandle::Cloudflare {
                    zone_id,
                    record_id: existing_id,
                });
            }
            let msg = json
                .get("errors")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|err| err.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("unknown Cloudflare error");
            return Err(format!("Cloudflare CreateRecord failed ({status}): {msg}"));
        }
        let record_id = json
            .get("result")
            .and_then(|r| r.get("id"))
            .and_then(Value::as_str)
            .ok_or_else(|| "Cloudflare CreateRecord missing result.id".to_string())?
            .to_string();
        Ok(Dns01RecordHandle::Cloudflare { zone_id, record_id })
    }

    async fn find_existing_txt(
        &self,
        zone_id: &str,
        fqdn: &str,
        value: &str,
    ) -> Result<Option<String>, String> {
        let url = format!(
            "{}/zones/{zone_id}/dns_records?type=TXT&name={fqdn}",
            self.api_base
        );
        let resp = self
            .client
            .get(&url)
            .header(AUTHORIZATION, format!("Bearer {}", self.api_token))
            .send()
            .await
            .map_err(|e| format!("Cloudflare list TXT failed: {e}"))?;
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("Cloudflare list TXT read failed: {e}"))?;
        let json: Value = serde_json::from_slice(&bytes)
            .map_err(|e| format!("Cloudflare list TXT JSON error: {e}"))?;
        if json.get("success").and_then(Value::as_bool) != Some(true) {
            return Ok(None);
        }
        let found = json
            .get("result")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter().find_map(|item| {
                    let content = item.get("content").and_then(Value::as_str)?;
                    let id = item.get("id").and_then(Value::as_str)?;
                    (content == value).then(|| id.to_string())
                })
            });
        Ok(found)
    }

    pub async fn delete_txt(&self, zone_id: &str, record_id: &str) -> Result<(), String> {
        let url = format!("{}/zones/{zone_id}/dns_records/{record_id}", self.api_base);
        let resp = self
            .client
            .delete(&url)
            .header(AUTHORIZATION, format!("Bearer {}", self.api_token))
            .send()
            .await
            .map_err(|e| format!("Cloudflare DeleteRecord request failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            return Err(format!("Cloudflare DeleteRecord failed ({status})"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct DnspodDns01 {
    endpoint: String,
    host: String,
    secret_id: String,
    secret_key: String,
    client: reqwest::Client,
}

impl DnspodDns01 {
    pub fn new(secret_id: &str, secret_key: &str) -> Result<Self, String> {
        Self::with_endpoint(
            DNSPOD_ENDPOINT.to_string(),
            DNSPOD_HOST.to_string(),
            secret_id,
            secret_key,
        )
    }

    pub fn with_endpoint(
        endpoint: String,
        host: String,
        secret_id: &str,
        secret_key: &str,
    ) -> Result<Self, String> {
        let id = secret_id.trim().to_string();
        let key = secret_key.trim().to_string();
        if id.is_empty() || key.is_empty() {
            return Err("Tencent Cloud DNSPod SecretId and SecretKey are required".to_string());
        }
        Ok(Self {
            endpoint,
            host,
            secret_id: id,
            secret_key: key,
            client: build_http_client()?,
        })
    }

    fn sign_tc3(&self, action: &str, payload: &str, timestamp: i64, date: &str) -> String {
        let action_lower = action.to_ascii_lowercase();
        let canonical_headers = format!(
            "content-type:application/json; charset=utf-8\nhost:{}\nx-tc-action:{action_lower}\n",
            self.host
        );
        let signed_headers = "content-type;host;x-tc-action";
        let hashed_payload = sha256_hex(payload.as_bytes());
        let canonical_request =
            format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{hashed_payload}");

        let credential_scope = format!("{date}/{DNSPOD_SERVICE}/tc3_request");
        let hashed_canonical = sha256_hex(canonical_request.as_bytes());
        let string_to_sign =
            format!("TC3-HMAC-SHA256\n{timestamp}\n{credential_scope}\n{hashed_canonical}");

        let tc3_key = format!("TC3{}", self.secret_key);
        let secret_date = hmac_sha256(tc3_key.as_bytes(), date.as_bytes());
        let secret_service = hmac_sha256(&secret_date, DNSPOD_SERVICE.as_bytes());
        let secret_signing = hmac_sha256(&secret_service, b"tc3_request");
        let signature = hex_encode(&hmac_sha256(&secret_signing, string_to_sign.as_bytes()));

        format!(
            "TC3-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.secret_id
        )
    }

    async fn post_action(&self, action: &str, body: &Value) -> Result<Value, String> {
        let payload =
            serde_json::to_string(body).map_err(|e| format!("DNSPod serialize failed: {e}"))?;
        let now = Utc::now();
        let timestamp = now.timestamp();
        let date = now.format("%Y-%m-%d").to_string();
        let auth = self.sign_tc3(action, &payload, timestamp, &date);

        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&auth).map_err(|e| format!("invalid auth header: {e}"))?,
        );
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        headers.insert(
            "X-TC-Action",
            HeaderValue::from_str(action).map_err(|e| format!("invalid action header: {e}"))?,
        );
        headers.insert("X-TC-Version", HeaderValue::from_static(DNSPOD_VERSION));
        headers.insert(
            "X-TC-Timestamp",
            HeaderValue::from_str(&timestamp.to_string())
                .map_err(|e| format!("invalid timestamp header: {e}"))?,
        );

        let resp = self
            .client
            .post(&self.endpoint)
            .headers(headers)
            .body(payload)
            .send()
            .await
            .map_err(|e| format!("DNSPod {action} request failed: {e}"))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("DNSPod {action} read failed: {e}"))?;
        let json: Value = serde_json::from_slice(&bytes)
            .map_err(|e| format!("DNSPod {action} JSON error ({status}): {e}"))?;
        let response = json
            .get("Response")
            .ok_or_else(|| format!("DNSPod {action} missing Response field"))?;
        if let Some(err) = response.get("Error") {
            let code = err.get("Code").and_then(Value::as_str).unwrap_or("Unknown");
            let msg = err
                .get("Message")
                .and_then(Value::as_str)
                .unwrap_or("unknown error");
            return Err(format!("DNSPod {action} error ({code}): {msg}"));
        }
        Ok(response.clone())
    }

    async fn resolve_domain(&self, clean_ident: &str) -> Result<String, String> {
        for candidate in candidate_parent_domains(clean_ident) {
            let body = serde_json::json!({ "Domain": candidate });
            if self.post_action("DescribeDomain", &body).await.is_ok() {
                return Ok(candidate.to_string());
            }
        }
        Err(format!(
            "DNSPod domain not found in account for '{clean_ident}'"
        ))
    }

    pub async fn create_txt(&self, fqdn: &str, value: &str) -> Result<Dns01RecordHandle, String> {
        let clean_ident = fqdn.strip_prefix("_acme-challenge.").unwrap_or(fqdn);
        let domain = self.resolve_domain(clean_ident).await?;
        let suffix = format!(".{domain}");
        let sub_domain = fqdn.strip_suffix(&suffix).unwrap_or("_acme-challenge");
        let body = serde_json::json!({
            "Domain": domain,
            "SubDomain": sub_domain,
            "RecordType": "TXT",
            "RecordLine": "默认",
            "Value": value,
            "TTL": 600,
        });
        let resp = match self.post_action("CreateRecord", &body).await {
            Ok(resp) => resp,
            Err(orig_err) => {
                if let Ok(Some(existing_id)) =
                    self.find_existing_txt(&domain, sub_domain, value).await
                {
                    return Ok(Dns01RecordHandle::Dnspod {
                        domain,
                        record_id: existing_id,
                    });
                }
                return Err(orig_err);
            }
        };
        let record_id = resp
            .get("RecordId")
            .and_then(Value::as_u64)
            .ok_or_else(|| "DNSPod CreateRecord missing RecordId".to_string())?;
        Ok(Dns01RecordHandle::Dnspod { domain, record_id })
    }

    async fn find_existing_txt(
        &self,
        domain: &str,
        sub_domain: &str,
        value: &str,
    ) -> Result<Option<u64>, String> {
        let body = serde_json::json!({
            "Domain": domain,
            "Subdomain": sub_domain,
            "RecordType": "TXT",
        });
        let resp = self.post_action("DescribeRecordList", &body).await?;
        let found = resp
            .get("RecordList")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter().find_map(|item| {
                    let item_val = item.get("Value").and_then(Value::as_str)?;
                    let id = item.get("RecordId").and_then(Value::as_u64)?;
                    (item_val == value).then_some(id)
                })
            });
        Ok(found)
    }

    pub async fn delete_txt(&self, domain: &str, record_id: u64) -> Result<(), String> {
        let body = serde_json::json!({
            "Domain": domain,
            "RecordId": record_id,
        });
        let _ = self.post_action("DeleteRecord", &body).await?;
        Ok(())
    }
}

pub async fn wait_for_txt_propagation(fqdn: &str, expected: &str, timeout: Duration) {
    let Ok(client) = build_http_client() else {
        tokio::time::sleep(Duration::from_secs(5)).await;
        return;
    };
    let deadline = tokio::time::Instant::now() + timeout;
    let urls = [
        format!("https://cloudflare-dns.com/dns-query?name={fqdn}&type=TXT"),
        format!("https://dns.alidns.com/resolve?name={fqdn}&type=16"),
    ];

    loop {
        for url in &urls {
            if let Ok(resp) = client
                .get(url)
                .header("Accept", "application/dns-json")
                .send()
                .await
                && let Ok(bytes) = resp.bytes().await
                && let Ok(json) = serde_json::from_slice::<Value>(&bytes)
                && has_txt_value(&json, expected)
            {
                return;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            tracing::warn!(
                fqdn,
                "ACME DNS-01 TXT propagation check timed out; proceeding with validation"
            );
            return;
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

fn has_txt_value(json: &Value, expected: &str) -> bool {
    json.get("Answer")
        .and_then(Value::as_array)
        .is_some_and(|answers| {
            answers.iter().any(|ans| {
                ans.get("data")
                    .and_then(Value::as_str)
                    .is_some_and(|data| data.trim().trim_matches('"') == expected)
            })
        })
}

fn sha256_hex(data: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, data);
    hex_encode(d.as_ref())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&signing_key, data).as_ref().to_vec()
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clean_challenge_fqdn_and_parent_domains() {
        assert_eq!(
            clean_challenge_fqdn("*.Example.COM."),
            "_acme-challenge.example.com"
        );
        assert_eq!(
            clean_challenge_fqdn("dns.example.com"),
            "_acme-challenge.dns.example.com"
        );
        assert_eq!(
            candidate_parent_domains("a.b.example.com"),
            vec!["a.b.example.com", "b.example.com", "example.com"]
        );
    }

    #[test]
    fn test_tc3_signature_format() {
        let dp = DnspodDns01::new("AKIDtest", "SecretKeyTest").unwrap();
        let auth = dp.sign_tc3(
            "CreateRecord",
            r#"{"Domain":"example.com"}"#,
            1_700_000_000,
            "2023-11-14",
        );
        assert!(auth.starts_with(
            "TC3-HMAC-SHA256 Credential=AKIDtest/2023-11-14/dnspod/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature="
        ));
        let sig = auth.rsplit("Signature=").next().unwrap();
        assert_eq!(sig.len(), 64);
    }

    #[tokio::test]
    async fn test_cloudflare_create_and_delete_txt_mock() {
        use axum::extract::{Path, Query};
        use axum::http::{HeaderMap as AxumHeaders, StatusCode};
        use axum::routing::{delete, get, post};
        use axum::{Json, Router};
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};

        let created = Arc::new(Mutex::new(Vec::<Value>::new()));
        let deleted = Arc::new(Mutex::new(Vec::<String>::new()));
        let created_c = Arc::clone(&created);
        let deleted_c = Arc::clone(&deleted);

        let app = Router::new()
            .route(
                "/zones",
                get(
                    |Query(q): Query<HashMap<String, String>>, headers: AxumHeaders| async move {
                        assert_eq!(
                            headers.get("authorization").and_then(|v| v.to_str().ok()),
                            Some("Bearer cf-tok-123")
                        );
                        if q.get("name").map(String::as_str) == Some("example.com") {
                            Json(serde_json::json!({
                                "success": true,
                                "result": [{ "id": "zone-xyz" }]
                            }))
                        } else {
                            Json(serde_json::json!({ "success": true, "result": [] }))
                        }
                    },
                ),
            )
            .route(
                "/zones/{zone_id}/dns_records",
                post(
                    move |Path(zone_id): Path<String>, Json(body): Json<Value>| {
                        let created_c = Arc::clone(&created_c);
                        async move {
                            assert_eq!(zone_id, "zone-xyz");
                            created_c.lock().unwrap().push(body);
                            Json(serde_json::json!({
                                "success": true,
                                "result": { "id": "rec-999" }
                            }))
                        }
                    },
                ),
            )
            .route(
                "/zones/{zone_id}/dns_records/{record_id}",
                delete(move |Path((zone_id, record_id)): Path<(String, String)>| {
                    let deleted_c = Arc::clone(&deleted_c);
                    async move {
                        assert_eq!(zone_id, "zone-xyz");
                        deleted_c.lock().unwrap().push(record_id);
                        (StatusCode::OK, Json(serde_json::json!({ "success": true })))
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cf = CloudflareDns01::with_base(&format!("http://{addr}"), "cf-tok-123", None).unwrap();
        let fqdn = clean_challenge_fqdn("*.sub.example.com");
        let handle = cf.create_txt(&fqdn, "txt-val-1").await.unwrap();
        assert_eq!(
            handle,
            Dns01RecordHandle::Cloudflare {
                zone_id: "zone-xyz".to_string(),
                record_id: "rec-999".to_string(),
            }
        );
        {
            let guard = created.lock().unwrap();
            assert_eq!(guard.len(), 1);
            assert_eq!(guard[0]["name"], "_acme-challenge.sub.example.com");
            assert_eq!(guard[0]["content"], "txt-val-1");
        }
        cf.delete_txt("zone-xyz", "rec-999").await.unwrap();
        assert_eq!(deleted.lock().unwrap().as_slice(), &["rec-999"]);
    }

    #[tokio::test]
    async fn test_dnspod_create_and_delete_txt_mock() {
        use axum::http::HeaderMap as AxumHeaders;
        use axum::routing::post;
        use axum::{Json, Router};
        use std::sync::{Arc, Mutex};

        let actions = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
        let actions_c = Arc::clone(&actions);

        let app = Router::new().route(
            "/",
            post(move |headers: AxumHeaders, Json(body): Json<Value>| {
                let actions_c = Arc::clone(&actions_c);
                async move {
                    let action = headers
                        .get("x-tc-action")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    assert!(auth.starts_with("TC3-HMAC-SHA256 Credential=AKIDmock/"));
                    actions_c.lock().unwrap().push((action.clone(), body.clone()));
                    match action.as_str() {
                        "DescribeDomain" => {
                            if body["Domain"] == "example.com" {
                                Json(serde_json::json!({
                                    "Response": { "DomainInfo": { "Domain": "example.com" } }
                                }))
                            } else {
                                Json(serde_json::json!({
                                    "Response": { "Error": { "Code": "InvalidParameter.DomainNotExist", "Message": "not found" } }
                                }))
                            }
                        }
                        "CreateRecord" => Json(serde_json::json!({
                            "Response": { "RecordId": 424_242 }
                        })),
                        "DeleteRecord" => Json(serde_json::json!({
                            "Response": { "RequestId": "req-1" }
                        })),
                        _ => Json(serde_json::json!({
                            "Response": { "Error": { "Code": "UnsupportedOperation", "Message": "bad" } }
                        })),
                    }
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dp = DnspodDns01::with_endpoint(
            format!("http://{addr}/"),
            addr.to_string(),
            "AKIDmock",
            "SecretMock",
        )
        .unwrap();
        let fqdn = clean_challenge_fqdn("dns.example.com");
        let handle = dp.create_txt(&fqdn, "txt-val-dp").await.unwrap();
        assert_eq!(
            handle,
            Dns01RecordHandle::Dnspod {
                domain: "example.com".to_string(),
                record_id: 424_242,
            }
        );
        dp.delete_txt("example.com", 424_242).await.unwrap();

        let recorded = actions.lock().unwrap();
        let create_call = recorded
            .iter()
            .find(|(act, _)| act == "CreateRecord")
            .unwrap();
        assert_eq!(create_call.1["Domain"], "example.com");
        assert_eq!(create_call.1["SubDomain"], "_acme-challenge.dns");
        assert_eq!(create_call.1["RecordType"], "TXT");
        assert_eq!(create_call.1["Value"], "txt-val-dp");
    }

    #[tokio::test]
    async fn test_cloudflare_and_dnspod_reuse_existing_txt_mock() {
        use axum::extract::{Path, Query};
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use std::collections::HashMap;

        let cf_app = Router::new()
            .route(
                "/zones/{zone_id}/dns_records",
                post(|Path(_zone_id): Path<String>| async {
                    Json(serde_json::json!({
                        "success": false,
                        "errors": [{ "code": 81058, "message": "An identical record already exists." }]
                    }))
                }),
            )
            .route(
                "/zones/{zone_id}/dns_records",
                get(|Query(q): Query<HashMap<String, String>>| async move {
                    assert_eq!(q.get("type").map(String::as_str), Some("TXT"));
                    Json(serde_json::json!({
                        "success": true,
                        "result": [
                            { "id": "rec-other", "content": "other" },
                            { "id": "rec-existing", "content": "same-txt-val" }
                        ]
                    }))
                }),
            );
        let cf_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cf_addr = cf_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(cf_listener, cf_app).await;
        });

        let cf = CloudflareDns01::with_base(
            &format!("http://{cf_addr}"),
            "cf-tok",
            Some("zone-1".to_string()),
        )
        .unwrap();
        let cf_handle = cf
            .create_txt("_acme-challenge.example.com", "same-txt-val")
            .await
            .unwrap();
        assert_eq!(
            cf_handle,
            Dns01RecordHandle::Cloudflare {
                zone_id: "zone-1".to_string(),
                record_id: "rec-existing".to_string(),
            }
        );

        let dp_app = Router::new().route(
            "/",
            post(|headers: axum::http::HeaderMap, Json(body): Json<Value>| async move {
                let action = headers
                    .get("x-tc-action")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                match action {
                    "DescribeDomain" => Json(serde_json::json!({
                        "Response": { "DomainInfo": { "Domain": body["Domain"] } }
                    })),
                    "CreateRecord" => Json(serde_json::json!({
                        "Response": { "Error": { "Code": "InvalidParameterValue.RecordExists", "Message": "record exists" } }
                    })),
                    "DescribeRecordList" => Json(serde_json::json!({
                        "Response": {
                            "RecordList": [
                                { "RecordId": 111_111, "Value": "other" },
                                { "RecordId": 888_888, "Value": "same-txt-val" }
                            ]
                        }
                    })),
                    _ => Json(serde_json::json!({ "Response": {} })),
                }
            }),
        );
        let dp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dp_addr = dp_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(dp_listener, dp_app).await;
        });

        let dp = DnspodDns01::with_endpoint(
            format!("http://{dp_addr}/"),
            dp_addr.to_string(),
            "AKIDmock",
            "SecretMock",
        )
        .unwrap();
        let dp_handle = dp
            .create_txt("_acme-challenge.example.com", "same-txt-val")
            .await
            .unwrap();
        assert_eq!(
            dp_handle,
            Dns01RecordHandle::Dnspod {
                domain: "example.com".to_string(),
                record_id: 888_888,
            }
        );
    }
}
