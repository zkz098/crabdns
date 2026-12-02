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
