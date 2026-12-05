use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn test_read_response_bounded_rejects_oversized_chunked_stream() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut req_buf = [0_u8; 1024];
            let mut total = 0;
            while total < req_buf.len() {
                let Ok(n) = stream.read(&mut req_buf[total..]).await else {
                    break;
                };
                if n == 0 {
                    break;
                }
                total += n;
                if req_buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let header =
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n";
            let _ = stream.write_all(header.as_bytes()).await;
            let chunk = vec![b'a'; 2048];
            let chunk_hdr = format!("{:x}\r\n", chunk.len());
            for _ in 0..3 {
                let _ = stream.write_all(chunk_hdr.as_bytes()).await;
                let _ = stream.write_all(&chunk).await;
                let _ = stream.write_all(b"\r\n").await;
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
            let _ = stream.flush().await;
            let _ = done_rx.await;
        }
    });

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("http://{addr}/list.txt"))
        .send()
        .await
        .expect("send");
    let err = read_response_bounded(resp, 4096)
        .await
        .expect_err("chunked stream over 4096 bytes should fail");
    let _ = done_tx.send(());
    assert!(err.contains("exceeds"), "unexpected err: {err}");
}

#[tokio::test]
async fn test_ssrf_resolver_and_redirect_limit() {
    // SsrfSafeResolver rejects loopback/private resolution directly.
    let err = resolve_public_addrs("localhost")
        .await
        .expect_err("localhost must be blocked by SsrfSafeResolver");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

    // Redirect loop exceeds MAX_SUBSCRIPTION_REDIRECTS (5) and aborts cleanly.
    let app = axum::Router::new().route(
        "/loop",
        axum::routing::get(|| async { axum::response::Redirect::temporary("/loop") }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = build_subscription_http_client(true);
    let fetch_err =
        fetch_subscription_text_with_policy(&client, &format!("http://{addr}/loop"), true)
            .await
            .expect_err("redirect loop must fail");
    assert!(
        fetch_err.contains("Request failed"),
        "unexpected redirect error: {fetch_err}"
    );
}

#[test]
fn test_github_mirror_url() {
    assert_eq!(
        github_mirror_url(
            "https://raw.githubusercontent.com/Cats-Team/AdRules/main/dns.txt",
            GH_PROXY_PREFIX
        ),
        Some(
            "https://v6.gh-proxy.org/https://raw.githubusercontent.com/Cats-Team/AdRules/main/dns.txt"
                .to_string()
        )
    );
    assert_eq!(
        github_mirror_url(
            "https://github.com/StevenBlack/hosts/raw/master/hosts",
            "https://v6.gh-proxy.org"
        ),
        Some(
            "https://v6.gh-proxy.org/https://github.com/StevenBlack/hosts/raw/master/hosts"
                .to_string()
        )
    );
    assert_eq!(
        github_mirror_url(
            "https://v6.gh-proxy.org/https://raw.githubusercontent.com/a/b/c.txt",
            GH_PROXY_PREFIX
        ),
        None
    );
    assert_eq!(
        github_mirror_url(
            "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
            GH_PROXY_PREFIX
        ),
        None
    );
    assert_eq!(
        github_mirror_url("https://small.oisd.nl", GH_PROXY_PREFIX),
        None
    );

    let cn_order = ordered_github_candidates(
        "https://raw.githubusercontent.com/Cats-Team/AdRules/main/dns.txt",
        Some(GH_PROXY_PREFIX),
        true,
    );
    assert_eq!(
        cn_order,
        vec![
            (
                "https://v6.gh-proxy.org/https://raw.githubusercontent.com/Cats-Team/AdRules/main/dns.txt".to_string(),
                true
            ),
            (
                "https://raw.githubusercontent.com/Cats-Team/AdRules/main/dns.txt".to_string(),
                false
            ),
        ]
    );

    let default_order = ordered_github_candidates(
        "https://raw.githubusercontent.com/Cats-Team/AdRules/main/dns.txt",
        Some(GH_PROXY_PREFIX),
        false,
    );
    assert_eq!(
        default_order,
        vec![
            (
                "https://raw.githubusercontent.com/Cats-Team/AdRules/main/dns.txt".to_string(),
                false
            ),
            (
                "https://v6.gh-proxy.org/https://raw.githubusercontent.com/Cats-Team/AdRules/main/dns.txt".to_string(),
                true
            ),
        ]
    );
}

#[test]
fn test_subscription_progress_manager_lifecycle_and_drop_reset() {
    let mgr = SubscriptionProgressManager::new();
    assert!(!mgr.status_snapshot().active);
    assert_eq!(mgr.status_snapshot().phase, SubscriptionLoadPhase::Idle);

    {
        let _guard = mgr.begin_batch(3);
        mgr.begin_item(2, Some("sub-2"), "AdRules");
        mgr.update_download(1024, Some(2048), true);
        let snap = mgr.status_snapshot();
        assert!(snap.active);
        assert_eq!(snap.phase, SubscriptionLoadPhase::Downloading);
        assert_eq!(snap.current_id.as_deref(), Some("sub-2"));
        assert_eq!(snap.current_name.as_deref(), Some("AdRules"));
        assert_eq!(snap.current_index, 2);
        assert_eq!(snap.total_count, 3);
        assert_eq!(snap.downloaded_bytes, 1024);
        assert_eq!(snap.total_bytes, Some(2048));
        assert!(snap.using_mirror);

        mgr.set_phase(SubscriptionLoadPhase::Rebuilding);
        assert_eq!(
            mgr.status_snapshot().phase,
            SubscriptionLoadPhase::Rebuilding
        );
    }

    let after = mgr.status_snapshot();
    assert!(!after.active);
    assert_eq!(after.phase, SubscriptionLoadPhase::Idle);
    assert_eq!(after.downloaded_bytes, 0);
    assert!(!after.using_mirror);
}

#[tokio::test]
async fn test_fetch_subscription_progress_callback_reports_bytes() {
    let body = "||ads.example.com^\n||tracker.example.com^\n";
    let app = axum::Router::new().route(
        "/rules.txt",
        axum::routing::get(move || async move { body }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = build_subscription_http_client(true);
    let mut events = Vec::new();
    let text = fetch_subscription_with_fallback_and_progress(
        &client,
        &format!("http://{addr}/rules.txt"),
        true,
        None,
        |downloaded, total, using_mirror| {
            events.push((downloaded, total, using_mirror));
        },
    )
    .await
    .expect("fetch should succeed");

    assert_eq!(text, body);
    assert_ne!(events.len(), 0);
    let last = events.last().copied().unwrap();
    assert_eq!(last.0, body.len() as u64);
    assert_eq!(last.1, Some(body.len() as u64));
    assert!(!last.2);
}

#[tokio::test]
async fn test_fetch_subscription_retries_with_identity_on_decode_error() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let attempts = Arc::new(AtomicUsize::new(0));
    let saw_identity = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let attempts_srv = Arc::clone(&attempts);
    let saw_identity_srv = Arc::clone(&saw_identity);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let attempt = attempts_srv.fetch_add(1, Ordering::SeqCst);
            let mut req_buf = [0_u8; 2048];
            let mut total = 0;
            while total < req_buf.len() {
                let Ok(n) = stream.read(&mut req_buf[total..]).await else {
                    break;
                };
                if n == 0 {
                    break;
                }
                total += n;
                if req_buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let req_text = String::from_utf8_lossy(&req_buf[..total]).to_ascii_lowercase();
            if attempt == 0 {
                // Send invalid gzip payload to trigger reqwest Kind::Decode.
                let body = b"not-valid-gzip-stream";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(body).await;
                let _ = stream.shutdown().await;
            } else {
                if req_text.contains("accept-encoding: identity") {
                    saw_identity_srv.store(true, Ordering::SeqCst);
                }
                let body = b"||ads.example.com^\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(body).await;
                let _ = stream.shutdown().await;
                break;
            }
        }
    });

    let client = build_subscription_http_client(true);
    let text = fetch_subscription_with_fallback_and_progress(
        &client,
        &format!("http://{addr}/filter.txt"),
        true,
        None,
        |_, _, _| {},
    )
    .await
    .expect("retry with identity should succeed");

    assert_eq!(text, "||ads.example.com^\n");
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert!(
        saw_identity.load(Ordering::SeqCst),
        "second attempt should request Accept-Encoding: identity"
    );
}

#[tokio::test]
async fn test_fetch_subscription_error_includes_decode_source_chain() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut req_buf = [0_u8; 1024];
            let _ = stream.read(&mut req_buf).await;
            // Claim 100 bytes but close immediately after 5 bytes to trigger premature EOF.
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\nConnection: close\r\n\r\nhello";
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    let client = build_subscription_http_client(true);
    let err = fetch_subscription_with_fallback_and_progress(
        &client,
        &format!("http://{addr}/truncated.txt"),
        true,
        None,
        |_, _, _| {},
    )
    .await
    .expect_err("truncated body must fail after retries");

    assert!(
        err.starts_with("Failed to read response body: error decoding response body: "),
        "expected chained error cause, got: {err}"
    );
}
