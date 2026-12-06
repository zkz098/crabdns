use std::time::Instant;

use super::*;
use crate::upstream_mux_pool::TCP_MAX_CONN_LIFETIME;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn test_exchange_doh_rejects_oversized_chunked_response() {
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
                if let Some(pos) = req_buf[..total].windows(4).position(|w| w == b"\r\n\r\n")
                    && total >= pos + 4 + 3
                {
                    break;
                }
            }
            let header = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n";
            let _ = stream.write_all(header.as_bytes()).await;
            // Two 40KB chunks exceed MAX_DOH_RESPONSE_BYTES (65,535) without Content-Length.
            let chunk_data = vec![b'A'; 40_000];
            let chunk_hdr = format!("{:x}\r\n", chunk_data.len());
            for _ in 0..2 {
                let _ = stream.write_all(chunk_hdr.as_bytes()).await;
                let _ = stream.write_all(&chunk_data).await;
                let _ = stream.write_all(b"\r\n").await;
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
            let _ = stream.flush().await;
            let _ = done_rx.await;
        }
    });

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .expect("client");
    let err = exchange_doh(&client, &format!("http://{addr}/dns-query"), &[0, 1, 2])
        .await
        .expect_err("oversized chunked DoH response must fail");
    let _ = done_tx.send(());
    assert!(err.to_string().contains("exceeds"), "unexpected err: {err}");
}

#[test]
fn test_conn_pool_enforces_max_lifetime_and_preserves_created_at() {
    let pool = ConnPool::default();
    let expired_created = Instant::now()
        .checked_sub(TCP_MAX_CONN_LIFETIME + Duration::from_secs(1))
        .expect("valid instant");
    pool.put_with_created(1_u32, expired_created);
    assert!(
        pool.pop_fresh().is_none(),
        "connection exceeding TCP_MAX_CONN_LIFETIME must be rejected"
    );

    let initial_created = Instant::now()
        .checked_sub(Duration::from_secs(10))
        .expect("valid instant");
    pool.put_with_created(42_u32, initial_created);
    let (val, popped_created) = pool.pop_fresh().expect("fresh entry");
    assert_eq!(val, 42);
    assert_eq!(popped_created, initial_created);
}

#[tokio::test]
async fn test_exchange_doh_retries_once_on_stale_pooled_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    tokio::spawn(async move {
        // Connection 1: serve first POST, keep-alive, then drop on second POST.
        if let Ok((mut s1, _)) = listener.accept().await {
            let mut buf = [0_u8; 1024];
            let _ = s1.read(&mut buf).await;
            let resp1 = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nok11";
            let _ = s1.write_all(resp1.as_bytes()).await;
            let _ = s1.flush().await;

            // Wait for the client to start sending the second request, then close abruptly.
            let mut one = [0_u8; 1];
            let _ = s1.read(&mut one).await;
            drop(s1);
        }

        // Connection 2: serve the retried second POST.
        if let Ok((mut s2, _)) = listener.accept().await {
            let mut buf = [0_u8; 1024];
            let _ = s2.read(&mut buf).await;
            let resp2 = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nok22";
            let _ = s2.write_all(resp2.as_bytes()).await;
            let _ = s2.flush().await;
        }
    });

    let client = build_doh_http_client(Duration::from_secs(2), None).expect("doh client");
    let url = format!("http://{addr}/dns-query");
    let r1 = exchange_doh(&client, &url, b"q1").await.expect("first DoH");
    assert_eq!(r1, b"ok11");

    let r2 = exchange_doh(&client, &url, b"q2")
        .await
        .expect("second DoH should recover via retry");
    assert_eq!(r2, b"ok22");
}
