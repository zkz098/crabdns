use std::collections::BTreeMap;
use std::sync::Arc;

use sigilup::UrlPolicy;
use sigilup::core::{ArtifactHasher, SecretKeyBundle};
use sigilup::manifest::{
    KeyPinFile, PlatformAsset, SignedManifest, UpdateManifest, current_platform_base,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;

async fn spawn_test_server(routes: Vec<(&'static str, Vec<u8>)>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let routes = Arc::new(routes);

    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let routes = Arc::clone(&routes);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body = routes
                    .iter()
                    .find(|(p, _)| *p == path)
                    .map(|(_, b)| b.as_slice());
                let resp = match body {
                    Some(bytes) => {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            bytes.len()
                        );
                        [hdr.as_bytes(), bytes].concat()
                    }
                    None => {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    }
                };
                let _ = socket.write_all(&resp).await;
            });
        }
    });

    format!("http://{addr}")
}

fn sign_test_manifest(
    sk: &SecretKeyBundle,
    version: &str,
    epoch: u64,
    asset_url: &str,
    fallback_urls: Vec<String>,
    artifact_bytes: &[u8],
) -> Vec<u8> {
    let key = format!("{}-portable", current_platform_base());
    let mut assets = BTreeMap::new();
    assets.insert(
        key,
        PlatformAsset {
            kind: "portable".to_string(),
            url: asset_url.to_string(),
            fallback_urls,
            digest: ArtifactHasher::hash_bytes(artifact_bytes),
            metadata: None::<serde_json::Value>,
        },
    );
    let manifest = UpdateManifest {
        schema_version: 2,
        version: semver::Version::parse(version).expect("semver"),
        security_epoch: epoch,
        min_supported_version: None,
        published_at: 1_760_000_000,
        expires_at: None,
        notes: "CrabDNS post-quantum signed update".to_string(),
        assets,
        key_rotations: Vec::new(),
    };
    let signed = SignedManifest::sign(&manifest, sk, 1_760_000_000).expect("sign");
    serde_json::to_vec(&signed).expect("json")
}

#[test]
fn embedded_pins_and_url_validation_work() {
    let cfg = UpdateConfig::default_production().expect("default production config");
    assert_eq!(cfg.pins.version, 2);
    assert_eq!(cfg.pins.trusted_keys.len(), 1);

    assert!(
        validate_asset_url(
            "https://github.com/zkz098/crabdns/releases/download/v0.2.0/crabdns-linux-x86_64.tar.gz",
            "0.2.0"
        )
        .is_ok()
    );
    assert!(
        validate_asset_url(
            "https://v6.gh-proxy.org/https://github.com/zkz098/crabdns/releases/download/v0.2.0/crabdns-linux-x86_64.tar.gz",
            "0.2.0"
        )
        .is_ok()
    );
    assert!(
        validate_asset_url("https://evil.example/crabdns-linux-x86_64.tar.gz", "0.2.0").is_err()
    );
    assert!(
        validate_asset_url(
            "https://github.com/zkz098/crabdns/releases/download/v0.1.9/crabdns-linux-x86_64.tar.gz",
            "0.2.0"
        )
        .is_err()
    );
}

#[tokio::test]
async fn end_to_end_check_download_verify_and_install() {
    let sk = SecretKeyBundle::generate().expect("keygen");
    let pins = KeyPinFile::new(vec![sk.public_key().clone()]);
    let new_binary = b"#!/bin/sh\necho crabdns-v9.9.9\n".to_vec();

    let asset_server = spawn_test_server(vec![("/crabdns-bin", new_binary.clone())]).await;
    let manifest_bytes = sign_test_manifest(
        &sk,
        "9.9.9",
        3,
        &format!("{asset_server}/crabdns-bin"),
        Vec::new(),
        &new_binary,
    );
    let manifest_server = spawn_test_server(vec![("/latest.hsig.json", manifest_bytes)]).await;

    let dir = tempfile::tempdir().expect("tempdir");
    let target_exe = dir.path().join("bin").join(EXPECTED_EXE_NAME);

    let mut url_policy = UrlPolicy::with_prefixes([format!("{asset_server}/")]);
    url_policy.require_https = false;
    let cfg = UpdateConfig {
        manifest_urls: vec![format!("{manifest_server}/latest.hsig.json")],
        pins,
        url_policy,
        enforce_version_url_prefix: false,
        verify_timestamp_unix: Some(1_760_000_000),
        install_target: InstallTarget::CustomPath(target_exe.clone()),
    };

    let client = reqwest::Client::new();
    let update = check_for_update_with_config(&client, dir.path(), &cfg)
        .await
        .expect("check update")
        .expect("update available");
    assert_eq!(update.version, "9.9.9");
    assert_eq!(update.notes, "CrabDNS post-quantum signed update");

    download_and_install_update(&client, dir.path(), &update, &cfg, |_, _| {})
        .await
        .expect("download and install");
    assert_eq!(fs::read(&target_exe).expect("read installed"), new_binary);

    // Anti-rollback check: epoch 2 must now be rejected because epoch 3 was committed
    let rollback_manifest = sign_test_manifest(
        &sk,
        "9.9.10",
        2,
        &format!("{asset_server}/crabdns-bin"),
        Vec::new(),
        &new_binary,
    );
    let rollback_server = spawn_test_server(vec![("/latest.hsig.json", rollback_manifest)]).await;
    let mut rollback_cfg = cfg;
    rollback_cfg.manifest_urls = vec![format!("{rollback_server}/latest.hsig.json")];
    let err = check_for_update_with_config(&client, dir.path(), &rollback_cfg)
        .await
        .expect_err("rollback epoch must fail");
    assert!(
        err.to_lowercase().contains("epoch") || err.to_lowercase().contains("rollback"),
        "unexpected error: {err}"
    );
}

#[test]
fn update_manager_tracks_progress_and_resets_on_drop() {
    let mgr = UpdateManager::new();
    let initial = mgr.status_snapshot();
    assert!(!initial.busy);
    assert_eq!(initial.phase, UpdatePhase::Idle);
    assert_eq!(initial.downloaded_bytes, 0);
    assert_eq!(initial.total_bytes, None);

    {
        let _guard = mgr.try_acquire_busy().expect("acquire busy");
        assert!(mgr.try_acquire_busy().is_none());

        mgr.set_phase(UpdatePhase::Checking);
        let checking = mgr.status_snapshot();
        assert!(checking.busy);
        assert_eq!(checking.phase, UpdatePhase::Checking);

        mgr.begin_download(1024);
        mgr.update_download_progress(512, Some(1024));
        let downloading = mgr.status_snapshot();
        assert_eq!(downloading.phase, UpdatePhase::Downloading);
        assert_eq!(downloading.downloaded_bytes, 512);
        assert_eq!(downloading.total_bytes, Some(1024));

        mgr.begin_install();
        let installing = mgr.status_snapshot();
        assert_eq!(installing.phase, UpdatePhase::Installing);
        assert_eq!(installing.downloaded_bytes, 1024);
        assert_eq!(installing.total_bytes, Some(1024));
    }

    let after_drop = mgr.status_snapshot();
    assert!(!after_drop.busy);
    assert_eq!(after_drop.phase, UpdatePhase::Idle);
    assert_eq!(after_drop.downloaded_bytes, 0);
    assert_eq!(after_drop.total_bytes, None);
}

#[test]
fn china_detection_and_mirror_prioritization_work() {
    assert!(is_china_timezone_or_locale(
        Some("Asia/Shanghai"),
        None,
        None,
        None
    ));
    assert!(is_china_timezone_or_locale(
        None,
        Some("/usr/share/zoneinfo/Asia/Shanghai"),
        None,
        None
    ));
    assert!(is_china_timezone_or_locale(
        None,
        None,
        Some("Asia/Urumqi\n"),
        None
    ));
    assert!(is_china_timezone_or_locale(
        None,
        None,
        None,
        Some("zh_CN.UTF-8")
    ));
    assert!(!is_china_timezone_or_locale(
        Some("UTC"),
        Some("/usr/share/zoneinfo/Etc/UTC"),
        Some("Etc/UTC"),
        Some("en_US.UTF-8")
    ));

    let cn_urls = default_manifest_urls(true);
    assert!(cn_urls[0].starts_with(GH_PROXY_PREFIX));
    assert!(cn_urls[1].starts_with("https://github.com/"));

    let default_urls = default_manifest_urls(false);
    assert!(default_urls[0].starts_with("https://github.com/"));
    assert!(default_urls[1].starts_with(GH_PROXY_PREFIX));

    let primary = "https://github.com/zkz098/crabdns/releases/download/v0.2.1/crabdns.tar.gz";
    let mirror = format!("{GH_PROXY_PREFIX}{primary}");
    let mut asset = PlatformAsset {
        kind: "portable".to_string(),
        url: primary.to_string(),
        fallback_urls: vec![mirror.clone()],
        digest: ArtifactHasher::hash_bytes(b"test"),
        metadata: None::<serde_json::Value>,
    };
    prioritize_mirror_asset(&mut asset);
    assert_eq!(asset.url, mirror);
    assert_eq!(asset.fallback_urls, vec![primary.to_string()]);
}
