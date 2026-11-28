use super::*;

#[test]
fn test_password_hash_and_verify() {
    let hash = hash_password("s3cr3t-pass").expect("hash");
    assert!(hash.starts_with("$argon2id$"));
    assert!(verify_password("s3cr3t-pass", &hash));
    assert!(!verify_password("wrong-pass", &hash));
    assert!(!verify_password("s3cr3t-pass", "invalid-format"));
}

#[test]
fn test_legacy_pbkdf2_password_verify() {
    let salt = [0x11_u8; 16];
    let mut out = [0_u8; 32];
    let iterations = 100_000_u32;
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(iterations).expect("non-zero"),
        &salt,
        b"legacy-pass",
        &mut out,
    );
    let legacy_hash = format!(
        "pbkdf2${iterations}${}${}",
        hex_encode(&salt),
        hex_encode(&out)
    );
    assert!(verify_password("legacy-pass", &legacy_hash));
    assert!(!verify_password("wrong-pass", &legacy_hash));
}

#[test]
fn test_session_store_lifecycle() {
    let store = SessionStore::default();
    let token = store.create_session("admin").expect("token");
    assert_eq!(store.validate(&token).as_deref(), Some("admin"));
    store.revoke(&token);
    assert!(store.validate(&token).is_none());
}

#[test]
fn test_session_store_prunes_expired_and_caps_total() {
    let store = SessionStore::default();
    let expired_at = Instant::now()
        .checked_sub(Duration::from_secs(5))
        .unwrap_or_else(Instant::now);
    for i in 0..10 {
        store.sessions.insert(
            format!("expired-{i}"),
            SessionEntry {
                username: "admin".to_string(),
                expires_at: expired_at,
            },
        );
    }
    assert_eq!(store.active_sessions(), 10);

    // Creating one session prunes all expired entries first.
    let fresh = store.create_session("admin").expect("token");
    assert_eq!(store.active_sessions(), 1);
    assert!(store.validate(&fresh).is_some());

    // Cap enforces <= MAX_SESSIONS.
    for _ in 0..(MAX_SESSIONS + 25) {
        let _ = store.create_session("admin").expect("token");
    }
    assert_eq!(store.active_sessions(), MAX_SESSIONS);
}

#[test]
fn test_login_rate_limiter_prunes_expired_and_caps_entries() {
    let limiter = LoginRateLimiter::default();
    let stale_ip: IpAddr = "198.51.100.10".parse().unwrap();
    limiter.record_failure(stale_ip);
    assert_eq!(limiter.tracked_entries(), 1);

    let future = Instant::now() + LOGIN_WINDOW + Duration::from_secs(5);
    assert_eq!(limiter.prune_expired_at(future), 1);
    assert_eq!(limiter.tracked_entries(), 0);

    for i in 0..(MAX_LOGIN_ATTEMPT_ENTRIES + 64) {
        let b = ((i >> 16) & 0xff) as u8;
        let c = ((i >> 8) & 0xff) as u8;
        let d = (i & 0xff) as u8;
        let ip: IpAddr = format!("10.{b}.{c}.{d}").parse().unwrap();
        limiter.record_failure(ip);
    }
    assert!(limiter.tracked_entries() <= MAX_LOGIN_ATTEMPT_ENTRIES);
}
