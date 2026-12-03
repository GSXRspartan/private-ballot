//! Hosted intake optimization (AUDIT-05) and per-client rate limiting
//! (AUDIT-04): adversarial concurrency, corrupted-ledger, cache-coherence and
//! rate-limit bypass tests.

use std::sync::Arc;

use super::*;
use crate::storage::BallotRecord;
use crate::{CLIENT_RATE_MAP_MAX_ENTRIES, ELECTION_CEILING_MULTIPLIER, LoadedElection};

const CLIENT_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CLIENT_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ADMIN: (&str, &str) = ("x-admin-token", "test-admin-token");
const ORIGIN: (&str, &str) = ("x-private-ballot-origin", "edge-secret");

fn routers_with(
    storage: Arc<dyn HostedStorage>,
    rate_limit_per_minute: u32,
    origin_token: Option<&str>,
) -> (TestRouters, Arc<AppState>) {
    let mut config = test_config();
    config.transport_authority_root = test_transport_root();
    config.authority_signing_key = Some([42; 32]);
    config.rate_limit_per_minute = rate_limit_per_minute;
    config.origin_token = origin_token.map(str::to_owned);
    let state = Arc::new(AppState::new(config, storage));
    (
        TestRouters {
            public: router_with_state(state.clone()),
            admin: admin_router_with_state(state.clone()),
        },
        state,
    )
}

async fn post_ballot(
    public: &axum::Router,
    election_id: &str,
    receipt_id: &str,
    package: &[u8],
    extra: &[(&str, &str)],
) -> (axum::http::StatusCode, axum::http::HeaderMap, String) {
    let body = serde_json::json!({
        "receipt_id": receipt_id,
        "package_cbor_hex": hex_encode(package),
        "api_version": "v1",
    })
    .to_string();
    let mut builder = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/api/v1/elections/{election_id}/ballots"))
        .header("content-type", "application/json");
    for (k, v) in extra {
        builder = builder.header(*k, *v);
    }
    let response = public
        .clone()
        .oneshot(
            builder
                .body(Body::from(body))
                .unwrap_or_else(|_| panic!("request")),
        )
        .await
        .unwrap_or_else(|_| panic!("oneshot"));
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap_or_else(|_| panic!("body"));
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

fn stored(storage: &dyn HostedStorage, id: &str) -> Vec<BallotRecord> {
    storage.list_ballots(id).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// AUDIT-05: verified-ledger cache coherence
// ---------------------------------------------------------------------------

/// Sequential intake through the cache must store exactly what a cold replay
/// would accept, with contiguous sequence numbers; a restart (fresh AppState
/// over the same storage) must accept the next ballot through the cold path.
#[tokio::test]
async fn opt_cached_intake_matches_cold_replay_and_survives_restart() {
    let f = fixture();
    let storage: Arc<dyn HostedStorage> = Arc::new(InMemoryStorage::new());
    let (routers, _) = routers_with(storage.clone(), 10_000, None);
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    for v in 1..=2u64 {
        let (s, _, b) = post_ballot(
            &routers.public,
            &f.election_id,
            &format!("r{v}"),
            &make_package(&f, v, b"candidate-a"),
            &[],
        )
        .await;
        assert_eq!(s, axum::http::StatusCode::CREATED, "{b}");
    }
    let rows = stored(storage.as_ref(), &f.election_id);
    assert_eq!(rows.iter().map(|r| r.seq).collect::<Vec<_>>(), vec![1, 2]);
    // Process restart: new AppState, empty caches, same database.
    let (restarted, _) = routers_with(storage.clone(), 10_000, None);
    let pkg3 = make_package(&f, 3, b"candidate-b");
    let (s, _, b) = post_ballot(&restarted.public, &f.election_id, "r3", &pkg3, &[]).await;
    assert_eq!(s, axum::http::StatusCode::CREATED, "{b}");
    let rows = stored(storage.as_ref(), &f.election_id);
    assert_eq!(
        rows.iter().map(|r| r.seq).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    // Idempotent retry (same bytes) still answers from stored rows.
    let (s, _, b) = post_ballot(&restarted.public, &f.election_id, "r3", &pkg3, &[]).await;
    assert_eq!(s, axum::http::StatusCode::OK, "{b}");
    assert!(b.contains("\"replay\":true"));
}

// A stored ballot that is changed AFTER the cache was filled (so cached
/// rows != stored rows) must force the full fail-closed replay: nothing new
/// is accepted, and once the tamper is removed intake resumes.
#[tokio::test]
async fn opt_stored_row_drift_after_cache_fill_fails_closed() {
    let f = fixture();
    let storage = Arc::new(super::independent_audit::FreezeHookStorage::new());
    let (routers, _) = routers_with(storage.clone(), 10_000, None);
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    for v in 1..=2u64 {
        let (s, _, b) = post_ballot(
            &routers.public,
            &f.election_id,
            &format!("r{v}"),
            &make_package(&f, v, b"candidate-a"),
            &[],
        )
        .await;
        assert_eq!(s, axum::http::StatusCode::CREATED, "{b}");
    }
    // Cache is now warm for ballots 1..2. Corrupt stored ballot 1 at rest.
    storage
        .tamper_first_ballot
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (s, _, b) = post_ballot(
        &routers.public,
        &f.election_id,
        "r3",
        &make_package(&f, 3, b"candidate-a"),
        &[],
    )
    .await;
    assert_eq!(
        s,
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        "accepted on a drifted ledger: {b}"
    );
    assert_eq!(stored(&storage.inner, &f.election_id).len(), 2);
    // Repair: the same ballot is now accepted, via a cold replay.
    storage
        .tamper_first_ballot
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let (s, _, b) = post_ballot(
        &routers.public,
        &f.election_id,
        "r3",
        &make_package(&f, 3, b"candidate-a"),
        &[],
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::CREATED, "{b}");
}

/// A garbage row planted directly in storage (unique nullifier, so storage
/// constraints pass) is never trusted: the next intake replays, rejects the
/// stored ballot, and accepts nothing.
#[tokio::test]
async fn opt_planted_invalid_stored_ballot_blocks_intake() {
    let f = fixture();
    let storage: Arc<dyn HostedStorage> = Arc::new(InMemoryStorage::new());
    let (routers, _) = routers_with(storage.clone(), 10_000, None);
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    let (s, _, _) = post_ballot(
        &routers.public,
        &f.election_id,
        "r1",
        &make_package(&f, 1, b"candidate-a"),
        &[],
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::CREATED);
    assert!(
        storage
            .insert_ballot(BallotRecord {
                election_id: f.election_id.clone(),
                receipt_id: "planted".to_owned(),
                package_cbor: vec![0xde, 0xad],
                envelope_hash_hex: "planted".to_owned(),
                nullifier: vec![0x77; 32],
                seq: 2,
            })
            .is_ok()
    );
    let (s, _, b) = post_ballot(
        &routers.public,
        &f.election_id,
        "r2",
        &make_package(&f, 2, b"candidate-b"),
        &[],
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::INTERNAL_SERVER_ERROR, "{b}");
    assert_eq!(stored(storage.as_ref(), &f.election_id).len(), 2);
}

/// Concurrent valid ballots from distinct voters, a re-vote storm by one
/// credential, and a close racing the intake, on a multi-thread runtime over
/// real SQLite. Invariants: every 201 is stored exactly once with a unique
/// contiguous seq, each credential counts at most once, nothing is accepted
/// after the close was acknowledged, and a cold restart still replays clean.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn opt_concurrent_intake_with_revotes_and_close_keeps_ledger_consistent() {
    let f = fixture();
    let dir = std::env::temp_dir().join(format!("pb-opt-conc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|_| panic!("dir"));
    let storage: Arc<crate::SqliteStorage> =
        Arc::new(crate::SqliteStorage::open(&dir.join("c.db")).unwrap_or_else(|_| panic!("open")));
    let (routers, _) = routers_with(storage.clone(), 10_000, None);
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    let mut tasks = Vec::new();
    // Voters 1..=3 each submit once; voter 1 additionally re-votes 4 times.
    for (i, scalar) in [1u64, 2, 3, 1, 1, 1, 1].into_iter().enumerate() {
        let public = routers.public.clone();
        let id = f.election_id.clone();
        let choice: &[u8] = if i % 2 == 0 {
            b"candidate-a"
        } else {
            b"candidate-b"
        };
        let pkg = make_package(&f, scalar, choice);
        tasks.push(tokio::spawn(async move {
            post_ballot(&public, &id, &format!("c{i}"), &pkg, &[])
                .await
                .0
        }));
    }
    let close = {
        let admin = routers.admin.clone();
        let id = f.election_id.clone();
        tokio::spawn(async move {
            req(
                admin,
                "POST",
                &format!("/api/v1/admin/elections/{id}/close"),
                None,
                &[ADMIN],
            )
            .await
            .0
        })
    };
    let mut created = 0usize;
    for t in tasks {
        let s = t.await.unwrap_or_else(|_| panic!("join"));
        assert!(
            matches!(
                s,
                axum::http::StatusCode::CREATED | axum::http::StatusCode::CONFLICT
            ),
            "unexpected status {s}"
        );
        if s == axum::http::StatusCode::CREATED {
            created += 1;
        }
    }
    assert_eq!(
        close.await.unwrap_or_else(|_| panic!("join")),
        axum::http::StatusCode::OK
    );
    let rows = stored(storage.as_ref(), &f.election_id);
    assert_eq!(rows.len(), created, "every 201 stored exactly once");
    let seqs: Vec<u64> = rows.iter().map(|r| r.seq).collect();
    assert_eq!(
        seqs,
        (1..=created as u64).collect::<Vec<_>>(),
        "contiguous seq"
    );
    let mut nullifiers: Vec<_> = rows.iter().map(|r| r.nullifier.clone()).collect();
    nullifiers.sort();
    nullifiers.dedup();
    assert_eq!(nullifiers.len(), rows.len(), "one ballot per credential");
    let (s, _, _) = post_ballot(
        &routers.public,
        &f.election_id,
        "after-close",
        &make_package(&f, 2, b"candidate-a"),
        &[],
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::CONFLICT);
    assert_eq!(stored(storage.as_ref(), &f.election_id).len(), created);
    // Independent cold replay of what was stored (fresh process state).
    let (cold, state) = routers_with(storage.clone(), 10_000, None);
    let loaded = LoadedElection::load(state.storage.as_ref(), &f.election_id)
        .unwrap_or_else(|_| panic!("load"));
    let (ledger, _) = loaded
        .replay_ledger(state.storage.as_ref())
        .unwrap_or_else(|_| panic!("cold replay of stored ballots must succeed"));
    assert_eq!(ledger.len(), created);
    let _ = cold;
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// AUDIT-04: per-client rate limiting
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rate_one_attributed_client_cannot_lock_out_another() {
    let f = fixture();
    let storage: Arc<dyn HostedStorage> = Arc::new(InMemoryStorage::new());
    let (routers, _) = routers_with(storage, 5, Some("edge-secret"));
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    let a = [ORIGIN, ("x-private-ballot-client", CLIENT_A)];
    for i in 0..5 {
        let (s, _, _) = post_ballot(
            &routers.public,
            &f.election_id,
            &format!("j{i}"),
            &[0x00],
            &a,
        )
        .await;
        assert_eq!(s, axum::http::StatusCode::UNPROCESSABLE_ENTITY);
    }
    let (s, h, _) = post_ballot(&routers.public, &f.election_id, "j5", &[0x00], &a).await;
    assert_eq!(
        s,
        axum::http::StatusCode::TOO_MANY_REQUESTS,
        "client A is limited"
    );
    let retry: u64 = h
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    assert!(
        (1..=60).contains(&retry),
        "Retry-After present and bounded: {retry}"
    );
    let b = [ORIGIN, ("x-private-ballot-client", CLIENT_B)];
    let (s, _, body) = post_ballot(
        &routers.public,
        &f.election_id,
        "legit",
        &make_package(&f, 1, b"candidate-a"),
        &b,
    )
    .await;
    assert_eq!(
        s,
        axum::http::StatusCode::CREATED,
        "legitimate voter locked out: {body}"
    );
}

/// Without a verified origin token the client header is untrusted: a caller
/// cannot mint buckets by rotating it, and the election-wide limit still holds.
#[tokio::test]
async fn rate_untrusted_client_header_cannot_bypass_election_limit() {
    let f = fixture();
    let storage: Arc<dyn HostedStorage> = Arc::new(InMemoryStorage::new());
    let (routers, _) = routers_with(storage, 5, None);
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    let mut limited = 0;
    for i in 0..12u32 {
        let id = format!("{i:032x}");
        let (s, _, _) = post_ballot(
            &routers.public,
            &f.election_id,
            &format!("j{i}"),
            &[0x00],
            &[("x-private-ballot-client", id.as_str())],
        )
        .await;
        if s == axum::http::StatusCode::TOO_MANY_REQUESTS {
            limited += 1;
        }
    }
    assert_eq!(
        limited, 7,
        "rotating a forged client id must not escape the 5/min cap"
    );
}

/// With the origin token configured but a missing or malformed client id the
/// request is unattributed and keeps the ORIGINAL election-wide limit.
#[tokio::test]
async fn rate_missing_or_malformed_client_id_is_never_unlimited() {
    let f = fixture();
    for header in [
        None,
        Some("ZZZ"),
        Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        Some("aaaa"),
    ] {
        let storage: Arc<dyn HostedStorage> = Arc::new(InMemoryStorage::new());
        let (routers, _) = routers_with(storage, 5, Some("edge-secret"));
        assert_eq!(
            import(routers.admin.clone(), &f).await,
            axum::http::StatusCode::CREATED
        );
        let mut extra = vec![ORIGIN];
        if let Some(h) = header {
            extra.push(("x-private-ballot-client", h));
        }
        let mut limited = 0;
        for i in 0..8 {
            let (s, _, _) = post_ballot(
                &routers.public,
                &f.election_id,
                &format!("j{i}"),
                &[0x00],
                &extra,
            )
            .await;
            if s == axum::http::StatusCode::TOO_MANY_REQUESTS {
                limited += 1;
            }
        }
        assert_eq!(limited, 3, "header {header:?}");
    }
}

/// Distinct attributed clients cannot jointly exceed the election ceiling.
#[tokio::test]
async fn rate_election_ceiling_bounds_many_distinct_clients() {
    let f = fixture();
    let storage: Arc<dyn HostedStorage> = Arc::new(InMemoryStorage::new());
    let (routers, _) = routers_with(storage, 2, Some("edge-secret"));
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    let ceiling = 2 * ELECTION_CEILING_MULTIPLIER as usize;
    let mut ok = 0usize;
    let mut limited = 0usize;
    for client in 0..(ceiling / 2 + 5) {
        let id = format!("{client:032x}");
        for i in 0..2 {
            let (s, h, _) = post_ballot(
                &routers.public,
                &f.election_id,
                &format!("c{client}-{i}"),
                &[0x00],
                &[ORIGIN, ("x-private-ballot-client", id.as_str())],
            )
            .await;
            if s == axum::http::StatusCode::TOO_MANY_REQUESTS {
                limited += 1;
                assert!(
                    h.contains_key("retry-after"),
                    "ceiling 429 carries Retry-After"
                );
            } else {
                ok += 1;
            }
        }
    }
    assert_eq!(ok, ceiling);
    assert!(limited >= 8);
}

/// Per-client state is hard-bounded under address churn.
#[test]
fn rate_client_map_is_hard_bounded() {
    let (_, state) = routers_with(Arc::new(InMemoryStorage::new()), 5, Some("edge-secret"));
    for i in 0..(CLIENT_RATE_MAP_MAX_ENTRIES * 3) {
        let _ = state.check_client_rate(&format!("{i:032x}"), "ballot");
        let len = state
            .client_rate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        assert!(
            len <= CLIENT_RATE_MAP_MAX_ENTRIES,
            "len {len} at insert {i}"
        );
    }
}

/// Concurrent requests from one client never let more than the limit through.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn rate_concurrent_requests_from_one_client_respect_limit() {
    let f = fixture();
    let storage: Arc<dyn HostedStorage> = Arc::new(InMemoryStorage::new());
    let (routers, _) = routers_with(storage, 10, Some("edge-secret"));
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    let mut tasks = Vec::new();
    for i in 0..40 {
        let public = routers.public.clone();
        let id = f.election_id.clone();
        tasks.push(tokio::spawn(async move {
            post_ballot(
                &public,
                &id,
                &format!("j{i}"),
                &[0x00],
                &[ORIGIN, ("x-private-ballot-client", CLIENT_A)],
            )
            .await
            .0
        }));
    }
    let mut passed = 0;
    for t in tasks {
        if t.await.unwrap_or_else(|_| panic!("join")) != axum::http::StatusCode::TOO_MANY_REQUESTS {
            passed += 1;
        }
    }
    assert_eq!(passed, 10);
}

// ---------------------------------------------------------------------------
// Bounded intake admission
// ---------------------------------------------------------------------------

fn state_with_cap(storage: Arc<dyn HostedStorage>, cap: usize) -> (TestRouters, Arc<AppState>) {
    let mut config = test_config();
    config.transport_authority_root = test_transport_root();
    config.authority_signing_key = Some([42; 32]);
    config.rate_limit_per_minute = 10_000;
    let mut state = AppState::new(config, storage);
    state.intake_max_inflight = cap;
    let state = Arc::new(state);
    (
        TestRouters {
            public: router_with_state(state.clone()),
            admin: admin_router_with_state(state.clone()),
        },
        state,
    )
}

/// Over-cap requests are refused promptly (503 + Retry-After) before any
/// verification or storage write; permits are released after success,
/// rejection and error responses.
#[tokio::test]
async fn admit_zero_cap_refuses_before_work_and_permits_are_released() {
    let f = fixture();
    let storage: Arc<dyn HostedStorage> = Arc::new(InMemoryStorage::new());
    let (closed, _) = state_with_cap(storage.clone(), 0);
    assert_eq!(
        import(closed.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    let (s, h, _) = post_ballot(
        &closed.public,
        &f.election_id,
        "r1",
        &make_package(&f, 1, b"candidate-a"),
        &[],
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::SERVICE_UNAVAILABLE);
    assert!(h.contains_key("retry-after"));
    assert!(stored(storage.as_ref(), &f.election_id).is_empty());

    // Cap of one, sequential: success, rejection (junk), duplicate and
    // unknown-election paths must each free the permit.
    let (one, state) = state_with_cap(storage.clone(), 1);
    let pkg = make_package(&f, 1, b"candidate-a");
    let (s, _, b) = post_ballot(&one.public, &f.election_id, "r1", &pkg, &[]).await;
    assert_eq!(s, axum::http::StatusCode::CREATED, "{b}");
    let (s, _, _) = post_ballot(&one.public, &f.election_id, "j", &[0], &[]).await;
    assert_eq!(s, axum::http::StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _, _) = post_ballot(&one.public, &f.election_id, "r1", &pkg, &[]).await;
    assert_eq!(s, axum::http::StatusCode::OK);
    let (s, _, _) = post_ballot(&one.public, "no-such-election", "x", &pkg, &[]).await;
    assert!(!s.is_success());
    let (s, _, b) = post_ballot(
        &one.public,
        &f.election_id,
        "r2",
        &make_package(&f, 2, b"candidate-b"),
        &[],
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::CREATED, "permit leaked: {b}");
    assert_eq!(
        state
            .intake_inflight
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

/// A panic inside an admitted job must release the permit.
#[test]
fn admit_permit_is_released_on_panic() {
    let (_, state) = state_with_cap(Arc::new(InMemoryStorage::new()), 1);
    let s2 = state.clone();
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _permit = s2.try_admit_intake();
        panic!("boom");
    }));
    assert!(r.is_err());
    assert_eq!(
        state
            .intake_inflight
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert!(state.try_admit_intake().is_some(), "permit available again");
}

/// Under a concurrent burst some requests may be refused, but never more than
/// `cap` are admitted at once, nothing is double-counted, and the counter
/// returns to zero.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn admit_concurrent_burst_never_exceeds_cap() {
    let f = fixture();
    let storage: Arc<dyn HostedStorage> = Arc::new(InMemoryStorage::new());
    let (routers, state) = state_with_cap(storage.clone(), 2);
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    let max_seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sampler = {
        let state = state.clone();
        let max_seen = max_seen.clone();
        tokio::spawn(async move {
            for _ in 0..4000 {
                let v = state
                    .intake_inflight
                    .load(std::sync::atomic::Ordering::SeqCst);
                max_seen.fetch_max(v, std::sync::atomic::Ordering::SeqCst);
                tokio::task::yield_now().await;
            }
        })
    };
    let pkg = make_package(&f, 1, b"candidate-a");
    let mut tasks = Vec::new();
    for i in 0..24 {
        let public = routers.public.clone();
        let id = f.election_id.clone();
        let pkg = pkg.clone();
        tasks.push(tokio::spawn(async move {
            post_ballot(&public, &id, &format!("b{i}"), &pkg, &[])
                .await
                .0
        }));
    }
    let mut created = 0;
    for t in tasks {
        let s = t.await.unwrap_or_else(|_| panic!("join"));
        if s == axum::http::StatusCode::CREATED {
            created += 1;
        }
    }
    let _ = sampler.await;
    assert!(max_seen.load(std::sync::atomic::Ordering::SeqCst) <= 2);
    assert_eq!(created, 1, "one credential, one counted ballot");
    assert_eq!(stored(storage.as_ref(), &f.election_id).len(), 1);
    assert_eq!(
        state
            .intake_inflight
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

// ---------------------------------------------------------------------------
// Deterministic close-versus-intake race
// ---------------------------------------------------------------------------

/// The election is closed AFTER the incoming proof's phase-1 checks and
/// BEFORE the serialized phase. The ballot must be refused and not stored.
#[tokio::test]
async fn race_close_between_verification_and_commit_rejects_ballot() {
    let f = fixture();
    let storage = Arc::new(super::independent_audit::FreezeHookStorage::new());
    let (routers, _) = routers_with(storage.clone(), 10_000, None);
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    let hook_storage = storage.clone();
    let id = f.election_id.clone();
    *storage
        .receipt_hook
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(Box::new(move || {
        let _ = hook_storage.inner.set_election_state(&id, "open", "closed");
    }));
    let (s, _, b) = post_ballot(
        &routers.public,
        &f.election_id,
        "late",
        &make_package(&f, 1, b"candidate-a"),
        &[],
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::CONFLICT, "{b}");
    assert!(b.contains("election_closed"), "{b}");
    assert!(stored(&storage.inner, &f.election_id).is_empty());
}

// ---------------------------------------------------------------------------
// Nullifier atomicity without the process lock, and warm-vs-cold differential
// ---------------------------------------------------------------------------

/// Two independent AppStates (two "processes", no shared ingest lock or
/// cache) over one SQLite file race the same credential: the UNIQUE
/// constraint alone must leave exactly one stored ballot.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn race_two_processes_same_credential_exactly_one_ballot() {
    let f = fixture();
    let dir = std::env::temp_dir().join(format!("pb-opt-2proc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|_| panic!("dir"));
    let db = dir.join("two.db");
    let s1: Arc<dyn HostedStorage> =
        Arc::new(crate::SqliteStorage::open(&db).unwrap_or_else(|_| panic!("open1")));
    let s2: Arc<dyn HostedStorage> =
        Arc::new(crate::SqliteStorage::open(&db).unwrap_or_else(|_| panic!("open2")));
    let (a, _) = routers_with(s1.clone(), 10_000, None);
    let (b, _) = routers_with(s2, 10_000, None);
    assert_eq!(
        import(a.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    let mut tasks = Vec::new();
    for i in 0..8 {
        let public = if i % 2 == 0 {
            a.public.clone()
        } else {
            b.public.clone()
        };
        let id = f.election_id.clone();
        let choice: &[u8] = if i % 3 == 0 {
            b"candidate-a"
        } else {
            b"candidate-b"
        };
        let pkg = make_package(&f, 1, choice);
        tasks.push(tokio::spawn(async move {
            post_ballot(&public, &id, &format!("p{i}"), &pkg, &[])
                .await
                .0
        }));
    }
    let mut created = 0;
    for t in tasks {
        if t.await.unwrap_or_else(|_| panic!("join")) == axum::http::StatusCode::CREATED {
            created += 1;
        }
    }
    assert_eq!(created, 1);
    assert_eq!(stored(s1.as_ref(), &f.election_id).len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The warm (cached) process and a cold process must reach the SAME decision
/// on a database that was modified externally after the cache was filled:
/// modified bytes, deleted row, reordered sequence, planted row.
#[tokio::test]
async fn cache_differential_warm_vs_cold_after_external_sqlite_changes() {
    let f = fixture();
    let pkg3 = make_package(&f, 3, b"candidate-a");
    let pkg1 = make_package(&f, 1, b"candidate-a");
    let pkg2 = make_package(&f, 2, b"candidate-b");
    let mutations: [(&str, &str); 6] = [
        ("none", ""),
        (
            "modify bytes",
            "UPDATE ballots SET package_cbor = substr(package_cbor,1,length(package_cbor)-1) || x'00' WHERE receipt_id='r1'",
        ),
        ("delete row", "DELETE FROM ballots WHERE receipt_id='r1'"),
        ("reorder seq", "UPDATE ballots SET seq = 3 - seq"),
        (
            "plant garbage row",
            "INSERT INTO ballots VALUES ('__E__','planted',x'dead','h',x'7777777777777777777777777777777777777777777777777777777777777777',3)",
        ),
        (
            "change nullifier",
            "UPDATE ballots SET nullifier = x'0101010101010101010101010101010101010101010101010101010101010101' WHERE receipt_id='r2'",
        ),
    ];
    for (label, sql) in mutations {
        let dir = std::env::temp_dir().join(format!(
            "pb-opt-diff-{}-{}",
            std::process::id(),
            label.replace(' ', "_")
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|_| panic!("dir"));
        let db = dir.join("warm.db");
        let warm_storage: Arc<dyn HostedStorage> =
            Arc::new(crate::SqliteStorage::open(&db).unwrap_or_else(|_| panic!("open")));
        let (warm, _) = routers_with(warm_storage, 10_000, None);
        assert_eq!(
            import(warm.admin.clone(), &f).await,
            axum::http::StatusCode::CREATED
        );
        for (r, p) in [("r1", &pkg1), ("r2", &pkg2)] {
            let (s, _, b) = post_ballot(&warm.public, &f.election_id, r, p, &[]).await;
            assert_eq!(s, axum::http::StatusCode::CREATED, "{label}: {b}");
        }
        // External modification through a separate connection.
        let conn = rusqlite::Connection::open(&db).unwrap_or_else(|_| panic!("conn"));
        if !sql.is_empty() {
            let sql = sql.replace("__E__", &f.election_id);
            conn.execute(&sql, [])
                .unwrap_or_else(|e| panic!("{label}: {e}"));
        }
        let copy = dir.join("cold.db");
        conn.execute("VACUUM INTO ?1", [copy.to_string_lossy().to_string()])
            .unwrap_or_else(|e| panic!("vacuum {label}: {e}"));
        drop(conn);
        let cold_storage: Arc<dyn HostedStorage> =
            Arc::new(crate::SqliteStorage::open(&copy).unwrap_or_else(|_| panic!("open cold")));
        let (cold, _) = routers_with(cold_storage, 10_000, None);
        let (ws, _, wb) = post_ballot(&warm.public, &f.election_id, "r3", &pkg3, &[]).await;
        let (cs, _, cb) = post_ballot(&cold.public, &f.election_id, "r3", &pkg3, &[]).await;
        assert_eq!(ws, cs, "{label}: warm {ws} {wb} vs cold {cs} {cb}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
