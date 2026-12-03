//! Independent review of the hosted intake optimization (386c844):
//! adversarial races, fault injection, cancellation, row-level tampering and
//! batch-vs-single verifier differential tests. Test-only; no production code.

use std::sync::Arc;

use super::independent_audit::FreezeHookStorage;
use super::*;
use crate::storage::BallotRecord;
use tari_cc_private_ballot_ballot::ElectionLifecycleV1;
use tari_cc_private_ballot_verifier::{
    BallotAcceptanceLedger, ingest_approval_ballot_package_v1,
    verify_approval_ballot_packages_batch_v1,
};

pub(super) fn routers_with(storage: Arc<dyn HostedStorage>) -> (TestRouters, Arc<AppState>) {
    let mut config = test_config();
    config.transport_authority_root = test_transport_root();
    config.authority_signing_key = Some([42; 32]);
    config.rate_limit_per_minute = 10_000;
    let state = Arc::new(AppState::new(config, storage));
    (
        TestRouters {
            public: router_with_state(state.clone()),
            admin: admin_router_with_state(state.clone()),
        },
        state,
    )
}

pub(super) async fn post(
    public: &axum::Router,
    election_id: &str,
    receipt_id: &str,
    package: &[u8],
) -> (axum::http::StatusCode, String) {
    let body = serde_json::json!({
        "receipt_id": receipt_id,
        "package_cbor_hex": hex_encode(package),
        "api_version": "v1",
    })
    .to_string();
    let request = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/api/v1/elections/{election_id}/ballots"))
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap_or_else(|_| panic!("request"));
    let response = public
        .clone()
        .oneshot(request)
        .await
        .unwrap_or_else(|_| panic!("oneshot"));
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap_or_else(|_| panic!("body"));
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

pub(super) fn rows(storage: &dyn HostedStorage, id: &str) -> Vec<BallotRecord> {
    storage.list_ballots(id).unwrap_or_default()
}

fn ring_cbor(scalars: &[u64]) -> Vec<u8> {
    let mut keys: Vec<[u8; 32]> = scalars.iter().map(|s| point_bytes(*s)).collect();
    keys.sort_unstable();
    let mut w = CanonicalCborWriter::new();
    assert!(w.write_array_len(keys.len()).is_ok());
    for k in &keys {
        assert!(w.write_byte_string(k).is_ok());
    }
    let registry =
        RegistrySnapshot::from_canonical_cbor(&w.into_bytes()).unwrap_or_else(|_| panic!("ring"));
    registry
        .to_canonical_cbor()
        .unwrap_or_else(|_| panic!("ring cbor"))
}

pub(super) type Fresh = (Arc<FreezeHookStorage>, TestRouters, Arc<AppState>, Fixture);

pub(super) async fn fresh() -> Fresh {
    let f = fixture();
    let storage = Arc::new(FreezeHookStorage::new());
    let (routers, state) = routers_with(storage.clone());
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    (storage, routers, state, f)
}

// ---------------------------------------------------------------------------
// ELECTION STATE RACES
// ---------------------------------------------------------------------------

/// A close request arrives AFTER the phase-2 `open` check and BEFORE
/// `insert_ballot` (the request is issued from inside the storage hook, on its
/// own thread). Closing must be serialized with intake: the close may only
/// complete after the in-flight ballot has committed, never in the middle of
/// it. Regression test for the pre-existing race fixed in `do_close`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rev_close_is_serialized_with_in_flight_intake() {
    let (storage, routers, _state, f) = fresh().await;
    let (done_tx, done_rx) = std::sync::mpsc::channel::<axum::http::StatusCode>();
    let done_rx = Arc::new(std::sync::Mutex::new(done_rx));
    let hook_rx = done_rx.clone();
    let admin = routers.admin.clone();
    let id = f.election_id.clone();
    let closed_early = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let early_flag = closed_early.clone();
    *storage
        .insert_hook
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(Box::new(move || {
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap_or_else(|_| panic!("rt"));
            let (s, _) = rt.block_on(req(
                admin,
                "POST",
                &format!("/api/v1/admin/elections/{id}/close"),
                None,
                &[("x-admin-token", "test-admin-token")],
            ));
            let _ = done_tx.send(s);
        });
        // While the ballot is between its `open` check and its insert, the
        // close must NOT be able to complete.
        let early = hook_rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recv_timeout(std::time::Duration::from_secs(3));
        early_flag.store(early.is_ok(), std::sync::atomic::Ordering::SeqCst);
    }));
    let (s, b) = post(
        &routers.public,
        &f.election_id,
        "late",
        &make_package(&f, 1, b"candidate-a"),
    )
    .await;
    assert!(
        !closed_early.load(std::sync::atomic::Ordering::SeqCst),
        "close completed while a ballot was between its open-check and its insert"
    );
    assert_eq!(s, axum::http::StatusCode::CREATED, "{b}");
    // The queued close completes right after the ballot committed.
    assert_eq!(
        done_rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recv_timeout(std::time::Duration::from_secs(30))
            .ok(),
        Some(axum::http::StatusCode::OK)
    );
    let state_now = storage
        .inner
        .get_election(&f.election_id)
        .ok()
        .flatten()
        .map(|e| e.state);
    assert_eq!(state_now.as_deref(), Some("closed"));
    assert_eq!(rows(&storage.inner, &f.election_id).len(), 1);
    // A ballot arriving after the close is refused.
    let (s, b) = post(
        &routers.public,
        &f.election_id,
        "later",
        &make_package(&f, 2, b"candidate-a"),
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::CONFLICT, "{b}");
}

/// The election record changes (different manifest) between phase 1 and
/// phase 2. The second manifest-hash check must reject.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rev_manifest_swap_between_phases_is_rejected() {
    let (storage, routers, _state, f) = fresh().await;
    let f2 = fixture_with(&f.election_id, "other-revision");
    assert_ne!(
        f.manifest_cbor, f2.manifest_cbor,
        "need a different manifest"
    );
    let s2 = storage.clone();
    let swapped = crate::storage::ElectionRecord {
        id: f.election_id.clone(),
        manifest_cbor: f2.manifest_cbor.clone(),
        registry_cbor: f2.registry_cbor.clone(),
        candidate_cbor: f2.candidate_cbor.clone(),
        state: "open".to_owned(),
        manifest_hash_hex: String::new(),
    };
    *storage
        .receipt_hook
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(Box::new(move || {
        *s2.election_swap.lock().unwrap_or_else(|e| e.into_inner()) = Some(swapped);
    }));
    let (s, b) = post(
        &routers.public,
        &f.election_id,
        "swap",
        &make_package(&f, 1, b"candidate-a"),
    )
    .await;
    println!(
        "REVIEW manifest-swap: status={s} body={b} stored={}",
        rows(&storage.inner, &f.election_id).len()
    );
    assert!(
        rows(&storage.inner, &f.election_id).is_empty(),
        "ballot stored after manifest swap"
    );
    assert_ne!(s, axum::http::StatusCode::CREATED);
}

/// Election-row tampering (registry / candidate set) AFTER the cache is warm
/// must still fail closed: the cache must not mask a changed election row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rev_election_row_tamper_after_cache_fails_closed() {
    let f = fixture();
    let dir = std::env::temp_dir().join(format!("pb-rev-rowtamper-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|_| panic!("dir"));
    let db = dir.join("t.db");
    let st: Arc<dyn HostedStorage> =
        Arc::new(crate::SqliteStorage::open(&db).unwrap_or_else(|_| panic!("open")));
    let (r, _) = routers_with(st);
    assert_eq!(
        import(r.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    for (rid, sc) in [("r1", 1), ("r2", 2)] {
        let (s, b) = post(
            &r.public,
            &f.election_id,
            rid,
            &make_package(&f, sc, b"candidate-a"),
        )
        .await;
        assert_eq!(s, axum::http::StatusCode::CREATED, "{b}");
    }
    let alt = ring_cbor(&[1, 2, 4]);
    let conn = rusqlite::Connection::open(&db).unwrap_or_else(|_| panic!("conn"));
    conn.execute(
        "UPDATE elections SET registry_cbor = ?1 WHERE id = ?2",
        params![alt, f.election_id],
    )
    .unwrap_or_else(|_| panic!("tamper"));
    // (A ballot valid under the tampered ring + original manifest cannot even be
    // constructed: the statement binds the manifest's registry commitment.)
    let (s, b) = post(
        &r.public,
        &f.election_id,
        "r3",
        &make_package(&f, 3, b"candidate-a"),
    )
    .await;
    println!("REVIEW registry-tamper warm: status={s} body={b}");
    assert_ne!(s, axum::http::StatusCode::CREATED);
    // And with candidates tampered.
    conn.execute(
        "UPDATE elections SET registry_cbor = ?1 WHERE id = ?2",
        params![fixture().registry_cbor, f.election_id],
    )
    .unwrap_or_else(|_| panic!("restore"));
    conn.execute(
        "UPDATE elections SET candidate_cbor = x'00' WHERE id = ?1",
        params![f.election_id],
    )
    .unwrap_or_else(|_| panic!("tamper cand"));
    let (s, b) = post(
        &r.public,
        &f.election_id,
        "r4",
        &make_package(&f, 3, b"candidate-a"),
    )
    .await;
    println!("REVIEW candidate-tamper warm: status={s} body={b}");
    assert_ne!(s, axum::http::StatusCode::CREATED);
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// ADMISSION / CANCELLATION / PANIC / PARTIAL FAILURE
// ---------------------------------------------------------------------------

/// Dropping the request future mid-flight must not leak the admission permit,
/// must leave at most one stored ballot, and a retry with the same receipt
/// must be idempotent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rev_request_cancellation_releases_permit_and_retry_is_idempotent() {
    let (storage, routers, state, f) = fresh().await;
    let pkg = make_package(&f, 1, b"candidate-a");
    for _ in 0..3 {
        let fut = post(&routers.public, &f.election_id, "cancel-me", &pkg);
        let _ = tokio::time::timeout(std::time::Duration::from_millis(5), fut).await;
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while state
        .intake_inflight
        .load(std::sync::atomic::Ordering::SeqCst)
        != 0
    {
        assert!(std::time::Instant::now() < deadline, "permit leaked");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let (s, b) = post(&routers.public, &f.election_id, "cancel-me", &pkg).await;
    println!("REVIEW cancel-retry: status={s} body={b}");
    assert!(matches!(s.as_u16(), 200 | 201), "{s} {b}");
    assert_eq!(rows(&storage.inner, &f.election_id).len(), 1);
}

/// A panic inside the locked section (phase 2) must release the permit,
/// survive mutex poisoning, and not corrupt the cache.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rev_panic_in_locked_section_recovers() {
    let (storage, routers, state, f) = fresh().await;
    let (s, b) = post(
        &routers.public,
        &f.election_id,
        "r1",
        &make_package(&f, 1, b"candidate-a"),
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::CREATED, "{b}");
    let s2 = storage.clone();
    *storage
        .receipt_hook
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(Box::new(move || {
        *s2.receipt_hook.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(|| {
            panic!("injected panic in phase 2 while holding ingest_lock")
        }));
    }));
    let (s, b) = post(
        &routers.public,
        &f.election_id,
        "r2",
        &make_package(&f, 2, b"candidate-b"),
    )
    .await;
    println!("REVIEW panic: status={s} body={b}");
    assert_eq!(s, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        state
            .intake_inflight
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    let (s, b) = post(
        &routers.public,
        &f.election_id,
        "r2",
        &make_package(&f, 2, b"candidate-b"),
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::CREATED, "after panic: {b}");
    assert_eq!(rows(&storage.inner, &f.election_id).len(), 2);
}

/// insert_ballot fails (partial failure) after the cache entry was taken.
/// The next ballot must be accepted correctly and the sequence stay contiguous.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rev_insert_failure_then_recovery_keeps_ledger_consistent() {
    let (storage, routers, state, f) = fresh().await;
    for (rid, sc) in [("r1", 1), ("r2", 2)] {
        let (s, b) = post(
            &routers.public,
            &f.election_id,
            rid,
            &make_package(&f, sc, b"candidate-a"),
        )
        .await;
        assert_eq!(s, axum::http::StatusCode::CREATED, "{b}");
    }
    storage
        .fail_next_insert
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let pkg3 = make_package(&f, 3, b"candidate-b");
    let (s, b) = post(&routers.public, &f.election_id, "r3", &pkg3).await;
    println!("REVIEW insert-fail: status={s} body={b}");
    assert!(s.is_server_error());
    assert!(
        state
            .open_ledger_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty(),
        "cache entry must be dropped on a failed commit"
    );
    assert_eq!(rows(&storage.inner, &f.election_id).len(), 2);
    let (s, b) = post(&routers.public, &f.election_id, "r3", &pkg3).await;
    assert_eq!(s, axum::http::StatusCode::CREATED, "{b}");
    let seqs: Vec<u64> = rows(&storage.inner, &f.election_id)
        .iter()
        .map(|r| r.seq)
        .collect();
    assert_eq!(seqs, vec![1, 2, 3]);
}

// ---------------------------------------------------------------------------
// CONCURRENT WRITERS
// ---------------------------------------------------------------------------

/// Concurrent valid voters, a duplicate-nullifier re-vote, and invalid proofs
/// mixed together: exactly the three distinct voters are stored, invalids are
/// rejected, and a cold replay of the database accepts the same set.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn rev_concurrent_valid_invalid_and_duplicate_mix() {
    let (storage, routers, _state, f) = fresh().await;
    let mut invalid = make_package(&f, 1, b"candidate-a");
    let n = invalid.len();
    invalid[n - 3] ^= 0x40;
    let mut tasks = Vec::new();
    for (i, sc) in [1u64, 2, 3, 1, 2, 3].into_iter().enumerate() {
        let public = routers.public.clone();
        let id = f.election_id.clone();
        let pkg = make_package(
            &f,
            sc,
            if i % 2 == 0 {
                b"candidate-a"
            } else {
                b"candidate-b"
            },
        );
        tasks.push(tokio::spawn(async move {
            post(&public, &id, &format!("v{i}"), &pkg).await.0
        }));
    }
    for i in 0..6 {
        let public = routers.public.clone();
        let id = f.election_id.clone();
        let pkg = invalid.clone();
        tasks.push(tokio::spawn(async move {
            post(&public, &id, &format!("bad{i}"), &pkg).await.0
        }));
    }
    let mut created = 0;
    for t in tasks {
        if t.await.unwrap_or_else(|_| panic!("join")).as_u16() == 201 {
            created += 1;
        }
    }
    let stored = rows(&storage.inner, &f.election_id);
    println!("REVIEW mix: created={created} stored={}", stored.len());
    assert_eq!(created, 3);
    assert_eq!(stored.len(), 3);
    let seqs: Vec<u64> = stored.iter().map(|r| r.seq).collect();
    assert_eq!(seqs, vec![1, 2, 3]);
    // Cold replay equivalence: finalize replays everything independently.
    let (s, b) = req(
        routers.admin.clone(),
        "POST",
        &format!("/api/v1/admin/elections/{}/close", f.election_id),
        None,
        &[("x-admin-token", "test-admin-token")],
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::OK, "{b}");
}

/// Two backend processes (independent ingest locks + caches) sharing one
/// SQLite file, DIFFERENT voters racing: reports whether `seq` collides.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn rev_two_processes_different_voters_seq_collision_probe() {
    let mut collisions = 0;
    for trial in 0..6 {
        let f = fixture();
        let dir = std::env::temp_dir().join(format!("pb-rev-2p-{}-{trial}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|_| panic!("dir"));
        let db = dir.join("two.db");
        let s1: Arc<dyn HostedStorage> =
            Arc::new(crate::SqliteStorage::open(&db).unwrap_or_else(|_| panic!("o1")));
        let s2: Arc<dyn HostedStorage> =
            Arc::new(crate::SqliteStorage::open(&db).unwrap_or_else(|_| panic!("o2")));
        let (a, _) = routers_with(s1.clone());
        let (b, _) = routers_with(s2);
        assert_eq!(
            import(a.admin.clone(), &f).await,
            axum::http::StatusCode::CREATED
        );
        let mut tasks = Vec::new();
        for (i, sc) in [1u64, 2, 3].into_iter().enumerate() {
            let public = if i % 2 == 0 {
                a.public.clone()
            } else {
                b.public.clone()
            };
            let id = f.election_id.clone();
            let pkg = make_package(&f, sc, b"candidate-a");
            tasks.push(tokio::spawn(async move {
                post(&public, &id, &format!("p{i}"), &pkg).await.0
            }));
        }
        for t in tasks {
            let _ = t.await;
        }
        let stored = rows(s1.as_ref(), &f.election_id);
        let mut seqs: Vec<u64> = stored.iter().map(|r| r.seq).collect();
        seqs.dedup();
        if seqs.len() != stored.len() {
            collisions += 1;
        }
        println!(
            "REVIEW 2proc trial {trial}: stored={} seqs={:?}",
            stored.len(),
            stored.iter().map(|r| r.seq).collect::<Vec<_>>()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    println!("REVIEW 2proc seq collisions in 6 trials: {collisions}");
}

/// Schema fact: nothing in SQLite prevents two rows with the same `seq`,
/// or a ballot row for a closed election.
#[tokio::test]
async fn rev_schema_does_not_enforce_seq_or_open_state() {
    let f = fixture();
    let dir = std::env::temp_dir().join(format!("pb-rev-schema-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|_| panic!("dir"));
    let db = dir.join("s.db");
    let st: Arc<dyn HostedStorage> =
        Arc::new(crate::SqliteStorage::open(&db).unwrap_or_else(|_| panic!("open")));
    let (r, _) = routers_with(st.clone());
    assert_eq!(
        import(r.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    let _ = st.set_election_state(&f.election_id, "open", "closed");
    let mk = |rid: &str, nul: u8, seq: u64| BallotRecord {
        election_id: f.election_id.clone(),
        receipt_id: rid.to_owned(),
        package_cbor: vec![1],
        envelope_hash_hex: "h".into(),
        nullifier: vec![nul; 32],
        seq,
    };
    assert!(
        st.insert_ballot(mk("a", 1, 1)).is_ok(),
        "insert into closed election"
    );
    assert!(
        st.insert_ballot(mk("b", 2, 1)).is_ok(),
        "duplicate seq accepted"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// CRYPTOGRAPHIC EQUIVALENCE (differential)
// ---------------------------------------------------------------------------

fn lifecycle_for(
    manifest: &tari_cc_private_ballot_ballot::ElectionManifest,
) -> ElectionLifecycleV1 {
    let p = Blake3HashProviderV1;
    let mh = manifest.canonical_hash(&p).unwrap_or_else(|_| panic!("mh"));
    let mut lc = ElectionLifecycleV1::new();
    lc.freeze(mh, manifest.registry_commitment())
        .unwrap_or_else(|_| panic!("freeze"));
    lc.open().unwrap_or_else(|_| panic!("open"));
    lc
}

/// Original single-package verifier vs shared batch verifier on valid
/// packages and on ~120 targeted mutations (byte flips across the whole
/// package, truncation, extension, garbage), singly and inside mixed batches.
#[test]
fn rev_batch_vs_single_verifier_differential() {
    let f = fixture();
    let (manifest, candidates, registry) = load_fixture(&f);
    let p = Blake3HashProviderV1;
    let verifier = build_tari_triptych_verifier_from_registry_v1(&registry, &p)
        .unwrap_or_else(|_| panic!("verifier"));
    let good1 = make_package(&f, 1, b"candidate-a");
    let good2 = make_package(&f, 2, b"candidate-b");
    let mut corpus: Vec<(String, Vec<u8>)> = vec![
        ("good1".into(), good1.clone()),
        ("good2".into(), good2.clone()),
    ];
    let n = good1.len();
    // byte flips spread over the package
    let step = (n / 90).max(1);
    let mut i = 0;
    while i < n {
        let mut m = good1.clone();
        m[i] ^= 0x01;
        corpus.push((format!("flip@{i}"), m));
        i += step;
    }
    corpus.push(("trunc1".into(), good1[..n - 1].to_vec()));
    corpus.push(("trunc-half".into(), good1[..n / 2].to_vec()));
    let mut ext = good1.clone();
    ext.push(0);
    corpus.push(("extended".into(), ext));
    corpus.push(("empty".into(), vec![]));
    corpus.push(("garbage".into(), vec![0xff; 64]));
    // wrong-manifest variant: package from a different election revision
    let f2 = fixture_with(&f.election_id, "other");
    corpus.push((
        "other-manifest".into(),
        make_package(&f2, 1, b"candidate-a"),
    ));

    let decision = |single: Result<(), tari_cc_private_ballot_protocol::ProtocolError>| {
        single.map_err(|e| e.code())
    };
    let mut singles = Vec::new();
    for (label, pkg) in &corpus {
        let mut ledger = BallotAcceptanceLedger::new();
        let lc = lifecycle_for(&manifest);
        let single = decision(ingest_approval_ballot_package_v1(
            pkg,
            &manifest,
            &candidates,
            &lc,
            &mut ledger,
            &p,
            &verifier,
        ));
        let batch1 = verify_approval_ballot_packages_batch_v1(
            &[pkg.as_slice()],
            &manifest,
            &candidates,
            &p,
            &verifier,
        )
        .pop()
        .map(|r| r.map(|_| ()).map_err(|e| e.code()));
        assert_eq!(
            Some(single.clone()),
            batch1,
            "single vs batch-of-1 differ for {label}"
        );
        singles.push(single);
    }
    // Mixed batches in chunks of 16 (the replay chunk size), shuffled by stride.
    let refs: Vec<&[u8]> = corpus.iter().map(|(_, b)| b.as_slice()).collect();
    for chunk_start in (0..refs.len()).step_by(16) {
        let chunk = &refs[chunk_start..(chunk_start + 16).min(refs.len())];
        let res =
            verify_approval_ballot_packages_batch_v1(chunk, &manifest, &candidates, &p, &verifier);
        assert_eq!(res.len(), chunk.len());
        for (k, r) in res.into_iter().enumerate() {
            let got = r.map(|_| ()).map_err(|e| e.code());
            assert_eq!(
                got,
                singles[chunk_start + k],
                "mixed-batch differs for {}",
                corpus[chunk_start + k].0
            );
        }
    }
    let accepted = singles.iter().filter(|s| s.is_ok()).count();
    println!(
        "REVIEW differential: {} cases, {} accepted (expected 2)",
        corpus.len(),
        accepted
    );
    assert_eq!(accepted, 2);
}

// ---------------------------------------------------------------------------
// GLOBAL LOCK: what removing `ingest_lock` from intake breaks
// ---------------------------------------------------------------------------

/// Voter A is held INSIDE its serialized phase (just before `insert_ballot`)
/// while voter B submits. With `ingest_lock`, B must wait and receives seq 2.
/// Without it, B reads the same stored rows and also gets seq 1: `seq` is not
/// UNIQUE in SQLite, so both rows commit and the stored order becomes ambiguous.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rev_concurrent_voters_are_serialized_and_seq_is_gap_free() {
    let (storage, routers, _state, f) = fresh().await;
    let pkg_a = make_package(&f, 1, b"candidate-a");
    let pkg_b = make_package(&f, 2, b"candidate-b");
    let late_b: Arc<std::sync::Mutex<Option<std::thread::JoinHandle<()>>>> =
        Arc::new(std::sync::Mutex::new(None));
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let hook_late = late_b.clone();
    let public = routers.public.clone();
    let id = f.election_id.clone();
    *storage
        .insert_hook
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(Box::new(move || {
        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap_or_else(|_| panic!("rt"));
            let _ = rt.block_on(post(&public, &id, "vb", &pkg_b));
            let _ = done_tx.send(());
        });
        *hook_late.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        // Give B a bounded window to run concurrently with A's commit.
        let _ = done_rx.recv_timeout(std::time::Duration::from_secs(6));
    }));
    let (s, b) = post(&routers.public, &f.election_id, "va", &pkg_a).await;
    assert_eq!(s, axum::http::StatusCode::CREATED, "{b}");
    let handle = late_b.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(h) = handle {
        let _ = h.join();
    }
    let seqs: Vec<u64> = rows(&storage.inner, &f.election_id)
        .iter()
        .map(|r| r.seq)
        .collect();
    println!("REVIEW lock-test seqs={seqs:?}");
    assert_eq!(seqs, vec![1, 2], "concurrent voters must be serialized");
}

// ---------------------------------------------------------------------------
// MULTI-PROCESS LIMITATION (documented, deterministic)
// ---------------------------------------------------------------------------

/// KNOWN LIMITATION (single-process deployment requirement). Two backends with
/// independent `ingest_lock`s and caches over ONE store, different voters: while
/// process A is inside its commit, process B commits too and both read the same
/// stored rows, so both assign `seq = 1`. Nullifier uniqueness is unaffected and
/// each process's cache fails closed (row comparison) afterwards, so only the
/// ordering/`seq` numbering is degraded. If `seq` ever becomes UNIQUE in storage
/// this test must be updated together with docs/security/MULTI_PROCESS_INTAKE_DESIGN_2026-12.md.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn known_limitation_two_processes_assign_duplicate_seq_but_stay_fail_closed() {
    let f = fixture();
    let storage = Arc::new(FreezeHookStorage::new());
    let (a, _state_a) = routers_with(storage.clone());
    let (b, _state_b) = routers_with(storage.clone());
    assert_eq!(
        import(a.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    let pkg_b = make_package(&f, 2, b"candidate-b");
    let late: Arc<std::sync::Mutex<Option<std::thread::JoinHandle<()>>>> =
        Arc::new(std::sync::Mutex::new(None));
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let (hook_late, public_b, id) = (late.clone(), b.public.clone(), f.election_id.clone());
    *storage
        .insert_hook
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(Box::new(move || {
        let h = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap_or_else(|_| panic!("rt"));
            let _ = rt.block_on(post(&public_b, &id, "vb", &pkg_b));
            let _ = tx.send(());
        });
        *hook_late.lock().unwrap_or_else(|e| e.into_inner()) = Some(h);
        let _ = rx.recv_timeout(std::time::Duration::from_secs(20));
    }));
    let (s, body) = post(
        &a.public,
        &f.election_id,
        "va",
        &make_package(&f, 1, b"candidate-a"),
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::CREATED, "{body}");
    if let Some(h) = late.lock().unwrap_or_else(|e| e.into_inner()).take() {
        let _ = h.join();
    }
    let seqs: Vec<u64> = rows(&storage.inner, &f.election_id)
        .iter()
        .map(|r| r.seq)
        .collect();
    println!("REVIEW two-process seqs={seqs:?}");
    assert_eq!(seqs.len(), 2, "both voters stored (distinct nullifiers)");
    assert_eq!(
        seqs,
        vec![1, 1],
        "duplicate seq: documented multi-process limitation"
    );
    // Each process fails closed afterwards: a third voter is accepted by either
    // process (stale caches are rejected by the row comparison and replayed),
    // and a re-vote is refused by both.
    let (s, body) = post(
        &a.public,
        &f.election_id,
        "vc",
        &make_package(&f, 3, b"candidate-a"),
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::CREATED, "{body}");
    let (s, _) = post(
        &b.public,
        &f.election_id,
        "dup",
        &make_package(&f, 1, b"candidate-b"),
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::CONFLICT);
    assert_eq!(rows(&storage.inner, &f.election_id).len(), 3);
}
