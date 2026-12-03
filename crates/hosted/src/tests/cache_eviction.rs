//! R2 remediation: bounded single-entry LRU for the verified-ledger caches,
//! phase-1 (outside-lock) rebuild after eviction, and the concurrency / close /
//! finalize interactions around it.

use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use super::independent_review::{fresh, post, routers_with, rows};
use super::*;
use crate::{LEDGER_CACHE_MAX_ELECTIONS, LruCache};

// ---------------------------------------------------------------------------
// LruCache unit tests
// ---------------------------------------------------------------------------

#[test]
fn lru_adding_entry_17_evicts_exactly_one_least_recent() {
    let mut c: LruCache<u32> = LruCache::new(LEDGER_CACHE_MAX_ELECTIONS, usize::MAX);
    for i in 0..16 {
        assert!(c.insert(&format!("e{i}"), i, 1));
    }
    assert_eq!(c.len(), 16);
    assert!(c.insert("e16", 16, 1));
    assert_eq!(c.len(), 16, "bounded");
    assert!(!c.contains_key("e0"), "oldest evicted");
    for i in 1..=16 {
        assert!(c.contains_key(&format!("e{i}")), "e{i} must survive");
    }
}

#[test]
fn lru_get_and_reinsert_refresh_recency() {
    let mut c: LruCache<u32> = LruCache::new(3, usize::MAX);
    for k in ["a", "b", "c"] {
        c.insert(k, 0, 1);
    }
    assert!(c.get("a").is_some()); // a is now most recent
    c.insert("d", 0, 1); // evicts b (least recent)
    assert!(
        c.contains_key("a") && !c.contains_key("b") && c.contains_key("c") && c.contains_key("d")
    );
    // peek does NOT refresh
    assert!(c.peek("c").is_some());
    c.insert("e", 0, 1); // evicts c? order now: a(get), c, d -> c is least recent after a,d refreshed?
    // recency order before this insert: c(oldest, peek ignored), a, d  -> c evicted
    assert!(!c.contains_key("c"));
    // re-inserting an existing key replaces it and refreshes it
    c.insert("a", 1, 1);
    c.insert("f", 0, 1);
    assert!(c.contains_key("a"));
}

#[test]
fn lru_byte_budget_is_enforced_and_oversize_is_never_cached() {
    let mut c: LruCache<()> = LruCache::new(16, 100);
    assert!(c.insert("a", (), 60));
    assert!(c.insert("b", (), 30));
    assert_eq!(c.total_bytes(), 90);
    assert!(c.insert("c", (), 40)); // must evict a (LRU) to fit
    assert!(!c.contains_key("a") && c.contains_key("b") && c.contains_key("c"));
    assert_eq!(c.total_bytes(), 70);
    assert!(!c.insert("huge", (), 101), "bigger than the whole budget");
    assert!(!c.contains_key("huge"));
    assert_eq!(c.take("b"), Some(()));
    assert_eq!(c.total_bytes(), 40);
    c.remove("c");
    assert_eq!(c.total_bytes(), 0);
    assert!(c.is_empty());
    // replacing with an oversize value drops the old entry (never serves stale)
    c.insert("x", (), 10);
    assert!(!c.insert("x", (), 1000));
    assert!(!c.contains_key("x"));
}

// ---------------------------------------------------------------------------
// Eviction behaviour through the real intake path
// ---------------------------------------------------------------------------

async fn vote_once(routers: &TestRouters, f: &Fixture, receipt: &str, scalar: u64) {
    let (s, b) = post(
        &routers.public,
        &f.election_id,
        receipt,
        &make_package(f, scalar, b"candidate-a"),
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::CREATED, "{receipt}: {b}");
}

/// 16 unrelated elections evict only the least-recently-used entry (the idle
/// victim); the other 15 stay cached, and the victim's rebuild happens in
/// phase 1, outside `ingest_lock` (zero replays under the lock).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evicted_victim_is_rebuilt_outside_the_lock_and_others_survive() {
    let victim = fixture();
    let storage = Arc::new(InMemoryStorage::new());
    let (routers, state) = routers_with(storage.clone());
    assert_eq!(
        import(routers.admin.clone(), &victim).await,
        axum::http::StatusCode::CREATED
    );
    vote_once(&routers, &victim, "v1", 1).await;
    vote_once(&routers, &victim, "v2", 2).await;
    for i in 0..16 {
        let other = fixture_with(&format!("other-election-{i:02}"), &format!("rev-{i}"));
        assert_eq!(
            import(routers.admin.clone(), &other).await,
            axum::http::StatusCode::CREATED
        );
        vote_once(&routers, &other, "o1", 1).await;
    }
    {
        let cache = state
            .open_ledger_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        assert_eq!(cache.len(), LEDGER_CACHE_MAX_ELECTIONS);
        assert!(
            !cache.contains_key(&victim.election_id),
            "idle victim is the LRU entry"
        );
        for i in 0..16 {
            assert!(
                cache.contains_key(&format!("other-election-{i:02}")),
                "other {i} must survive (no clear-all)"
            );
        }
    }
    let replays0 = state.intake_stats.replays_under_lock.load(SeqCst);
    let prewarm0 = state.intake_stats.prewarms.load(SeqCst);
    // (Verification counts are asserted in tests/intake_cache_eviction_counts.rs;
    // the global counter is shared by parallel lib tests.)
    vote_once(&routers, &victim, "v3", 3).await;
    assert_eq!(
        state.intake_stats.replays_under_lock.load(SeqCst),
        replays0,
        "no replay under ingest_lock"
    );
    assert_eq!(state.intake_stats.prewarms.load(SeqCst), prewarm0 + 1);
}

/// An attacker keeps opening/using unrelated elections (more than the cache
/// holds) while a legitimate election processes ballots. The victim is touched
/// every round so it stays resident: every victim ballot after the first is a
/// 1-verification cache hit and nothing ever replays under the global lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attacker_cycling_unrelated_elections_cannot_force_victim_cold_replays() {
    const ATTACKER_ELECTIONS: usize = 20; // > cache capacity (16)
    const ROUNDS: u64 = 24;
    let victim = fixture_ring("victim-election", "v", ROUNDS + 1);
    let storage = Arc::new(InMemoryStorage::new());
    let (routers, state) = routers_with(storage.clone());
    assert_eq!(
        import(routers.admin.clone(), &victim).await,
        axum::http::StatusCode::CREATED
    );
    let attackers: Vec<Fixture> = (0..ATTACKER_ELECTIONS)
        .map(|i| fixture_with(&format!("attacker-{i:02}"), &format!("a{i}")))
        .collect();
    for a in &attackers {
        assert_eq!(
            import(routers.admin.clone(), a).await,
            axum::http::StatusCode::CREATED
        );
    }
    for round in 0..ROUNDS {
        vote_once(&routers, &victim, &format!("v{round}"), round + 1).await;
        let a = &attackers[(round as usize) % ATTACKER_ELECTIONS];
        vote_once(
            &routers,
            a,
            &format!("a{round}"),
            1 + round / ATTACKER_ELECTIONS as u64,
        )
        .await;
    }
    let replays = state.intake_stats.replays_under_lock.load(SeqCst);
    let hits = state.intake_stats.cache_hits.load(SeqCst);
    assert_eq!(
        hits,
        2 * ROUNDS,
        "every ballot (victim and attacker) ended in a phase-2 cache hit"
    );
    assert!(
        state
            .open_ledger_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&victim.election_id)
    );
    assert_eq!(replays, 0, "no replay ever ran under the global lock");
    assert_eq!(
        rows(storage.as_ref(), &victim.election_id).len() as u64,
        ROUNDS
    );
    assert!(
        state
            .open_ledger_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
            <= LEDGER_CACHE_MAX_ELECTIONS
    );
}

/// Worst-timed eviction: the entry disappears AFTER phase 1 and BEFORE phase 2
/// takes it. The ballot must still be accepted correctly via the fail-closed
/// replay under the lock, and the result must match a cold process.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn eviction_between_phases_falls_back_to_verified_replay() {
    let (storage, routers, state, f) = fresh().await;
    vote_once(&routers, &f, "r1", 1).await;
    let hook_state = state.clone();
    let id = f.election_id.clone();
    let s2 = storage.clone();
    // 1st receipt lookup = phase 1 (re-arm); 2nd = phase 2 inside the lock,
    // after the open check and before the cache is taken.
    *storage
        .receipt_hook
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(Box::new(move || {
        *s2.receipt_hook.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(move || {
            hook_state
                .open_ledger_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id)
        }));
    }));
    let replays0 = state.intake_stats.replays_under_lock.load(SeqCst);
    vote_once(&routers, &f, "r2", 2).await;
    assert_eq!(
        state.intake_stats.replays_under_lock.load(SeqCst),
        replays0 + 1
    );
    // A duplicate of voter 1 is still refused, a new voter still accepted.
    let (s, _) = post(
        &routers.public,
        &f.election_id,
        "dup",
        &make_package(&f, 1, b"candidate-b"),
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::CONFLICT);
    vote_once(&routers, &f, "r3", 3).await;
    let seqs: Vec<u64> = rows(&storage.inner, &f.election_id)
        .iter()
        .map(|r| r.seq)
        .collect();
    assert_eq!(seqs, vec![1, 2, 3]);
}

/// Closing and finalizing around in-flight intake. A ballot sits between its
/// `open` check and its insert; a finalize attempt must be refused (election
/// not closed), the queued close completes only after the commit, and the
/// finalized archive contains the committed ballot. Also checks that close
/// invalidates the open cache entry and finalize populates the finalized one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn close_and_finalize_around_in_flight_intake() {
    let (storage, routers, state, f) = fresh().await;
    let finalize_during = Arc::new(std::sync::Mutex::new(None));
    let close_rx = Arc::new(std::sync::Mutex::new(None));
    let (fd, cr) = (finalize_during.clone(), close_rx.clone());
    let (admin, id) = (routers.admin.clone(), f.election_id.clone());
    *storage
        .insert_hook
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(Box::new(move || {
        let run = |uri: String, admin: axum::Router| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap_or_else(|_| panic!("rt"));
            rt.block_on(req(
                admin,
                "POST",
                &uri,
                None,
                &[("x-admin-token", "test-admin-token")],
            ))
        };
        // finalize while open: refused
        let (s, b) = run(
            format!("/api/v1/admin/elections/{id}/finalize"),
            admin.clone(),
        );
        *fd.lock().unwrap_or_else(|e| e.into_inner()) = Some((s, b));
        // close while in flight: must queue behind the lock
        let (tx, rx) = std::sync::mpsc::channel();
        let (admin2, id2) = (admin.clone(), id.clone());
        std::thread::spawn(move || {
            let _ = tx.send(run(format!("/api/v1/admin/elections/{id2}/close"), admin2).0);
        });
        let early = rx.recv_timeout(std::time::Duration::from_secs(2));
        *cr.lock().unwrap_or_else(|e| e.into_inner()) = Some((rx, early.is_ok()));
    }));
    vote_once(&routers, &f, "late", 1).await;
    let (s, b) = finalize_during
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .unwrap_or_else(|| panic!("hook ran"));
    assert_eq!(
        s,
        axum::http::StatusCode::CONFLICT,
        "finalize of an open election: {b}"
    );
    let (rx, closed_early) = close_rx
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .unwrap_or_else(|| panic!("hook ran"));
    assert!(!closed_early, "close must not complete mid-commit");
    assert_eq!(
        rx.recv_timeout(std::time::Duration::from_secs(30)).ok(),
        Some(axum::http::StatusCode::OK)
    );
    assert!(
        !state
            .open_ledger_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&f.election_id),
        "close drops the open entry"
    );
    record_desktop_transport_binding(&storage.inner, &f, 1);
    let (s, b) = req(
        routers.admin.clone(),
        "POST",
        &format!("/api/v1/admin/elections/{}/finalize", f.election_id),
        None,
        &[("x-admin-token", "test-admin-token")],
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::OK, "{b}");
    assert!(b.contains("\"accepted_ballots\":1"), "{b}");
    let (s, b) = req(
        routers.public.clone(),
        "GET",
        &format!("/api/v1/elections/{}/results", f.election_id),
        None,
        &[],
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::OK, "{b}");
    assert!(
        state
            .verified_ledger_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&f.election_id)
    );
}

/// Stored-row tampering with the LRU/phase-1 rebuild in play: a prewarm over
/// tampered rows fails closed and plants nothing; a warm entry plus a later
/// row edit is rejected by the byte comparison.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tampered_rows_never_survive_prewarm_or_warm_cache() {
    let (storage, routers, state, f) = fresh().await;
    vote_once(&routers, &f, "r1", 1).await;
    // Warm entry exists; tamper a stored row on the next read.
    storage.tamper_first_ballot.store(true, SeqCst);
    let (s, _) = post(
        &routers.public,
        &f.election_id,
        "r2",
        &make_package(&f, 2, b"candidate-b"),
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(rows(&storage.inner, &f.election_id).len(), 1);
    // Entry was taken and not reinserted; the next attempt prewarms from the
    // still-tampered rows, fails the replay, plants no entry, and is refused.
    assert!(
        !state
            .open_ledger_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&f.election_id)
    );
    let (s, _) = post(
        &routers.public,
        &f.election_id,
        "r2",
        &make_package(&f, 2, b"candidate-b"),
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        !state
            .open_ledger_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&f.election_id)
    );
    // Tampering removed: service recovers, and the ledger is correct.
    storage.tamper_first_ballot.store(false, SeqCst);
    vote_once(&routers, &f, "r2", 2).await;
    assert_eq!(rows(&storage.inner, &f.election_id).len(), 2);
}

/// Concurrent submissions from two voters in two elections while one election
/// is being evicted and rebuilt: all valid distinct voters are stored exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_voters_across_evictions_store_each_voter_once() {
    let victim = fixture();
    let storage = Arc::new(InMemoryStorage::new());
    let (routers, _state) = routers_with(storage.clone());
    assert_eq!(
        import(routers.admin.clone(), &victim).await,
        axum::http::StatusCode::CREATED
    );
    let others: Vec<Fixture> = (0..18)
        .map(|i| fixture_with(&format!("churn-{i:02}"), &format!("c{i}")))
        .collect();
    for o in &others {
        assert_eq!(
            import(routers.admin.clone(), o).await,
            axum::http::StatusCode::CREATED
        );
    }
    let mut tasks = Vec::new();
    for (i, sc) in [1u64, 2, 3, 1, 2, 3].into_iter().enumerate() {
        let (public, id) = (routers.public.clone(), victim.election_id.clone());
        let pkg = make_package(&victim, sc, b"candidate-a");
        tasks.push(tokio::spawn(async move {
            post(&public, &id, &format!("v{i}"), &pkg).await.0
        }));
    }
    for o in &others {
        let (public, id) = (routers.public.clone(), o.election_id.clone());
        let pkg = make_package(o, 1, b"candidate-a");
        tasks.push(tokio::spawn(async move {
            post(&public, &id, "o", &pkg).await.0
        }));
    }
    let mut created = 0;
    for t in tasks {
        if t.await.unwrap_or_else(|_| panic!("join")).as_u16() == 201 {
            created += 1;
        }
    }
    assert_eq!(created, 3 + others.len());
    let seqs: Vec<u64> = rows(storage.as_ref(), &victim.election_id)
        .iter()
        .map(|r| r.seq)
        .collect();
    assert_eq!(seqs, vec![1, 2, 3]);
}

/// While voter A's commit is in progress the election's entry is checked out
/// (absent). Voter B finishing phase 1 at that moment must NOT start a
/// redundant full-ledger rebuild; and the pin is released afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_voter_does_not_prewarm_while_entry_is_checked_out() {
    let f = fixture_ring("pin-election", "p", 6);
    let storage = Arc::new(super::independent_audit::FreezeHookStorage::new());
    let (routers, state) = routers_with(storage.clone());
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    vote_once(&routers, &f, "r1", 1).await;
    vote_once(&routers, &f, "r2", 2).await;
    let prewarms_before = state.intake_stats.prewarms.load(SeqCst);
    let pkg_b = make_package(&f, 4, b"candidate-b");
    let late: Arc<std::sync::Mutex<Option<std::thread::JoinHandle<()>>>> =
        Arc::new(std::sync::Mutex::new(None));
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let (hook_late, public, id) = (late.clone(), routers.public.clone(), f.election_id.clone());
    let probe_state = state.clone();
    let seen_prewarms = Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX));
    let seen = seen_prewarms.clone();
    *storage
        .insert_hook
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(Box::new(move || {
        let h = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap_or_else(|_| panic!("rt"));
            let _ = rt.block_on(post(&public, &id, "vb", &pkg_b));
            let _ = tx.send(());
        });
        *hook_late.lock().unwrap_or_else(|e| e.into_inner()) = Some(h);
        // B completes its phase 1 and blocks on the lock A holds.
        let _ = rx.recv_timeout(std::time::Duration::from_secs(5));
        seen.store(probe_state.intake_stats.prewarms.load(SeqCst), SeqCst);
    }));
    vote_once(&routers, &f, "r3", 3).await;
    if let Some(h) = late.lock().unwrap_or_else(|e| e.into_inner()).take() {
        let _ = h.join();
    }
    assert_eq!(
        seen_prewarms.load(SeqCst),
        prewarms_before,
        "no redundant rebuild while the entry was checked out"
    );
    assert_eq!(rows(&storage.inner, &f.election_id).len(), 4);
    let cache = state
        .open_ledger_cache
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    assert!(cache.contains_key(&f.election_id));
    assert!(cache.is_resident_or_pinned(&f.election_id));
}
