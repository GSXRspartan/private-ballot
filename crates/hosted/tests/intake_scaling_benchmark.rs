//! AUDIT-05 intake scaling benchmark (manual, `#[ignore]`d, release mode).
//!
//! Works unchanged against the pre- and post-optimization hosted crate (public
//! API only), so the same file measures both. Synthetic data, real SQLite.
//!
//! * `intake_full_sequence`: accepts BENCH_N valid ballots one by one over the
//!   HTTP router into a fresh database and reports total wall time and
//!   the Triptych verification count.
//! * `intake_marginal_cost`: preloads BENCH_N-1 ballots directly into SQLite
//!   (no quadratic setup), then times the next two valid ballots (the first is
//!   a cold process, the second is warm) and one invalid-proof request.
//!
//! ```text
//! BENCH_RING=128 BENCH_N=100 cargo test --release --locked //!   -p tari-cc-private-ballot-hosted --test intake_scaling_benchmark //!   intake_full_sequence -- --ignored --nocapture
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use curve25519_dalek_v4::{constants::RISTRETTO_BASEPOINT_POINT, scalar::Scalar};
use tari_cc_private_ballot_ballot::{
    ApprovalBallotPayload, ApprovalLimits, BallotConfidentialityV1, BallotKindV1, BallotPackageV1,
    BallotPackageV1Input, CandidateDefinition, CandidateId, CandidateSet, ElectionId,
    ElectionManifest, ElectionManifestV1, ElectionManifestV1Input,
};
use tari_cc_private_ballot_crypto::{
    TARI_TRIPTYCH_PROOF_SUITE_ID_V1, TariTriptychSecretKeyV1, prove_tari_triptych_prototype_v1,
    reset_verify_invocation_count, verify_invocation_count,
};
use tari_cc_private_ballot_hosted::{
    AppState, HostedStorage, SqliteStorage, hex_encode, router_with_state,
    storage::{BallotRecord, ElectionRecord},
    test_config,
};
use tari_cc_private_ballot_protocol::{
    Blake3HashProviderV1, CanonicalCborWriter, PROTOCOL_VERSION_V1,
};
use tari_cc_private_ballot_registry::RegistrySnapshot;
use tari_cc_private_ballot_verifier::{
    build_tari_triptych_verifier_from_registry_v1, reconstruct_approval_proof_statement,
};
use tower::ServiceExt;

const ELECTION: &str = "audit-intake-benchmark";

/// (package bytes, nullifier = linking tag)
type Proofed = (Vec<u8>, Vec<u8>);

struct Fixture {
    manifest: ElectionManifest,
    candidates: CandidateSet,
    registry: RegistrySnapshot,
}

fn fixture(ring: u64) -> Fixture {
    let p = Blake3HashProviderV1;
    let mut keys: Vec<[u8; 32]> = (1..=ring)
        .map(|m| {
            (RISTRETTO_BASEPOINT_POINT * Scalar::from(m))
                .compress()
                .to_bytes()
        })
        .collect();
    keys.sort_unstable();
    let mut w = CanonicalCborWriter::new();
    w.write_array_len(keys.len()).unwrap();
    for k in &keys {
        w.write_byte_string(k).unwrap();
    }
    let registry = RegistrySnapshot::from_canonical_cbor(&w.into_bytes()).unwrap();
    let candidates = CandidateSet::new(vec![
        CandidateDefinition::new(CandidateId::new(b"yes".to_vec()).unwrap(), "Yes".into()).unwrap(),
        CandidateDefinition::new(CandidateId::new(b"no".to_vec()).unwrap(), "No".into()).unwrap(),
    ])
    .unwrap();
    let manifest = ElectionManifest::V1(
        ElectionManifestV1::new(ElectionManifestV1Input {
            protocol_version: PROTOCOL_VERSION_V1,
            election_id: ElectionId::new(ELECTION.as_bytes().to_vec()).unwrap(),
            ballot_kind: BallotKindV1::NonBindingApprovalPilot,
            ballot_confidentiality: BallotConfidentialityV1::Public,
            registry_commitment: registry.canonical_commitment(&p).unwrap(),
            candidate_set_commitment: candidates.canonical_commitment(&p).unwrap(),
            proof_suite_id: TARI_TRIPTYCH_PROOF_SUITE_ID_V1.to_owned(),
            approval_limits: ApprovalLimits::new(1, 1, false).unwrap(),
            governance_source_revision: "benchmark".to_owned(),
        })
        .unwrap(),
    );
    Fixture {
        manifest,
        candidates,
        registry,
    }
}

/// Returns (package bytes, nullifier = linking tag).
fn package(f: &Fixture, scalar: u64, corrupt: bool) -> (Vec<u8>, Vec<u8>) {
    let p = Blake3HashProviderV1;
    let payload = ApprovalBallotPayload::new(
        vec![CandidateId::new(b"yes".to_vec()).unwrap()],
        &f.candidates,
        f.manifest.approval_limits(),
    )
    .unwrap();
    let verifier = build_tari_triptych_verifier_from_registry_v1(&f.registry, &p).unwrap();
    let statement = reconstruct_approval_proof_statement(&f.manifest, &payload, &p).unwrap();
    let secret =
        TariTriptychSecretKeyV1::from_canonical_bytes(Scalar::from(scalar).to_bytes()).unwrap();
    let mut proof = prove_tari_triptych_prototype_v1(&statement, &verifier, &secret).unwrap();
    let nullifier = proof[2..34].to_vec();
    if corrupt {
        let n = proof.len();
        proof[n - 1] ^= 1;
    }
    let bytes = BallotPackageV1::new(BallotPackageV1Input {
        protocol_version: PROTOCOL_VERSION_V1,
        manifest_hash: f.manifest.canonical_hash(&p).unwrap(),
        proof_suite_id: TARI_TRIPTYCH_PROOF_SUITE_ID_V1.to_owned(),
        proof,
        payload,
    })
    .unwrap()
    .to_canonical_cbor()
    .unwrap();
    (bytes, nullifier)
}

fn thread_cpu_ns() -> u64 {
    std::fs::read_to_string("/proc/thread-self/schedstat")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse().ok()))
        .unwrap_or(0)
}

async fn timed_ballot(router: &axum::Router, receipt: &str, pkg: &[u8]) -> (u16, u64, f64, f64) {
    let body = serde_json::json!({"receipt_id": receipt, "package_cbor_hex": hex_encode(pkg), "api_version": "v1"})
        .to_string();
    let request = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/api/v1/elections/{ELECTION}/ballots"))
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    reset_verify_invocation_count();
    let cpu0 = thread_cpu_ns();
    let t0 = Instant::now();
    let status = router
        .clone()
        .oneshot(request)
        .await
        .unwrap()
        .status()
        .as_u16();
    let wall = t0.elapsed().as_secs_f64() * 1e3;
    let cpu = (thread_cpu_ns().saturating_sub(cpu0)) as f64 / 1e6;
    (status, verify_invocation_count(), wall, cpu)
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn gen_packages(f: &Arc<Fixture>, count: u64) -> Vec<(Vec<u8>, Vec<u8>)> {
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1) as u64;
    let mut handles = Vec::new();
    for w in 0..workers {
        let f = f.clone();
        handles.push(std::thread::spawn(move || {
            (1..=count)
                .filter(|v| v % workers == w)
                .map(|v| (v, package(&f, v, false)))
                .collect::<Vec<_>>()
        }));
    }
    let mut all: Vec<(u64, Proofed)> = handles
        .into_iter()
        .flat_map(|h| h.join().unwrap())
        .collect();
    all.sort_by_key(|(v, _)| *v);
    all.into_iter().map(|(_, p)| p).collect()
}

fn seed_election(f: &Fixture, storage: &SqliteStorage) {
    let p = Blake3HashProviderV1;
    storage
        .put_election(ElectionRecord {
            id: ELECTION.to_owned(),
            manifest_cbor: f.manifest.to_canonical_cbor().unwrap(),
            registry_cbor: f.registry.to_canonical_cbor().unwrap(),
            candidate_cbor: f.candidates.to_canonical_cbor().unwrap(),
            state: "open".to_owned(),
            manifest_hash_hex: hex_encode(f.manifest.canonical_hash(&p).unwrap().as_bytes()),
        })
        .unwrap();
}

fn fresh_db(tag: &str) -> (std::path::PathBuf, Arc<SqliteStorage>) {
    let dir = std::env::temp_dir().join(format!("pb-scale-bench-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let storage = Arc::new(SqliteStorage::open(&dir.join("bench.db")).unwrap());
    (dir, storage)
}

fn new_router(storage: Arc<SqliteStorage>) -> axum::Router {
    let mut config = test_config();
    config.rate_limit_per_minute = 10_000;
    router_with_state(Arc::new(AppState::new(config, storage)))
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "manual release benchmark for AUDIT-05; see module docs"]
async fn intake_full_sequence() {
    let ring = env_u64("BENCH_RING", 128);
    let n = env_u64("BENCH_N", 100);
    assert!(n <= ring);
    let f = Arc::new(fixture(ring));
    let t = Instant::now();
    let packages = gen_packages(&f, n);
    eprintln!(
        "setup: ring={ring} generated {n} proofs in {:.1}s",
        t.elapsed().as_secs_f64()
    );
    let (dir, storage) = fresh_db(&format!("seq-{ring}-{n}"));
    seed_election(&f, &storage);
    let router = new_router(storage);
    reset_verify_invocation_count();
    let t0 = Instant::now();
    let mut last_ms = 0.0;
    for (i, (pkg, _)) in packages.iter().enumerate() {
        let t = Instant::now();
        let (status, _, _, _) = timed_ballot(&router, &format!("seq-{i}"), pkg).await;
        assert_eq!(status, 201, "ballot {i}");
        last_ms = t.elapsed().as_secs_f64() * 1e3;
    }
    let total = t0.elapsed().as_secs_f64();
    println!("ring,accepted,total_s,avg_ms_per_ballot,last_ballot_ms,verifications");
    println!(
        "{ring},{n},{total:.2},{:.1},{last_ms:.1},{}",
        total * 1e3 / n as f64,
        verify_invocation_count()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "manual release benchmark for AUDIT-05; see module docs"]
async fn intake_marginal_cost() {
    let ring = env_u64("BENCH_RING", 1024);
    let n = env_u64("BENCH_N", 100);
    assert!(n + 2 <= ring);
    let f = Arc::new(fixture(ring));
    let t = Instant::now();
    let valid = gen_packages(&f, n + 1);
    let (invalid, _) = package(&f, ring, true);
    eprintln!(
        "setup: ring={ring} generated {} proofs in {:.1}s",
        valid.len() + 1,
        t.elapsed().as_secs_f64()
    );
    let (dir, storage) = fresh_db(&format!("marg-{ring}-{n}"));
    seed_election(&f, &storage);
    for (i, (pkg, nullifier)) in valid.iter().take(n as usize - 1).enumerate() {
        storage
            .insert_ballot(BallotRecord {
                election_id: ELECTION.to_owned(),
                receipt_id: format!("preload-{i}"),
                package_cbor: pkg.clone(),
                envelope_hash_hex: format!("preload-{i}"),
                nullifier: nullifier.clone(),
                seq: i as u64 + 1,
            })
            .unwrap();
    }
    let router = new_router(storage);
    println!("ring,stored_before,request,status,verifications,wall_ms");
    let cases: [(&str, &[u8]); 4] = [
        ("invalid_proof", &invalid),
        ("valid_cold_first", &valid[n as usize - 1].0),
        ("valid_warm_next", &valid[n as usize].0),
        ("invalid_proof_again", &invalid),
    ];
    for (i, (label, pkg)) in cases.iter().enumerate() {
        let stored = if i < 2 { n - 1 } else { n };
        let (status, verifies, wall, _) = timed_ballot(&router, &format!("m-{i}"), pkg).await;
        println!("{ring},{stored},{label},{status},{verifies},{wall:.1}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Separates the costs inside one warm intake at N stored ballots: the
/// incoming proof verification (outside the lock), SQLite listing of every
/// stored ballot, the byte-for-byte cache validation compare, the insert, and
/// the election load. `lock_hold ~ get_election + list + compare + insert`.
#[test]
#[ignore = "manual release benchmark for AUDIT-05; see module docs"]
fn intake_component_costs() {
    use tari_cc_private_ballot_verifier::verify_approval_ballot_packages_batch_v1;
    let ring = env_u64("BENCH_RING", 1024);
    let n = env_u64("BENCH_N", 1000);
    assert!(n + 1 <= ring);
    let f = Arc::new(fixture(ring));
    let valid = gen_packages(&f, n + 1);
    let (dir, storage) = fresh_db(&format!("comp-{ring}-{n}"));
    seed_election(&f, &storage);
    for (i, (pkg, nullifier)) in valid.iter().take(n as usize).enumerate() {
        storage
            .insert_ballot(BallotRecord {
                election_id: ELECTION.to_owned(),
                receipt_id: format!("preload-{i}"),
                package_cbor: pkg.clone(),
                envelope_hash_hex: format!("preload-{i}"),
                nullifier: nullifier.clone(),
                seq: i as u64 + 1,
            })
            .unwrap();
    }
    let p = Blake3HashProviderV1;
    let reps = 5;
    let med = |mut v: Vec<f64>| {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v[v.len() / 2]
    };
    let mut t_get = Vec::new();
    let mut t_verifier = Vec::new();
    let mut t_verify = Vec::new();
    let mut t_list = Vec::new();
    let mut t_cmp = Vec::new();
    let mut bytes = 0usize;
    for _ in 0..reps {
        let t = Instant::now();
        let _ = storage.get_election(ELECTION).unwrap();
        t_get.push(t.elapsed().as_secs_f64() * 1e3);
        let t = Instant::now();
        let verifier = build_tari_triptych_verifier_from_registry_v1(&f.registry, &p).unwrap();
        t_verifier.push(t.elapsed().as_secs_f64() * 1e3);
        let t = Instant::now();
        let r = verify_approval_ballot_packages_batch_v1(
            &[valid[n as usize].0.as_slice()],
            &f.manifest,
            &f.candidates,
            &p,
            &verifier,
        );
        assert!(r[0].is_ok());
        t_verify.push(t.elapsed().as_secs_f64() * 1e3);
        let t = Instant::now();
        let a = storage.list_ballots(ELECTION).unwrap();
        t_list.push(t.elapsed().as_secs_f64() * 1e3);
        let b = a.clone();
        let t = Instant::now();
        assert!(a == b);
        t_cmp.push(t.elapsed().as_secs_f64() * 1e3);
        bytes = a.iter().map(|r| r.package_cbor.len()).sum();
    }
    let t = Instant::now();
    storage
        .insert_ballot(BallotRecord {
            election_id: ELECTION.to_owned(),
            receipt_id: "extra".to_owned(),
            package_cbor: valid[n as usize].0.clone(),
            envelope_hash_hex: "extra".to_owned(),
            nullifier: valid[n as usize].1.clone(),
            seq: n + 1,
        })
        .unwrap();
    let t_ins = t.elapsed().as_secs_f64() * 1e3;
    println!(
        "ring,stored,get_election_ms,build_verifier_ms,verify_incoming_ms,list_ballots_ms,cache_compare_ms,insert_ms,stored_package_bytes"
    );
    println!(
        "{ring},{n},{:.3},{:.2},{:.2},{:.2},{:.3},{:.2},{bytes}",
        med(t_get),
        med(t_verifier),
        med(t_verify),
        med(t_list),
        med(t_cmp),
        t_ins
    );
    let _ = std::fs::remove_dir_all(&dir);
}
