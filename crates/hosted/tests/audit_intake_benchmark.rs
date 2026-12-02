//! Ballot-intake cost benchmark used by the AUDIT-03 / AUDIT-05 review.
//!
//! Manual, `#[ignore]`d. Run in release mode in its own process:
//!
//! ```text
//! BENCH_RING=256 BENCH_CHECKPOINTS=0,32,64,128,255 \
//!   cargo test --release --locked -p tari-cc-private-ballot-hosted \
//!   --test audit_intake_benchmark -- --ignored --nocapture
//! ```
//!
//! For each checkpoint N it pre-loads N valid ballots directly into a fresh
//! SQLite database (bypassing intake so the setup itself is not quadratic),
//! then times three requests on a single-threaded runtime:
//! an undecodable package, a decodable package with an invalid proof, and one
//! new valid ballot. Reported per request: HTTP status, Triptych
//! verify-adapter invocations, wall latency, and CPU time of the runtime
//! thread (from /proc/thread-self/schedstat). The intake handler holds the
//! process-wide ingest lock from election load to return, so wall latency is
//! an upper bound on lock hold time for that request. All data is synthetic.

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

#[tokio::test(flavor = "current_thread")]
#[ignore = "manual release benchmark for AUDIT-03/AUDIT-05; see module docs"]
async fn audit_intake_cost_by_stored_ballot_count() {
    let ring: u64 = std::env::var("BENCH_RING")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(64);
    let checkpoints: Vec<u64> = std::env::var("BENCH_CHECKPOINTS")
        .unwrap_or_else(|_| "0,16,32,63".to_owned())
        .split(',')
        .map(|v| v.trim().parse().unwrap())
        .collect();
    let max = *checkpoints.iter().max().unwrap();
    assert!(
        max < ring,
        "need one unused credential above the largest checkpoint"
    );
    let f = Arc::new(fixture(ring));

    // Pre-generate proofs for voters 1..=max+1 in parallel (setup, untimed).
    let gen0 = Instant::now();
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1) as u64;
    let mut handles = Vec::new();
    for w in 0..workers {
        let f = f.clone();
        handles.push(std::thread::spawn(move || {
            (1..=max + 1)
                .filter(|v| v % workers == w)
                .map(|v| (v, package(&f, v, false)))
                .collect::<Vec<_>>()
        }));
    }
    let mut valid: Vec<(u64, Proofed)> = handles
        .into_iter()
        .flat_map(|h| h.join().unwrap())
        .collect();
    valid.sort_by_key(|(v, _)| *v);
    let (invalid_pkg, _) = package(&f, ring, true);
    eprintln!(
        "setup: ring={ring} generated {} proofs in {:.1}s",
        valid.len() + 1,
        gen0.elapsed().as_secs_f64()
    );

    println!("ring,stored_ballots,request,status,verifications,wall_ms,thread_cpu_ms");
    for &n in &checkpoints {
        let dir =
            std::env::temp_dir().join(format!("pb-audit-bench-{}-{ring}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let storage = Arc::new(SqliteStorage::open(&dir.join("bench.db")).unwrap());
        let mut config = test_config();
        config.rate_limit_per_minute = 10_000;
        let state = Arc::new(AppState::new(config, storage.clone()));
        let public = router_with_state(state.clone());
        // Seeded through the storage API: a 1024-key registry exceeds the
        // 64 KiB admin import body limit.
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
        for (i, (_, (pkg, nullifier))) in valid.iter().take(n as usize).enumerate() {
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
        let next_valid = &valid[n as usize].1.0;
        for (label, pkg) in [
            ("undecodable", vec![0xde, 0xad, 0xbe, 0xef]),
            ("invalid_proof", invalid_pkg.clone()),
            ("valid_new_ballot", next_valid.clone()),
        ] {
            let (status, verifies, wall, cpu) =
                timed_ballot(&public, &format!("bench-{label}"), &pkg).await;
            println!("{ring},{n},{label},{status},{verifies},{wall:.1},{cpu:.1}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Cost of replaying N stored ballots the way `replay_ledger` does today
/// (one full verification per package, each rebuilding the election context)
/// versus the existing batch verifier (`verify_approval_ballot_packages_batch_v1`,
/// one shared election context and a shared multiscalar batch), followed by the
/// same ordered ledger acceptance. Also checks that both paths accept exactly the
/// same ballots with the same nullifiers, in the same order.
///
/// ```text
/// BENCH_RING=1024 BENCH_REPLAY_N=250 \
///   cargo test --release --locked -p tari-cc-private-ballot-hosted \
///   --test audit_intake_benchmark audit_batch_vs_sequential -- --ignored --nocapture
/// ```
#[test]
#[ignore = "manual release benchmark for the AUDIT-05 plan; see doc comment"]
fn audit_batch_vs_sequential_replay_cost() {
    use tari_cc_private_ballot_ballot::ElectionLifecycleV1;
    use tari_cc_private_ballot_verifier::{
        BallotAcceptanceLedger, ingest_approval_ballot_package_v1,
        verify_approval_ballot_packages_batch_v1,
    };
    let ring: u64 = std::env::var("BENCH_RING")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(256);
    let n: u64 = std::env::var("BENCH_REPLAY_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(64);
    assert!(n <= ring);
    let f = Arc::new(fixture(ring));
    let workers = std::thread::available_parallelism()
        .map(|c| c.get())
        .unwrap_or(1) as u64;
    let mut handles = Vec::new();
    for w in 0..workers {
        let f = f.clone();
        handles.push(std::thread::spawn(move || {
            (1..=n)
                .filter(|v| v % workers == w)
                .map(|v| (v, package(&f, v, false).0))
                .collect::<Vec<_>>()
        }));
    }
    let mut packages: Vec<(u64, Vec<u8>)> = handles
        .into_iter()
        .flat_map(|h| h.join().unwrap())
        .collect();
    packages.sort_by_key(|(v, _)| *v);
    let packages: Vec<Vec<u8>> = packages.into_iter().map(|(_, p)| p).collect();

    let p = Blake3HashProviderV1;
    let verifier = build_tari_triptych_verifier_from_registry_v1(&f.registry, &p).unwrap();
    let mut lifecycle = ElectionLifecycleV1::new();
    lifecycle
        .freeze(
            f.manifest.canonical_hash(&p).unwrap(),
            f.manifest.registry_commitment(),
        )
        .unwrap();
    lifecycle.open().unwrap();

    let t0 = Instant::now();
    let mut sequential = BallotAcceptanceLedger::new();
    for pkg in &packages {
        ingest_approval_ballot_package_v1(
            pkg,
            &f.manifest,
            &f.candidates,
            &lifecycle,
            &mut sequential,
            &p,
            &verifier,
        )
        .unwrap();
    }
    let seq_ms = t0.elapsed().as_secs_f64() * 1e3;

    let t1 = Instant::now();
    let refs: Vec<&[u8]> = packages.iter().map(Vec::as_slice).collect();
    let results =
        verify_approval_ballot_packages_batch_v1(&refs, &f.manifest, &f.candidates, &p, &verifier);
    let mut batched = BallotAcceptanceLedger::new();
    for result in results {
        batched
            .accept_verified(&lifecycle, result.unwrap())
            .unwrap();
    }
    let batch_ms = t1.elapsed().as_secs_f64() * 1e3;

    let a: Vec<Vec<u8>> = sequential
        .accepted_ballots()
        .iter()
        .map(|b| b.election_scoped_nullifier().to_vec())
        .collect();
    let b: Vec<Vec<u8>> = batched
        .accepted_ballots()
        .iter()
        .map(|b| b.election_scoped_nullifier().to_vec())
        .collect();
    assert_eq!(
        a, b,
        "batch and sequential replay must accept identical ballots in identical order"
    );
    println!(
        "ring,stored_ballots,sequential_ms,batch_ms,per_proof_seq_ms,per_proof_batch_ms,speedup"
    );
    println!(
        "{ring},{n},{seq_ms:.0},{batch_ms:.0},{:.2},{:.2},{:.2}",
        seq_ms / n as f64,
        batch_ms / n as f64,
        seq_ms / batch_ms
    );
}
