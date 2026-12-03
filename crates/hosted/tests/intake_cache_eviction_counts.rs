//! R2 remediation: verification counts under cache-eviction pressure.
//!
//! Own integration-test binary with a single `#[test]` (the Triptych
//! verify-invocation counter is process-global). Public API only, so the same
//! file also runs against the pre-fix hosted crate for a before/after table.
//!
//! Scenario A (attacker cycling): a legitimate election receives a ballot every
//! round; between rounds an attacker uses one of 20 unrelated elections (more
//! than the 16-entry cache). Reports verifications spent on the VICTIM's ballots
//! (ideal = one per ballot) and the wall time of the victim's slowest ballot.
//! Scenario B (idle victim): victim holds 8 ballots, 16 other elections each
//! take one ballot, then the victim's next ballot is measured.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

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
    AppState, InMemoryStorage, admin_router_with_state, hex_encode, router_with_state, test_config,
};
use tari_cc_private_ballot_protocol::{
    Blake3HashProviderV1, CanonicalCborWriter, PROTOCOL_VERSION_V1,
};
use tari_cc_private_ballot_registry::RegistrySnapshot;
use tari_cc_private_ballot_verifier::{
    build_tari_triptych_verifier_from_registry_v1, reconstruct_approval_proof_statement,
};
use tower::ServiceExt;

struct Fixture {
    id: String,
    manifest: ElectionManifest,
    candidates: CandidateSet,
    registry: RegistrySnapshot,
    manifest_cbor: Vec<u8>,
    registry_cbor: Vec<u8>,
    candidate_cbor: Vec<u8>,
}

fn point(m: u64) -> [u8; 32] {
    (RISTRETTO_BASEPOINT_POINT * Scalar::from(m))
        .compress()
        .to_bytes()
}

fn fixture(id: &str, ring: u64) -> Fixture {
    let p = Blake3HashProviderV1;
    let mut keys: Vec<[u8; 32]> = (1..=ring).map(point).collect();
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
            election_id: ElectionId::new(id.as_bytes().to_vec()).unwrap(),
            ballot_kind: BallotKindV1::NonBindingApprovalPilot,
            ballot_confidentiality: BallotConfidentialityV1::Public,
            registry_commitment: registry.canonical_commitment(&p).unwrap(),
            candidate_set_commitment: candidates.canonical_commitment(&p).unwrap(),
            proof_suite_id: TARI_TRIPTYCH_PROOF_SUITE_ID_V1.to_owned(),
            approval_limits: ApprovalLimits::new(1, 1, false).unwrap(),
            governance_source_revision: "audit".to_owned(),
        })
        .unwrap(),
    );
    Fixture {
        id: id.to_owned(),
        manifest_cbor: manifest.to_canonical_cbor().unwrap(),
        registry_cbor: registry.to_canonical_cbor().unwrap(),
        candidate_cbor: candidates.to_canonical_cbor().unwrap(),
        manifest,
        candidates,
        registry,
    }
}

fn package(f: &Fixture, scalar: u64) -> Vec<u8> {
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
    let proof = prove_tari_triptych_prototype_v1(&statement, &verifier, &secret).unwrap();
    BallotPackageV1::new(BallotPackageV1Input {
        protocol_version: PROTOCOL_VERSION_V1,
        manifest_hash: f.manifest.canonical_hash(&p).unwrap(),
        proof_suite_id: TARI_TRIPTYCH_PROOF_SUITE_ID_V1.to_owned(),
        proof,
        payload,
    })
    .unwrap()
    .to_canonical_cbor()
    .unwrap()
}

async fn post(router: &axum::Router, uri: &str, body: String, admin: bool) -> u16 {
    let mut b = axum::http::Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    if admin {
        b = b.header("x-admin-token", "test-admin-token");
    }
    router
        .clone()
        .oneshot(b.body(Body::from(body)).unwrap())
        .await
        .unwrap()
        .status()
        .as_u16()
}

async fn import(admin: &axum::Router, f: &Fixture) {
    let body = serde_json::json!({
        "election_id": f.id,
        "manifest_cbor_hex": hex_encode(&f.manifest_cbor),
        "registry_cbor_hex": hex_encode(&f.registry_cbor),
        "candidate_cbor_hex": hex_encode(&f.candidate_cbor),
    })
    .to_string();
    assert_eq!(
        post(admin, "/api/v1/admin/elections/import", body, true).await,
        201
    );
}

/// Returns (verifications, wall ms) for one accepted ballot.
async fn ballot(router: &axum::Router, f: &Fixture, receipt: &str, scalar: u64) -> (u64, f64) {
    let pkg = package(f, scalar);
    let body = serde_json::json!({
        "receipt_id": receipt,
        "package_cbor_hex": hex_encode(&pkg),
        "api_version": "v1",
    })
    .to_string();
    reset_verify_invocation_count();
    let t = std::time::Instant::now();
    let status = post(
        router,
        &format!("/api/v1/elections/{}/ballots", f.id),
        body,
        false,
    )
    .await;
    let ms = t.elapsed().as_secs_f64() * 1e3;
    assert_eq!(status, 201, "{}/{receipt}", f.id);
    (verify_invocation_count(), ms)
}

#[tokio::test]
async fn verification_counts_under_cache_eviction_pressure() {
    const ROUNDS: u64 = 24;
    const ATTACKERS: usize = 20;
    // ---- Scenario A: attacker cycling 20 unrelated elections ----
    let storage = Arc::new(InMemoryStorage::new());
    let state = Arc::new(AppState::new(test_config(), storage));
    let (public, admin) = (
        router_with_state(state.clone()),
        admin_router_with_state(state),
    );
    let victim = fixture("victim-election", ROUNDS + 1);
    import(&admin, &victim).await;
    let attackers: Vec<Fixture> = (0..ATTACKERS)
        .map(|i| fixture(&format!("attacker-{i:02}"), 3))
        .collect();
    for a in &attackers {
        import(&admin, a).await;
    }
    let (mut total, mut max_ms) = (0u64, 0f64);
    for round in 0..ROUNDS {
        let (v, ms) = ballot(&public, &victim, &format!("v{round}"), round + 1).await;
        total += v;
        max_ms = max_ms.max(ms);
        ballot(
            &public,
            &attackers[round as usize % ATTACKERS],
            &format!("a{round}"),
            1 + round / ATTACKERS as u64,
        )
        .await;
    }
    // ---- Scenario B: idle victim, 16 other elections ----
    let storage = Arc::new(InMemoryStorage::new());
    let state = Arc::new(AppState::new(test_config(), storage));
    let (public, admin) = (
        router_with_state(state.clone()),
        admin_router_with_state(state),
    );
    let idle = fixture("idle-victim", 12);
    import(&admin, &idle).await;
    for v in 1..=8 {
        ballot(&public, &idle, &format!("i{v}"), v).await;
    }
    for i in 0..16 {
        let o = fixture(&format!("other-{i:02}"), 3);
        import(&admin, &o).await;
        ballot(&public, &o, "o1", 1).await;
    }
    let (b_verif, b_ms) = ballot(&public, &idle, "i9", 9).await;
    println!(
        "EVICTION_COUNTS scenario=A victim_ballots={ROUNDS} victim_verifications={total} ideal={ROUNDS} slowest_victim_ballot_ms={max_ms:.0}"
    );
    println!(
        "EVICTION_COUNTS scenario=B victim_stored=8 next_ballot_verifications={b_verif} wall_ms={b_ms:.0}"
    );
    assert_eq!(
        total, ROUNDS,
        "R2: attacker churn must not cost the victim extra verifications"
    );
}
