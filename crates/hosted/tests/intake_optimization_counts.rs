//! AUDIT-05 intake optimization: per-ballot verification cost.
//!
//! Its own integration-test binary (own process) with a single `#[test]`, so
//! the process-global Triptych verify-invocation counter measures only this
//! scenario.
//!
//! Invariant: once the verified ledger is cached, accepting the k-th valid
//! ballot costs exactly ONE Triptych verification (the incoming proof), not k.
//! After a process restart (empty cache) the first accepted ballot pays one
//! full replay of the stored ledger, after which the cost is one again.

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

const VOTERS: u64 = 12;
const ELECTION: &str = "intake-optimization-counts";

struct Fixture {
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

fn fixture() -> Fixture {
    let p = Blake3HashProviderV1;
    let mut keys: Vec<[u8; 32]> = (1..=VOTERS).map(point).collect();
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
            governance_source_revision: "audit".to_owned(),
        })
        .unwrap(),
    );
    Fixture {
        manifest_cbor: manifest.to_canonical_cbor().unwrap(),
        registry_cbor: registry.to_canonical_cbor().unwrap(),
        candidate_cbor: candidates.to_canonical_cbor().unwrap(),
        manifest,
        candidates,
        registry,
    }
}

fn package(f: &Fixture, scalar: u64, choice: &[u8], corrupt_proof: bool) -> Vec<u8> {
    let p = Blake3HashProviderV1;
    let payload = ApprovalBallotPayload::new(
        vec![CandidateId::new(choice.to_vec()).unwrap()],
        &f.candidates,
        f.manifest.approval_limits(),
    )
    .unwrap();
    let verifier = build_tari_triptych_verifier_from_registry_v1(&f.registry, &p).unwrap();
    let statement = reconstruct_approval_proof_statement(&f.manifest, &payload, &p).unwrap();
    let secret =
        TariTriptychSecretKeyV1::from_canonical_bytes(Scalar::from(scalar).to_bytes()).unwrap();
    let mut proof = prove_tari_triptych_prototype_v1(&statement, &verifier, &secret).unwrap();
    if corrupt_proof {
        let last = proof.len() - 1;
        proof[last] ^= 0x01;
    }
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

async fn ballot(router: &axum::Router, receipt: &str, pkg: &[u8]) -> u16 {
    let body = serde_json::json!({
        "receipt_id": receipt,
        "package_cbor_hex": hex_encode(pkg),
        "api_version": "v1",
    })
    .to_string();
    post(
        router,
        &format!("/api/v1/elections/{ELECTION}/ballots"),
        body,
        false,
    )
    .await
}

#[tokio::test]
async fn valid_ballot_cost_is_constant_with_cache_and_one_replay_after_restart() {
    let f = fixture();
    let storage = Arc::new(InMemoryStorage::new());
    let state = Arc::new(AppState::new(test_config(), storage.clone()));
    let public = router_with_state(state.clone());
    let admin = admin_router_with_state(state);
    let import = serde_json::json!({
        "election_id": ELECTION,
        "manifest_cbor_hex": hex_encode(&f.manifest_cbor),
        "registry_cbor_hex": hex_encode(&f.registry_cbor),
        "candidate_cbor_hex": hex_encode(&f.candidate_cbor),
    })
    .to_string();
    assert_eq!(
        post(&admin, "/api/v1/admin/elections/import", import, true).await,
        201
    );
    let mut report = Vec::new();
    for v in 1..=8 {
        let pkg = package(&f, v, b"yes", false);
        reset_verify_invocation_count();
        assert_eq!(ballot(&public, &format!("r{v}"), &pkg).await, 201);
        let verifies = verify_invocation_count();
        report.push(format!(
            "ballot {v} (ledger before = {}): {verifies} verification(s)",
            v - 1
        ));
        assert_eq!(
            verifies,
            1,
            "warm intake must verify only the incoming proof
{}",
            report.join(
                "
"
            )
        );
    }
    // Restart: fresh state over the same storage -> one cold replay of 8.
    let state2 = Arc::new(AppState::new(test_config(), storage));
    let public2 = router_with_state(state2);
    let pkg = package(&f, 9, b"no", false);
    reset_verify_invocation_count();
    assert_eq!(ballot(&public2, "r9", &pkg).await, 201);
    let cold = verify_invocation_count();
    report.push(format!("ballot 9 after restart: {cold} verification(s)"));
    assert_eq!(
        cold,
        8 + 1,
        "cold path = replay of the 8 stored ballots + the incoming proof
{}",
        report.join(
            "
"
        )
    );
    let pkg = package(&f, 10, b"no", false);
    reset_verify_invocation_count();
    assert_eq!(ballot(&public2, "r10", &pkg).await, 201);
    assert_eq!(
        verify_invocation_count(),
        1,
        "cache re-established after the cold replay"
    );
    eprintln!(
        "{}",
        report.join(
            "
"
        )
    );
}
