//! Independent audit (AUDIT-03): unauthenticated replay amplification on the
//! ballot intake.
//!
//! This is its own integration-test binary (its own process) and contains a
//! single `#[test]`, so the process-global Triptych verify-invocation counter
//! measures only this scenario.
//!
//! Invariant: a request that cannot add a ballot (undecodable package, invalid
//! proof, or a duplicate of an already-counted credential) must not cost the
//! server a re-verification of every previously accepted ballot. Before the
//! audit fix each such request re-verified all N stored Triptych proofs while
//! holding the process-wide ingest lock.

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

const VOTERS: u64 = 6;
const ELECTION: &str = "audit-amplification";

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
async fn audit03_rejected_requests_do_not_replay_the_accepted_ledger() {
    let f = fixture();
    let state = Arc::new(AppState::new(
        test_config(),
        Arc::new(InMemoryStorage::new()),
    ));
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

    // N-1 voters vote legitimately; voter N keeps their credential unused.
    for v in 1..VOTERS {
        assert_eq!(
            ballot(
                &public,
                &format!("legit-{v}"),
                &package(&f, v, b"yes", false)
            )
            .await,
            201
        );
    }
    let accepted = VOTERS - 1;

    let invalid_proof = package(&f, VOTERS, b"no", true);
    let duplicate = package(&f, 1, b"no", false);

    let cases: [(&str, Vec<u8>, u16, u64); 3] = [
        // (label, package, expected status, maximum acceptable verifications)
        ("undecodable package", vec![0xde, 0xad, 0xbe, 0xef], 422, 0),
        (
            "decodable package with invalid proof",
            invalid_proof,
            422,
            1,
        ),
        (
            "re-vote by an already-counted credential",
            duplicate,
            409,
            1,
        ),
    ];
    let mut report = Vec::new();
    for (i, (label, pkg, expected, max_verifies)) in cases.into_iter().enumerate() {
        reset_verify_invocation_count();
        let status = ballot(&public, &format!("attack-{i}"), &pkg).await;
        let verifies = verify_invocation_count();
        assert_eq!(status, expected, "{label}");
        report.push(format!(
            "{label}: status={status} verifications={verifies} (ledger={accepted})"
        ));
        assert!(
            verifies <= max_verifies,
            "{label}: one rejected request triggered {verifies} Triptych verifications \
             (accepted ledger size {accepted}); expected at most {max_verifies}.\n{}",
            report.join("\n")
        );
    }

    // The fix must not change the accept path: the last voter still counts.
    assert_eq!(
        ballot(&public, "legit-last", &package(&f, VOTERS, b"no", false)).await,
        201
    );
    eprintln!("{}", report.join("\n"));
}
