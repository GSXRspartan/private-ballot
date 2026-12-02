//! Independent adversarial audit tests (December 2026).
//!
//! These tests were written by an independent reviewer and are deliberately
//! *not* copies of the existing fixtures. Each test names the security
//! invariant it checks. Tests marked `#[ignore = "AUDIT-..."]` assert the
//! DESIRED invariant for an open (unfixed) finding: they fail today and are
//! kept so `cargo test -- --ignored` reproduces the finding. See
//! `docs/security/INDEPENDENT_ADVERSARIAL_AUDIT_2026-12.md`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::*;
use crate::storage::{
    BallotRecord, DescriptorIssuanceRecord, ElectionDraftRecord, ElectionRecord,
    EligibilitySlotRecord, EnrolledCredentialRecord, EnrollmentCompletion,
    FinalizedTransportBindingRecord, FrozenRegistryRecord, InvitationRecord,
    OrganizerCredentialRecord, StorageError,
};

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

const ADMIN: (&str, &str) = ("x-admin-token", "test-admin-token");
const JSON: (&str, &str) = ("content-type", "application/json");

fn routers_for(storage: Arc<dyn HostedStorage>, rate_limit_per_minute: u32) -> TestRouters {
    let mut config = test_config();
    config.transport_authority_root = test_transport_root();
    config.authority_signing_key = Some([42; 32]);
    config.rate_limit_per_minute = rate_limit_per_minute;
    let state = Arc::new(AppState::new(config, storage));
    TestRouters {
        public: router_with_state(state.clone()),
        admin: admin_router_with_state(state),
    }
}

async fn submit(
    public: &axum::Router,
    election_id: &str,
    receipt_id: &str,
    package: &[u8],
) -> (axum::http::StatusCode, serde_json::Value) {
    let body = serde_json::json!({
        "receipt_id": receipt_id,
        "package_cbor_hex": hex_encode(package),
        "api_version": "v1",
    })
    .to_string();
    let (s, t) = req(
        public.clone(),
        "POST",
        &format!("/api/v1/elections/{election_id}/ballots"),
        Some(body),
        &[JSON],
    )
    .await;
    (
        s,
        serde_json::from_str(&t).unwrap_or_else(|_| serde_json::json!({ "raw": t })),
    )
}

/// Builds a canonical package whose proof bytes and payload can be chosen
/// independently, so tests can transplant or corrupt either half.
fn package_with(f: &Fixture, candidate: &[u8], proof: Vec<u8>) -> Vec<u8> {
    let (manifest, candidates, _) = load_fixture(f);
    let p = Blake3HashProviderV1;
    let payload = ApprovalBallotPayload::new(
        vec![candidate_id(candidate)],
        &candidates,
        manifest.approval_limits(),
    )
    .unwrap_or_else(|_| panic!("payload"));
    BallotPackageV1::new(BallotPackageV1Input {
        protocol_version: PROTOCOL_VERSION_V1,
        manifest_hash: manifest.canonical_hash(&p).unwrap_or_else(|_| panic!("mh")),
        proof_suite_id: manifest.proof_suite_id().to_owned(),
        proof,
        payload,
    })
    .and_then(|pkg| pkg.to_canonical_cbor())
    .unwrap_or_else(|_| panic!("package"))
}

/// Real Triptych proof bytes (envelope: 2-byte header, 32-byte linking tag,
/// canonical Triptych proof) for `scalar` voting `candidate` in `f`.
fn proof_for(f: &Fixture, scalar: u64, candidate: &[u8]) -> Vec<u8> {
    let (manifest, candidates, registry) = load_fixture(f);
    let p = Blake3HashProviderV1;
    let payload = ApprovalBallotPayload::new(
        vec![candidate_id(candidate)],
        &candidates,
        manifest.approval_limits(),
    )
    .unwrap_or_else(|_| panic!("payload"));
    let verifier = build_tari_triptych_verifier_from_registry_v1(&registry, &p)
        .unwrap_or_else(|_| panic!("verifier"));
    let statement = reconstruct_approval_proof_statement(&manifest, &payload, &p)
        .unwrap_or_else(|_| panic!("statement"));
    prove_tari_triptych_prototype_v1(&statement, &verifier, &secret_scalar(scalar))
        .unwrap_or_else(|_| panic!("prove"))
}

async fn election_state(storage: &dyn HostedStorage, id: &str) -> Option<String> {
    storage.get_election(id).ok().flatten().map(|e| e.state)
}

// ---------------------------------------------------------------------------
// AUDIT-01: election-id squatting across the admin and organizer planes
// ---------------------------------------------------------------------------

/// Invariant: an unauthenticated public caller must never obtain an organizer
/// capability for an election it did not create. Admin-imported elections have
/// an `elections` row but no draft and no organizer credential.
#[tokio::test]
async fn audit01_public_caller_cannot_squat_admin_imported_election() {
    let f = fixture();
    let (routers, storage) = test_routers();
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    let attacker = organizer_secret(0xA7);
    let (status, body) =
        organizer_create(&routers.public, &f.election_id, &attacker, 3, &["x", "y"]).await;
    assert_eq!(
        status,
        axum::http::StatusCode::CONFLICT,
        "self-service creation must refuse an id that already names a live election: {body}"
    );
    // Even if creation were accepted, the attacker must not be able to close
    // the admin-imported election.
    let (close_status, close_body) = organizer_call(
        &routers.public,
        "POST",
        &format!("/api/v1/organizer/elections/{}/close", f.election_id),
        None,
        Some(&attacker),
    )
    .await;
    assert_eq!(
        close_status,
        axum::http::StatusCode::UNAUTHORIZED,
        "{close_body}"
    );
    assert_eq!(
        election_state(storage.as_ref(), &f.election_id)
            .await
            .as_deref(),
        Some("open")
    );
}

/// End-to-end impact of AUDIT-01: regardless of what creation returns, an
/// unauthenticated squatter must not be able to close a live admin-imported
/// election (which would stop all voting).
#[tokio::test]
async fn audit01c_squatter_cannot_close_live_admin_imported_election() {
    let f = fixture();
    let (routers, storage) = test_routers();
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    let attacker = organizer_secret(0xA9);
    let _ = organizer_create(&routers.public, &f.election_id, &attacker, 1, &["x"]).await;
    let (status, body) = organizer_call(
        &routers.public,
        "POST",
        &format!("/api/v1/organizer/elections/{}/close", f.election_id),
        None,
        Some(&attacker),
    )
    .await;
    assert!(
        !status.is_success(),
        "squatter closed the election: {status} {body}"
    );
    assert_eq!(
        election_state(storage.as_ref(), &f.election_id)
            .await
            .as_deref(),
        Some("open"),
        "a live election was closed by an unauthenticated caller"
    );
    let (s, v) = submit(
        &routers.public,
        &f.election_id,
        "after-squat",
        &make_package(&f, 1, b"candidate-a"),
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::CREATED, "{v}");
}

/// Invariant: the admin plane must not import an election whose id is already
/// owned by a self-service organizer (otherwise the earlier organizer
/// credential silently gains control of the imported election).
#[tokio::test]
async fn audit01b_admin_import_rejects_presquatted_organizer_id() {
    let f = fixture();
    let (routers, storage) = test_routers();
    let attacker = organizer_secret(0xA8);
    organizer_create_ok(&routers.public, &f.election_id, &attacker, 3).await;
    let status = import(routers.admin.clone(), &f).await;
    assert_eq!(status, axum::http::StatusCode::CONFLICT);
    assert!(
        storage
            .get_election(&f.election_id)
            .ok()
            .flatten()
            .is_none()
    );
}

// ---------------------------------------------------------------------------
// AUDIT-02: registry freeze vs. concurrent enrollment
// ---------------------------------------------------------------------------

type Hook = Box<dyn FnOnce() + Send>;

/// Delegating storage that runs a one-shot hook immediately before
/// `put_frozen_registry`, i.e. after the freeze handler has read the enrolled
/// credential list. The hook models a second request thread.
struct FreezeHookStorage {
    inner: InMemoryStorage,
    hook: Mutex<Option<Hook>>,
}

impl FreezeHookStorage {
    fn new() -> Self {
        Self {
            inner: InMemoryStorage::new(),
            hook: Mutex::new(None),
        }
    }
    fn set_hook(&self, hook: Hook) {
        *self.hook.lock().unwrap_or_else(|e| e.into_inner()) = Some(hook);
    }
}

impl HostedStorage for FreezeHookStorage {
    fn append_ballot_envelope(&self, election_id: &str, envelope: Vec<u8>) {
        self.inner.append_ballot_envelope(election_id, envelope);
    }
    fn ballot_envelope_count(&self, election_id: &str) -> usize {
        self.inner.ballot_envelope_count(election_id)
    }
    fn put_election(&self, record: ElectionRecord) -> Result<(), StorageError> {
        self.inner.put_election(record)
    }
    fn get_election(&self, id: &str) -> Result<Option<ElectionRecord>, StorageError> {
        self.inner.get_election(id)
    }
    fn set_election_state(&self, id: &str, from: &str, to: &str) -> Result<bool, StorageError> {
        self.inner.set_election_state(id, from, to)
    }
    fn put_finalized_transport_binding(
        &self,
        record: FinalizedTransportBindingRecord,
    ) -> Result<(), StorageError> {
        self.inner.put_finalized_transport_binding(record)
    }
    fn get_finalized_transport_binding(
        &self,
        election_id: &str,
    ) -> Result<Option<FinalizedTransportBindingRecord>, StorageError> {
        self.inner.get_finalized_transport_binding(election_id)
    }
    fn record_descriptor_issuance(
        &self,
        record: DescriptorIssuanceRecord,
    ) -> Result<DescriptorIssuanceRecord, StorageError> {
        self.inner.record_descriptor_issuance(record)
    }
    fn get_any_descriptor_issuance(
        &self,
        election_id: &str,
    ) -> Result<Option<DescriptorIssuanceRecord>, StorageError> {
        self.inner.get_any_descriptor_issuance(election_id)
    }
    fn get_ballot_by_receipt(
        &self,
        election_id: &str,
        receipt_id: &str,
    ) -> Result<Option<BallotRecord>, StorageError> {
        self.inner.get_ballot_by_receipt(election_id, receipt_id)
    }
    fn insert_ballot(&self, record: BallotRecord) -> Result<(), StorageError> {
        self.inner.insert_ballot(record)
    }
    fn list_ballots(&self, election_id: &str) -> Result<Vec<BallotRecord>, StorageError> {
        self.inner.list_ballots(election_id)
    }
    fn put_election_draft(&self, record: ElectionDraftRecord) -> Result<(), StorageError> {
        self.inner.put_election_draft(record)
    }
    fn get_election_draft(&self, id: &str) -> Result<Option<ElectionDraftRecord>, StorageError> {
        self.inner.get_election_draft(id)
    }
    fn set_draft_eligibility_state(
        &self,
        id: &str,
        from: &str,
        to: &str,
    ) -> Result<bool, StorageError> {
        self.inner.set_draft_eligibility_state(id, from, to)
    }
    fn create_slots(
        &self,
        election_id: &str,
        count: usize,
        now_ms: i64,
    ) -> Result<Vec<String>, StorageError> {
        self.inner.create_slots(election_id, count, now_ms)
    }
    fn list_slots(&self, election_id: &str) -> Result<Vec<EligibilitySlotRecord>, StorageError> {
        self.inner.list_slots(election_id)
    }
    fn mark_slot_consumed(&self, slot_id: &str) -> Result<(), StorageError> {
        self.inner.mark_slot_consumed(slot_id)
    }
    fn insert_invitation(&self, record: InvitationRecord) -> Result<(), StorageError> {
        self.inner.insert_invitation(record)
    }
    fn get_active_invitation_for_slot(
        &self,
        slot_id: &str,
    ) -> Result<Option<InvitationRecord>, StorageError> {
        self.inner.get_active_invitation_for_slot(slot_id)
    }
    fn get_invitation_by_verifier(
        &self,
        verifier_hex: &str,
    ) -> Result<Option<InvitationRecord>, StorageError> {
        self.inner.get_invitation_by_verifier(verifier_hex)
    }
    fn set_invitation_state(
        &self,
        invitation_id: &str,
        from: &str,
        to: &str,
    ) -> Result<bool, StorageError> {
        self.inner.set_invitation_state(invitation_id, from, to)
    }
    fn void_active_slot_invitations(&self, slot_id: &str) -> Result<(), StorageError> {
        self.inner.void_active_slot_invitations(slot_id)
    }
    fn insert_enrolled_credential(
        &self,
        record: EnrolledCredentialRecord,
    ) -> Result<(), StorageError> {
        self.inner.insert_enrolled_credential(record)
    }
    fn get_enrolled_credential_by_key(
        &self,
        election_id: &str,
        public_key_hex: &str,
    ) -> Result<Option<EnrolledCredentialRecord>, StorageError> {
        self.inner
            .get_enrolled_credential_by_key(election_id, public_key_hex)
    }
    fn get_enrolled_credential_by_slot(
        &self,
        election_id: &str,
        slot_id: &str,
    ) -> Result<Option<EnrolledCredentialRecord>, StorageError> {
        self.inner
            .get_enrolled_credential_by_slot(election_id, slot_id)
    }
    fn list_enrolled_credentials(
        &self,
        election_id: &str,
    ) -> Result<Vec<EnrolledCredentialRecord>, StorageError> {
        self.inner.list_enrolled_credentials(election_id)
    }
    fn count_enrolled_credentials(&self, election_id: &str) -> Result<i64, StorageError> {
        self.inner.count_enrolled_credentials(election_id)
    }
    fn scrub_enrollment_linkage(&self, election_id: &str) -> Result<(), StorageError> {
        self.inner.scrub_enrollment_linkage(election_id)
    }
    fn complete_enrollment(
        &self,
        election_id: &str,
        verifier_hex: &str,
        public_key_hex: &str,
        now_ms: i64,
    ) -> Result<EnrollmentCompletion, StorageError> {
        self.inner
            .complete_enrollment(election_id, verifier_hex, public_key_hex, now_ms)
    }
    fn put_frozen_registry(&self, record: FrozenRegistryRecord) -> Result<(), StorageError> {
        let hook = self.hook.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(hook) = hook {
            hook();
        }
        self.inner.put_frozen_registry(record)
    }
    fn get_frozen_registry(
        &self,
        election_id: &str,
    ) -> Result<Option<FrozenRegistryRecord>, StorageError> {
        self.inner.get_frozen_registry(election_id)
    }
    fn put_organizer_credential(
        &self,
        record: OrganizerCredentialRecord,
    ) -> Result<(), StorageError> {
        self.inner.put_organizer_credential(record)
    }
    fn get_organizer_credential(
        &self,
        election_id: &str,
    ) -> Result<Option<OrganizerCredentialRecord>, StorageError> {
        self.inner.get_organizer_credential(election_id)
    }
    fn get_invitation_by_id(
        &self,
        invitation_id: &str,
    ) -> Result<Option<InvitationRecord>, StorageError> {
        self.inner.get_invitation_by_id(invitation_id)
    }
    fn list_invitations(&self, election_id: &str) -> Result<Vec<InvitationRecord>, StorageError> {
        self.inner.list_invitations(election_id)
    }
}

/// Invariant: any enrollment that the server acknowledged with 2xx must be a
/// member of the frozen registry. A voter told "enrolled" but silently left out
/// of the ring is disenfranchised without any error.
#[tokio::test]
async fn audit02_acknowledged_enrollment_is_never_dropped_by_concurrent_freeze() {
    let f = fixture();
    let storage = Arc::new(FreezeHookStorage::new());
    let routers = routers_for(storage.clone(), 10_000);
    let election_id = "audit-freeze-race";
    create_draft_and_open_enrollment(&routers.admin, election_id, &f.candidate_cbor, 3).await;
    let slots = storage.list_slots(election_id).unwrap_or_default();
    let secret_a = issue_invitation_for_slot(&routers.admin, election_id, &slots[0].slot_id).await;
    let secret_b = issue_invitation_for_slot(&routers.admin, election_id, &slots[1].slot_id).await;
    let (sa, va) = enroll(&routers.public, election_id, &secret_a, &enroll_key(1)).await;
    assert_eq!(sa, axum::http::StatusCode::CREATED, "{va}");

    // While the freeze handler is between "list credentials" and "persist the
    // frozen registry", a second voter enrolls on another request thread.
    let (tx, rx) = std::sync::mpsc::channel();
    let public = routers.public.clone();
    let late_secret = secret_b.clone();
    let late_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap_or_else(|_| panic!("runtime"));
        let result = rt.block_on(enroll(&public, election_id, &late_secret, &enroll_key(2)));
        let _ = tx.send(result.0);
    });
    let (hook_tx, hook_rx) = std::sync::mpsc::channel();
    storage.set_hook(Box::new(move || {
        // Give the concurrent request a bounded window to complete. A correct
        // implementation blocks it until the freeze has committed.
        let _ = hook_tx.send(rx.recv_timeout(Duration::from_millis(1500)).ok());
    }));

    let (sf, tf) = req(
        routers.admin.clone(),
        "POST",
        &format!("/api/v1/admin/elections/{election_id}/freeze"),
        None,
        &[ADMIN],
    )
    .await;
    assert_eq!(sf, axum::http::StatusCode::OK, "{tf}");
    late_thread
        .join()
        .unwrap_or_else(|_| panic!("late enrollment thread"));
    let during_freeze = hook_rx.recv().ok().flatten();
    let late_status = match during_freeze {
        Some(status) => status,
        // The request was held back by the freeze; it must now be refused.
        None => {
            let (s, _) = enroll(&routers.public, election_id, &secret_b, &enroll_key(2)).await;
            s
        }
    };

    let frozen = storage
        .get_frozen_registry(election_id)
        .ok()
        .flatten()
        .unwrap_or_else(|| panic!("frozen registry"));
    let registry = RegistrySnapshot::from_canonical_cbor(
        &hex_decode(&frozen.registry_cbor_hex).unwrap_or_default(),
    )
    .unwrap_or_else(|_| panic!("registry"));
    let late_key = point_bytes(2);
    let in_registry = registry
        .entries()
        .iter()
        .any(|e| e.governance_key().as_bytes() == late_key.as_slice());
    let acknowledged = late_status.is_success();
    assert!(
        !acknowledged || in_registry,
        "voter 2 was acknowledged ({late_status}) but is missing from the frozen registry \
         ({} entries): silent disenfranchisement",
        registry.entries().len()
    );
    // Stored enrolled-credential count must equal the frozen registry size.
    assert_eq!(
        storage
            .count_enrolled_credentials(election_id)
            .unwrap_or(-1),
        registry.entries().len() as i64,
        "enrolled credential rows and frozen registry diverged"
    );
}

// ---------------------------------------------------------------------------
// AUDIT-03..: Ballot integrity (these protections HOLD; regression coverage)
// ---------------------------------------------------------------------------

/// Invariant: a valid proof for one choice cannot authenticate another choice.
#[tokio::test]
async fn audit_proof_transplanted_onto_other_choice_is_rejected() {
    let f = fixture();
    let (routers, storage) = test_routers();
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    let proof_a = proof_for(&f, 1, b"candidate-a");
    let forged = package_with(&f, b"candidate-b", proof_a.clone());
    let (s, v) = submit(&routers.public, &f.election_id, "transplant-1", &forged).await;
    assert_eq!(s, axum::http::StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["code"], "ballot_invalid");
    // The genuine ballot is still accepted afterwards (no nullifier burn).
    let genuine = package_with(&f, b"candidate-a", proof_a);
    let (s2, v2) = submit(&routers.public, &f.election_id, "transplant-2", &genuine).await;
    assert_eq!(s2, axum::http::StatusCode::CREATED, "{v2}");
    assert_eq!(
        storage
            .list_ballots(&f.election_id)
            .unwrap_or_default()
            .len(),
        1
    );
}

/// Invariant: linking-tag (nullifier) substitution, proof bit flips, and
/// non-canonical trailing bytes are all rejected and burn no nullifier.
#[tokio::test]
async fn audit_linking_tag_substitution_and_proof_malleation_rejected() {
    let f = fixture();
    let (routers, storage) = test_routers();
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    let proof = proof_for(&f, 2, b"candidate-c");
    let header = tari_cc_private_ballot_crypto::TARI_TRIPTYCH_PROOF_ENVELOPE_HEADER_BYTES;

    let mut swapped_tag = proof.clone();
    swapped_tag[2..header].copy_from_slice(&point_bytes(99));
    let mut flipped = proof.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    let mut trailing = proof.clone();
    trailing.push(0);
    let mut identity_tag = proof.clone();
    identity_tag[2..header].copy_from_slice(&[0_u8; 32]);

    for (i, bad) in [swapped_tag, flipped, trailing, identity_tag]
        .into_iter()
        .enumerate()
    {
        let pkg = package_with(&f, b"candidate-c", bad);
        let (s, v) = submit(
            &routers.public,
            &f.election_id,
            &format!("malleate-{i}"),
            &pkg,
        )
        .await;
        assert!(
            s == axum::http::StatusCode::UNPROCESSABLE_ENTITY
                || s == axum::http::StatusCode::BAD_REQUEST,
            "variant {i} must be rejected: {s} {v}"
        );
    }
    assert!(
        storage
            .list_ballots(&f.election_id)
            .unwrap_or_default()
            .is_empty()
    );
    let good = package_with(&f, b"candidate-c", proof);
    let (s, v) = submit(&routers.public, &f.election_id, "malleate-ok", &good).await;
    assert_eq!(s, axum::http::StatusCode::CREATED, "{v}");
}

/// Invariant: a ballot (or its proof) for election A is not accepted by a
/// sibling election B that has the identical registry and candidate set, and
/// the same voter's nullifiers in A and B are unlinkable (different).
#[tokio::test]
async fn audit_cross_election_replay_rejected_and_nullifiers_unlinkable() {
    let a = fixture_with("audit-sibling-a", "rev");
    let b = fixture_with("audit-sibling-b", "rev");
    let (routers, _) = test_routers();
    assert_eq!(
        import(routers.admin.clone(), &a).await,
        axum::http::StatusCode::CREATED
    );
    assert_eq!(
        import(routers.admin.clone(), &b).await,
        axum::http::StatusCode::CREATED
    );

    let pkg_a = make_package(&a, 3, b"candidate-a");
    let (s, v) = submit(&routers.public, &b.election_id, "replay-into-b", &pkg_a).await;
    assert_eq!(s, axum::http::StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["code"], "wrong_election");

    // Re-wrap A's proof under B's manifest hash: must still fail.
    let rewrapped = package_with(&b, b"candidate-a", proof_for(&a, 3, b"candidate-a"));
    let (s, v) = submit(&routers.public, &b.election_id, "rewrap-into-b", &rewrapped).await;
    assert_eq!(s, axum::http::StatusCode::UNPROCESSABLE_ENTITY, "{v}");

    let (sa, va) = submit(&routers.public, &a.election_id, "a-ok", &pkg_a).await;
    let (sb, vb) = submit(
        &routers.public,
        &b.election_id,
        "b-ok",
        &make_package(&b, 3, b"candidate-a"),
    )
    .await;
    assert_eq!(sa, axum::http::StatusCode::CREATED, "{va}");
    assert_eq!(sb, axum::http::StatusCode::CREATED, "{vb}");
    assert_ne!(
        va["nullifier_hex"], vb["nullifier_hex"],
        "the same credential must produce unlinkable nullifiers across elections"
    );
}

/// Invariant: the same credential cannot vote twice by changing its choice
/// and receipt id; and a receipt id cannot be reused for a different ballot.
#[tokio::test]
async fn audit_second_choice_and_receipt_reuse_rejected() {
    let f = fixture();
    let (routers, storage) = test_routers();
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    let (s1, _) = submit(
        &routers.public,
        &f.election_id,
        "voter1-first",
        &make_package(&f, 1, b"candidate-a"),
    )
    .await;
    assert_eq!(s1, axum::http::StatusCode::CREATED);
    let (s2, v2) = submit(
        &routers.public,
        &f.election_id,
        "voter1-second",
        &make_package(&f, 1, b"candidate-b"),
    )
    .await;
    assert_eq!(s2, axum::http::StatusCode::CONFLICT, "{v2}");
    assert_eq!(v2["code"], "duplicate_nullifier");
    // A different voter's ballot under an already-used receipt id.
    let (s3, v3) = submit(
        &routers.public,
        &f.election_id,
        "voter1-first",
        &make_package(&f, 2, b"candidate-b"),
    )
    .await;
    assert_eq!(s3, axum::http::StatusCode::CONFLICT, "{v3}");
    assert_eq!(v3["code"], "duplicate_receipt");
    assert_eq!(
        storage
            .list_ballots(&f.election_id)
            .unwrap_or_default()
            .len(),
        1
    );
}

/// Invariant: once closed, an election accepts no ballots, cannot be reopened
/// through either plane, and does not reveal results before finalization.
#[tokio::test]
async fn audit_closed_election_cannot_be_reopened_or_receive_ballots() {
    let f = fixture();
    let (routers, storage) = test_routers();
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    let (s, _) = submit(
        &routers.public,
        &f.election_id,
        "pre-close",
        &make_package(&f, 1, b"candidate-a"),
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::CREATED);
    let (sc, _) = req(
        routers.admin.clone(),
        "POST",
        &format!("/api/v1/admin/elections/{}/close", f.election_id),
        None,
        &[ADMIN],
    )
    .await;
    assert_eq!(sc, axum::http::StatusCode::OK);
    let (s, v) = submit(
        &routers.public,
        &f.election_id,
        "post-close",
        &make_package(&f, 2, b"candidate-b"),
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "election_closed");
    // An idempotent retry of an already-accepted receipt is also refused once
    // closed (the server answers "closed", it never re-accepts).
    let (s, _) = submit(
        &routers.public,
        &f.election_id,
        "pre-close",
        &make_package(&f, 1, b"candidate-a"),
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::CONFLICT);
    // There is no reopen transition: a second close is refused.
    let (sc2, _) = req(
        routers.admin.clone(),
        "POST",
        &format!("/api/v1/admin/elections/{}/close", f.election_id),
        None,
        &[ADMIN],
    )
    .await;
    assert_eq!(sc2, axum::http::StatusCode::CONFLICT);
    for path in ["results", "archive", "anchor-payload"] {
        let (sr, tr) = req(
            routers.public.clone(),
            "GET",
            &format!("/api/v1/elections/{}/{path}", f.election_id),
            None,
            &[],
        )
        .await;
        assert_eq!(sr, axum::http::StatusCode::CONFLICT, "{path}: {tr}");
    }
    // Finalization without an authoritative transport binding fails closed.
    let (sfin, tfin) = req(
        routers.admin.clone(),
        "POST",
        &format!("/api/v1/admin/elections/{}/finalize", f.election_id),
        None,
        &[ADMIN],
    )
    .await;
    assert_eq!(sfin, axum::http::StatusCode::CONFLICT, "{tfin}");
    assert_eq!(
        election_state(storage.as_ref(), &f.election_id)
            .await
            .as_deref(),
        Some("closed")
    );
}

/// Invariant: enrollment only accepts canonical, non-identity Ristretto keys,
/// so one invitee cannot brick the freeze/verifier for everyone.
#[tokio::test]
async fn audit_enrollment_rejects_identity_noncanonical_and_oversized_keys() {
    let f = fixture();
    let (routers, storage) = test_routers();
    let election_id = "audit-bad-keys";
    create_draft_and_open_enrollment(&routers.admin, election_id, &f.candidate_cbor, 2).await;
    let slots = storage.list_slots(election_id).unwrap_or_default();
    let secret = issue_invitation_for_slot(&routers.admin, election_id, &slots[0].slot_id).await;
    let mut noncanonical = [0xff_u8; 32];
    noncanonical[31] = 0x7f;
    let bad_keys = [
        hex_encode(&[0_u8; 32]),       // identity
        hex_encode(&noncanonical),     // not a canonical encoding
        hex_encode(&[0x01_u8; 33]),    // wrong length
        format!("{}0", enroll_key(1)), // odd hex
        String::new(),
    ];
    for key in &bad_keys {
        let (s, v) = enroll(&routers.public, election_id, &secret, key).await;
        assert_eq!(s, axum::http::StatusCode::BAD_REQUEST, "key {key}: {v}");
    }
    // The invitation was not consumed by any rejected attempt.
    let (s, v) = enroll(&routers.public, election_id, &secret, &enroll_key(5)).await;
    assert_eq!(s, axum::http::StatusCode::CREATED, "{v}");
}

/// Invariant: a receipt is only visible under the election it belongs to.
#[tokio::test]
async fn audit_receipt_lookup_is_election_scoped() {
    let a = fixture_with("audit-receipt-a", "rev");
    let b = fixture_with("audit-receipt-b", "rev");
    let (routers, _) = test_routers();
    assert_eq!(
        import(routers.admin.clone(), &a).await,
        axum::http::StatusCode::CREATED
    );
    assert_eq!(
        import(routers.admin.clone(), &b).await,
        axum::http::StatusCode::CREATED
    );
    let (s, _) = submit(
        &routers.public,
        &a.election_id,
        "shared-receipt-id",
        &make_package(&a, 1, b"candidate-a"),
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::CREATED);
    let (sb, _) = req(
        routers.public.clone(),
        "GET",
        &format!(
            "/api/v1/elections/{}/receipt/shared-receipt-id",
            b.election_id
        ),
        None,
        &[],
    )
    .await;
    assert_eq!(sb, axum::http::StatusCode::NOT_FOUND);
}

/// Invariant: encoded or doubled-slash admin paths are not served by the
/// public plane even if the edge normalisation were bypassed.
#[tokio::test]
async fn audit_public_plane_ignores_encoded_admin_path_variants() {
    let f = fixture();
    let (routers, storage) = test_routers();
    let body = serde_json::json!({
        "election_id": f.election_id,
        "manifest_cbor_hex": hex_encode(&f.manifest_cbor),
        "registry_cbor_hex": hex_encode(&f.registry_cbor),
        "candidate_cbor_hex": hex_encode(&f.candidate_cbor),
    })
    .to_string();
    for path in [
        "/api/v1/admin/elections/import",
        "/api/v1/%61dmin/elections/import",
        "/api/v1//admin/elections/import",
        "/api/v1/admin%2Felections/import",
        "/API/v1/admin/elections/import",
    ] {
        let (s, _) = req(
            routers.public.clone(),
            "POST",
            path,
            Some(body.clone()),
            &[JSON, ADMIN],
        )
        .await;
        assert!(
            !s.is_success(),
            "{path} must not reach an admin handler ({s})"
        );
    }
    assert!(
        storage
            .get_election(&f.election_id)
            .ok()
            .flatten()
            .is_none()
    );
}

// ---------------------------------------------------------------------------
// AUDIT-04 (open): election-wide rate bucket
// ---------------------------------------------------------------------------

/// Desired invariant: unauthenticated junk traffic must not be able to lock a
/// legitimate voter out of an open election. Today every caller shares one
/// per-election ballot bucket, so this fails.
#[tokio::test]
#[ignore = "AUDIT-04 open finding: per-election shared rate bucket enables voter lockout"]
async fn audit04_junk_ballots_cannot_lock_out_a_legitimate_voter() {
    let f = fixture();
    let storage = Arc::new(InMemoryStorage::new());
    let routers = routers_for(storage, 5);
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    for i in 0..5 {
        let (s, _) = submit(
            &routers.public,
            &f.election_id,
            &format!("junk-{i}"),
            &[0x00],
        )
        .await;
        assert_eq!(s, axum::http::StatusCode::UNPROCESSABLE_ENTITY);
    }
    let (s, v) = submit(
        &routers.public,
        &f.election_id,
        "legit",
        &make_package(&f, 1, b"candidate-a"),
    )
    .await;
    assert_eq!(
        s,
        axum::http::StatusCode::CREATED,
        "legitimate voter locked out: {v}"
    );
}
