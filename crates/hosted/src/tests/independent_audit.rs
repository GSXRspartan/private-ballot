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
pub(super) struct FreezeHookStorage {
    pub(super) inner: InMemoryStorage,
    hook: Mutex<Option<Hook>>,
    pub(super) receipt_hook: Mutex<Option<Hook>>,
    fail_scrub_once: std::sync::atomic::AtomicBool,
    pub(super) tamper_first_ballot: std::sync::atomic::AtomicBool,
    /// Independent-review fault injection (test only).
    pub(super) election_swap: Mutex<Option<ElectionRecord>>,
    pub(super) fail_next_insert: std::sync::atomic::AtomicBool,
    pub(super) insert_hook: Mutex<Option<Hook>>,
}

impl FreezeHookStorage {
    pub(super) fn new() -> Self {
        Self {
            inner: InMemoryStorage::new(),
            hook: Mutex::new(None),
            receipt_hook: Mutex::new(None),
            fail_scrub_once: std::sync::atomic::AtomicBool::new(false),
            tamper_first_ballot: std::sync::atomic::AtomicBool::new(false),
            election_swap: Mutex::new(None),
            fail_next_insert: std::sync::atomic::AtomicBool::new(false),
            insert_hook: Mutex::new(None),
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
        if let Some(swapped) = self
            .election_swap
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return Ok(Some(swapped));
        }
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
        let result = self.inner.get_ballot_by_receipt(election_id, receipt_id);
        let hook = self
            .receipt_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(hook) = hook {
            hook();
        }
        result
    }
    fn insert_ballot(&self, record: BallotRecord) -> Result<(), StorageError> {
        let hook = self
            .insert_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(hook) = hook {
            hook();
        }
        if self
            .fail_next_insert
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(StorageError::Db);
        }
        self.inner.insert_ballot(record)
    }
    fn list_ballots(&self, election_id: &str) -> Result<Vec<BallotRecord>, StorageError> {
        let mut ballots = self.inner.list_ballots(election_id)?;
        // Models at-rest tampering of a stored package (e.g. a modified
        // database file): the stored nullifier column is left unchanged.
        let tamper = self
            .tamper_first_ballot
            .load(std::sync::atomic::Ordering::SeqCst);
        if let (true, Some(first)) = (tamper, ballots.first_mut())
            && let Some(last) = first.package_cbor.last_mut()
        {
            *last ^= 0x01;
        }
        Ok(ballots)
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
        if self
            .fail_scrub_once
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(StorageError::Db);
        }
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

    // The late enrollment is launched from INSIDE the hook, i.e. exactly between
    // "enrolled keys were listed" and "frozen registry was persisted". Starting
    // it any earlier would let it finish before the key list is read, which
    // would pass vacuously on the original code. The hook gives it a bounded
    // window; a correct implementation holds it behind the freeze, so the
    // window simply times out and the request is refused afterwards.
    type LateEnrollment = Arc<Mutex<Option<std::thread::JoinHandle<axum::http::StatusCode>>>>;
    let late: LateEnrollment = Arc::new(Mutex::new(None));
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let hook_late = late.clone();
    let public = routers.public.clone();
    let late_secret = secret_b.clone();
    storage.set_hook(Box::new(move || {
        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap_or_else(|_| panic!("runtime"));
            let status = rt
                .block_on(enroll(&public, election_id, &late_secret, &enroll_key(2)))
                .0;
            let _ = done_tx.send(());
            status
        });
        *hook_late.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        let _ = done_rx.recv_timeout(Duration::from_millis(1500));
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
    // The outcome of the SAME concurrent request, not a fresh one.
    let late_status = late
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .unwrap_or_else(|| panic!("the hook must have launched the late enrollment"))
        .join()
        .unwrap_or_else(|_| panic!("late enrollment thread"));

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

// ---------------------------------------------------------------------------
// Second-round verification of the AUDIT-01/02/03 patches
// ---------------------------------------------------------------------------

async fn freeze(
    admin: &axum::Router,
    election_id: &str,
) -> (axum::http::StatusCode, serde_json::Value) {
    let (s, t) = req(
        admin.clone(),
        "POST",
        &format!("/api/v1/admin/elections/{election_id}/freeze"),
        None,
        &[ADMIN],
    )
    .await;
    (
        s,
        serde_json::from_str(&t).unwrap_or_else(|_| serde_json::json!({ "raw": t })),
    )
}

fn frozen_keys(storage: &dyn HostedStorage, election_id: &str) -> Vec<Vec<u8>> {
    let frozen = storage
        .get_frozen_registry(election_id)
        .ok()
        .flatten()
        .unwrap_or_else(|| panic!("frozen registry"));
    RegistrySnapshot::from_canonical_cbor(
        &hex_decode(&frozen.registry_cbor_hex).unwrap_or_default(),
    )
    .unwrap_or_else(|_| panic!("registry"))
    .entries()
    .iter()
    .map(|e| e.governance_key().as_bytes().to_vec())
    .collect()
}

/// AUDIT-02 failure path: if a freeze persisted the frozen registry but failed
/// before leaving ENROLLMENT_OPEN, a later enrollment must not be acknowledged
/// and then silently excluded by the retry (which reuses the stored row), and
/// the retry's response must describe the committed registry.
#[tokio::test]
async fn audit02b_freeze_retry_after_partial_failure_never_drops_acknowledged_enrollment() {
    let f = fixture();
    let storage = Arc::new(FreezeHookStorage::new());
    let routers = routers_for(storage.clone(), 10_000);
    let election_id = "audit-freeze-retry";
    create_draft_and_open_enrollment(&routers.admin, election_id, &f.candidate_cbor, 3).await;
    let slots = storage.list_slots(election_id).unwrap_or_default();
    let secret_a = issue_invitation_for_slot(&routers.admin, election_id, &slots[0].slot_id).await;
    let secret_b = issue_invitation_for_slot(&routers.admin, election_id, &slots[1].slot_id).await;
    let (sa, _) = enroll(&routers.public, election_id, &secret_a, &enroll_key(1)).await;
    assert_eq!(sa, axum::http::StatusCode::CREATED);

    storage
        .fail_scrub_once
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (s1, v1) = freeze(&routers.admin, election_id).await;
    assert_eq!(s1, axum::http::StatusCode::INTERNAL_SERVER_ERROR, "{v1}");

    let (late, late_body) = enroll(&routers.public, election_id, &secret_b, &enroll_key(2)).await;
    let (s2, v2) = freeze(&routers.admin, election_id).await;
    assert_eq!(s2, axum::http::StatusCode::OK, "{v2}");

    let keys = frozen_keys(storage.as_ref(), election_id);
    assert!(
        !late.is_success() || keys.contains(&point_bytes(2).to_vec()),
        "late voter acknowledged ({late} {late_body}) but excluded from the committed ring"
    );
    let stored = storage
        .get_frozen_registry(election_id)
        .ok()
        .flatten()
        .unwrap_or_else(|| panic!("frozen"));
    assert_eq!(
        v2["registry_commitment_hex"], stored.registry_commitment_hex,
        "freeze response must report the committed registry"
    );
    assert_eq!(v2["enrolled_count"], stored.enrolled_count);
    assert_eq!(
        storage
            .count_enrolled_credentials(election_id)
            .unwrap_or(-1),
        keys.len() as i64
    );
}

/// AUDIT-02 randomized interleavings on the real SQLite storage and a
/// multi-threaded runtime: concurrent enrollments race one freeze. For every
/// run the acknowledged set must equal the frozen ring exactly, the stored
/// enrollment rows must match, and the successful freeze response must report
/// the committed commitment. Set AUDIT_SEED to replay a specific run.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn audit02c_randomized_concurrent_enrollment_and_freeze_on_sqlite() {
    use rand::{Rng, SeedableRng};
    let seed: u64 = std::env::var("AUDIT_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| rand::thread_rng().r#gen());
    let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
    let f = fixture();
    let dir = std::env::temp_dir().join(format!(
        "pb-audit-freeze-race-{}-{seed}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|_| panic!("mkdir"));
    let storage: Arc<crate::SqliteStorage> = Arc::new(
        crate::SqliteStorage::open(&dir.join("race.db")).unwrap_or_else(|_| panic!("open sqlite")),
    );
    let routers = routers_for(storage.clone(), 10_000);
    const RUNS: usize = 60;
    const VOTERS: usize = 8;
    for run in 0..RUNS {
        let election_id = format!("audit-race-{run}");
        create_draft_and_open_enrollment(
            &routers.admin,
            &election_id,
            &f.candidate_cbor,
            VOTERS as i64,
        )
        .await;
        let slots = storage.list_slots(&election_id).unwrap_or_default();
        let mut secrets = Vec::new();
        for slot in &slots {
            secrets
                .push(issue_invitation_for_slot(&routers.admin, &election_id, &slot.slot_id).await);
        }
        let mut handles = Vec::new();
        for (i, secret) in secrets.into_iter().enumerate() {
            let delay = rng.gen_range(0..1_500u64);
            let public = routers.public.clone();
            let eid = election_id.clone();
            handles.push(tokio::spawn(async move {
                tokio::time::sleep(Duration::from_micros(delay)).await;
                let key = enroll_key(100 + i as u64);
                let (s, _) = enroll(&public, &eid, &secret, &key).await;
                (point_bytes(100 + i as u64).to_vec(), s)
            }));
        }
        let freeze_delay = rng.gen_range(0..1_500u64);
        let admin = routers.admin.clone();
        let eid = election_id.clone();
        let freeze_handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_micros(freeze_delay)).await;
            freeze(&admin, &eid).await
        });
        let mut acknowledged = Vec::new();
        for h in handles {
            let (key, s) = h.await.unwrap_or_else(|_| panic!("join"));
            assert!(
                s.is_success() || s == axum::http::StatusCode::CONFLICT,
                "seed {seed} run {run}: unexpected enrollment status {s}"
            );
            if s.is_success() {
                acknowledged.push(key);
            }
        }
        let (mut fs, mut fv) = freeze_handle.await.unwrap_or_else(|_| panic!("join"));
        if fs == axum::http::StatusCode::CONFLICT && fv["code"] == "empty_registry" {
            // Freeze ran before any enrollment committed; freeze again now.
            (fs, fv) = freeze(&routers.admin, &election_id).await;
        }
        assert_eq!(
            fs,
            axum::http::StatusCode::OK,
            "seed {seed} run {run}: {fv}"
        );
        let mut ring = frozen_keys(storage.as_ref(), &election_id);
        ring.sort();
        acknowledged.sort();
        assert_eq!(
            ring, acknowledged,
            "seed {seed} run {run}: acknowledged enrollments and frozen ring differ"
        );
        let stored = storage
            .get_frozen_registry(&election_id)
            .ok()
            .flatten()
            .unwrap_or_else(|| panic!("frozen"));
        assert_eq!(
            fv["registry_commitment_hex"], stored.registry_commitment_hex,
            "seed {seed} run {run}"
        );
        assert_eq!(
            storage
                .count_enrolled_credentials(&election_id)
                .unwrap_or(-1),
            ring.len() as i64,
            "seed {seed} run {run}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// AUDIT-03: the single-package path used by intake must give exactly the
/// accept/reject decision and error code of the original per-package ingestion
/// for valid, forged, malformed and foreign packages.
#[tokio::test]
async fn audit03_single_package_verification_matches_original_ingestion() {
    use tari_cc_private_ballot_verifier::{
        BallotAcceptanceLedger, ingest_approval_ballot_package_v1,
        verify_approval_ballot_packages_batch_v1,
    };
    let f = fixture();
    let other = fixture_with("audit-differential-other", "rev");
    let (manifest, candidates, registry) = load_fixture(&f);
    let p = Blake3HashProviderV1;
    let verifier = build_tari_triptych_verifier_from_registry_v1(&registry, &p)
        .unwrap_or_else(|_| panic!("verifier"));
    let mut lifecycle = tari_cc_private_ballot_ballot::ElectionLifecycleV1::new();
    assert!(
        lifecycle
            .freeze(
                manifest.canonical_hash(&p).unwrap_or_else(|_| panic!("mh")),
                manifest.registry_commitment()
            )
            .is_ok()
    );
    assert!(lifecycle.open().is_ok());
    let header = tari_cc_private_ballot_crypto::TARI_TRIPTYCH_PROOF_ENVELOPE_HEADER_BYTES;
    let mut tag_swap = proof_for(&f, 1, b"candidate-a");
    tag_swap[2..header].copy_from_slice(&point_bytes(7));
    let mut flipped = proof_for(&f, 2, b"candidate-b");
    let n = flipped.len();
    flipped[n / 2] ^= 0x10;
    let mut packages: Vec<(&str, Vec<u8>)> = vec![
        ("valid-1", make_package(&f, 1, b"candidate-a")),
        ("valid-2", make_package(&f, 2, b"candidate-b")),
        ("valid-3", make_package(&f, 3, b"candidate-c")),
        (
            "transplant",
            package_with(&f, b"candidate-b", proof_for(&f, 1, b"candidate-a")),
        ),
        ("tag-swap", package_with(&f, b"candidate-a", tag_swap)),
        ("flipped", package_with(&f, b"candidate-b", flipped)),
        ("foreign", make_package(&other, 1, b"candidate-a")),
        ("garbage", vec![0xa1, 0x00, 0x00]),
        ("empty", Vec::new()),
    ];
    let mut truncated = make_package(&f, 3, b"candidate-a");
    truncated.truncate(truncated.len() - 3);
    packages.push(("truncated", truncated));
    for (label, pkg) in &packages {
        let mut ledger = BallotAcceptanceLedger::new();
        let original = ingest_approval_ballot_package_v1(
            pkg,
            &manifest,
            &candidates,
            &lifecycle,
            &mut ledger,
            &p,
            &verifier,
        )
        .map(|()| {
            ledger.accepted_ballots()[0]
                .election_scoped_nullifier()
                .to_vec()
        })
        .map_err(|e| e.code());
        let patched = verify_approval_ballot_packages_batch_v1(
            &[pkg.as_slice()],
            &manifest,
            &candidates,
            &p,
            &verifier,
        )
        .pop()
        .unwrap_or_else(|| panic!("one result"))
        .map(|v| v.nullifier().as_bytes().to_vec())
        .map_err(|e| e.code());
        assert_eq!(original, patched, "{label}: decision diverged");
        assert_eq!(original.is_ok(), label.starts_with("valid"), "{label}");
    }
}

/// AUDIT-03: tampering with a stored package must never let a new ballot be
/// accepted on top of an unverifiable ledger, nor let the election finalize.
#[tokio::test]
async fn audit03_tampered_stored_ballot_blocks_acceptance_and_finalization() {
    let f = fixture();
    let storage = Arc::new(FreezeHookStorage::new());
    let routers = routers_for(storage.clone(), 10_000);
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    let (s, _) = submit(
        &routers.public,
        &f.election_id,
        "pre-tamper",
        &make_package(&f, 1, b"candidate-a"),
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::CREATED);
    storage
        .tamper_first_ballot
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (s, v) = submit(
        &routers.public,
        &f.election_id,
        "post-tamper",
        &make_package(&f, 2, b"candidate-b"),
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert_eq!(
        storage
            .inner
            .list_ballots(&f.election_id)
            .unwrap_or_default()
            .len(),
        1
    );
    // Cheap rejections stay rejections; they never accept anything.
    let (s, _) = submit(&routers.public, &f.election_id, "junk", &[0x00]).await;
    assert_eq!(s, axum::http::StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _) = submit(
        &routers.public,
        &f.election_id,
        "revote",
        &make_package(&f, 1, b"candidate-c"),
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::CONFLICT);
    let (sc, _) = req(
        routers.admin.clone(),
        "POST",
        &format!("/api/v1/admin/elections/{}/close", f.election_id),
        None,
        &[ADMIN],
    )
    .await;
    assert_eq!(sc, axum::http::StatusCode::OK);
    storage
        .inner
        .put_finalized_transport_binding(FinalizedTransportBindingRecord {
            election_id: f.election_id.clone(),
            binding_cbor: desktop_transport_binding(&f, 1),
        })
        .unwrap_or_else(|_| panic!("binding"));
    let (sf, tf) = req(
        routers.admin.clone(),
        "POST",
        &format!("/api/v1/admin/elections/{}/finalize", f.election_id),
        None,
        &[ADMIN],
    )
    .await;
    assert!(!sf.is_success(), "finalized over a tampered ledger: {tf}");
    assert_eq!(
        election_state(storage.as_ref(), &f.election_id)
            .await
            .as_deref(),
        Some("closed")
    );
    // CONTROL: the refusal above must be caused by the tampering and nothing
    // else (binding, state, fixture). With the tamper removed, the very same
    // election finalizes, and results/archive then replay cleanly.
    storage
        .tamper_first_ballot
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let (sf2, tf2) = req(
        routers.admin.clone(),
        "POST",
        &format!("/api/v1/admin/elections/{}/finalize", f.election_id),
        None,
        &[ADMIN],
    )
    .await;
    assert_eq!(sf2, axum::http::StatusCode::OK, "control finalize: {tf2}");
    // A finalized election read through tampered storage must also fail
    // closed on first read (the replay cache is empty for this process).
    storage
        .tamper_first_ballot
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (sr, tr) = req(
        routers.public.clone(),
        "GET",
        &format!("/api/v1/elections/{}/archive", f.election_id),
        None,
        &[],
    )
    .await;
    assert_eq!(
        sr,
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        "archive served over a tampered ledger: {tr}"
    );
}

/// AUDIT-03: concurrent re-votes by one credential (different choices and
/// receipt ids) on a multi-threaded runtime: exactly one is accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn audit03_concurrent_revotes_by_one_credential_accept_exactly_one() {
    let f = fixture();
    let (routers, storage) = test_routers();
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    let choices: [&[u8]; 3] = [b"candidate-a", b"candidate-b", b"candidate-c"];
    let mut handles = Vec::new();
    for i in 0..9 {
        let public = routers.public.clone();
        let eid = f.election_id.clone();
        let pkg = make_package(&f, 2, choices[i % 3]);
        handles.push(tokio::spawn(async move {
            submit(&public, &eid, &format!("race-{i}"), &pkg).await.0
        }));
    }
    let mut created = 0;
    for h in handles {
        let s = h.await.unwrap_or_else(|_| panic!("join"));
        if s == axum::http::StatusCode::CREATED {
            created += 1;
        } else {
            assert_eq!(s, axum::http::StatusCode::CONFLICT);
        }
    }
    assert_eq!(created, 1);
    assert_eq!(
        storage
            .list_ballots(&f.election_id)
            .unwrap_or_default()
            .len(),
        1
    );
}

/// AUDIT-01 hardening: a capability squatted BEFORE the creation-time fix
/// (modelled by writing the rows directly) must not authorize any organizer
/// route on the imported election after an upgrade/restart.
#[tokio::test]
async fn audit01d_pre_fix_squatted_capability_is_rejected_after_upgrade() {
    let f = fixture();
    let (routers, storage) = test_routers();
    assert_eq!(
        import(routers.admin.clone(), &f).await,
        axum::http::StatusCode::CREATED
    );
    let attacker = organizer_secret(0xAB);
    storage
        .put_election_draft(crate::storage::ElectionDraftRecord {
            election_id: f.election_id.clone(),
            candidate_cbor: f.candidate_cbor.clone(),
            proof_suite_id: TARI_TRIPTYCH_PROOF_SUITE_ID_V1.to_owned(),
            min_approvals: 1,
            max_approvals: 1,
            allow_abstention: false,
            governance_revision: "squat".to_owned(),
            proposal_question: "squat?".to_owned(),
            authorized_slot_count: 1,
            external_roster_commitment_hex: None,
            eligibility_state: "DRAFT".to_owned(),
            created_at_ms: 1,
        })
        .unwrap_or_else(|_| panic!("seed squat draft"));
    storage
        .put_organizer_credential(crate::storage::OrganizerCredentialRecord {
            election_id: f.election_id.clone(),
            organizer_verifier_hex: crate::organizer_verifier(
                &f.election_id,
                &hex_decode(&attacker).unwrap_or_default(),
            ),
            created_at_ms: 2,
        })
        .unwrap_or_else(|_| panic!("seed squat credential"));
    for (method, suffix) in [
        ("GET", ""),
        ("POST", "/close"),
        ("POST", "/finalize"),
        ("GET", "/archive"),
        ("GET", "/binding-handoff"),
        ("GET", "/desktop-bootstrap"),
        ("POST", "/transport-binding/derive"),
    ] {
        let body =
            (method == "POST").then(|| "{\"confirm\":\"derive-from-hosted-ledger\"}".to_owned());
        let (s, v) = organizer_call(
            &routers.public,
            method,
            &format!("/api/v1/organizer/elections/{}{suffix}", f.election_id),
            body,
            Some(&attacker),
        )
        .await;
        assert_eq!(
            s,
            axum::http::StatusCode::UNAUTHORIZED,
            "{method} {suffix}: {v}"
        );
    }
    assert_eq!(
        election_state(storage.as_ref(), &f.election_id)
            .await
            .as_deref(),
        Some("open")
    );
}

/// Backward compatibility of the AUDIT-01 ownership binding: a self-service
/// election created before V2 questions existed (schema v4/v5: empty
/// `proposal_question`, legacy V1 manifest) must keep full organizer control
/// after upgrade. Modelled with the legacy draft flow plus the capability row
/// such an organizer holds.
#[tokio::test]
async fn audit01e_legacy_v1_self_service_election_keeps_organizer_control() {
    let f = fixture();
    let (routers, storage) = test_routers();
    let election_id = "audit-legacy-v1-organizer";
    create_draft_and_open_enrollment(&routers.admin, election_id, &f.candidate_cbor, 2).await;
    let slots = storage.list_slots(election_id).unwrap_or_default();
    let secret = issue_invitation_for_slot(&routers.admin, election_id, &slots[0].slot_id).await;
    let (s, _) = enroll(&routers.public, election_id, &secret, &enroll_key(1)).await;
    assert_eq!(s, axum::http::StatusCode::CREATED);
    let owner = organizer_secret(0x51);
    storage
        .put_organizer_credential(crate::storage::OrganizerCredentialRecord {
            election_id: election_id.to_owned(),
            organizer_verifier_hex: crate::organizer_verifier(
                election_id,
                &hex_decode(&owner).unwrap_or_default(),
            ),
            created_at_ms: 1,
        })
        .unwrap_or_else(|_| panic!("legacy capability"));
    for step in ["freeze", "open-voting"] {
        let (s, v) = organizer_call(
            &routers.public,
            "POST",
            &format!("/api/v1/organizer/elections/{election_id}/{step}"),
            None,
            Some(&owner),
        )
        .await;
        assert!(s.is_success(), "{step}: {s} {v}");
    }
    let stored = storage
        .get_election(election_id)
        .ok()
        .flatten()
        .unwrap_or_else(|| panic!("election"));
    assert!(
        matches!(
            tari_cc_private_ballot_ballot::ElectionManifest::from_canonical_cbor(
                &stored.manifest_cbor
            ),
            Ok(tari_cc_private_ballot_ballot::ElectionManifest::V1(_))
        ),
        "fixture must exercise the legacy V1 manifest branch"
    );
    let (s, v) = organizer_call(
        &routers.public,
        "GET",
        &format!("/api/v1/organizer/elections/{election_id}"),
        None,
        Some(&owner),
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::OK, "{v}");
    let (s, v) = organizer_call(
        &routers.public,
        "POST",
        &format!("/api/v1/organizer/elections/{election_id}/close"),
        None,
        Some(&owner),
    )
    .await;
    assert_eq!(s, axum::http::StatusCode::OK, "{v}");
}

// ---------------------------------------------------------------------------
// Operator inspection SQL: accuracy and parity with the backend's own checks
// ---------------------------------------------------------------------------

const INSPECTION_SQL: &str = include_str!("../../../../deploy/staging/audit-2026-12-inspect.sql");

type Rows = Vec<Vec<String>>;

/// Executes every statement of the committed inspection file (dot-commands and
/// comments stripped, exactly the SELECTs an operator's `sqlite3` would run)
/// through a READ-ONLY connection and returns each statement's rows.
fn run_inspection(db: &std::path::Path) -> Vec<Rows> {
    let mut script = String::new();
    for line in INSPECTION_SQL.lines() {
        let t = line.trim_start();
        if t.starts_with("--") || t.starts_with('.') {
            continue;
        }
        script.push_str(line);
        script.push('\n');
    }
    let conn = Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap_or_else(|_| panic!("open read-only"));
    let mut out = Vec::new();
    for stmt in script.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        assert!(
            stmt.to_ascii_uppercase().starts_with("SELECT"),
            "inspection file must contain only SELECT statements: {stmt}"
        );
        let mut prepared = conn
            .prepare(stmt)
            .unwrap_or_else(|e| panic!("inspection statement failed to prepare: {e}\n{stmt}"));
        let cols = prepared.column_count();
        let rows = prepared
            .query_map([], |row| {
                (0..cols)
                    .map(|i| {
                        Ok(match row.get::<_, rusqlite::types::Value>(i)? {
                            rusqlite::types::Value::Null => "NULL".to_owned(),
                            rusqlite::types::Value::Integer(v) => v.to_string(),
                            rusqlite::types::Value::Real(v) => v.to_string(),
                            rusqlite::types::Value::Text(v) => v,
                            rusqlite::types::Value::Blob(_) => "<blob>".to_owned(),
                        })
                    })
                    .collect::<rusqlite::Result<Vec<String>>>()
            })
            .unwrap_or_else(|_| panic!("query"))
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap_or_else(|_| panic!("rows"));
        out.push(rows);
    }
    out
}

fn ids(rows: &Rows) -> std::collections::BTreeSet<String> {
    rows.iter().map(|r| r[0].clone()).collect()
}

fn registry_of(scalars: &[u64]) -> (String, String) {
    let mut keys: Vec<[u8; 32]> = scalars.iter().map(|s| point_bytes(*s)).collect();
    keys.sort_unstable();
    let mut w = CanonicalCborWriter::new();
    assert!(w.write_array_len(keys.len()).is_ok());
    for k in &keys {
        assert!(w.write_byte_string(k).is_ok());
    }
    let registry = RegistrySnapshot::from_canonical_cbor(&w.into_bytes())
        .unwrap_or_else(|_| panic!("registry"));
    let cbor = registry
        .to_canonical_cbor()
        .unwrap_or_else(|_| panic!("registry cbor"));
    let commit = registry
        .canonical_commitment(&Blake3HashProviderV1)
        .unwrap_or_else(|_| panic!("commitment"));
    (hex_encode(&cbor), hex_encode(commit.as_bytes()))
}

async fn organizer_status(
    public: &axum::Router,
    election_id: &str,
    secret: &str,
) -> axum::http::StatusCode {
    organizer_call(
        public,
        "GET",
        &format!("/api/v1/organizer/elections/{election_id}"),
        None,
        Some(secret),
    )
    .await
    .0
}

/// Drives one genuine self-service election to `open` through the organizer
/// routes and returns nothing: every step must succeed.
async fn organizer_open_election(
    public: &axum::Router,
    election_id: &str,
    secret: &str,
    voters: &[u64],
) {
    organizer_create_ok(public, election_id, secret, voters.len() as i64 + 1).await;
    let base = format!("/api/v1/organizer/elections/{election_id}");
    let (s, v) = organizer_call(
        public,
        "POST",
        &format!("{base}/open-enrollment"),
        None,
        Some(secret),
    )
    .await;
    assert!(s.is_success(), "open-enrollment: {v}");
    for scalar in voters {
        let (s, v) = organizer_call(
            public,
            "POST",
            &format!("{base}/invitations"),
            None,
            Some(secret),
        )
        .await;
        assert_eq!(s, axum::http::StatusCode::CREATED, "invitation: {v}");
        let invitation = v["invitation_secret_hex"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let (s, v) = enroll(public, election_id, &invitation, &enroll_key(*scalar)).await;
        assert_eq!(s, axum::http::StatusCode::CREATED, "enroll: {v}");
    }
    for step in ["freeze", "open-voting"] {
        let (s, v) = organizer_call(
            public,
            "POST",
            &format!("{base}/{step}"),
            None,
            Some(secret),
        )
        .await;
        assert!(s.is_success(), "{step}: {v}");
    }
}

/// The committed inspection SQL must (a) run unchanged against a database
/// created by the real migrations, (b) flag exactly the unsafe elections and
/// no genuine one, and (c) agree with what the patched backend actually
/// enforces: every row Q1 flags is refused by `check_organizer`, every
/// unflagged genuine election is still served, including after the storage is
/// closed and reopened (restart / recovery from a backup copy).
#[tokio::test]
async fn audit_inspection_sql_flags_exactly_the_unsafe_elections_and_matches_backend() {
    let f = fixture();
    let dir = std::env::temp_dir().join(format!("pb-audit-inspect-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|_| panic!("mkdir"));
    let db = dir.join("inspect.db");
    let storage: Arc<crate::SqliteStorage> =
        Arc::new(crate::SqliteStorage::open(&db).unwrap_or_else(|_| panic!("open")));
    let routers = routers_for(storage.clone(), 10_000);

    // 1. genuine V2 self-service election, driven through the real routes.
    let owner_v2 = organizer_secret(0x61);
    organizer_open_election(&routers.public, "gen-v2", &owner_v2, &[11, 12]).await;

    // 2. genuine legacy V1 self-service election (empty proposal question).
    let owner_v1 = organizer_secret(0x62);
    create_draft_and_open_enrollment(&routers.admin, "gen-v1", &f.candidate_cbor, 2).await;
    let slots = storage.list_slots("gen-v1").unwrap_or_default();
    let inv = issue_invitation_for_slot(&routers.admin, "gen-v1", &slots[0].slot_id).await;
    assert_eq!(
        enroll(&routers.public, "gen-v1", &inv, &enroll_key(13))
            .await
            .0,
        axum::http::StatusCode::CREATED
    );
    storage
        .put_organizer_credential(crate::storage::OrganizerCredentialRecord {
            election_id: "gen-v1".to_owned(),
            organizer_verifier_hex: crate::organizer_verifier(
                "gen-v1",
                &hex_decode(&owner_v1).unwrap_or_default(),
            ),
            created_at_ms: 1,
        })
        .unwrap_or_else(|_| panic!("v1 capability"));
    for step in ["freeze", "open-voting"] {
        let (s, v) = organizer_call(
            &routers.public,
            "POST",
            &format!("/api/v1/organizer/elections/gen-v1/{step}"),
            None,
            Some(&owner_v1),
        )
        .await;
        assert!(s.is_success(), "{step}: {v}");
    }

    // 3. admin-imported election (no draft, no capability).
    let imported = fixture_with("imp-clean", "rev");
    assert_eq!(
        import(routers.admin.clone(), &imported).await,
        axum::http::StatusCode::CREATED
    );

    // 4. an election squatted BEFORE the fix (rows written directly, which is
    //    exactly what the original API did).
    let squatted = fixture_with("imp-squatted", "rev");
    assert_eq!(
        import(routers.admin.clone(), &squatted).await,
        axum::http::StatusCode::CREATED
    );
    let attacker = organizer_secret(0x63);
    storage
        .put_election_draft(crate::storage::ElectionDraftRecord {
            election_id: "imp-squatted".to_owned(),
            candidate_cbor: f.candidate_cbor.clone(),
            proof_suite_id: TARI_TRIPTYCH_PROOF_SUITE_ID_V1.to_owned(),
            min_approvals: 1,
            max_approvals: 1,
            allow_abstention: false,
            governance_revision: "squat".to_owned(),
            proposal_question: "squat?".to_owned(),
            authorized_slot_count: 1,
            external_roster_commitment_hex: None,
            eligibility_state: "DRAFT".to_owned(),
            created_at_ms: 2,
        })
        .unwrap_or_else(|_| panic!("squat draft"));
    storage
        .put_organizer_credential(crate::storage::OrganizerCredentialRecord {
            election_id: "imp-squatted".to_owned(),
            organizer_verifier_hex: crate::organizer_verifier(
                "imp-squatted",
                &hex_decode(&attacker).unwrap_or_default(),
            ),
            created_at_ms: 2,
        })
        .unwrap_or_else(|_| panic!("squat credential"));

    // 5/6. partially completed freezes: frozen row persisted, state still
    //      ENROLLMENT_OPEN. `partial-ok` matches the enrolled keys,
    //      `partial-bad` does not (a voter enrolled after the row was written).
    for (id, frozen_scalars) in [
        ("partial-ok", vec![21u64, 22]),
        ("partial-bad", vec![21u64]),
    ] {
        create_draft_and_open_enrollment(&routers.admin, id, &f.candidate_cbor, 3).await;
        let slots = storage.list_slots(id).unwrap_or_default();
        for (slot, scalar) in slots.iter().zip([21u64, 22]) {
            let inv = issue_invitation_for_slot(&routers.admin, id, &slot.slot_id).await;
            assert_eq!(
                enroll(&routers.public, id, &inv, &enroll_key(scalar))
                    .await
                    .0,
                axum::http::StatusCode::CREATED
            );
        }
        let (registry_hex, commit_hex) = registry_of(&frozen_scalars);
        storage
            .put_frozen_registry(crate::storage::FrozenRegistryRecord {
                election_id: id.to_owned(),
                registry_cbor_hex: registry_hex,
                registry_commitment_hex: commit_hex,
                authorized_slot_count: 3,
                enrolled_count: frozen_scalars.len() as i64,
                frozen_at_ms: 3,
                external_roster_commitment_hex: None,
            })
            .unwrap_or_else(|_| panic!("partial frozen row"));
        // AUDIT-02b on the SQLite path: once a frozen row exists, a further
        // enrollment must be refused even though the state is still open.
        let third = issue_invitation_for_slot(&routers.admin, id, &slots[2].slot_id).await;
        let (s, v) = enroll(&routers.public, id, &third, &enroll_key(23)).await;
        assert_eq!(
            s,
            axum::http::StatusCode::CONFLICT,
            "{id}: enrollment after a started freeze: {v}"
        );
    }

    // ---- run the committed SQL against the real database -------------------
    let results = run_inspection(&db);
    assert_eq!(results.len(), 5, "Q1..Q5");
    let q1 = ids(&results[0]);
    let q2 = ids(&results[1]);
    assert_eq!(
        q1,
        ["imp-squatted".to_owned()].into(),
        "Q1 rows: {:?}",
        results[0]
    );
    assert_eq!(
        q2,
        ["partial-bad".to_owned(), "partial-ok".to_owned()].into(),
        "Q2 rows: {:?}",
        results[1]
    );
    assert!(
        results[2].is_empty(),
        "Q3 must be empty here: {:?}",
        results[2]
    );
    assert_eq!(results[3], vec![vec!["7".to_owned()]], "schema version");
    let provenance: std::collections::BTreeMap<String, String> = results[4]
        .iter()
        .map(|r| (r[0].clone(), r[2].clone()))
        .collect();
    assert_eq!(provenance["imp-clean"], "admin_import");
    assert_eq!(provenance["gen-v2"], "self_service_or_capability");
    assert_eq!(provenance["gen-v1"], "self_service_or_capability");
    assert_eq!(provenance["imp-squatted"], "self_service_or_capability");

    // ---- parity with the backend, before and after a restart ---------------
    let mut storage = storage;
    let mut routers = routers;
    for restart in [false, true] {
        if restart {
            // A real restart: close the original connection and process state,
            // then open the same file with a fresh storage and fresh AppState.
            drop(routers);
            drop(storage);
            storage =
                Arc::new(crate::SqliteStorage::open(&db).unwrap_or_else(|_| panic!("reopen")));
            routers = routers_for(storage.clone(), 10_000);
        }
        for (id, secret, expect_ok) in [
            ("gen-v2", &owner_v2, true),
            ("gen-v1", &owner_v1, true),
            ("imp-squatted", &attacker, false),
        ] {
            let status = organizer_status(&routers.public, id, secret).await;
            assert_eq!(
                status.is_success(),
                expect_ok,
                "restart={restart} {id}: backend answered {status}, inspection flagged={}",
                q1.contains(id)
            );
            assert_eq!(
                q1.contains(id),
                !expect_ok,
                "Q1 and check_organizer disagree for {id}"
            );
        }
        // The squatter cannot close the imported election (restart or not).
        let (s, _) = organizer_call(
            &routers.public,
            "POST",
            "/api/v1/organizer/elections/imp-squatted/close",
            None,
            Some(&attacker),
        )
        .await;
        assert_eq!(s, axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(
            election_state(storage.as_ref(), "imp-squatted")
                .await
                .as_deref(),
            Some("open")
        );
    }

    // The freeze retry of a mismatching partial freeze fails closed; the
    // matching one completes and reports the committed commitment.
    let (s, v) = freeze(&routers.admin, "partial-bad").await;
    assert_eq!(s, axum::http::StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert_eq!(v["code"], "frozen_registry_inconsistent");
    let (s, v) = freeze(&routers.admin, "partial-ok").await;
    assert_eq!(s, axum::http::StatusCode::OK, "{v}");
    let committed = storage
        .get_frozen_registry("partial-ok")
        .ok()
        .flatten()
        .unwrap_or_else(|| panic!("frozen"));
    assert_eq!(
        v["registry_commitment_hex"],
        committed.registry_commitment_hex
    );

    // The database was only ever read by the inspection step.
    let _ = std::fs::remove_dir_all(&dir);
}
