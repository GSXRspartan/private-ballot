# Independent Adversarial Security and Integration Assessment — December 2026

| Item | Value |
|---|---|
| Source branch | `feat/desktop-universe-qualification` |
| Source HEAD | `df0820c8fff469d3e105969c4236c6577bfecb0a` (`docs(release): record live Tari Universe non-spending qualification`) |
| Audit branch | `ccr-6b821aab-1c1idz` (based on the source HEAD above) |
| Date | 2026-12-02 |
| Environment | Isolated Claude Code cloud container, Linux x86_64 (kernel 6.18), no wallets, no Cloudflare/VPS credentials, no Windows host, no production secrets. Outbound network restricted (public Ootle indexers unreachable). |
| Toolchains | rustc/cargo 1.97.1 (repo-pinned), Node 22.23.5 / npm 10.9.9, wasm-pack 0.15.0, wasm32-unknown-unknown, webkit2gtk 4.1 (2.52.6) installed for Tauri |
| Reviewer stance | Independent. Prior audits, test counts and deployment reports were treated as claims to verify, not as evidence. No formal proof of security is claimed. |

All tests used synthetic data and local in-process or loopback services. Nothing
was deployed, no wallet was contacted, no Mainnet transaction was built or
published, no key was rotated, nothing was merged or force-pushed.

---

> **Revision note (remediation round).** Superseded figures and status are
> tracked in `docs/security/AUDIT_REMEDIATION_REVIEW_2026-12.md`. That review
> replaced the 81 ms/proof estimate with measurements on the audit host
> (21.8 ms/proof at ring 1024), found and fixed AUDIT-02b (freeze retry after a
> partial failure) and an AUDIT-01 gap (capabilities squatted before the fix),
> and added AUDIT-10 (request-size side channel). Reproduction-level prose for
> findings that remain open was reduced in this public document; the
> regression tests are the reference for reviewers.

## 1. Executive assessment

The cryptographic core (Triptych ring-membership proofs, election-scoped
linking-tag nullifiers, verifier-owned statement reconstruction, canonical CBOR)
held up against every adversarial ballot case constructed in this review:
proof transplant between choices, linking-tag substitution, identity linking tag,
bit-flipped and non-canonical proofs, cross-election replay (including re-wrapping a
valid proof under a sibling election with an identical registry), double voting
with a different choice, and receipt-id reuse were all rejected without burning a
nullifier. Same-credential nullifiers in two elections were different.

The weaknesses found are in the **Hosted backend's control plane and resource
model**, and in **privacy claims about Hosted Mode**:

* **HIGH (fixed on audit branch) AUDIT-01** — an unauthenticated Internet caller
  could obtain an organizer capability for any *admin-imported* election by
  "creating" a self-service election with the same id, and then **close the live
  election**. There is no reopen.
* **HIGH (fixed on audit branch) AUDIT-03** — every ballot submission, including
  undecodable junk, re-verified *every* stored Triptych proof while holding the
  process-wide ingest lock. Measured on the audit host (ring 1024, 1,000 stored
  ballots): 21.8 s of serialized CPU per undecodable request before the fix,
  about 10 ms after it. While held, the lock blocks ballot intake and
  enrollment for **all** elections on the server.
* **MEDIUM (fixed on audit branch) AUDIT-02** — registry freeze raced with
  enrollment: a voter could receive `201 Created` for enrollment and still be left
  out of the frozen ring (silent disenfranchisement). Reproduced deterministically.
* **HIGH (open, documentation/privacy claim) AUDIT-06** — Hosted ballots use
  `BallotConfidentialityV1::Public`: the approval choice travels in plaintext inside
  the HTTPS body. The Hosted threat model states that Cloudflare "must not see
  ballot plaintext" and lists "ballot choices" as preserved content privacy. That is
  contradicted by the implementation: the TLS terminator (Cloudflare/Worker) sees the
  client IP and the plaintext choice in the same request.
* **MEDIUM (open)** election-wide shared rate buckets (AUDIT-04); quadratic
  valid-ballot intake and CPU work on async runtime threads (AUDIT-05, confirmed
  by measurement after the AUDIT-03 fix); the Hosted voting page cannot detect a
  substituted voter list (AUDIT-07); request size can reveal the choice to
  network observers (AUDIT-10, added in the remediation round).

**Release readiness:** not production-ready. Election integrity of *accepted*
ballots is strong; availability, operator-trust and privacy-claim issues remain.
The Desktop 13-step Windows qualification, signed Windows installer, and funded
Tari Universe transaction remain **HUMAN REQUIRED** and were not (and cannot be)
substituted by anything in this review.

---

## 2. Architecture and trust boundaries (as implemented)

```
 Voter browser ──HTTPS──► Cloudflare edge + Worker (src-edge/worker.ts)
   (WASM prover,           │  - blocks /api/v1/admin* (decoded, slash-collapsed)
    tari-connector.js)     │  - strips x-private-ballot-origin / x-admin-token,
                           │    injects ORIGIN_TOKEN secret
                           │  - CSP/COEP/CORP; frame-ancestors universe.tari.mw on dApp docs
                           │  - /chain/* → INDEXER_PROXY service binding (GET/HEAD, no query)
                           ▼
                 Cloudflare Tunnel ─► VPS: private-ballot-hosted (axum)
                                       public plane 127.0.0.1:8788 (origin-token gated)
                                       admin plane  127.0.0.1:8789 (loopback only, x-admin-token)
                                       SQLite (single connection, Mutex) + process-wide ingest_lock
 Organizer browser ── organizer capability header (election-scoped BLAKE3 verifier stored)
 Desktop (Tauri) ── local workspace, Tor intake (managed or remote SOCKS), walletd (keyring),
                    descriptor/bootstrap/binding handoff with Hosted
 Wallets ── Sapient (extension window.tari) / Tari Universe (iframe postMessage bridge)
          → Ootle Mainnet V2 anchor template (registry-pinned address + artifact digest)
```

Trust boundaries and who must be trusted for what:

| Boundary | Integrity of the count | Ballot secrecy | Availability |
|---|---|---|---|
| Triptych/verifier (Rust, WASM) | trusted code, independently re-verifiable from the archive | ring anonymity within registry | — |
| Hosted backend operator | **not** needed for integrity of accepted ballots (archive re-verifiable); **can censor** | **trusted in Hosted Mode** (serves the JS and the ring; sees plaintext choices) | trusted |
| Cloudflare / Worker | as above | **sees IP + plaintext choice** (AUDIT-06) | trusted |
| Organizer capability | lifecycle of its own election | — | can close its own election |
| Admin plane (loopback) | full | — | full |
| Wallet (Sapient/Universe) | signs the anchor; fee simulation is wallet-reported | — | — |
| Desktop + Tor | stronger network anonymity (out of scope of most cloud tests) | | |

Critical invariants checked: one counted ballot per enrolled key per election;
ballots bind to exactly one manifest/registry/candidate set; no acceptance outside
`open`; no reopen; acknowledged enrollment ⇒ ring membership; organizer capability
only for elections created by its holder; admin plane unreachable from the Internet;
bounded server work per unauthenticated request; anchor fee ≤ authorized cap.

---

## 3. Tests executed and actual results

| Suite | Command | Result |
|---|---|---|
| CI Rust (baseline HEAD) | `cargo test --locked -p …-hosted -p …-anchor` | hosted 78 passed; anchor 38 + 16 vectors passed; 0 failed |
| Full Rust workspace (baseline HEAD) | `cargo test --locked --workspace` | **2021 passed, 0 failed, 16 ignored** |
| CI Rust (audit branch) | same, with new tests | hosted lib **90 passed, 1 ignored (AUDIT-04 open)**; new integration binary `audit_replay_amplification` 1 passed; anchor 54 passed |
| GUI frontend | `gui/: npx tsc --noEmit && npm test` | tsc clean; **1151 passed, 0 failed** |
| Hosted Web | `hosted-web/: npm test` | baseline 129 passed; audit branch **140 passed** (11 new), 0 failed |
| Hosted WASM bindings | `wasm-pack build crates/hosted-wasm --target web --release` | wasm-bindgen output generated; the optional `wasm-opt` step **failed only because binaryen could not be downloaded from github.com** (egress). Bindings are unoptimized. |
| Hosted Web type check | `hosted-web/: npx tsc --noEmit` (with generated bindings) | clean |
| Clippy | `cargo clippy -p …-hosted --all-targets` | **fails at baseline**: 2 `expect_used` errors in `crates/gui-core/src/live_anchor_v2.rs:392,397`; with `--no-deps`, pre-existing errors in `crates/hosted/src/lib.rs` (guarded `try_into().unwrap()` in `do_open_voting`, `expect` on V2 manifest), `authority_signer.rs`, and many in `tests.rs`. The workspace `unwrap_used/expect_used = deny` lints are therefore **not enforced**; CI does not run clippy. No new clippy findings come from the audit changes. |
| Local Hosted e2e | `node hosted-web/scripts/e2e.mjs` against a loopback backend | ballot steps pass (201 accept, 200 idempotent retry, 409 double vote, 422 malformed, 404 unknown election, 422 invalid proof, 200 receipt, 200 close); then **fails at finalize** with `transport_binding_required`. The script predates the fail-closed transport-binding requirement — stale script, not a regression; it is not run in CI. |
| Desktop Tauri crate | `gui/src-tauri: cargo test --locked` (Linux, webkit2gtk installed) | **106 passed, 0 failed** (see §3a) |

Ignored-by-design tests (16, all manual/real-network): real Tor smoke tests (3),
large-scale/padding/4096-member Triptych runs (5), release perf benchmarks (3),
vector regeneration (2), fee-bearing live Mainnet anchor (1), preserved-archive
diagnostic (1), scale qualification (1). None were run; each needs a real Tor
binary, release build time budget, or funds.

### 3a. Desktop Tauri crate tests (Linux)

`cd gui/src-tauri && cargo test --locked` on Linux (webkit2gtk 4.1 installed in
the container, empty `gui/dist` placeholder): **106 passed, 0 failed, 0 ignored**
(the post-merge record reported 105 on Windows; the extra test is from later
commits). These run the Rust side only (command plumbing, managed Tor argument
validation, walletd credential store abstractions with test doubles). Linux
results do **not** qualify the Windows build, the installer, the Windows
Credential Manager, or any GUI interaction.

---

## 4. Independent adversarial tests created

Rust — `crates/hosted/src/tests/independent_audit.rs` (in-process routers, real Triptych proofs):

| # | Test | Invariant | Baseline | Audit branch |
|---|---|---|---|---|
| 1 | `audit01_public_caller_cannot_squat_admin_imported_election` | no organizer capability for an election you did not create | **FAIL** (201) | pass |
| 2 | `audit01b_admin_import_rejects_presquatted_organizer_id` | admin import must not hand an existing capability control | **FAIL** (201) | pass |
| 3 | `audit01c_squatter_cannot_close_live_admin_imported_election` | unauthenticated caller cannot stop an election | **FAIL** | pass |
| 4 | `audit02_acknowledged_enrollment_is_never_dropped_by_concurrent_freeze` | 2xx enrollment ⇒ key in frozen ring; DB count == ring size | **FAIL** | pass |
| 5 | `audit_proof_transplanted_onto_other_choice_is_rejected` | proof binds the exact payload | pass | pass |
| 6 | `audit_linking_tag_substitution_and_proof_malleation_rejected` | tag swap / identity tag / bit flip / trailing byte rejected; no nullifier burn | pass | pass |
| 7 | `audit_cross_election_replay_rejected_and_nullifiers_unlinkable` | no replay into sibling election with identical registry; nullifiers differ | pass | pass |
| 8 | `audit_second_choice_and_receipt_reuse_rejected` | one ballot per credential; receipt id not reusable | pass | pass |
| 9 | `audit_closed_election_cannot_be_reopened_or_receive_ballots` | no acceptance after close, no reopen, no early results/archive/anchor, finalize fails closed without binding | pass | pass |
| 10 | `audit_enrollment_rejects_identity_noncanonical_and_oversized_keys` | only canonical non-identity Ristretto keys; invitation not consumed by rejects | pass | pass |
| 11 | `audit_receipt_lookup_is_election_scoped` | receipts do not leak across elections | pass | pass |
| 12 | `audit_public_plane_ignores_encoded_admin_path_variants` | encoded / doubled / case-variant admin paths never hit admin handlers | pass | pass |
| 13 | `audit04_junk_ballots_cannot_lock_out_a_legitimate_voter` (`#[ignore]`, open) | junk traffic cannot 429 a real voter | **FAIL** | **FAIL (open finding)** |

Rust — `crates/hosted/tests/audit_replay_amplification.rs` (own process, global verify counter):

| # | Case after 5 accepted ballots | Baseline verifications | Audit branch |
|---|---|---|---|
| 14 | undecodable package | **5** | 0 |
| 14 | decodable package, invalid proof | 6 by code path (not separately measured; test stops at first failing case) | 1 |
| 14 | re-vote by counted credential | 6 by code path (not separately measured) | 1 |

TypeScript — `hosted-web/test/audit-adversarial.test.mjs` (executes the shipped code):

| # | Test | Result |
|---|---|---|
| 15 | encoded/doubled/malformed admin paths blocked at the edge and never proxied | pass |
| 16 | case-variant `/API/v1/admin` is *not* edge-blocked (documented; backend has no admin routes) | pass (documents behaviour) |
| 17 | crafted `/api` paths (`//host`, `@host`, `%2F%2F`, `..%2F`) cannot change the upstream origin | pass |
| 18 | spoofed origin/admin headers in any case stripped; empty token injects nothing | pass |
| 19 | API responses `private, no-store`, `frame-ancestors 'none'`, no COEP | pass |
| 20 | `/chain/*` rejects POST/PUT/query strings; nothing forwarded | pass |
| 21 | **executes** `tari-connector.js`: replies from a non-parent source, a lookalike origin, `http://` origin or `null` origin do not settle a pending wallet request | pass |
| 22 | forged events and `__proto__`/`constructor` ids do not reach dApp handlers | pass |
| 23 | non-embedded page never posts wallet requests | pass |
| 24 | fee cap boundary exact: live 3466 µT → 3478 ok; 4988 ok; 4989/5000/huge rejected | pass |
| 25 | malformed fee estimates (`1e3`, `-1`, `0x10`, `" 5"`, `05`, floats, NaN, Infinity, 2^60, objects) fail closed | pass |

Previously the connector was covered only by source-string assertions
(`worker-response.test.mjs`); tests 21–23 are the first behavioural tests of it.

---

## 5. Confirmed findings

### AUDIT-01 — HIGH — Unauthenticated organizer takeover of admin-imported elections (FIXED on audit branch)

* **Affected:** `crates/hosted/src/lib.rs` `organizer_create_election`, `admin_import`, `check_organizer`; `storage.rs` table separation (`elections` vs `election_drafts`/`organizer_credentials`).
* **Invariant violated:** an organizer capability authorizes only an election created by its holder.
* **Root cause:** `put_election_draft` and `put_organizer_credential` only check their own tables. An admin-imported election (documented operator path, `LOCAL_QUICKSTART.md`, `ELIGIBILITY_EXISTING_MODEL.md`) has an `elections` row and no draft/credential row, so `POST /api/v1/organizer/elections` with the same id succeeds and stores the attacker's verifier. All organizer routes then authorize against that verifier for the shared id. Reverse direction: a pre-squatted id was also accepted by `admin_import`.
* **Reproduction:** regression tests `audit01*` (fail on the original code).
* **Impact:** any Internet user could permanently stop voting in an admin-imported election (no reopen). Result forgery was not achieved.
* **Fix:** under `ingest_lock`, organizer creation refuses an id with an existing `elections` row or organizer credential; `admin_import` refuses an id with an existing draft or organizer credential (409 `election_exists`).
* **Remediation round:** `check_organizer` now also binds a capability to the election opened from its own frozen draft, so capabilities squatted before the fix are rejected (`audit01d`); legacy V1 self-service elections keep control (`audit01e`).
* **Regression tests:** `audit01`, `audit01b`, `audit01c`, `audit01d`, `audit01e`.
* **Residual risk:** the creation check spans two tables outside one SQL transaction (serialized only within the single process). Existing deployments should run the read-only inspection in `deploy/staging/audit-2026-12-inspect.sql` against a verified backup.

### AUDIT-03 — HIGH — Unauthenticated full-ledger replay amplification on ballot intake (FIXED on audit branch)

* **Affected:** `submit_ballot` → `LoadedElection::replay_ledger` (per-ballot non-batched Triptych verification) under the process-wide `ingest_lock`.
* **Invariant violated:** bounded work per unauthenticated request; one election's traffic must not stall others.
* **Reproduction:** `crates/hosted/tests/audit_replay_amplification.rs`.
* **Impact (measured, see the remediation review §2):** each rejected request cost N verifications under the process-wide lock — 21.8 s at N = 1,000 with ring 1024 on the audit host.
* **Fix:** verify the incoming package alone first (`verify_approval_ballot_packages_batch_v1` on one package — same check order/error codes as ingestion), then reject a stored nullifier from DB rows without crypto, and only then run the existing fail-closed replay before appending.
* **Residual risk:** see AUDIT-05 (valid ballots still trigger a full replay).

### AUDIT-02 — MEDIUM — Registry freeze vs. concurrent enrollment drops acknowledged voters (FIXED on audit branch)

* **Affected:** `do_freeze_registry` (list credentials → build/persist registry → scrub → state CAS) ran without the lock that `enroll_voter` holds around `complete_enrollment`.
* **Invariant violated:** acknowledged enrollment ⇒ membership of the frozen ring.
* **Reproduction:** `audit02` (deterministic) and `audit02c` (randomized, real SQLite).
* **Impact:** the voter cannot produce a valid proof and gets no error at enrollment; organizer-visible `enrolled_count` disagrees with the ring. Triggered by normal timing, not only by an attacker.
* **Fix:** hold `ingest_lock` for the whole freeze. With the fix the concurrent enrollment is answered `409 enrollment_closed`.
* **Remediation round (AUDIT-02b):** a freeze that failed after persisting its frozen row left enrollment open, and the retry reused the stale row. Enrollment is now refused once a frozen row exists (inside the SQLite transaction), and the freeze fails closed if the committed row differs from the enrolled keys (`audit02b`).
* **Residual risk:** relies on a single backend process. A multi-process deployment needs the state check and key read inside one `IMMEDIATE` SQLite transaction.

### AUDIT-06 — HIGH (privacy claim) — Hosted ballot choices are plaintext to the TLS terminator (OPEN)

* **Affected:** `do_open_voting` creates manifests with `BallotConfidentialityV1::Public`; `submit_ballot` decodes the approval payload; `docs/hosted/HOSTED_MODE_THREAT_MODEL.md` lines 10, 23, 30.
* **Contradicted claims:** "Cloudflare … must not see ballot plaintext (TLS + browser-side cryptography)"; "The hosted backend must NEVER need ballot plaintext"; content privacy "preserved" for "Ballot choices".
* **Evidence:** code inspection (the ballot body is `{receipt_id, package_cbor_hex}` where the package contains the plaintext selection list; the backend tallies from it). Cloudflare terminates TLS and runs the Worker, so it observes client IP + plaintext choice in one request. Whether the VPS also receives the client IP (via `CF-Connecting-IP`/`X-Forwarded-For` forwarded by `buildUpstreamHeaders`, which copies all headers) is **unverified** here and needs a live staging check (HUMAN REQUIRED).
* **Status:** threat model, privacy disclosure and Hosted guide text corrected in the remediation round. Engineering and protocol options are analysed in the remediation review §3. Stripping forwarding headers would not remove Cloudflare's own view, because Cloudflare terminates TLS.
* **Regression test:** none possible until a design decision; disclosure text test recommended.

### AUDIT-04 — MEDIUM — Election-wide shared rate buckets enable voter lockout (OPEN)

* **Affected:** `AppState::check_rate` keys `(election_id, "transport" | "enroll" | "results-read" | "archive-read" | "anchor" | "organizer")` and `("__organizer_create__", "public")` — the "ip" slot is a constant.
* **Reproduction:** ignored test `audit04_junk_ballots_cannot_lock_out_a_legitimate_voter` (asserts the desired invariant). Enrollment and self-service creation use similarly shared buckets.
* **Note:** the deployment checklist's "429 + Retry-After" is not implemented (no `Retry-After` header anywhere).
* **Recommended fix:** have the Worker inject a keyed hash of the client address (e.g. HMAC(origin-token-derived key, CF-Connecting-IP), never the raw IP) and key buckets per (election, route, client-hash); keep the election-wide bucket only as a high ceiling; make cheap structural rejections not consume the valid-ballot budget. Configure the documented Cloudflare WAF rules (`PRODUCTION_DEPLOYMENT_CHECKLIST.md` §5 is "NOT STARTED").

### AUDIT-05 — MEDIUM — Quadratic intake cost and blocking CPU on async runtime (OPEN)

* **Affected:** `submit_ballot` (valid ballots), `get_anchor_payload`, `organizer_get_election` (finalized identity), `do_store_finalized_transport_binding`, `do_derive_finalized_transport_binding`, `do_finalize` — all run non-batched full replays synchronously inside async handlers while holding `std::sync::Mutex` guards.
* **Impact (measured after the AUDIT-03 fix):** the k-th valid ballot costs k verifications — 22.1 s at k ≈ 1,000 with ring 1024 on the audit host; about 3.0 h of serialized CPU to accept 1,000 ballots. Tokio worker threads are blocked during replays.
* **Recommended fix:** keep an incremental, manifest-hash-guarded verified ledger for open elections (append after insert; invalidate on any storage error), use the existing batch verifier for replays, move CPU work to `spawn_blocking`, and narrow the lock to per-election.

### AUDIT-07 — MEDIUM — Hosted voting page trusts the server for the ring (OPEN, design)

* **Affected:** `hosted-web/src/main.ts` "load" handler: `package_hash_hex` and `registry_commitment_hex` are recomputed from bytes served by the same backend and compared with values from the same response.
* **Impact:** a malicious or compromised backend/edge can give a single voter an election package the voter cannot distinguish from the real one. The threat model's equivocation claim held only with an out-of-band comparison (corrected in the remediation round). Because the operator also serves the JavaScript, Hosted Mode inherently trusts the operator for privacy.
* **Recommended fix:** carry the manifest hash (or registry commitment + eligible count) in the invitation/enrollment artifact and require a match before proving; show ring size and refuse below a floor; check the voter's own key is in the ring.

### AUDIT-10 — MEDIUM — Request size can reveal the choice (OPEN, added in remediation round)

Hosted ballot requests are unpadded, and the package embeds the selected option
ids (for self-service elections, the option names). An on-path observer can
therefore distinguish choices whose ids differ in length, or differing numbers
of approvals, from encrypted traffic size. Recommended fix: client-side
padding to a fixed bucket; the backend already ignores unknown JSON fields.

### AUDIT-08 — LOW — Receipt/invitation ids in request logs

`logging_middleware` logs `path`, which contains receipt ids and invitation ids
(observed in the e2e log: `path=/api/v1/elections/…/receipt/aaaaaaaa-…`). A receipt
id maps to a nullifier and ballot; combined with edge logs (IP, time) this aids
correlation. Recommend logging the route template instead of the concrete path.

### AUDIT-09 — LOW — Lint and test hygiene gaps

Workspace `unwrap_used/expect_used = deny` is not enforced (clippy fails at
baseline; CI never runs clippy). `hosted-web/scripts/e2e.mjs` is stale (fails at
finalize). Neither is a vulnerability; both reduce the value of "tests pass".

### Informational

* Tauri: strict CSP, `withGlobalTauri: false`, capability grants only dialog open/save and set-theme. App commands (≈60) are not capability-scoped and several take caller-chosen filesystem paths (e.g. `write_archive(target_dir)`); safe while the webview loads only local assets, but path arguments could be restricted to dialog-returned paths as defense in depth. `delete_election_workspace` validates ids against `[A-Za-z0-9_-]`.
* No Windows code-signing configuration exists in `tauri.conf.json` or any workflow (only macOS ad-hoc signing). A signed Windows installer cannot be produced from this repository as-is.
* `tari-connector.js` posts requests with target `"*"`; replies are source- and origin-pinned (verified behaviourally, tests 21–23). Request parameters are public anchor data, so this is acceptable while `frame-ancestors` is enforced.
* Admin plane accepts any request when `PRIVATE_BALLOT_HOSTED_ADMIN_TOKEN` is unset (loopback-only by validated config); production must set it.

---

## 6. Previously claimed properties independently verified

| Claim | Verified by |
|---|---|
| Triptych proof binds payload, manifest, election scope and registry | tests 5–7 (independent of existing fixtures) |
| Nullifier = proof-authenticated linking tag; one ballot per key per election | tests 6, 8; code: `triptych_verifier.rs` builds the statement with the envelope's linking tag |
| Cross-election unlinkability of nullifiers | test 7 (different nullifiers for the same secret) |
| Ring padding is safe | vendored `TriptychInputSet::new_with_padding` pads with the last real key (no known-discrete-log padding keys) |
| Registry keys must be canonical, non-identity, sorted, unique | `parse_sorted_registry_keys_v1`; enrollment rejects bad keys (test 10) |
| Closed elections accept nothing; no reopen; results/archive/anchor only after finalization; finalize fails closed without binding | test 9 |
| Admin plane not reachable from the public router / edge | tests 12, 15–16 |
| Worker strips spoofed origin/admin headers; upstream fixed | tests 17–18 |
| Universe connector pins source and origin | tests 21–23 (behavioural) |
| Fee preflight fails closed; cap 5000 µT includes 12 µT allowance | tests 24–25 |
| Enrollment is atomic under failure injection | existing tests re-run (pass) |

## 7. Claims that could not be verified here

| Claim | Why | Status |
|---|---|---|
| First real Mainnet anchor (`28c789e6…01f2`) | public indexers blocked by this environment's egress policy (HTTP 403 at proxy) | UNVERIFIED here; report in `docs/hosted/mainnet-anchor-verification-report.md` not re-checked |
| Universe live connect + `dryRun:true` fee 3466 µT → 3478 µT | needs Tari Universe and a wallet | HUMAN REQUIRED; the policy arithmetic for exactly these numbers is verified (test 24) |
| Universe honours `maxFee` on a funded transaction | Universe exposes no fee read-back | **HUMAN REQUIRED; a fee estimate is not funded-transaction qualification** |
| Sapient account-change / disconnect / wrong-network behaviour with a real extension | needs browser extension | HUMAN REQUIRED (mock coverage passes in `gui` suite) |
| Staging/production headers, origin-token enforcement on the deployed tunnel | no credentials | HUMAN REQUIRED (`hosted-web/scripts/verify-deployed-headers.mjs` exists) |
| Whether the VPS receives client IP headers from the Worker | no staging access | HUMAN REQUIRED (relevant to AUDIT-06) |
| Tor transport anonymity / remote SOCKS | ignored tests need a real Tor binary | not run |
| Large-ring performance (1000–4096) | release benchmarks are manual/ignored | repo figures used, not re-measured |

## 8. Privacy limitations

1. Hosted Mode: plaintext choices visible to the TLS terminator together with the client IP (AUDIT-06).
2. Hosted Mode: the operator serves both the JavaScript and the ring; voters cannot detect a targeted ring fork (AUDIT-07).
3. Anonymity set is the enrolled registry; small elections give small sets (an anchor privacy floor exists for publication only, not for voting).
4. Receipt ids in server logs (AUDIT-08); receipt lookup is unauthenticated but receipt ids are random UUIDv4 (`crypto.randomUUID()`).
5. Timing: acceptance order (`seq`) and submission timestamps at the edge allow correlation with network metadata.
6. Desktop/Tor anonymity depends on Tor and operator configuration (documented in the transport threat model; not tested here).

## 9. Desktop release blockers

* The 13-step real Windows Desktop qualification: **0 of 13 performed** (also stated in `POST_MERGE_QUALIFICATION_2026-11-24.md`). HUMAN REQUIRED on a real Windows machine with the signed and checksum-verified installer: install/first-run SmartScreen, credential store (Windows Credential Manager) round-trip, managed Tor start/stop with a user-selected binary, organizer intake onion, voter submission over Tor, archive write/verify, walletd connect via keyring, anchor preparation, uninstall/upgrade data retention.
* No Windows code-signing configuration in the repository.
* Linux Tauri crate tests (106 passed) do not substitute for Windows GUI evidence.

## 10. Mainnet wallet release blockers

* Funded Tari Universe anchor not performed; Universe fee read-back absent, so the 5000 µT cap is enforced only on the request, not verified on the charged fee. HUMAN REQUIRED: one funded Universe anchor with explorer verification of the charged fee ≤ cap.
* Sapient: one real anchor reported; independent on-chain re-verification not possible from this environment.
* AUDIT-06/07 should be disclosed before inviting real voters to elections that will be anchored.

## 11. Production deployment blockers

1. Deploy the audit fixes for AUDIT-01/02/03 and audit existing data for squatted ids.
2. AUDIT-04 rate limiting (per-client keyed buckets + Cloudflare WAF rules; checklist §5 "NOT STARTED").
3. AUDIT-05 intake scalability for any election beyond a few hundred voters.
4. AUDIT-06 threat-model/UI correction (and Worker IP-header stripping).
5. `PRIVATE_BALLOT_HOSTED_ADMIN_TOKEN` and origin token mandatory in production config.
6. Enforce clippy in CI; repair or retire `scripts/e2e.mjs`.

## 12. Recommended remediation order

1. Merge and deploy the AUDIT-01, AUDIT-02/02b and AUDIT-03 fixes. Before deploying, run the read-only `deploy/staging/audit-2026-12-inspect.sql` against a verified backup copy (never the live file). *Correction:* the query originally printed here (`… WHERE d.election_id IS NULL`) was wrong — a squat made through organizer creation always has a draft, so that query would have returned nothing for real squats.
2. Correct the Hosted threat model and disclosure (AUDIT-06); strip client-IP headers in the Worker.
3. Per-client rate limiting + WAF (AUDIT-04).
4. Incremental verified-ledger cache, batch replay, `spawn_blocking` (AUDIT-05).
5. Out-of-band manifest pinning in invitations (AUDIT-07).
6. Log route templates (AUDIT-08); enforce clippy and fix the e2e script (AUDIT-09).
7. Human qualification: Windows 13 steps with a signed installer; funded Universe anchor with fee verification.

## Changes made on the audit branch

* `crates/hosted/src/lib.rs` — AUDIT-01 cross-table id checks (organizer creation and admin import, serialized by `ingest_lock`); AUDIT-02 freeze holds `ingest_lock`; AUDIT-03 pre-verification + stored-nullifier check before replay.
* `crates/hosted/src/tests.rs` — registers `mod independent_audit;`.
* `crates/hosted/src/tests/independent_audit.rs` — 13 adversarial tests (1 ignored = open AUDIT-04).
* `crates/hosted/tests/audit_replay_amplification.rs` — process-isolated amplification test.
* `hosted-web/test/audit-adversarial.test.mjs` — 11 edge/connector/fee tests.
* This report. No README images, Mainnet evidence, security headers, or deployed infrastructure were changed.

Remediation round (see `docs/security/AUDIT_REMEDIATION_REVIEW_2026-12.md`):

* `crates/hosted/src/lib.rs` — organizer ownership binding in `check_organizer`; shared `manifest_for_frozen_draft`; freeze verifies the committed frozen row.
* `crates/hosted/src/storage.rs` — enrollment refused once a frozen row exists (AUDIT-02b).
* `crates/hosted/src/tests/independent_audit.rs` — 7 more tests (`audit01d`, `audit01e`, `audit02b`, `audit02c`, three AUDIT-03 tests).
* `crates/hosted/tests/audit_intake_benchmark.rs` — manual release benchmark.
* `deploy/staging/audit-2026-12-inspect.sql` — read-only inspection.
* `docs/hosted/HOSTED_MODE_THREAT_MODEL.md`, `docs/hosted/PRIVACY_DISCLOSURE.md`, `hosted-web/src/guide.ts` — privacy-claim corrections.
