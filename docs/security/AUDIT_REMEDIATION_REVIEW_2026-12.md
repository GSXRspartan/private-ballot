# Audit Remediation Review — December 2026

Second-round, independent review of the fixes for AUDIT-01, AUDIT-02 and
AUDIT-03 from `docs/security/INDEPENDENT_ADVERSARIAL_AUDIT_2026-12.md`. The
fixes were treated as untrusted: each was re-read line by line, attacked with
new tests that do not reuse the first round's assumptions, and benchmarked.

| Item | Value |
|---|---|
| Base | `feat/desktop-universe-qualification` @ `df0820c` |
| First-round audit commit | `463ae66` |
| Environment | Isolated cloud container, Linux x86_64, 4 vCPU Intel Xeon @ 2.10 GHz, 15 GiB RAM. No wallets, credentials, staging or production access. |
| Toolchain | rustc 1.97.1 (`8bab26f4f`), Node 22.23.5, SQLite 3.45.1 CLI |

Nothing was deployed. No live or staging database was read. All data is synthetic.

---

## 1. Patch review

### AUDIT-01 — organizer/admin id squatting

Original patch: under `ingest_lock`, organizer creation refuses an id that has
an `elections` row or an organizer capability; `admin_import` refuses an id
that has a draft or a capability.

| Question | Result |
|---|---|
| Unauthorized creation can claim an admin-imported election | **No** (tests `audit01`, `audit01c`). |
| Pre-squatting before an admin import | **Refused** (`audit01b`). |
| Ownership survives restart/recovery | Yes for legitimate owners: capability rows are persistent and unchanged; no schema change. |
| A capability squatted **before** the patch | **Gap found.** Creation-time checks do not revoke existing rows, so a pre-patch squat kept working after an upgrade. **Fixed** (see below). |
| Attacker can close / finalize / mutate / impersonate an imported election | Not through any organizer route after the hardening (`audit01d` covers read, close, finalize, archive, binding handoff, bootstrap, derive). |
| Historical compatibility | Legitimate self-service elections, including pre-V2 ones with empty questions and legacy V1 manifests, keep full control (`audit01e` plus all 78 pre-existing hosted tests). |

**Hardening added in this round — ownership binding in `check_organizer`.**
Organizer creation always writes the draft before the capability. When a
persisted election exists for the id, the capability's draft must therefore be
`REGISTRY_FROZEN`, and the persisted manifest, registry and candidate bytes must
equal those that `do_open_voting` derives from that frozen draft. A squatted
draft was never opened, so it fails with the same generic 401.

The manifest derivation was moved unchanged into
`manifest_for_frozen_draft`, which `do_open_voting` and `check_organizer` now
share. The move also removed one `unwrap()` and one `expect()` from production
code without changing behaviour.

Mutation check: with the binding disabled, `audit01d` fails (3/3 runs).

**Residual risk.**
* The creation-time checks span two tables. They are serialized by
  `ingest_lock`, which is process-local, so the design relies on a
  single-process deployment.
* `public_enrollment_info` for a squatted id still shows the squatter's draft
  until an operator removes it. Inspection query Q1 (§4) lists such ids.
* Behaviour change: `admin_import` now returns 409 for an id that already has
  any draft, including an admin-created draft. That combination has no
  supported flow.

### AUDIT-02 — registry freeze vs enrollment

Original patch: `do_freeze_registry` holds `ingest_lock` for the whole freeze;
`enroll_voter` already completes enrollment under the same lock.

| Question | Result |
|---|---|
| Serialization | Correct for concurrent requests in one process. Lock order is always `ingest_lock` then the SQLite connection mutex, and no path takes them in reverse, so there is no deadlock. Freeze performs no `.await` while holding the guard. |
| Randomized interleavings | New test `audit02c` runs on **real SQLite** and a 6-worker multi-thread runtime: 60 runs × 8 concurrent enrollments racing one freeze with random 0–1.5 ms offsets. Invariant: the acknowledged set **equals** the frozen ring, the enrolled-row count equals the ring size, and the freeze response reports the committed commitment. Seed is printed and replayable (`AUDIT_SEED`). 5/5 full runs passed (300 interleavings). With the lock removed (mutant), the test detects the race in 5/6 runs. The deterministic test `audit02` remains the guaranteed regression. |
| Lost enrollment through a failure path | **Gap found (AUDIT-02b).** If a freeze persisted the frozen row and then failed (for example during the linkage scrub), the state stayed `ENROLLMENT_OPEN`. A later enrollment was acknowledged with `201`, and the retry reused the stale stored row, so that voter was silently excluded. The retry's response also reported a commitment that differed from the stored one. Pre-existing; not fixed by the original patch. Reproduced by `audit02b` with failure injection. |
| Responses reflect committed state | After the fix, yes: see below. |

**Fix added in this round (AUDIT-02b).**
* `complete_enrollment` (SQLite: inside the existing `IMMEDIATE` transaction;
  in-memory: same check) refuses enrollment once a frozen-registry row exists
  for the election.
* `do_freeze_registry` re-reads the committed frozen row and fails closed with
  `500 frozen_registry_inconsistent` if it differs from the registry rebuilt
  from enrolled credentials. On success the committed row is guaranteed to
  equal the response values.

**Residual risk.** A database that already contains a partial freeze followed by
a late enrollment (made before this fix) will now fail closed on the freeze
retry. Inspection query Q2 (§4) finds these elections; they need operator
review. A multi-process deployment would need the freeze itself to run in one
storage transaction.

### AUDIT-03 — replay before verification

Original patch: verify the incoming package alone, reject a stored nullifier
from database rows, and only then run the full fail-closed replay before
appending.

| Question | Result |
|---|---|
| Every new ballot is fully verified | Yes. The single-package path (`verify_approval_ballot_packages_batch_v1` on one input) gives exactly the decision and error code of the original `ingest_approval_ballot_package_v1` for 10 cases: 3 valid, plus transplanted proof, swapped linking tag, flipped proof bit, foreign election, garbage, empty and truncated input (`audit03_single_package_verification_matches_original_ingestion`). |
| Nullifier uniqueness atomic | Yes. The DB `UNIQUE(election_id, nullifier)` constraint and the ledger duplicate check are both still enforced. Nine concurrent re-votes by one credential on a multi-thread runtime result in exactly one accepted ballot (`audit03_concurrent_revotes_by_one_credential_accept_exactly_one`). |
| Replay / modified ballot / invalid proof bypass | None found. The pre-check can only *reject*; acceptance still requires the full replay plus `accept_verified`. |
| Ledger corruption / tampering | A tampered stored package blocks acceptance of any new ballot (500) and blocks finalization; the election stays `closed` (`audit03_tampered_stored_ballot_blocks_acceptance_and_finalization`). Trade-off: junk and duplicate requests no longer trigger the replay, so corruption is now detected at the next valid ballot, finalize, results or archive read rather than at any request. It still cannot become a final result. |
| Full verification at trust boundaries | Unchanged: `do_finalize`, archive, results (cached per manifest hash), anchor payload, transport-binding store/derive and finalized organizer identity all run the full replay. |
| New finalization/archive weakness | None. Those paths are untouched. |

---

## 2. Benchmark of the actual patch

Command (manual, `#[ignore]`d, its own process, single-thread runtime, SQLite):

```text
BENCH_RING=<256|1024> BENCH_CHECKPOINTS=<list> \
  cargo test --release --locked -p tari-cc-private-ballot-hosted \
  --test audit_intake_benchmark -- --ignored --nocapture
```

The "original" rows were produced by the same benchmark binary built against
`crates/hosted/src/{lib,storage}.rs` from `df0820c`.

* **Verifications:** Triptych verify-adapter invocations for one request.
* **CPU:** runtime-thread CPU from `/proc/thread-self/schedstat`.
* **Wall:** request latency. The intake handler holds the process-wide
  `ingest_lock` from election load to return, so wall time is an upper bound on
  lock hold for that request.

Stored ballots were pre-loaded directly into storage so that setup is not itself
quadratic. Hardware is as in the header table.

### Ring 1024 (registry of 1,024 voters)

| Stored ballots N | Request | Original: verifies / wall ms | Patched: verifies / wall ms / CPU ms |
|---|---|---|---|
| 0 | undecodable | 0 / 19.5 | 0 / 9.7 / 8.8 |
| 0 | invalid proof | 1 / 40.2 | 1 / 43.6 / 44.0 |
| 0 | valid new ballot | 1 / 41.2 | 1 / 41.0 / 41.0 |
| 250 | undecodable | 250 / 5,468 | **0 / 9.8 / 6.5** |
| 250 | invalid proof | 251 / 5,460 | **1 / 44.0 / 44.0** |
| 250 | valid new ballot | 251 / 5,464 | 251 / 5,616 / 5,547 |
| 500 | undecodable | 500 / 11,082 | **0 / 11.8 / 11.5** |
| 500 | invalid proof | 501 / 11,050 | **1 / 44.8 / 44.0** |
| 500 | valid new ballot | 501 / 10,833 | 501 / 10,812 / 10,683 |
| 1000 | undecodable | 1000 / 21,786 | **0 / 10.3 / 7.3** |
| 1000 | invalid proof | 1001 / 21,420 | **1 / 50.8 / 52.0** |
| 1000 | valid new ballot | 1001 / 21,974 | 1001 / 22,096 / 21,811 |

### Ring 256

| N | Request | Original: verifies / wall ms | Patched: verifies / wall ms / CPU ms |
|---|---|---|---|
| 64 | undecodable | 64 / 425 | 0 / 2.7 / 1.4 |
| 64 | valid new ballot | 65 / 436 | 65 / 416 / 415 |
| 128 | undecodable | 128 / 845 | 0 / 2.8 / 2.5 |
| 128 | valid new ballot | 129 / 851 | 129 / 857 / 851 |
| 255 | undecodable | 255 / 1,672 | 0 / 2.8 / 0.8 |
| 255 | invalid proof | 256 / 1,690 | 1 / 14.1 / 16.0 |
| 255 | valid new ballot | 256 / 1,652 | 256 / 1,669 / 1,654 |

### Conclusions

* **AUDIT-03 fix is effective.** At N = 1000, ring 1024, an unauthenticated
  undecodable request dropped from 21.8 s to about 10 ms (~2,100× less). An
  invalid-proof request dropped from 21.4 s to about 51 ms. Both are now
  independent of N.
* **Measured per-verification cost on this host:** about 21.8 ms at ring 1024
  and about 6.5 ms at ring 256. The first-round report quoted 81 ms from an
  older measurement on different hardware; the measured figure here replaces it.
* **AUDIT-05 is still valid.** A legitimate valid ballot costs N + 1
  verifications. Cost per request is linear in N, so total intake is quadratic.
  * Accepting 1,000 ballots in a 1,024-voter election costs about 500,500 × 21.8 ms ≈ **3.0 hours of serialized CPU**.
  * Throughout, the process-wide lock is held for up to 22 s per ballot, blocking enrollment and all other elections.
  * Around N = 500, sustained throughput is about 5 ballots per minute.
  * Attackers cannot amplify this (each credential gets at most one valid new ballot), but it blocks realistic elections of more than a few hundred voters.
  * Remediation (not in this PR): incremental verified-ledger cache for open elections (manifest-hash guarded, append after insert, drop on any storage error), batch replay, CPU work in `spawn_blocking`, and a per-election lock.

---

## 3. Privacy analysis (AUDIT-06, AUDIT-07, new AUDIT-10)

Facts established from code:
* Hosted manifests use `BallotConfidentialityV1::Public`. The ballot package
  contains the canonical CBOR list of selected option ids in clear. For
  self-service elections the option id is the option name.
* The ballot request is unpadded JSON. The hosted voting page sends
  `{receipt_id, package_cbor_hex, api_version}` with no padding field.
* The receipt response carries the nullifier and the acceptance sequence
  number.
* Archive submission files are numbered in acceptance order.
* Server logs record the concrete path, which includes receipt and invitation
  ids.
* The backend ignores unknown JSON fields (no `deny_unknown_fields`).

### What each observer can learn

| Observer | Can learn | Can link a ballot to a voter? |
|---|---|---|
| **Cloudflare** (TLS terminator, runs the Worker) | Client IP, TLS/HTTP metadata, and every decrypted request: enrollment (invitation secret, public key), ballot (plaintext choice, nullifier), receipt lookups, timing | **Yes, directly.** The IP and the plaintext choice arrive in the same request. Enrollment from the same IP also links IP to enrolled key. |
| **Hosted backend operator** | Everything the backend receives: plaintext choices, nullifiers, order and timing, request logs with receipt/invitation ids, and pre-freeze slot ↔ invitation ↔ key linkage. The operator also serves the voting JavaScript and the registry, and in the documented deployment administers the Cloudflare account (edge logs, Worker code). | **Yes.** It can serve code that exfiltrates the voter secret, serve a per-voter registry (AUDIT-07), or correlate with edge logs if it administers the Cloudflare account (the documented deployment). Whether client IP headers reach the VPS is unverified (needs a staging check). |
| **Organizer** | Who received which invitation (out of band); enrollment progress per slot (consumed flag and invitation id, observable over time); results and archive after finalization | Not from protocol data alone (ring anonymity). Combined with operator data or enrollment/voting timing, yes. In tiny elections, tallies alone can reveal choices. |
| **Other voters** | Public package (all enrolled public keys), results and archive after finalization | No, beyond what tallies of small electorates reveal. |
| **Public archive readers** | Every plaintext choice, nullifier, proof, the registry and the tally, **in acceptance order** | Not directly. Order plus outside knowledge of who voted when allows linking. |
| **Network observers** (ISP, Wi-Fi, local network) | Site (SNI), timing, request sizes | **Possibly, via size (AUDIT-10).** Request length depends on the selected option ids and their count, and hosted requests are not padded. With options of different name lengths ("Yes"/"No"), the choice can be inferred from traffic size. |

**Why stripping forwarded IP headers does not remove Cloudflare's view.**
Cloudflare is the TLS endpoint: it accepts the TCP connection from the voter's
IP and decrypts the request in order to run the Worker. Removing
`CF-Connecting-IP` / `X-Forwarded-For` / `X-Real-IP` / `True-Client-IP`
before proxying changes only what the origin receives. Cloudflare still sees
IP and plaintext together. In the documented deployment the same operator also administers the
Cloudflare account, so edge logs and analytics may give the operator the IP
anyway.

**AUDIT-07 (registry substitution).** The page verifies the served registry
against a commitment taken from the same response. A malicious or compromised
backend or edge can give one voter a forked manifest whose ring contains only
that voter's key plus keys the attacker controls. The ballot would then be
identifiable, would not count in the real election, and the voter would not
notice until results. Because the same operator serves the JavaScript, this
is part of the general "Hosted Mode trusts its operator" property rather than
an independent break, but the threat model claimed otherwise (now corrected).

### A. Documentation corrections required immediately (done in this PR)

* `docs/hosted/HOSTED_MODE_THREAT_MODEL.md`: removed the claims that
  Cloudflare "must not see ballot plaintext", that the backend handles opaque
  envelopes, and that ballot choices are "preserved" content privacy. Clarified
  that equivocation detection needs an independently obtained value.
* `docs/hosted/PRIVACY_DISCLOSURE.md` and the Hosted guide page
  (`hosted-web/src/guide.ts`): state that Cloudflare and the operator can see
  the choice with IP and time, that header stripping would not change that,
  and that request size can differ between choices.
* Hosted voting must not be described as private from its operator.

### B. Engineering fixes without changing protocol guarantees (recommended, not in this PR)

1. **Client-side request padding.** Pad the ballot JSON with an ignored field
   to a fixed bucket (for example the next 4 KiB, capped by the 32 KiB ballot
   limit). No backend change is needed. Closes AUDIT-10 against on-path
   observers only.
2. **Worker strips client-IP headers** (`cf-connecting-ip`, `x-forwarded-for`,
   `x-real-ip`, `true-client-ip`, `cf-ipcountry`) before proxying. This
   reduces IP exposure at the VPS and in its logs only. Verify on staging
   what the tunnel actually delivers.
3. **Log route templates** instead of concrete paths (AUDIT-08).
4. **Voting-page checks:**
   * show the ring size and a manifest-hash fingerprint for comparison with a
     value the organizer publishes elsewhere;
   * refuse to prove if the voter's own key is absent or the ring is below a
     floor.

   This detects some substitutions, not all.
5. **Receipt privacy:** stop returning `seq` in receipts; it is not needed by
   voters.

### C. Cryptographic/protocol changes needing a separate design and migration

1. **Confidential ballots.** Encrypt the choice to an election key, either
   threshold ElGamal with a homomorphic tally plus validity proofs, or a
   verifiable mixnet. Requires:
   * a new `BallotConfidentialityV1` variant;
   * proof binding to the ciphertext;
   * a key ceremony and verifiable decryption;
   * new archive and anchor formats, and Desktop verifier changes.

   Removes plaintext from Cloudflare and the operator, but adds trust in the
   decryption trustees.
2. **Network unlinkability for Hosted voters.** Use Tor/onion intake (as on
   Desktop) or an OHTTP-style relay run by an independent, non-colluding
   party. A Cloudflare-operated relay would not help, because Cloudflare is
   already the observer.
3. **Out-of-band manifest authenticity.** Before voting opens, sign or anchor
   the frozen manifest hash or registry commitment (for example an Ootle
   anchor, or an organizer-signed statement) and verify it in the voting
   client.
4. **Order hiding in archives.** Use a canonical ordering (for example by
   envelope hash) for new elections. This changes the archive identity, so it
   needs versioning and Desktop verifier support.

---

## 4. Recovery and release safety

### Compatibility

* No schema change. `meta.schema_version` stays `7`. The existing
  `deploy/staging/backup.sh` / `restore-verify.sh` allowlist is unaffected.
* Data written by the patched binary is readable by the previous binary, so
  rolling back is a binary swap.
* Behaviour changes operators may notice:
  * `admin_import` returns 409 for ids that already have a draft or
    capability;
  * squatted capabilities return 401;
  * elections with a persisted frozen row refuse enrollment;
  * a freeze retry over an inconsistent stored row returns
    `500 frozen_registry_inconsistent`.

### Read-only inspection

`deploy/staging/audit-2026-12-inspect.sql` contains five `SELECT`-only queries
(Q1 capability/election ownership mismatches, Q2 partial or inconsistent
freezes, Q3 draft/import overlaps, Q4 schema version, Q5 provenance inventory).
It is tied to the backend by a test that builds a SQLite database through the
real code paths and asserts exactly which elections each query flags (see
`PR2_INDEPENDENT_REVIEW_2026-12.md` §3.4). **It has not been, and must not be,
run from this cloud environment against staging or production data.**

> **Correction (second review).** An earlier version of this section told
> operators to open the verified backup in place with `mode=ro`. That creates
> `-shm`/`-wal` sidecars next to the backup. The correct procedure uses a
> private, read-only copy with `immutable=1`; it is in the SQL file header and in
> `STAGING_DEPLOYMENT_PLAN_2026-12.md` §3.

### Binary provenance, staging deployment, rollback

Superseded by `docs/security/STAGING_DEPLOYMENT_PLAN_2026-12.md`, which uses the
repository's real paths and scripts, adds the mandatory pre-deploy organizer
binding check, existing-data dispositions, smoke tests and the rollback
procedure. Key points kept here for context:

* No schema change; `schema_version` stays `7`; rollback is a binary swap.
* Builds are made by the operator from the reviewed commit; commits are unsigned, so the SHA comparison against the PR is the provenance check; CI produces no release artifact.
* Behaviour changes operators may notice are listed under "Compatibility" above.

### Disclosure review (public repository)

Moved and expanded in `PR2_INDEPENDENT_REVIEW_2026-12.md` §8 (including that
`SECURITY.md` still has its pre-publication placeholder and private
vulnerability reporting is disabled). History was not rewritten and no evidence
was deleted.

---

## 5. Test results (this round)

| Suite | Result |
|---|---|
| `cargo test --locked -p tari-cc-private-ballot-hosted -p tari-cc-private-ballot-anchor` | hosted lib 97 passed, 1 ignored (open AUDIT-04); `audit_replay_amplification` 1 passed; `audit_intake_benchmark` 1 ignored (manual); anchor 54 passed |
| Full workspace `cargo test --locked --workspace` | **2042 passed, 0 failed, 19 ignored** on the final code of the second review (2041/0/18 at the first review commit; baseline 2021/0/16). Extra ignored tests: the open AUDIT-04 invariant and two manual benchmarks |
| `gui`: `tsc --noEmit`, `npm test` | clean; 1151 passed, 0 failed |
| `hosted-web`: `tsc --noEmit` (with generated WASM bindings), `npm test` | clean; 140 passed, 0 failed |
| Randomized freeze race (`audit02c`) | first review: 5/5 passes, mutant detected 5/6. Second review: 10/10 passes with fresh seeds; deterministic `audit02` detects the lock-removal mutant 5/5 |
| Formatting | new audit files `rustfmt`-clean; `lib.rs`/`storage.rs` were not rustfmt-clean at baseline and were not reformatted, to keep the diff reviewable |
| Hygiene | no dependency manifest, README or image changes; no secret patterns in the diff; generated WASM remains gitignored |
| AUDIT-01 binding mutant | detected 3/3 |
