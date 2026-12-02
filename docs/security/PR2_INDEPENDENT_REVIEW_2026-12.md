# PR #2 Independent Review — Operational Security and Merge Readiness

Reviewer: a separate session from the one that wrote the patches. Inputs: the
full diff `origin/feat/desktop-universe-qualification...HEAD`, the audit report,
the remediation review and the handoff. Findings in earlier documents were
re-derived, not trusted.

| Item | Value |
|---|---|
| PR | https://github.com/GSXRspartan/private-ballot/pull/2 (open, base `feat/desktop-universe-qualification`) |
| Reviewed head | `f68533f` plus the commit that adds this document |
| Base | `feat/desktop-universe-qualification` @ `df0820c` |
| Environment | Isolated cloud container, 4 vCPU Xeon 2.1 GHz, no staging/production/Cloudflare/wallet access. **No live database was read; no SQL was run against any real data.** |
| Merged / deployed | **No / No** |

## 1. Verdict

* The four fixes are correct for the behaviours they claim and are covered by regression tests that fail without them. Details in §3.
* This session found **no regression introduced by the fixes** and **two test-quality defects and one procedural error in the review material**, all fixed (§4).
* One deployment risk cannot be settled from outside the staging host: whether the AUDIT-01 ownership binding accepts every genuine existing organizer (§5). It is made a **hard pre-deploy gate** in `STAGING_DEPLOYMENT_PLAN_2026-12.md`.
* PR #2 is ready for an **independent human review**, not for merging on this session's say-so. Deployment is a separate decision (§9).

## 2. Scope separation

**Verified corrections (code that changes behaviour)**

| Change | File | Evidence |
|---|---|---|
| Cross-plane id checks at organizer creation and admin import | `lib.rs` | `audit01`, `01b`, `01c`; mutation-checked |
| Organizer ownership binding in `check_organizer` | `lib.rs` | `audit01d`, `01e`, `audit_inspection_*`; mutation-checked |
| Freeze holds the global lock; freeze verifies the committed frozen row | `lib.rs` | `audit02` (deterministic), `02b`, `02c`; mutation-checked |
| Enrollment refused once a frozen row exists (in-memory and SQLite) | `storage.rs` | `audit02b` (in-memory), `audit_inspection_*` (SQLite); mutation-checked |
| Ballot intake verifies the new package first, then stored nullifiers, then replays | `lib.rs` | `audit03_*`, `audit_replay_amplification`; differential test |

**Behaviour-preserving refactor:** `manifest_for_frozen_draft` extracted from
`do_open_voting` (also removes its production `unwrap()`/`expect()`; the hosted
`lib` target now passes Clippy, §6).

**Documentation corrections** (each checked against the code): hosted threat
model, privacy disclosure, Hosted guide text.

**Tooling, not shipped logic:** `deploy/staging/audit-2026-12-inspect.sql`
(accuracy tested, §3.4), two manual `#[ignore]`d benchmarks.

**Not verified / speculative, and labelled as such in the documents:** anything
about real staging data; whether any relay product fits the privacy plan; the
extrapolated costs at N = 1000 with batch replay; the "fully replicated squat"
residual (reasoned, not exercised); whether the Worker-to-origin path carries
client-IP headers. The plans (`REMAINING_RISKS_*`, `PRIVACY_REDESIGN_*`) are
proposals and implement nothing.

## 3. The four fixes, independently checked

### 3.1 AUDIT-01 — ownership takeover

* Creation and import checks are correct and are serialized by the global lock; both orders (`create` then `import`, `import` then `create`) are refused.
* `check_organizer`: a capability passes only if a persisted election, when present, equals the election `do_open_voting` derives from the capability holder's own `REGISTRY_FROZEN` draft (manifest, registry and candidate bytes). Each failing branch returns the same generic `401`.
* Legacy V1 self-service and V2 self-service elections both keep control (`audit01e`, `audit_inspection_*`). Ownership survives a real close-and-reopen of the SQLite storage with a fresh process state (parity test, `restart=true`).
* Squatter cannot read, close, finalize, fetch archive, binding handoff, bootstrap, or derive on a pre-fix squat (`audit01d`, 7 routes).
* Costs: each organizer request now also decodes the stored registry and rebuilds the manifest; trivial at pilot sizes, proportional to registry size at the 100,000-slot ceiling.
* **Behaviour change to be aware of:** an internal derivation failure now surfaces as `401` rather than `500` (fail closed, but it masks storage corruption as an authorization failure).
* **Residual (documented, not exploitable post-patch for new squats):** the binding cannot distinguish a pre-fix squat that had reproduced every public field of an imported election with a self-service-shaped manifest. Requires a pre-fix squat carried through freeze; the inventory query is the control.

### 3.2 AUDIT-02 / AUDIT-02b — freeze and enrollment

* Lock order is always `ingest_lock` → SQLite connection mutex; no path takes them in reverse and no `.await` occurs while either is held (a held `std::sync::MutexGuard` across an await would not compile in an axum handler). No deadlock path found.
* `audit02` was **only probabilistic against the original bug** (the late request started before the freeze, so it could finish before the key list was read). It now launches the concurrent request from inside the storage hook, between "keys listed" and "registry persisted". With the freeze lock removed the test fails **5/5** runs; with it present, **10/10** runs pass.
* `audit02c` (randomized, real SQLite, 6 worker threads, 60 elections × 8 racing enrollments per run): **10/10** runs passed with fresh seeds; a fixed seed (`AUDIT_SEED`) replays identically.
* AUDIT-02b's SQLite branch previously had **no direct test** (the race test cannot reach it, enrollment is blocked at the lock first). It is now exercised, and disabling the check makes the test fail with the exact defect: a `201` enrollment after a freeze had started.
* The freeze retry's response is now the committed row's commitment; a mismatching stored row returns `500 frozen_registry_inconsistent` and a matching one completes (both tested on SQLite).

### 3.3 AUDIT-03 — ballot intake ordering

* Every new ballot still passes the complete pipeline: decode, manifest binding, suite policy, candidate commitment, payload limits, statement reconstruction, Triptych proof, then ledger acceptance. The single-package path is the same function the archive verifier's batch replay uses on a one-element list.
* Differential test over 10 packages (3 valid; transplanted proof, swapped linking tag, flipped bit, foreign election, garbage, empty, truncated): identical decision and identical error code to the original ingestion function.
* The early nullifier check can only **reject**. Acceptance still requires the full fail-closed replay plus `accept_verified`; the database `UNIQUE(election_id, nullifier)` constraint remains the second guard. Nine concurrent re-votes by one credential produce exactly one accepted ballot.
* Tampering with a stored package: new valid ballots are refused (`500`), finalize is refused, and the **tamper test now has a control**: with the tamper removed, the same election finalizes, and a finalized election read through tampered storage fails closed on first archive read.
* Trust boundaries unchanged and still on the full replay: finalize, results and archive (first read, cached after), anchor payload, binding store and derive, finalized organizer identity. The Desktop import writes the archive to staging, runs its own `verify_archive_directory_v1`, and cross-checks Hosted's claimed hash before accepting; it does not rely on Hosted's replay.
* **Residual:** one decodable ballot with an invalid proof still costs one verification inside the global lock (~44–51 ms at ring 1024). With per-election rate keys this can be multiplied across elections. This is the first item in the engineering plan (S5-0), with the batch-replay result (10–19×).

### 3.4 Inspection SQL

`deploy/staging/audit-2026-12-inspect.sql` is read-only (5 `SELECT`s; no mutating keyword outside comments; a Rust test refuses to run any non-`SELECT`). It is now tied to the backend by a test that:

1. builds a SQLite database through the real migrations and real routes (genuine V2 election, genuine legacy V1 election, admin import, a pre-fix squat, a matching and a mismatching partial freeze),
2. runs the committed file against it,
3. asserts the exact flagged sets for Q1 and Q2, empty Q3, schema `7`, and the Q5 provenance labels, and
4. asserts that `check_organizer` refuses exactly the elections Q1 flags and serves the rest, before and after a real storage reopen.

Mutation checks: Q1 and Q2 each fail the test when made to return nothing and when made to return everything, and disabling the backend binding or the SQLite enrollment refusal each fail it. Not tested: execution through the `sqlite3` CLI against production-shaped data (no such data here).

**Procedural error corrected.** The first version told operators to open the verified backup in place with `mode=ro`. Tested here: that creates `-shm`/`-wal` sidecars next to the backup (the main file's hash stays unchanged, but a stray WAL next to a "verified" file is exactly what the runbook warns against). The corrected procedure works on a private copy with `immutable=1` (no sidecars, hash unchanged, writes rejected; all verified).

## 4. Findings of this session

| # | Finding | Severity | Status |
|---|---|---|---|
| R1 | Inspection procedure opened the backup in place (sidecar creation) | Low (procedural) | **Fixed** (SQL header, plan) |
| R2 | `audit02` regression test only probabilistic against the original defect | Medium (test validity) | **Fixed**, 5/5 mutant detection |
| R3 | Tamper test lacked a control and the archive-first-read check | Low (test validity) | **Fixed** |
| R4 | SQLite branch of AUDIT-02b untested | Low (coverage) | **Fixed** (mutation-checked) |
| R5 | Ownership binding depends on stable manifest derivation across builds; cannot be proven from squashed history | Medium (deployment risk) | **Open: hard gate G5** in the deployment plan |
| R6 | Residual AUDIT-03: invalid-proof request still holds the global lock for one verification | Medium | Open, plan S5-0 |
| R7 | AUDIT-01/02/02b guarantees depend on the process-wide lock; narrowing it later reintroduces races | Informational (design constraint) | Documented as invariant 1 in the engineering plan |
| R8 | Organizer creation writes the draft and then the capability non-atomically; a failure between them leaves an orphan draft that permanently consumes the id | Low (pre-existing) | Open, not fixed (not small and clearly reproducible) |
| R9 | `check_organizer` converts internal derivation errors to `401` | Informational | Documented |
| R10 | `SECURITY.md` still has the pre-publication reporting placeholder and GitHub private vulnerability reporting is disabled | Medium (process) | Open, human action (§8) |

## 5. Existing-data risks (staging)

Never read from here; derived from code and the recorded 2026-11-24 qualification
(11 elections, 6 ballots at that time). Operator actions are in
`STAGING_DEPLOYMENT_PLAN_2026-12.md` §4–§5.

1. **Manifest-derivation drift (R5).** The only risk that could lock out a genuine organizer. Checked by running the new binary in the isolated drill against a restored backup and reading every owned election with its access file; any `401` stops the deployment.
2. **Pre-fix id squats.** Neutralized by the binding; listed by Q1/Q5 for review. No automated deletion.
3. **Partial freezes (Q2).** A late-enrolled voter makes the next freeze fail closed; documented manual recovery with preconditions.
4. **Orphan drafts (R8).** Informational.
5. No schema change; `schema_version` 7 is the only version `restore-verify.sh` accepts and the PR does not alter it. Verified: the PR changes no `migrate()` code and the SQL runs unmodified on a database created by it.

## 6. Regression results

| Check | Result |
|---|---|
| `cargo test --locked --workspace` (final code) | **2042 passed, 0 failed, 19 ignored** (base 2021/0/16). The 3 audit-related ignored tests are the open AUDIT-04 invariant and two manual benchmarks; the rest are the pre-existing manual Tor, scale, vector-regeneration and live-Mainnet tests |
| Hosted lib suite, repeated | 3/3 identical: 98 passed, 1 ignored (open AUDIT-04) |
| Randomized freeze race, fresh seeds | 10/10 passed; fixed seed replays |
| Deterministic/concurrency group | 10/10 passed |
| `gui`: `tsc --noEmit`, `npm test` | clean; 1151 passed |
| `hosted-web`: WASM build (`wasm-pack --release --no-opt`), `tsc --noEmit`, `npm test` | built; clean; 140 passed. `--no-opt` because the `wasm-opt` download from GitHub is blocked here |
| Clippy, hosted `lib` target | **passes** (exit 0); at the base it failed with 2 production `unwrap`/`expect` deny-lint errors, removed by the refactor |
| Clippy, `--all-targets` | still fails on **pre-existing** test-code violations (`tests.rs`, `authority_signer.rs` tests); the PR's new files add no diagnostics |
| `rustfmt` on new files | clean (`lib.rs`/`storage.rs` were not rustfmt-clean at base and were left alone to keep the diff reviewable) |
| GitHub CI on `f68533f` | 3/3 success (`Rust security regressions`, `TypeScript gui`, `TypeScript hosted-web`). The run on `f4863b0` was cancelled by the workflow's `cancel-in-progress` when the next commit was pushed; it is not a failure. CI runs only the hosted and anchor crates, not the whole workspace |
| Secrets / confidential data in the diff | none found (pattern and long-hex scans; test secrets are synthetic) |
| README images, Mainnet evidence | `docs/images` and the anchor verification report are byte-identical to the base; every README image still resolves |
| Dependencies | `Cargo.lock` and all manifests unchanged |

## 7. Remaining risks (unresolved; preserved)

| ID | Severity | State |
|---|---|---|
| AUDIT-06 operator and Cloudflare see plaintext choice with IP and time | High (privacy) | Open; docs corrected. Removing forwarded client-IP headers does **not** hide anything from Cloudflare, which terminates the connection. |
| AUDIT-04 election-wide rate buckets | Medium | Open; `REMAINING_RISKS_ENGINEERING_PLAN` S4-* |
| AUDIT-05 quadratic valid-ballot verification | Medium | Open; measured: batch replay is 10–19× cheaper (plan S5-*) |
| AUDIT-07 unauthenticated registry presentation | Medium | Open; `PRIVACY_REDESIGN_PLAN` T1, T3 |
| AUDIT-10 ballot size side channel | Medium | Open; `PRIVACY_REDESIGN_PLAN` T1 |
| AUDIT-08, AUDIT-09, R8, R10 | Low / process | Open |

## 8. Public disclosure exposure

Facts (checked): the repository is **public**; the vulnerable code is already on
`main` and the base branch; the branch and PR #2 are public. Already public:

* the first-round commit message (`463ae66`) stating that, before the fix, any caller could obtain an organizer capability for an imported election and close it;
* the first-round report, including root causes for AUDIT-01 and AUDIT-03;
* regression tests whose names and bodies describe each defect and run against the base branch (`audit01*`, `audit02*`, `audit03_*`);
* for findings that are **still unfixed**: the lockout mechanism (AUDIT-04, an ignored test), measured intake costs (AUDIT-05, a committed benchmark and plan), and the registry-substitution and size side-channel analyses (AUDIT-07/10).

Assessment: production is not deployed (production checklist "NOT STARTED"), so
the exposed system is the staging backend, which is believed to run a build that
predates the fixes (not verifiable from here). AUDIT-01 against staging needs a
known id of an admin-imported election; there is no endpoint that lists ids, but
ids appear in shared links, archives and on-chain anchor events. The repository
cannot tell whether anyone has noticed; there is no evidence either way.

Process gap: `SECURITY.md` still carries the pre-publication placeholder and
GitHub **private vulnerability reporting is disabled**, so there is currently no
private channel for a report like this one.

Recommended handling, without deleting evidence or rewriting history:

1. **Deploy the backend fix to staging promptly** (plan §6). Until then the exposure window is open.
2. Hold announcements, release notes and any "hardened" claims until after the deployment.
3. Owner decides whether to leave the branch and PR public, convert PR #2 to a draft, or move the work to a private fork; none of these removes what is already public. This session did not change PR visibility and did not close the PR.
4. For **future** fixes (AUDIT-04/05, privacy work): enable GitHub private vulnerability reporting, update `SECURITY.md`, and develop embargoed fixes in a private advisory fork; publish after deployment.
5. Keep follow-up commits, PR text and tests to *invariants and fixes*, not step-by-step reproduction. The tests in this PR are needed to review it; they should not be expanded into exploit narratives.

## 9. Merge readiness

PR #2 is ready for **independent human merge review**. Conditions before a merge decision:

1. A human reviewer approves the code diff (`lib.rs`, `storage.rs`) and tests.
2. The owner accepts the disclosure position in §8 or chooses an alternative.
3. The reviewer notes that the PR bundles code, tests, benchmarks, and seven documents; splitting into "code + tests" and "docs" is reasonable if a smaller review surface is preferred.

Merging the PR into `feat/desktop-universe-qualification` deploys nothing. The
deployment itself additionally requires the gates in the deployment plan,
especially G5.

## 10. Next human actions

1. Review PR #2 (code first).
2. Decide the disclosure handling in §8; enable private vulnerability reporting and update `SECURITY.md`.
3. On the staging host: backup, private-copy inspection, isolated-drill organizer check (gate G5), then the deployment plan. Do not deploy if any genuine organizer is refused.
4. Choose the privacy decisions in `PRIVACY_REDESIGN_PLAN_2026-12.md` §5.
5. Schedule S5-0 + S5-1 (largest availability gain, backend only) and the Cloudflare WAF rules.
