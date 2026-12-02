# Audit Handoff — Phases 1–3 complete (December 2026)

Branch `ccr-6b821aab-1c1idz`. Analysis commit: `f4863b0` (round 2), on top of
`463ae66` (round 1). Base: `feat/desktop-universe-qualification` @ `df0820c`.

Detailed evidence:
* `docs/security/INDEPENDENT_ADVERSARIAL_AUDIT_2026-12.md` — first-round audit (revised).
* `docs/security/AUDIT_REMEDIATION_REVIEW_2026-12.md` — §1 patch review, §2 benchmarks, §3 privacy analysis.

> **Update (Phase 4–5 session).** The Phase 4/5 drafts named below have since
> been independently reviewed. Results, corrections and the merge-readiness
> verdict are in `docs/security/PR2_INDEPENDENT_REVIEW_2026-12.md`; the
> deployment procedure is `STAGING_DEPLOYMENT_PLAN_2026-12.md`; the AUDIT-04/05
> and AUDIT-06/07/10 work is planned in `REMAINING_RISKS_ENGINEERING_PLAN_2026-12.md`
> and `PRIVACY_REDESIGN_PLAN_2026-12.md`. The inspection procedure originally
> given in the remediation review (open the backup in place) was wrong and is
> corrected. The "unreviewed" status below describes the state at hand-off only.

## Process note for the next session

An earlier session also drafted Phase 4/5 material:
* review §4 (recovery, rollback, provenance, smoke tests);
* `deploy/staging/audit-2026-12-inspect.sql`;
* **PR #2** (https://github.com/GSXRspartan/private-ballot/pull/2), open against `feat/desktop-universe-qualification`, not merged.

Treat all of these as **unreviewed drafts** for Phases 4–5. Re-verify them
rather than relying on them. Pushing to this branch also updates PR #2.

## Verified security fixes (each has a regression test that fails on the original code)

| ID | Severity | Fix | Tests |
|---|---|---|---|
| AUDIT-01 | High | Cross-plane id checks at organizer creation and admin import; `check_organizer` binds a capability to the election opened from its own frozen draft (also covers squats made before the fix) | `audit01`, `01b`, `01c`, `01d`, `01e` |
| AUDIT-03 | High | Verify the incoming package alone and check stored nullifiers before the full-ledger replay | `audit_replay_amplification`, `audit03_*` (differential, tamper, concurrent re-votes) |
| AUDIT-02 | Medium | Freeze holds `ingest_lock` | `audit02` (deterministic), `audit02c` (randomized, real SQLite) |
| AUDIT-02b | Medium | Enrollment refused once a frozen row exists (in the SQLite transaction); freeze retry fails closed on mismatch | `audit02b` |

Mutation checks:
* ownership binding removed → `audit01d` fails 3/3;
* freeze lock removed → `audit02c` fails 5/6.

## Remaining vulnerabilities

| ID | Severity | Status |
|---|---|---|
| AUDIT-06 | High (privacy claim) | Docs and UI text corrected; hosted ballots remain plaintext to Cloudflare and the operator |
| AUDIT-04 | Medium | Shared per-election rate buckets (ignored test asserts the desired invariant) |
| AUDIT-05 | Medium | Quadratic valid-ballot intake; CPU work runs on async threads under a global lock |
| AUDIT-07 | Medium | Voting page cannot detect a substituted voter list |
| AUDIT-10 | Medium | Unpadded requests leak the choice through request size |
| AUDIT-08 | Low | Receipt/invitation ids in logs |
| AUDIT-09 | Low | Clippy not enforced (fails at baseline); stale `e2e.mjs` |

## Measured performance

Release build, 4 vCPU Xeon 2.1 GHz, SQLite, ring 1024, 1,000 stored ballots.

| Request | Original | Patched |
|---|---|---|
| Undecodable | 21.8 s (1000 verifications) | ~10 ms (0) |
| Invalid proof | 21.4 s | ~51 ms (1) |
| Valid new ballot | ~22 s | ~22 s (1001) |

* Per-verification cost: ~21.8 ms at ring 1024; ~6.5 ms at ring 256.
* Accepting 1,000 ballots ≈ 3.0 h of serialized CPU.
* Command: `BENCH_RING=1024 BENCH_CHECKPOINTS=0,250,500,1000 cargo test --release --locked -p tari-cc-private-ballot-hosted --test audit_intake_benchmark -- --ignored --nocapture`

## Privacy design decisions required (owner)

1. Whether Hosted Mode may remain "private from everyone except the operator
   and Cloudflare" — the current, now-documented property — or needs
   confidential ballots (encrypted choices, trustees, new manifest/archive
   versions).
2. Whether to add network unlinkability via an independent relay or onion
   intake. A Cloudflare-run relay does not help, because Cloudflare is
   already the observer.
3. How voters obtain an authentic manifest hash or registry commitment out of
   band (signed statement or pre-voting anchor).
4. Archive submission ordering: acceptance order is public; a canonical order
   needs an archive version change.

## Tests (on `f4863b0`)

| Suite | Result |
|---|---|
| Workspace `cargo test --locked --workspace` | 2041 passed, 0 failed, 18 ignored |
| `gui` | tsc clean; 1151 passed |
| `hosted-web` | tsc clean; 140 passed |
| Focused re-run (this handoff) | hosted audit tests 19 passed, 1 ignored (AUDIT-04); amplification 1 passed; hosted-web audit tests 11 passed |
| Known failing (pre-existing, not test failures) | `cargo clippy` (deny lints in `gui-core` and `hosted`); `hosted-web/scripts/e2e.mjs` fails at finalize |

## Recommended tasks for the next session (Phases 4–5)

1. Independently re-verify `deploy/staging/audit-2026-12-inspect.sql` and
   review §4 (rollback, provenance, smoke tests). Do not run anything against
   live data from the cloud.
2. Decide what to do with PR #2: keep it, re-scope it, or close it and reopen
   after the Phase 4 review. Ensure its body stays free of reproduction detail.
3. Re-run all affected suites on the final commit; check format, diff
   integrity and secrets.
4. Optional small, protocol-neutral follow-ups for separate PRs:
   * client-side request padding (AUDIT-10);
   * Worker client-IP header stripping;
   * route-template logging (AUDIT-08);
   * drop `seq` from receipts;
   * fix or retire `e2e.mjs`.
5. Plan AUDIT-05 (incremental verified-ledger cache, batch replay,
   `spawn_blocking`, per-election lock) and AUDIT-04 (keyed per-client rate
   buckets plus Cloudflare WAF) as their own reviewed changes.
