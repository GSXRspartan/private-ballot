# Private Ballot: integration and release plan (cloud-qualified, evidence-based)

Status: documentation only, prepared 2026-12-03 from a cloud session. Nothing here was executed against staging, the VPS, Cloudflare or any wallet. Every staging statement is marked VERIFIED (evidence cited) or NOT VERIFIED (needs the local handoff, `docs/release/WINDOWS_LOCAL_HANDOFF_2026-12.md`). SHAs and CI results below were true when written; re-check them before acting.

Related documents (some exist only on the PR #2 branch `ccr-6b821aab-1c1idz` until it is merged): `docs/security/STAGING_DEPLOYMENT_PLAN_2026-12.md`, `docs/security/MULTI_PROCESS_INTAKE_DESIGN_2026-12.md` and `docs/security/HOSTED_INTAKE_OPTIMIZATION_2026-12.md` (PR #3 branch `ccr-6bfbf944-u41kav`).

## 1. Verified GitHub state
| Item | Value | Evidence |
|---|---|---|
| PR #2 | open, mergeable/clean. head `ccr-6b821aab-1c1idz` @ `dbcdaf2` -> base `feat/desktop-universe-qualification` @ `df0820c`; 4 commits, 18 files | GitHub API |
| PR #3 | open, mergeable/clean. head `ccr-6bfbf944-u41kav` @ `f9894a5` -> base `feat/hosted-intake-optimization` @ `386c844`; 2 commits, 12 files | GitHub API; the 12 files are exactly the reviewed set (lib.rs, tests, 2 new test files, 3 docs, headers.mjs, worker.ts, JS test) |
| CI PR #3 | run 47120565736 on `f9894a5`: Rust security regressions, TypeScript gui, TypeScript hosted-web all success (3/3) | check-runs for that exact SHA |
| CI PR #2 | **no CI run exists for `dbcdaf2`** (last run `f68533f`; a run on `f4863b0` was cancelled). `dbcdaf2` only adds docs, an SQL file and two test files vs `f68533f`; no web files changed. | Actions API |
| Substitute evidence PR #2 | The exact CI command was run in the cloud (`cargo test --locked -p ...hosted -p ...anchor`) on a clean checkout of `dbcdaf2`: all pass (hosted lib 98 passed/1 ignored, anchor 38+16, anchor integration 1). This is NOT a GitHub check; the web jobs rely on the green run for `f68533f` over an identical web tree. | cloud run, not a GitHub check |
| Ancestry | `df0820c` is an ancestor of `dbcdaf2`; **`feat/hosted-intake-optimization` already contains all of PR #2's commits** (it was built on `dbcdaf2`). `main` = `fa5597f` is an ancestor of all of them. | git |
| Branch protection | none on `main` or `feat/desktop-universe-qualification`; merge, squash and rebase are all allowed | API |
| Assumption | "development branch" = `feat/desktop-universe-qualification` (PR #2's base). Confirm. | |

### Merge-method finding (important)
Dry run in a scratch worktree:
* PR #2 as a **merge commit**, then the optimization branch with PR #3: merges cleanly and the resulting tree is byte-identical to PR #3's head tree.
* PR #2 **squashed**, then the same merge: **conflicts** in `crates/hosted/src/lib.rs`, `tests.rs`, `tests/independent_audit.rs` (the optimization branch still carries PR #2's original commits).
**Use "Create a merge commit" for PR #2 and for PR #3. Do not squash or rebase either.** With no branch protection, nothing stops a wrong click.

## 2. Release order
Production stays blocked throughout (hosted ballot privacy, AUDIT-06/07/10, is unresolved; the operator can link voters to ballots).

Common rules for every stage: deploy only a SHA a human reviewed and for which CI is green on that exact SHA; build on the VPS from that SHA (`git rev-parse HEAD` must match; commits are unsigned so the SHA is the only provenance); take a fresh verified backup first; keep the previous binary; no Mainnet transaction; no live-election writes; synthetic elections only.

### A. PR #3 into `feat/hosted-intake-optimization`
* Required CI: 3/3 on the PR head at merge time (currently green on `f9894a5`). Re-check if the head moves.
* Source commit: `f9894a5`. Merge method: merge commit.
* Backup/compat/smoke: none (no deployment).
* Rollback: revert the merge commit on that branch.
* Stop if: head SHA != `f9894a5` without re-review, any check not green, mergeable != clean.

### B. PR #2 into `feat/desktop-universe-qualification`
* Required CI: GitHub has none for `dbcdaf2`. Human must obtain a green run on the exact head (close/reopen PR #2 or trigger the workflow on a new commit of that branch; a re-run is impossible because no run exists for `dbcdaf2`. Any new commit changes the head SHA, so re-review the diff). The local run above is supplementary only.
* Source commit: `dbcdaf2`. Merge method: merge commit.
* Gate before merge is not a deployment gate, but do not merge PR #2 before the handoff step 3 organizer-compatibility result is in hand, because merging makes the unsafe-to-deploy state the development branch.
* Rollback: revert the merge commit.
* Stop if: no green CI on the head; compatibility report shows any legitimate 401.

### C. Security-fix staging deployment (PR #2 only)
* Source commit: the merge commit of B (or `dbcdaf2`; identical code). Build per STAGING_DEPLOYMENT_PLAN §2 on the VPS.
* Required CI: green on the deployed SHA.
* Backup: fresh `backup.sh` + `restore-verify.sh`, sha256 recorded, previous binary kept as `.prev-<ts>`.
* Compatibility tests (hard gate G5): isolated restored copy with the NEW binary; every organizer access file held must return 200 on its election; unauthorized secrets must return 401. **Any 401 for a legitimate organizer = HARD STOP.** Run Q1-Q5 inspection (SQL file, private copy, `immutable=1`).
* Smoke tests: STAGING_DEPLOYMENT_PLAN §7 (items 1-10) on a throwaway election.
* Rollback: stop, swap `.prev` binary back, start, health check; no DB restore (no schema change, schema stays 7).
* Stop if: any gate G1-G7 missing; schema_version != 7; integrity_check != ok; unexpected 401/5xx; more than one backend process; health check fails.

### D. Optimization branch into `feat/desktop-universe-qualification`
* Preconditions: A and B done, C passed on staging and soaked.
* Required CI: 3/3 green on the optimization branch head (will include PR #3's commits). Merge method: merge commit; expect a clean merge whose tree equals the optimization head (verified by dry run when B was a merge commit).
* Source commit: record the exact head SHA at merge time.
* Rollback: revert the merge commit.
* Stop if: conflicts (means B was squashed; stop and re-plan), CI not green.

### E. Optimization staging deployment (backend + Worker)
* New relative to C: backend (LRU cache, phase-1 rebuild, close under ingest lock, per-client limits) AND the Worker (`headers.mjs`, `worker.ts` forward a client pseudonym header). Two separate deploys.
* Order: backend first. A backend that has not been told about the header ignores it; a Worker that sends a header to an old backend is also ignored; both orders are safe, but backend-first keeps rollback simple.
* Backup: fresh verified backup; previous binary kept; previous Worker version id recorded (`wrangler deployments list`).
* Compatibility: repeat the isolated organizer-compat run with the E binary (the close/lock change does not touch organizer auth, but the gate is cheap and the evidence must be for the deployed SHA).
* Smoke: STAGING plan §7 plus: close a synthetic election while a ballot is submitted (must serialize), `verify-deployed-headers.mjs`, `/api/v1/status` through the edge = 200, direct origin without token = 401.
* Rate limits: see handoff step 6 (loopback drill only). Do not load-test live staging.
* Rollback: backend: swap `.prev`. Worker: `wrangler rollback` to the recorded version (human with Cloudflare login). No DB restore.
* Stop if: single-process check fails; token behaviour check fails; any 401 for a legitimate organizer; any 5xx on smoke.

## 3. Single-process safety (findings from source review)
* VERIFIED from source: the shipped unit is `Type=simple`, one `ExecStart`, no forking; `main.rs` is one `#[tokio::main]` multi-thread runtime in one process; there is no worker-process setting.
* Existing implicit protection: a second instance with the same env fails on the fixed binds `127.0.0.1:8788/8789` (EADDRINUSE). **Gap:** `SqliteStorage::open` runs before binding, and nothing stops a second instance with different ports (e.g. a restore drill started with the live DB path, or a manual run) from using the same database file.
* Reliable mechanism, validated in the cloud: `std::fs::File::try_lock()` (stable since Rust 1.89, pinned toolchain is 1.97.1, no new dependency) on `<db>.lock`. In a cloud experiment (not committed) a second holder got `WouldBlock`; after `kill -9` of the holder the lock was free immediately. `ReadWritePaths=/var/lib/private-ballot-hosted` already permits creating the file. Caveats: local filesystem only (not NFS); refuse to start on `WouldBlock`; restore drills must use a different DB path.
* Not implemented (would change PR #3's reviewed head and invalidate its CI). Recommended as a small separate PR with a test, after A-B. No schema change, no multi-process claim.
* The reproduced duplicate-`seq` issue stays documented as an integrity risk (`MULTI_PROCESS_INTAKE_DESIGN_2026-12.md`, test `known_limitation_...`).
* NOT VERIFIED on staging: actual process count, unit file as installed, `NRestarts`, whether anything else opens the DB. Handoff step 2.

## 4. Cloudflare / origin token (findings from source review)
* Config shape VERIFIED from repo: Worker secret `ORIGIN_TOKEN` (set with `wrangler secret put`, write-only, cannot be read back); backend env `PRIVATE_BALLOT_HOSTED_ORIGIN_TOKEN`. They must match.
* Consistency cannot be proven by reading values (and must not be). Prove it behaviourally without revealing either: through the edge `/api/v1/status` = 200 while the origin on loopback without the header = 401. (200 through the edge implies a match; 401 on loopback implies a token is configured.) Handoff step 5.
* Failure modes (from code): token set on origin, missing/mismatched on Worker -> every API call 401 (fails closed). Token missing on origin -> **origin is unauthenticated and the per-client limiter is inert**; the backend does NOT log a warning for this. Per-client rate limiting then silently degrades to the single per-election bucket (120/min per route label), which is less secure for availability (clients starve each other) and the tunnel hostname is directly reachable. Unparseable client address -> that request uses the election-wide limit, never unlimited.
* Recommended follow-up (code, not done): log a one-line, value-free startup warning when the origin token is unset; consider refusing to start on a non-loopback bind without it.
* Worker-to-origin identity forwarding: VERIFIED by tests that the Worker strips client-supplied identity headers and sets only its own pseudonym; NOT VERIFIED live. Cloudflare may itself add `x-forwarded-for`/`cf-connecting-ip` on the tunnel hop; the backend ignores those, but whether the origin sees them cannot be checked from the cloud. Do not log addresses or pseudonyms while checking.

## 5. Open blockers
1. No GitHub CI on PR #2 head `dbcdaf2` (human must produce one).
2. Historical organizer compatibility: NOT VERIFIED. Requires staging data.
3. Staging provenance, schema, process count, token consistency: NOT VERIFIED.
4. Production: blocked (privacy architecture).
5. Rate-limit ceiling can still be exhausted by 16 distinct client ids; multi-process unsupported; no startup lock yet.
