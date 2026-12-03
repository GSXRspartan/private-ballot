# Independent review of the hosted intake optimization (386c844)

Reviewed: `feat/hosted-intake-optimization` @ `386c844` (parent `dbcdaf2`, as expected). Review branch: this one
(fast-forwarded to 386c844, then the commit that adds this file). Nothing deployed, PR #2 untouched, the optimization branch not pushed to.

## Verdict
Integrity properties hold: every new ballot gets a full single-proof verification, the cache cannot accept a changed
stored ballot or election row, nullifier uniqueness stays atomic, finalization/anchor/binding/archive never read the open
cache. No integrity vulnerability was introduced. Findings (details below): one pre-existing close/intake race (fixed here),
one availability amplification specific to the cache design (not fixed), documentation overstatements, one low Worker bug (fixed).

## Findings
| # | Sev | Status | Finding |
|---|-----|--------|---------|
| R1 | Medium | pre-existing, **fixed here** | `do_close` did not take `ingest_lock`; `insert_ballot` has no state predicate. A close landing between the phase-2 `open` check and the insert commits a ballot (and receipt) into an already-closed election, which a concurrent finalize can miss. Same window existed at `dbcdaf2` (code inspection; wider there because the replay ran inside it). Test `rev_close_is_serialized_with_in_flight_intake` fails on 386c844, passes with `do_close` under the lock. |
| R2 | Medium (availability) | new, **not fixed** | `put_open_ledger` evicts with `clear()` when a 17th distinct election arrives. Elections share one cache and one global lock, so 16 cheap ballots in *other* elections evict a victim's ledger and the victim's next ballot cold-replays N proofs under the global lock (measured 2.4 s lock hold at 1,000 ballots here; the author measured ~9 s). Test `rev_cache_thrash_...` shows 3 verifications instead of 1 at 2 stored. Public self-service organizer routes make the 17 elections attacker-creatable (inferred from the routes, the full public flow was not exercised). Never worse than the pre-optimization per-ballot replay, but it removes the optimization for the victim at ~16 requests per victim ballot. |
| R3 | Doc | open | `headers.mjs` says the pseudonym "cannot be inverted without the Worker secret". The origin holds that same secret (ORIGIN_TOKEN is the HMAC key material), so the origin operator, or anyone with the token, can brute-force IPv4 pseudonyms offline (2^32 HMACs; a /24 recovers in ms). The pseudonym is not stored or logged by the backend (`logging_middleware` logs method/path/status/duration only), but it is stable across elections and reversible by token holders. Token compromise also lets an attacker mint arbitrary client ids (up to the 16x ceiling). |
| R4 | Doc | open | The author's note says removing `ingest_lock` "was not mutation-tested". It is now: no existing test failed. Without the lock two concurrent voters both get `seq=1` (`seq` is not UNIQUE). Test `rev_concurrent_voters_are_serialized_and_seq_is_gap_free` kills that mutant. |
| R5 | Low | pre-existing, documented | `ingest_lock` is process-local and the schema has no `UNIQUE(election_id, seq)`; two processes sharing one SQLite file can store duplicate `seq`. Nullifier/receipt uniqueness is still atomic. Not reproduced in 6 racing trials (narrow window); schema fact shown by `rev_schema_does_not_enforce_seq_or_open_state`. |
| R6 | Low | **fixed here** | `normalizeClientAddress` mapped hex-form IPv4-mapped IPv6 (`::ffff:cb00:7107`) to `v6:0000:0000:0000:0000`, the same bucket as `::1` and `::`. Cloudflare normally presents dotted IPv4, so practical impact is small. |
| R7 | Info | by design | The second manifest-hash check is defence in depth: with it removed, a swapped manifest is still refused (422 `wrong_election` via lifecycle binding instead of 409 `election_changed`). Row tampering of registry/candidates after the cache is warm fails closed in phase 1 (registry/candidate commitments are checked against the manifest). |

## Concurrency / fault matrix (all executed; `crates/hosted/src/tests/independent_review.rs`)
Concurrent voters + duplicate nullifiers + invalid proofs mixed: exactly the 3 distinct voters stored, seq 1..3 (pass).
Two processes, same credential: existing test (one ballot). Two processes, different voters: no collision in 6 trials, schema allows it (R5).
Close during verification (phase 1): 409 (existing test). Close after the phase-2 check: R1. Manifest change between phases: 409 (R7).
Election-row tamper after cache warm: 422 / 500, never 201. Request cancellation (3 timed-out futures): permit released, one stored ballot, retry returns `replay:true`.
Panic while holding the lock: 500, permit released, poisoned lock recovered, next voter accepted, stored rows consistent.
`insert_ballot` failure after the cache entry was taken: 500, cache entry dropped, retry accepted, seq 1,2,3.
Restart: cold replay once, then warm (existing test, re-run).

## Cryptographic equivalence
`rev_batch_vs_single_verifier_differential`: 116 packages (2 valid, byte flips across the whole package, truncations, extension, empty, garbage, a different-manifest package):
single `ingest_approval_ballot_package_v1`, batch-of-one and mixed 16-chunk batches return the same accept/reject and the same error code for every case; exactly the 2 valid ones accepted.
Batch weights are Fiat-Shamir derived from all proofs in the vendored Triptych crate; on batch failure it falls back to per-proof blame. Intake always verifies a single proof (batch of one); only cold replay and finalization use multi-proof batches (the Desktop already does).

## Rate limiting (Worker + backend)
Backend honours the client id only when an origin token is configured and verified (origin middleware is the outer layer), and only if exactly 32 lowercase hex; otherwise the original per-election limit applies. Worker strips cf-connecting-ip(v6), true-client-ip, x-forwarded-for, x-real-ip, forwarded and any forged client/origin header; no token on the Worker means no id. IPv6 groups by /64 (an attacker with a /48 holds 65,536 buckets, bounded by the election ceiling). Shared-IP clients share one bucket per route class (documented). The election ceiling is 16x the per-client limit; the attributed and unattributed paths share one counter. Client map hard-capped at 16,384.
Remaining DoS: 16 distinct client ids at 120 req/min exhaust the 1,920/min ceiling and lock honest voters out of that election's ballot route for the rest of the minute (previously one client could). Estimate (not measured end to end): 1,920 invalid ballots/min at ~43 ms is ~1.4 core-seconds per second.

## Measured performance (release, ring 1024, this 4-vCPU Linux machine, synthetic data, real SQLite)
Same benchmark file against `dbcdaf2` (old) and `386c844` (new). Wall time of one HTTP request.
| stored | old valid ballot | new warm | speedup | old cold | new cold (replay under lock) | new lock hold, warm |
|---|---|---|---|---|---|---|
| 99/100 | 2,319 ms (101 verif.) | 32.4 ms (1) | ~72x | 2,209 ms | 299 ms (100) | 1.14 ms |
| 499/500 | 11,317 ms (501) | 34.0 ms (1) | ~333x | 11,213 ms | 1,279 ms (500) | 1.86 ms |
| 999/1000 | 22,204 ms (1,001) | 34.9 ms (1) | ~636x | 23,359 ms | 2,467 ms (1,000) | 3.71 ms |
Cold lock hold (measured with a temporary, uncommitted probe): 267 / 1,247 / 2,436 ms.
Invalid proof request: 43-58 ms old and new (1 verification).
Components at 1,000 stored (median of 5): get_election 0.07 ms, build verifier 10.4 ms, verify incoming proof 23.7 ms, list_ballots 2.2 ms, cache compare 0.12 ms, insert 0.48 ms, stored bytes 1.3 MB.
The author's table (this hardware is ~3x faster): 78x / 290x / 530x. The ratios are consistent with the code: new warm cost is flat, old cost is N serial verifications. Not measured: full 1,000-ballot old sequence, RSS memory, multi-process load, the Cloudflare edge.

## Hygiene
Commit 386c844 touches 10 files: no binaries, no NUL bytes, no CRLF, no secret-like strings, no generated artifacts. rustfmt drift in `lib.rs` (34 hunks) is identical at `dbcdaf2`; no new drift. Clippy: no warnings in the hosted crate (workspace `-D warnings` fails in the unrelated `archive` crate on a newer toolchain lint, pre-existing).

## Remediation status (follow-up)
| # | Status |
|---|--------|
| R1 | Fixed (`do_close` under `ingest_lock`); lock ordering reviewed (ingest_lock first, storage/cache mutexes are leaves; no path takes `ingest_lock` while holding them). Close/finalize/intake interleavings covered by `rev_close_is_serialized_with_in_flight_intake` and `close_and_finalize_around_in_flight_intake`. |
| R2 | Fixed: bounded LRU + byte budget for both ledger caches, rebuild after eviction in phase 1 outside the lock, close/finalize invalidation. See the optimization doc and `tests/cache_eviction.rs`, `tests/intake_cache_eviction_counts.rs`. |
| R3 | Documentation corrected (headers.mjs, worker.ts, lib.rs, optimization doc) and pinned by `client-bucket-review.test.mjs`. Election-scoped ids assessed and rejected (see optimization doc). |
| R4 | Closed by the lock test. |
| R5 | Documented limitation + design `MULTI_PROCESS_INTAKE_DESIGN_2026-12.md`; deterministic test `known_limitation_two_processes_assign_duplicate_seq_but_stay_fail_closed`. No schema change made. |
| R6 | Fixed with regression tests. |
