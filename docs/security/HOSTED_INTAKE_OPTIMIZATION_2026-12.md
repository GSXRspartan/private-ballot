# Hosted intake optimization (AUDIT-05) and per-client rate limiting (AUDIT-04)

Branch `feat/hosted-intake-optimization`, based on the audit branch `ccr-6b821aab-1c1idz` @ `dbcdaf2`.
No ballot format, proof system, encryption or privacy protocol was changed. PR #2 is untouched.
Nothing was deployed.

## 1. Desktop vs Hosted (summary)

Hosted already shares the Desktop verifier crates (`verifier`, `crypto`, including the batch verifier
`verify_approval_ballot_packages_batch_v1`). It lacked the Desktop *session* optimizations in `gui-core`:
the verified-session cache with incremental advancement (Slices 2/4E), batched bounded replay (4B) and
single-verification intake against an in-memory ledger. Root cause of AUDIT-05: every valid ballot rebuilt
the ledger from SQLite and re-verified every stored proof, one by one, under the process-wide lock.

## 2. AUDIT-05 changes (`crates/hosted/src/lib.rs`)

* **Batch replay** (`replay_ballots`): stored ballots verified in batches of 16 with the shared batch verifier;
  ordered `accept_verified` stays sequential; any failing stored ballot fails the whole replay. Used by
  finalization, anchor payload and binding derivation too.
* **Open-election verified-ledger cache** (`open_ledger_cache`, <= 16 elections): consulted only under
  `ingest_lock`. A hit requires the same manifest hash AND the stored rows (`list_ballots`) to be
  byte-for-byte equal to the rows the cached ledger was verified from. Anything else (restart, modified,
  deleted, reordered or externally inserted rows, new manifest) runs the full fail-closed replay. The entry is
  taken out of the cache and only re-inserted after a successful commit, so every error path drops it.
  **Eviction (independent review R2):** the cache is a bounded LRU (`LruCache`): at most 16 elections AND a
  256 MiB byte budget (stored package bytes x2); adding election 17 evicts exactly one least-recently-used entry,
  never the whole map; an election larger than the budget is simply not cached. The finalized-election cache uses
  the same type. An evicted or restarted election is rebuilt in **phase 1, outside `ingest_lock`**, and only for a
  ballot whose own proof already verified (`prewarm_open_ledger`); phase 2 still re-compares the stored rows
  byte for byte, so the prewarmed entry is untrusted until then. Closing or finalizing an election drops its entry.
  An adversary cycling more than 16 unrelated elections can still evict an *idle* election, which costs that
  election one rebuild (CPU, N verifications, outside the lock); it can no longer force replays under the global
  lock, and an election that keeps receiving ballots stays resident.
* **Verification outside the lock**: the incoming proof is verified before `ingest_lock`. Inside the lock the
  election is re-read and must still be `open` with the same manifest hash; receipt and stored nullifiers are
  re-checked; the SQLite `UNIQUE(election_id, nullifier)` constraint remains the atomic backstop.
  `ingest_lock` is NOT narrowed (AUDIT-01/02/02b/03 guarantees unchanged).
* **`spawn_blocking`** for the CPU/SQLite work, with a **bounded admission cap**
  (`intake_max_inflight`, default `max(4, 2 x CPU threads)`): excess requests get `503 intake_busy` +
  `Retry-After: 1` before any verification. The permit is an RAII guard owned by the blocking closure
  (released on success, error, panic unwind and request-future cancellation).
* Finalization still performs a complete independent replay of all stored ballots; it never reads the open cache.

## 3. AUDIT-04 changes

* **The client id is a pseudonym, not anonymous and not unlinkable** (independent review R3):
  the HMAC key derives from `ORIGIN_TOKEN`, which the origin also holds, so anyone with the token (the origin
  operator, or an attacker who steals it) can recompute the id for any address and invert an observed id by
  exhaustive search (IPv4 is 2^32 addresses; a /24 takes milliseconds); IPv6 /64 prefixes are structured and also
  searchable in practice. The id is the same in every election and on every request, so it links one client's
  requests wherever it is seen. Clients behind one address (NAT, campus, mobile carrier, an IPv6 /64) share one id
  and therefore one bucket per route class. The backend keeps it in memory only (no log line, no database column).
  Rotating `ORIGIN_TOKEN` changes every id. It keeps the raw address out of the origin's request path and logs; it
  is not a privacy boundary against the origin operator.
* Worker (`hosted-web/src-edge/headers.mjs`, `worker.ts`): injects `x-private-ballot-client` =
  first 128 bits of HMAC-SHA256(key = SHA-256("private-ballot/client-bucket/v1\0" || ORIGIN_TOKEN),
  normalized `CF-Connecting-IP`); IPv6 is grouped by /64, IPv4-mapped IPv6 as IPv4. The Worker strips every
  client-supplied address header (`cf-connecting-ip`, `x-forwarded-for`, `x-real-ip`, `true-client-ip`,
  `forwarded`, ...) and any forged copy of the client header. The raw address never reaches the origin.
* Backend (`client_rate_middleware`, after the origin-token check): the id is honoured only if an origin token is
  configured (so the request was authenticated as coming from the Worker) and it is exactly 32 lowercase hex.
  Per-(client, route class) fixed windows at `rate_limit_per_minute`; hard cap 16,384 buckets (expired purged,
  then oldest quarter, then clear). No persistence: in-memory only, no voter/IP store is created.
* The per-election bucket becomes a **ceiling of 16x** the per-client limit for attributed requests (one client can
  consume at most one client-limit of it). Unattributed requests (no/invalid id, or no origin token) keep the
  original per-election limit, so there is never an unlimited path.
* 429 responses now carry `Retry-After`.
* Shared-IP voters (NAT, campus) share one bucket per route class at 120/min by default; very large shared
  networks should raise `PRIVATE_BALLOT_HOSTED_RATE_LIMIT_PER_MIN`.

#### Election-scoped identifiers: assessed, not implemented

Idea: HMAC(address, election id) so ids differ per election. Findings: (1) it does not help against the origin
operator or a token thief, who can recompute and brute-force scoped ids just as easily; it only removes
cross-election linkage for a passive observer without the token, and nothing persists these ids today.
(2) It weakens enforcement: per-client limits are keyed per route class across the whole service, which is what
bounds one client's total verification CPU. A scoped id would give a client a fresh bucket in every election
(and an attacker can create or touch many elections), so aggregate per-client cost becomes unbounded except
through per-election ceilings. Keeping a second, unscoped bucket would reintroduce the linkable id.
(3) Routes with no election in the path (self-service organizer creation) would need an unscoped id anyway.
Conclusion: not independently justified; the stable id stays, documented as above. Revisit only together with a
design that removes the origin's ability to see client-address-derived values at all.

### HUMAN REQUIRED (not done here)

Cloudflare WAF / rate rules (`PRODUCTION_DEPLOYMENT_CHECKLIST.md` s5), setting `ORIGIN_TOKEN` on the Worker and
`PRIVATE_BALLOT_HOSTED_ORIGIN_TOKEN` on the origin (the per-client identity is inert without it), verifying on
staging that the origin sees no client address header, and a live staging load test.

## 4. Measurements (release build, this Windows dev machine, synthetic data, real SQLite)

Same benchmark file (`crates/hosted/tests/intake_scaling_benchmark.rs`) run against the audit commit
(`dbcdaf2`, "old") and this branch ("new"). Ring 1024 unless stated. **All figures are measured except where
marked projected.** Wall time of one HTTP request through the router.

| Stored ballots | OLD valid ballot | NEW warm valid ballot | NEW cold first (restart) | Improvement (warm) |
|---|---|---|---|---|
| 99 / 100 | 7.8 s (101 verifications) | 0.100 s (1 verification) | 0.94 s (100) | ~78x |
| 499 / 500 | 36.1 s (501) | 0.124 s (1) | 4.8 s (500) | ~290x |
| 998 / 999 | 69.5 s (1000) | 0.131 s (1) | 9.0 s (999) | ~530x |

Cold replay (new) is also ~8x cheaper than the old per-request replay (batching), and now happens once per
process restart rather than once per ballot.

Full sequential acceptance of N ballots into a fresh database:

| N (ring) | OLD | NEW |
|---|---|---|
| 100 (128) | 59.6 s measured | 1.84 s measured |
| 500 (512) | not run (projected multi-hour) | 30.5 s measured |
| 1000 (1024) | not run; **projected ~9-10 h** (sum of k x ~70 ms) | 115 s measured |

Rejected requests (invalid proof, one verification) are ~110-240 ms old and new (unchanged; AUDIT-03).

Warm intake cost components at 1,000 stored ballots (median of 5): incoming proof verification 54 ms (outside
the lock); building the registry verifier 23 ms (per request, outside the lock); `list_ballots` 8.4 ms;
cache validation compare 0.6 ms; insert 1.1 ms; election load 0.2 ms. Time under `ingest_lock` is therefore
about 10 ms (previously up to the full replay, ~70 s at 1,000 ballots). Cache memory is about 2 x the stored
package bytes (1.3 MB of packages at 1,000 ballots; computed, not RSS-measured).

### Remaining complexity

Each accepted ballot still reads all stored rows (`list_ballots`) and compares them with the cache: O(n) bytes
per ballot, O(n^2) over an election, but with ~9 ms per 1,000 ballots instead of ~70 s. Acceptable for
elections up to the several-thousand-voter range (at 10,000 ballots: roughly 0.1 s of I/O per ballot, projected).
Avoiding it would need a database-maintained integrity chain (schema change), deliberately not done. A cheap
improvement left for later: cache the built registry verifier per election (saves ~23 ms/request, including
rejected requests).

## 5. Tests

Hosted lib: all pre-existing tests pass plus 16 new in `tests/intake_optimization.rs` (cache coherence,
restart, warm-vs-cold differential after modify/delete/reorder/plant/nullifier-change of SQLite rows, planted
invalid ballot, two independent processes racing one credential, concurrent voters + re-votes + close,
deterministic close-between-verify-and-commit, admission cap incl. panic release and burst, per-client
isolation, forged/malformed/missing client ids, election ceiling, bounded memory, concurrent single client).
Integration: `intake_optimization_counts` (exactly 1 verification per warm ballot; 8+1 after restart),
`audit_replay_amplification`. Edge: `hosted-web/test/client-bucket.test.mjs` (143 hosted-web tests total pass).

Mutation checks (each mutant failed at least one test): cache row-equality removed; phase-2 `open` recheck
removed; origin-token gating of the client id removed; per-client limit removed; replay ignoring invalid
stored ballots; admission permit never released.
Not covered by a deterministic test: the phase-2 manifest-hash recheck (the manifest of an open election is
immutable through the API); removing `ingest_lock` was originally not mutation-tested. The independent review showed that mutant survived every
existing test and that the UNIQUE constraints do NOT replace the lock: without it two concurrent voters both get
`seq = 1` (`seq` is not UNIQUE). `rev_concurrent_voters_are_serialized_and_seq_is_gap_free` now kills it.

## 6. Remaining issues

AUDIT-06/07/10 (privacy architecture) are out of scope. `ingest_lock` is process-local (single-backend
deployment assumption unchanged; see `MULTI_PROCESS_INTAKE_DESIGN_2026-12.md` for what breaks with two
processes and the proposed, not implemented, remedies). `do_close` takes `ingest_lock` so a close cannot land
between intake's `open` check and its insert (independent review R1). Rejected-request CPU (~verifier build + one verification) is bounded by the
rate limits and the admission cap but not removed.
