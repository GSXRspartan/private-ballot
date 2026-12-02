# Engineering Plan — AUDIT-04 (rate limiting) and AUDIT-05 (intake cost)

**Plan only; nothing here is implemented by PR #2.** Both findings are
availability problems in the Hosted backend. Neither changes the election
protocol, the archive format or the SQLite schema, so each item below can ship
as an ordinary reviewed backend change with a binary-swap rollback.

## 1. Measured baseline (review host: 4 vCPU Xeon 2.1 GHz, release build, SQLite)

Request costs after the AUDIT-03 fix (`audit_intake_benchmark`, ring 1024):

| Request | Stored ballots | Wall time | Verifications |
|---|---|---|---|
| undecodable | 1000 | ~10 ms | 0 |
| decodable, invalid proof | 1000 | ~51 ms | 1 |
| valid new ballot | 0 | ~41 ms | 1 |
| valid new ballot | 1000 | ~22 s | 1001 |

Replay cost per stored ballot (new measurement, same host, idle machine;
`audit_batch_vs_sequential_replay_cost`):

| Ring | Stored | Sequential (today's `replay_ledger`) | Existing batch verifier | Speed-up |
|---|---|---|---|---|
| 256 | 128 | 6.49 ms/ballot (831 ms total) | 0.64 ms/ballot (82 ms) | **10.1×** |
| 1024 | 250 | 22.98 ms/ballot (5,745 ms) | 1.19 ms/ballot (297 ms) | **19.3×** |

The benchmark asserts that both paths accept **identical ballots with identical
nullifiers in identical order**. `verify_approval_ballot_packages_batch_v1` is
the same function the archive verifier uses for historical replay.

Arithmetic from these measurements (not separately measured):

* A junk-but-decodable request with an invalid proof holds the process-wide lock for ~44–51 ms at ring 1024. At the documented limit of 120 requests per minute per election that is about 5–6 s of locked CPU per minute per election. The limit is per election id, not per client, and election ids are not secret, so traffic spread over several known elections multiplies it. Roughly a dozen elections at the limit would saturate the lock.
* Today, accepting 1,000 ballots into a 1,024-voter election costs about 500,500 × 22 ms ≈ 3 hours of serialized CPU. With batch replay alone, about 500,500 × 1.2 ms ≈ 10 minutes (extrapolating the N = 250 batch figure; batch cost at N = 1000 is unmeasured).

## 2. Invariants every item below must preserve

1. **The AUDIT-01/02/02b fixes depend on the process-wide `ingest_lock`.** The organizer-create and admin-import id checks, the freeze-versus-enrollment serialization, and ballot ingest all rely on it. Narrowing or removing the lock (S5-4) reintroduces those races unless each guarantee first moves into a SQL transaction (`BEGIN IMMEDIATE`) or a per-id / per-election lock that every participating path takes. Their regression tests (`audit01*`, `audit02*`) must pass unchanged.
2. **Full, uncached replay stays at the trust boundaries:** finalize, archive/results first read, anchor payload, transport-binding store/derive, finalized organizer identity. A cache may speed up *accepting new ballots* only.
3. **Every new ballot is fully verified** (decode, manifest binding, candidate commitment, payload limits, Triptych proof) before it can be stored; the DB `UNIQUE(election_id, nullifier)` constraint stays as the second guard.
4. Single backend process remains an explicit assumption until S5-4.
5. No new persisted state without an additive migration, an update to `deploy/staging/schema-versions.sh`, and a reviewed recovery qualification.

## 3. AUDIT-05 — work items, in priority order

| ID | Change | Why | Effort | Risk |
|---|---|---|---|---|
| **S5-0** | **Verify the incoming package before taking `ingest_lock`.** Proof verification depends only on the election's manifest, registry and candidates, which are immutable once the election row exists. Take the lock only for the state re-check, duplicate checks, and append. | Removes the 1-verification cost of invalid-proof traffic from the global lock (§1 arithmetic). | S | Low. Re-check `state == "open"` under the lock; keep the early cheap rejections. |
| **S5-1** | **Replace the per-package loop in `replay_ledger` with `verify_approval_ballot_packages_batch_v1` + ordered `accept_verified`.** | 10–19× lower cost per replayed ballot, measured. Also speeds every trust-boundary replay (finalize, archive, anchor, binding). | S–M | Low–medium: it is the trust-critical path, so equivalence must be tested, not assumed. Fail closed if any package fails. |
| **S5-3** | **Run CPU-bound work in `tokio::task::spawn_blocking`** with a small concurrency bound (verification, replay, archive build). | Keeps `/health`, receipts and other routes responsive while a replay runs; today the async worker thread is blocked. | S–M | Low. Mutex guards must not cross await points. |
| **S5-2** | **Incremental verified ledger for `open` elections.** Cache `(manifest hash, ballot count, last seq, last envelope hash, ledger)` per election, seeded by one full replay. A submit whose cached tuple matches storage skips the replay and calls `accept_verified` on the cached ledger; after a successful insert, append. Any mismatch or storage error drops the entry and falls back to the full replay (fail closed). | Makes valid-ballot cost independent of N: about the measured 41 ms single-ballot cost instead of N verifications. | M | Medium. A stale or poisoned cache could mis-order or double-accept; the DB unique constraint is the backstop. Tampering with an old stored package is then detected at finalize/archive (invariant 2), not at the next ballot. |
| **S5-4** | **Per-election lock and transactional guarantees instead of the global lock.** Move the id-namespace check, freeze and enrollment into single SQLite transactions; key remaining serialization by election id. | Lets unrelated elections progress in parallel. | L | High if rushed: see invariant 1. Do it only if throughput across elections matters. |

Acceptance targets (to be confirmed by re-running the committed benchmarks):
valid-ballot latency at N = 1000, ring 1024 below 2 s after S5-1 and near the
single-ballot figure after S5-2; lock hold for an invalid-proof request near the
no-verification baseline after S5-0; `/health` p99 unaffected by a concurrent
replay after S5-3.

Tests to add with each item: a CI-sized differential test (a few dozen ballots,
batch versus sequential, accepted set and order equal); a tamper test (one
modified stored package among many fails the whole replay closed); the existing
`audit03_*` suite; concurrent valid submissions to one election accept each
credential once and keep ledger order equal to storage order; for S5-2, restart,
storage-error and concurrent-submit cache tests.

## 4. AUDIT-04 — work items, in priority order

Today `check_rate` keys buckets by `(election id, route)` with a constant in the
client slot, so one noisy caller exhausts the budget of every voter in that
election (reproduced by the ignored test
`audit04_junk_ballots_cannot_lock_out_a_legitimate_voter`). The 429 response
has no `Retry-After`, although the deployment checklist expects one.

| ID | Change | Notes | Effort |
|---|---|---|---|
| **S4-0** | Add `Retry-After` to every 429; keep body codes stable. | Pure improvement; clients can back off. | S |
| **S4-1** | **Per-client buckets** keyed by a pseudonymous client key injected by the Worker, with the election-wide bucket kept as a higher ceiling. The key is `HMAC(worker-secret, client IP ‖ epoch)` truncated, rotated on a short epoch (for example hourly), held in memory only, never logged, never returned, never stored. | Needs a Worker change (human deploy) and the Worker must strip any client-supplied copy of the header, as it already does for the origin and admin headers. The backend must treat a missing header as the least-trusted shared bucket, never as "unlimited". **Privacy note:** this gives the origin a short-lived pseudonym derived from the IP; it must be reviewed against the privacy disclosure and AUDIT-06 before it is built. | M |
| **S4-2** | Charge structurally invalid requests to a separate abuse bucket per client, not to the valid-ballot budget. | Stops junk from consuming real voters' allowance. | S |
| **S4-3** | Configure Cloudflare WAF rate rules at the edge (values in `docs/hosted/STAGING_DEPLOYMENT.md` §4; production checklist §5 is "NOT STARTED"). | Human action in the Cloudflare account; defence in depth, evaluated before the Worker. | S (ops) |
| **S4-4** | Bounded-map behaviour under client-key flooding: the existing 4096-entry hard bound evicts the oldest bucket, so a flood can reset a legitimate client's counter. Keep the election-wide ceiling authoritative and test eviction explicitly. | Prevents the new per-client map from becoming a bypass. | S |

Tests: the ignored AUDIT-04 test is enabled and passes; per-client isolation;
election-wide and global ceilings still hold with many distinct clients;
eviction cannot raise any ceiling; a client-supplied copy of the key header is
stripped by the Worker (Worker test) and ignored by the backend when not from the
edge; 429 carries `Retry-After`.

## 5. Recommended order and dependencies

| Order | Item | Findings | Needs |
|---|---|---|---|
| 1 | **S5-0 + S5-1** together | AUDIT-05, residual AUDIT-03 | nothing; backend only |
| 2 | S4-0, S4-3 | AUDIT-04 | S4-3 is a Cloudflare console change |
| 3 | S4-1 (+ S4-2, S4-4) | AUDIT-04 | Worker deploy, privacy review of the client key |
| 4 | S5-3 | AUDIT-05 | after 1 |
| 5 | S5-2 | AUDIT-05 | after 1 and 4; invariants 2 and 3 |
| 6 | S5-4 | AUDIT-05, scale | only if multi-election throughput is required; invariant 1 |

Items 1 and 2 together remove the cheapest ways to degrade the service and cost
little. Do not start item 6 without first reviewing what each of the AUDIT-01 and
AUDIT-02 fixes rely on.

## 6. Measurement protocol

Commands and hardware are recorded so a later run is comparable:

```text
# intake cost by stored ballot count (ring 256 or 1024)
BENCH_RING=1024 BENCH_CHECKPOINTS=0,250,500,1000 \
  cargo test --release --locked -p tari-cc-private-ballot-hosted \
  --test audit_intake_benchmark audit_intake_cost -- --ignored --nocapture

# batch versus sequential replay
BENCH_RING=1024 BENCH_REPLAY_N=250 \
  cargo test --release --locked -p tari-cc-private-ballot-hosted \
  --test audit_intake_benchmark audit_batch_vs_sequential -- --ignored --nocapture
```

Run on an idle machine; the batch figures above were taken after the workspace
test run had finished. Results from a different host are not directly
comparable with this document's numbers.
