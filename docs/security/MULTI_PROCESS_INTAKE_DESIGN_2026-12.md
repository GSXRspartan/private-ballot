# Multi-process hosted intake: limitation and proposed design (NOT implemented)

Status: design only. No schema migration or architectural change was made. The supported deployment remains
**exactly one hosted backend process per SQLite database**.

## What breaks with two processes on one database
`ingest_lock` (a `std::sync::Mutex`) and both ledger caches are per process. Deterministic test
`known_limitation_two_processes_assign_duplicate_seq_but_stay_fail_closed` (two states, one store, different voters,
one held inside its commit):

| Property | Result with 2 processes |
|---|---|
| Nullifier / receipt uniqueness | Holds: `UNIQUE(election_id, nullifier)` and the receipt primary key are atomic in SQLite. |
| Ledger cache coherence | Holds: each process compares stored rows byte for byte; a peer's write forces a verified replay (fail closed). |
| `seq` | **Breaks**: `seq = len(stored)+1` is computed before the insert and `seq` has no UNIQUE constraint, so two voters can both get `seq = 1`. Ordering for archives/receipts becomes ambiguous (SQLite breaks `ORDER BY seq` ties by rowid, which is stable but arbitrary). Vote counting is unaffected. |
| Close vs intake | **Breaks**: the R1 fix serializes them with the in-process lock only; `insert_ballot` has no `state = 'open'` predicate. |
| Enrollment freeze / organizer id import | Rely on the same lock (already documented in the code). |
| Rate limits | Per process, so effective limits multiply by the process count. |

## Options
A. **Enforce single-process (recommended minimum, no schema change).** Take an exclusive advisory lock on
`<db>.lock` (or hold `PRAGMA locking_mode=EXCLUSIVE`) at startup and refuse to start when it is held. Turns the
unsafe configuration into a startup error. Needs a deployment-runbook note (stop the old process before the new
one starts; no overlapping blue/green on one DB) and a decision on whether read-only tooling may share the file.

B. **Make storage the serialization point (needed for real multi-process).**
1. Migration: pre-check existing data for duplicate or gapped `seq` per election, then add
   `UNIQUE(election_id, seq)` (new table + copy, SQLite cannot add constraints in place).
2. Assign `seq` inside the insert transaction (`BEGIN IMMEDIATE`; `INSERT ... SELECT COALESCE(MAX(seq),0)+1 ...`),
   retrying on conflict; return the stored `seq`.
3. Add the open-state predicate to the insert (`WHERE EXISTS (SELECT 1 FROM elections WHERE id=? AND state='open')`)
   and make close/finalize compare-and-set in storage (already so) so that a ballot cannot commit after close
   across processes.
4. Keep the row-equality cache as is (already multi-process safe) and add a cheap generation counter per election
   to avoid reading all rows on every ballot.
5. Replace per-process rate limiting with a shared store, or accept N x limits.
6. Re-audit freeze/enroll/organizer paths that currently rely on `ingest_lock`.

C. Move to a server database with row-level locking. Larger change; same invariants as B.

Recommendation: ship A now; schedule B only if horizontal scaling is actually required, as its own reviewed
migration with a rollback plan and a production-copy dry run.
