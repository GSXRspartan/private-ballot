# Staging Deployment Plan — Audit Remediation (PR #2)

**Status: PLAN ONLY. Nothing in this document has been executed.** Every step
is for a human operator with VPS access, run on the staging host, after an
independent human has reviewed PR #2. It does not authorise a production
deployment, a key rotation, a Mainnet transaction, or any change to live
election data. Cloud-session tooling did not and must not touch staging.

Scope of the change being deployed (PR #2, backend + docs):

| Component | Changed? | Deployed by |
|---|---|---|
| `private-ballot-hosted` backend binary (`crates/hosted/src/{lib,storage}.rs`) | **Yes**: AUDIT-01, 02, 02b, 03 | VPS binary swap (this plan) |
| SQLite schema | **No** — stays `schema_version = 7` | — |
| Cloudflare Worker (`hosted-web/src-edge`, `wrangler.toml`) | **No** (0 files changed) | — |
| Hosted web assets (`hosted-web/src/guide.ts` text only) | Yes (wording) | Separate Worker-assets deploy (§8); not security-critical |
| Docs, tests, `deploy/staging/audit-2026-12-inspect.sql` | Yes | Nothing to deploy |

The backend fixes and the wording change are independent. Deploy the backend
first; the guide-text change can wait.

Layout assumed (from `deploy/private-ballot-hosted.service` and
`docs/hosted/OPERATIONS.md`; confirm on the host):

* binary `/opt/private-ballot-hosted/private-ballot-hosted`, source checkout `/opt/private-ballot-hosted/source`
* service `private-ballot-hosted`, env file `/etc/private-ballot-hosted/hosted.env` (root, 0600)
* database `/var/lib/private-ballot-hosted/hosted.sqlite3`, backups `/var/lib/private-ballot-hosted/backups/`
* public plane `127.0.0.1:8788`, admin plane `127.0.0.1:8789`, tunnel service `cloudflared`

---

## 1. Go / no-go gates

Do not start unless **all** are true. Record each in the deployment log.

| # | Gate | Evidence |
|---|---|---|
| G1 | An independent human reviewer has approved PR #2 | PR review |
| G2 | The commit to build is exactly the reviewed head | SHA shown in the PR, compared by eye and by `git rev-parse HEAD` on the build host. **Commits in this repository are not signed**, so the SHA comparison is the only provenance check. |
| G3 | CI green on that SHA | `PR Qualification Checks`: 3/3 jobs |
| G4 | A verified backup exists and was inspected (§3) | `backup.sh` + `restore-verify.sh` output |
| G5 | The organizer-binding check (§4) passed for every self-service election whose access file the operator holds | status table |
| G6 | Inspection rows Q1/Q2 reviewed and dispositioned (§5) | written decision per row |
| G7 | Previous binary retained for rollback | `private-ballot-hosted.prev-*` present, hash recorded |

G5 is a hard gate, not a formality. See §4: it protects against a failure mode
that **cannot** be checked from outside the staging host.

---

## 2. Build and binary provenance

CI builds test binaries only; there is no CI-produced release artifact. The
operator builds from the reviewed commit.

```bash
cd /opt/private-ballot-hosted/source
git fetch origin ccr-6b821aab-1c1idz
git checkout --detach <REVIEWED_SHA>            # the SHA shown in PR #2
test "$(git rev-parse HEAD)" = "<REVIEWED_SHA>" && echo "SHA matches"
git status --porcelain                          # must print nothing

rustc -Vv                                       # expect: rustc 1.97.1 (8bab26f4f 2026-07-14)
sha256sum Cargo.lock                            # expect: 702facadf81825e4d5ad0c5107dffd567a1bcd012a2ae782c8abca74ec580bbf
cargo build --release --locked -p tari-cc-private-ballot-hosted --bin private-ballot-hosted
sha256sum target/release/private-ballot-hosted | tee /root/pb-deploy-$(date -u +%Y%m%d).new.sha
```

Notes:

* `Cargo.lock` is identical to the base branch (the PR changes no manifest or lockfile), so every dependency version is unchanged.
* Rust binaries embed build paths and are not guaranteed bit-identical across hosts. The hash that matters is the one **recorded on the host that built the deployed file**. A build on a different machine will legitimately differ.
* For a same-host sanity check, build twice from a clean `target/` and compare hashes; a mismatch there deserves investigation before deploying.
* A reference build from the review container is `beba2b17d245c082a4b5b61021812d6254f3486ea2a2013871daa0788c705b4a` (9,139,800 bytes, from an earlier revision of the tree). It is informational only and **must not** be compared against the staging build.

Provenance record to fill in (keep with the deployment log):

| Field | Value |
|---|---|
| Reviewed PR head SHA | |
| `rustc -Vv` release line | |
| `sha256sum Cargo.lock` | |
| Hash of previous (rollback) binary | |
| Hash of new binary | |
| Operator, UTC time | |

---

## 3. Backup and read-only inspection (on the host)

```bash
sudo bash /opt/private-ballot-hosted/source/deploy/staging/backup.sh
sudo bash /opt/private-ballot-hosted/source/deploy/staging/restore-verify.sh \
  /var/lib/private-ballot-hosted/backups/<new-backup>.sqlite3
sha256sum /var/lib/private-ballot-hosted/backups/<new-backup>.sqlite3
```

`restore-verify.sh` asserts `integrity_check = ok`, `journal_mode = wal`,
`schema_version ∈ {7}` and the `UNIQUE` constraints. Schema 7 is the only
version these scripts accept; the PR changes no schema.

Inspect a **private copy**, never the live file and not the backup in place:
opening a WAL-mode file in place, even read-only, makes SQLite create `-shm`
and `-wal` sidecars next to it (verified in the review container). The earlier
draft of this procedure said to open the backup directly; that was wrong and is
corrected in the SQL file header.

```bash
WORK="$(mktemp -d)" && chmod 700 "$WORK"
cp /var/lib/private-ballot-hosted/backups/<new-backup>.sqlite3 "$WORK/inspect.sqlite3"
chmod 400 "$WORK/inspect.sqlite3"
sha256sum "$WORK/inspect.sqlite3" | tee "$WORK/before.sha"
sqlite3 -readonly "file:$WORK/inspect.sqlite3?immutable=1" \
  < /opt/private-ballot-hosted/source/deploy/staging/audit-2026-12-inspect.sql
sha256sum -c "$WORK/before.sha" && rm -rf "$WORK"
```

Verified in the review container: this form creates no sidecars, leaves the
file hash unchanged, and rejects writes. The file contains five `SELECT`
statements and no mutating keyword outside comments, and a Rust test asserts
that on every run. Output contains election ids, states and counts only.

---

## 4. Mandatory pre-deploy check: organizer binding vs. existing manifests

**Why.** The patched backend decides whether an organizer capability still
belongs to its election by re-deriving the manifest from the election's frozen
draft and comparing it byte-for-byte with the stored one. If any existing
staging election was opened by an older build whose derivation differed
(the derivation already branches on draft vintage, legacy V1 versus V2, so it
has varied over the project's life), its genuine organizer would receive `401` after the deploy
and could no longer manage that election. The repository history is a single
squashed import, so this cannot be proven from git, and `Q1` cannot recompute
canonical manifests. It must be checked against real data, on the host.

**How (isolated drill; the live service is not touched).** Use the existing
isolated restore drill in `docs/hosted/OPERATIONS.md` ("Non-destructive restore
drill"), but start the **new** binary:

1. Restore the verified backup copy into the drill directory, create the drill env file, and start the new binary on `127.0.0.1:8878/8879` exactly as documented.
2. For each self-service election whose organizer access file you hold, call the organizer read route on the drill instance. Put the secret in a header file (`curl -H @file`, curl 7.55+) so it never appears in `argv` or shell history:

```bash
umask 077
printf 'x-private-ballot-organizer: %s\n' "<64-hex secret from the access file>" > "$TMP/org.hdr"
printf 'x-private-ballot-origin: %s\n'    "$PRIVATE_BALLOT_HOSTED_ORIGIN_TOKEN"  > "$TMP/origin.hdr"   # only if the drill env sets one
curl -s -o /dev/null -w '%{http_code}\n' -H @"$TMP/org.hdr" -H @"$TMP/origin.hdr" \
  http://127.0.0.1:8878/api/v1/organizer/elections/<ELECTION_ID>
shred -u "$TMP/org.hdr" 2>/dev/null || rm -f "$TMP/org.hdr"
```

3. Expected: `200` for every genuine election, in every state (`open`, `closed`, `finalized`).

| Result | Meaning | Action |
|---|---|---|
| `200` everywhere | Derivation unchanged for all checked elections | Gate G5 passes |
| `401` for an election the operator knows is genuine | Manifest derivation drift (or a mismatched access file; re-check the file first) | **STOP. Do not deploy.** Keep the report; the binding must be relaxed or migrated in a follow-up change. This is why the gate exists. |
| `500`/other | Data or storage problem | Stop and investigate |

Elections whose secrets the operator does not hold cannot be checked; list them
in the deployment log as unverified. For finalized elections the public archive,
results and anchor routes do not use organizer credentials and are unaffected.

---

## 5. Existing-data dispositions (read `Q1`–`Q5` output)

Counts recorded in the last staging qualification (2026-11-24): 11 elections,
6 ballots. Treat those as stale; use the inspection output.

| Query | Row means | Required action |
|---|---|---|
| **Q1** | A capability exists on a persisted election that was not opened from that capability's own frozen draft. Either an id squatted before the fix, or a test seed with no draft. | The patched backend already refuses the capability (`401`). No emergency action. Review the id with the operator's own records; **do not delete anything from `elections` or `ballots`.** Optional cleanup of the squatter's draft, slots, invitations, enrolled credentials and capability rows is a manual database write: stop the service, back up, delete only that election id's rows in those tables, restart. Do it only after a human has reviewed the row. |
| **Q2** `frozen_enrolled_count` ≠ `enrolled_rows` and state `ENROLLMENT_OPEN` | A freeze failed part-way and a voter enrolled afterwards (the AUDIT-02b defect). The freeze retry will now return `500 frozen_registry_inconsistent` instead of silently excluding that voter. | The election must not be left stuck. Because the state is still `ENROLLMENT_OPEN`, the stored registry was never published (`enrollment-info` exposes it only when `REGISTRY_FROZEN`) and no `elections` row or ballot refers to it. The stale `frozen_registries` row for that one election id is the defect. After a backup, with the service stopped, and after confirming that no `elections` row exists for the id, remove that single row; the organizer can then freeze again and every acknowledged voter is included. The exact statement is intentionally not shipped as a script; the operator writes and reviews it. |
| **Q2** counts equal, state `ENROLLMENT_OPEN` | A freeze persisted its registry but did not complete. | No data change. After the deploy, enrollment is refused for it and the organizer's next freeze completes. |
| **Q3** | A draft without a capability whose id also has a persisted election (not frozen). | Informational; expected empty. Review any row. |
| **Q4** | `schema_version` | Must be `7`. |
| **Q5** | Provenance inventory. `admin_import` rows are the ids that were squattable before the fix. | Compare against the operator's own list of admin-imported elections. A capability that coexists with an imported election's id and *passes* Q1 is indistinguishable by SQL from a genuine self-service election; the inventory comparison is the control for that case. |

Limitations (be explicit in the log): `Q1` checks byte-level registry and
candidate binding. A pre-fix squat that had been carried all the way to a frozen
draft reproducing every public field of an imported election could not be told
apart from a genuine one by SQL alone. This requires the squat to predate the
fix and the imported election to have a self-service-shaped manifest; staging's
admin imports are legacy elections. The inventory comparison above is the
mitigation.

---

## 6. Deploy

Preconditions: gates G1–G7. Prefer a quiet window. A restart is safe for data:
ballots are idempotent by receipt id, and the in-memory rate map and verified
results cache are simply rebuilt.

```bash
B=/opt/private-ballot-hosted
TS=$(date -u +%Y%m%dT%H%M%SZ)
sudo install -o root -g root -m 0755 /opt/private-ballot-hosted/source/target/release/private-ballot-hosted $B/private-ballot-hosted.new
sha256sum $B/private-ballot-hosted.new $B/private-ballot-hosted      # record both
sudo systemctl stop private-ballot-hosted                             # graceful (SIGTERM)
sudo mv $B/private-ballot-hosted      $B/private-ballot-hosted.prev-$TS
sudo mv $B/private-ballot-hosted.new  $B/private-ballot-hosted
sudo systemctl start private-ballot-hosted
sleep 2; bash /opt/private-ballot-hosted/source/deploy/staging/health-check.sh
journalctl -u private-ballot-hosted --since "5 min ago" | tail -n 20     # method/path/status only
```

Do **not** restart `cloudflared` or change the Worker, the env file, tokens or
the transport authority key as part of this deployment.

---

## 7. Staging smoke tests (synthetic elections only)

Use a throwaway election id such as `audit-smoke-<date>` created through the
normal UI or API with a throwaway organizer secret. Never use a real election
for write tests.

| # | Action | Expected |
|---|---|---|
| 1 | `/health`, `/api/v1/status` through the edge | `200` |
| 2 | `/api/v1/admin/elections/import` through the edge | `404` (unchanged) |
| 3 | Create a new self-service election | `201` |
| 4 | Create with the id of an **existing** election | `409` (nothing written) |
| 5 | Full lifecycle on the throwaway election: open enrollment, invite, enroll, freeze, open voting | each step succeeds; enrollment after freeze `409` |
| 6 | Submit an undecodable ballot to the throwaway election | `422`, fast and independent of ballot count |
| 7 | Submit one valid ballot, retry the same receipt, then a re-vote with another receipt | `201`, `200` (replay), `409` duplicate nullifier |
| 8 | A pre-existing genuine organizer reads their election | `200` |
| 9 | A finalized election: `archive` hash and `results` | byte-identical to values recorded before the deploy |
| 10 | `node hosted-web/scripts/verify-deployed-headers.mjs` against staging | passes; Universe iframe headers unchanged |

Record the response codes. Any unexpected result triggers §8.

---

## 8. Rollback

**Triggers:** health check fails; any genuine organizer receives `401`; unexpected
`5xx` or `frozen_registry_inconsistent` on a genuine election; a smoke test in §7
fails; the operator is unsure.

```bash
B=/opt/private-ballot-hosted
sudo systemctl stop private-ballot-hosted
sudo mv $B/private-ballot-hosted        $B/private-ballot-hosted.rejected-$(date -u +%Y%m%dT%H%M%SZ)
sudo mv $B/private-ballot-hosted.prev-<TS> $B/private-ballot-hosted
sha256sum $B/private-ballot-hosted      # must equal the hash recorded before the deploy
sudo systemctl start private-ballot-hosted
bash /opt/private-ballot-hosted/source/deploy/staging/health-check.sh
```

Data: the patched binary writes no new table, column or encoding, and the
previous binary reads every row it wrote, so **no database restore is needed**
for a binary rollback. Restore the pre-deploy backup only if the database itself
is damaged, using the documented "Real restore" procedure and explicit operator
authorization. If a manual cleanup from §5 was performed, keep that backup.

After a rollback, staging again has the pre-fix behaviour for AUDIT-01/03. Record
the reason, treat the next deployment attempt as the priority, and keep the
disclosure considerations in `PR2_INDEPENDENT_REVIEW_2026-12.md` §6 in mind.

---

## 9. Web assets (separate, optional, human with Cloudflare access)

The only web change is explanatory text in `hosted-web/src/guide.ts`. It needs
`npm ci && npm run build` (which runs `tsc` and needs the generated WASM
bindings) and `npx wrangler deploy` from `hosted-web/`. The Worker source and
configuration are unchanged, so the COEP/CORP/CSP and Tari Universe iframe
headers must be unchanged; confirm with `verify-deployed-headers.mjs`. This
step can be done later without affecting the backend fixes.

---

## 10. What this deployment does not fix

AUDIT-04 (shared rate buckets), AUDIT-05 (quadratic valid-ballot intake),
AUDIT-06/07/10 (hosted privacy), AUDIT-08/09 remain open. In particular, after
this deploy a junk-but-decodable ballot with an invalid proof still costs one
proof verification while holding the process-wide lock (about 22 ms at ring 1024
on the review host). See `REMAINING_RISKS_ENGINEERING_PLAN_2026-12.md`.
Do not describe staging as "private from the operator" or "hardened" after this
deploy; the corrected privacy text is in `docs/hosted/PRIVACY_DISCLOSURE.md`.
