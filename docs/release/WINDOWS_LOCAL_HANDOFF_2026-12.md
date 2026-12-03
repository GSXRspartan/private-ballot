# Windows PowerShell handoff: staging qualification (run locally)

Status: documentation only, prepared 2026-12-03 from a cloud session. **None of these commands has been run.** The cloud session had no access to the VPS, staging data, Cloudflare or any wallet. Companion: `docs/release/RELEASE_INTEGRATION_PLAN_2026-12.md`.

## Rules
* No merge, no deploy, no Mainnet transaction, no `wrangler tail`, no load test, no writes to a live election.
* Never paste, print or commit secret values (organizer secrets, `ORIGIN_TOKEN`, `PRIVATE_BALLOT_HOSTED_ORIGIN_TOKEN`, wallet material). Record only PASS/FAIL, SHAs, hashes and counts. Pass secrets to `curl` from files (`-H @file`), not on the command line.
* Do not log voter IPs or client pseudonyms.
* STOP means stop and report; do not continue to the next step.

## About paths
* Local paths: use your own checkout (below `<LOCAL_REPO>`; the earlier plan named `D:\PrivateBallot-Dev`, verify it).
* **VPS paths are copied from `docs/security/STAGING_DEPLOYMENT_PLAN_2026-12.md` (on branch `ccr-6b821aab-1c1idz` until PR #2 merges) and are NOT VERIFIED.** Confirm each on the VPS before use (`ls`, `systemctl cat`). Assumed layout: binary `/opt/private-ballot-hosted/private-ballot-hosted`, source checkout `/opt/private-ballot-hosted/source`, database `/var/lib/private-ballot-hosted/hosted.sqlite3`, backups `/var/lib/private-ballot-hosted/backups/`, unit `private-ballot-hosted`, backend binds `127.0.0.1:8788/8789`.
* Repo paths that exist: `deploy/staging/{backup.sh,restore-verify.sh,health-check.sh,schema-versions.sh}`, `deploy/private-ballot-hosted.service`, `deploy/hosted.env.example`, `hosted-web/scripts/verify-deployed-headers.mjs`, `hosted-web/wrangler.toml`. `deploy/staging/audit-2026-12-inspect.sql` exists only on the PR #2 branch until it is merged.
* `<VPS>` = your existing SSH host alias. `<SHA>` = the exact reviewed commit being deployed. Commands starting `ssh <VPS> "..."` run on the VPS; escape quotes as needed in PowerShell, or open an SSH session and run the bash lines there.

## 0. Preconditions (local)
```powershell
cd <LOCAL_REPO>
git fetch origin
git rev-parse origin/ccr-6bfbf944-u41kav   # PR #3 head; reviewed value f9894a5...
git rev-parse origin/ccr-6b821aab-1c1idz   # PR #2 head; reviewed value dbcdaf2...
git rev-parse origin/feat/desktop-universe-qualification  # reviewed value df0820c...
```
STOP if a head differs from what was reviewed. A moved head needs re-review and its own green CI.

## 1. Fresh integrity-checked backup (before every staging deployment)
On the VPS, from the source checkout:
```bash
sudo bash /opt/private-ballot-hosted/source/deploy/staging/backup.sh
# note the printed backup path <new-backup>
sudo bash /opt/private-ballot-hosted/source/deploy/staging/restore-verify.sh \
  /var/lib/private-ballot-hosted/backups/<new-backup>.sqlite3
sha256sum /var/lib/private-ballot-hosted/backups/<new-backup>.sqlite3     # record
```
`backup.sh` uses SQLite's online backup, checks `integrity_check` and the schema allowlist, and deletes the file if verification fails. `restore-verify.sh` works on a temporary copy and never touches the live database.
STOP if either exits non-zero, integrity_check != ok, or schema_version != 7. Never copy the live `-wal`/`-shm` files by hand. Keep this backup until the deployment is accepted.

## 2. Backend provenance and single-process status (read-only)
```bash
systemctl show private-ballot-hosted -p ActiveState,SubState,MainPID,NRestarts,ExecMainStartTimestamp,FragmentPath
systemctl cat private-ballot-hosted | grep -c ExecStart                 # expect 1
pgrep -c -f private-ballot-hosted                                       # expect exactly 1
ss -ltnp | grep -E ':(8788|8789)\b'                                     # one pid, 127.0.0.1 only
sudo lsof /var/lib/private-ballot-hosted/hosted.sqlite3 | awk 'NR>1{print $2}' | sort -u   # only MainPID
sha256sum /opt/private-ballot-hosted/private-ballot-hosted              # record
git -C /opt/private-ballot-hosted/source rev-parse HEAD                 # which commit was built last
diff <(systemctl cat private-ballot-hosted) /opt/private-ballot-hosted/source/deploy/private-ballot-hosted.service   # review differences (the unit on disk has a header comment)
```
STOP if the process count != 1, a second pid has the database open, `NRestarts` is climbing, or the deployed commit is unknown. The deployed binary's source commit cannot be proven from the binary alone (commits are unsigned); record the build host's checkout SHA and the binary hash.

## 3. Exact-SHA build provenance (for stages C and E)
```bash
cd /opt/private-ballot-hosted/source
git fetch origin <BRANCH_OR_MERGE_COMMIT_REF>
git checkout --detach <SHA>
test "$(git rev-parse HEAD)" = "<SHA>" && echo "SHA matches"
git status --porcelain                          # must print nothing
rustc -Vv                                       # expect rustc 1.97.1 (8bab26f4f 2026-07-14)
sha256sum Cargo.lock                            # expect 702facadf81825e4d5ad0c5107dffd567a1bcd012a2ae782c8abca74ec580bbf (re-check: valid for the PR #2 era lockfile)
cargo build --release --locked -p tari-cc-private-ballot-hosted --bin private-ballot-hosted
sha256sum target/release/private-ballot-hosted | tee ~/pb-deploy-$(date -u +%Y%m%d).new.sha
```
STOP if the SHA does not match, the tree is dirty, the toolchain or lockfile hash differs, or CI is not green on `<SHA>`.

## 4. Historical organizer compatibility gate (HARD GATE)
Use a RESTORED COPY of the step 1 backup with the NEW binary from step 3, on scratch ports and a scratch DB path, loopback only, never the live database path or ports 8788/8789. Follow `docs/security/STAGING_DEPLOYMENT_PLAN_2026-12.md` section 4 exactly (including the Q1-Q5 inspection with `deploy/staging/audit-2026-12-inspect.sql` against a private copy opened `immutable=1`). For every organizer access file you hold, make the organizer-authenticated request for its election using a header file.
* Expect HTTP 200 for every legitimate organizer.
* Expect HTTP 401 for wrong or other-election secrets.
**ANY 401 for a legitimate organizer is a HARD STOP.** Do not deploy. Report election ids only. Delete the copy and stop the scratch process afterwards. Do not mark this passed without the actual results.

## 5. Origin-token consistency (behavioural, values never revealed)
```powershell
curl.exe -s -o NUL -w "%{http_code}`n" https://<STAGING_HOST>/api/v1/status        # expect 200
```
```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8788/api/v1/status        # on the VPS, no token header: expect 401
```
200 via the edge and 401 directly means the tokens match and the origin enforces. Direct 200 means the origin token is UNSET (unauthenticated origin, per-client limiter inert): STOP. Edge 401 means mismatch: STOP.

## 6. Rate-limit drill (loopback, scratch instance only)
On the step 4 scratch instance (token set through its env file, not argv), send a few requests with synthetic `x-private-ballot-client` values. Confirm that distinct synthetic ids get independent buckets and that a missing or unparseable id falls back to the election-wide limit (never unlimited). Synthetic values only; do not run against live staging or load-test. Optional capped two-network check of real Worker forwarding needs an explicit human decision; otherwise leave it NOT VERIFIED.

## 7. Deployment (stages C and E; only after steps 0-5 passed)
```bash
B=/opt/private-ballot-hosted
TS=$(date -u +%Y%m%dT%H%M%SZ)
sudo install -o root -g root -m 0755 $B/source/target/release/private-ballot-hosted $B/private-ballot-hosted.new
sha256sum $B/private-ballot-hosted.new $B/private-ballot-hosted      # record both
sudo systemctl stop private-ballot-hosted
sudo mv $B/private-ballot-hosted      $B/private-ballot-hosted.prev-$TS
sudo mv $B/private-ballot-hosted.new  $B/private-ballot-hosted
sudo systemctl start private-ballot-hosted
sleep 2; bash $B/source/deploy/staging/health-check.sh
journalctl -u private-ballot-hosted --since "5 min ago" | tail -n 20      # method/path/status only
```
Do not restart `cloudflared` or change the env file, tokens or transport authority key. Stage E additionally deploys the Worker (`hosted-web/wrangler.toml`; secret `ORIGIN_TOKEN` is set with `wrangler secret put` and cannot be read back). Record the previous Worker version before deploying (`wrangler deployments list`). Deploy backend first, Worker second. Repeat step 5 and step 4 with the E binary.

## 8. Smoke tests (synthetic election only, e.g. `audit-smoke-<date>`)
| # | Action | Expected |
|---|---|---|
| 1 | `/health`, `/api/v1/status` through the edge | 200 |
| 2 | `/api/v1/admin/elections/import` through the edge | 404 (unchanged) |
| 3 | Create a self-service election | 201 |
| 4 | Create with the id of an existing election | 409 (nothing written) |
| 5 | Open enrollment, invite, enroll, freeze, open voting | each succeeds; enrollment after freeze 409 |
| 6 | Submit an undecodable ballot | 422, fast |
| 7 | One valid ballot, same receipt retried, then a re-vote with another receipt | 201, 200 (replay), 409 duplicate nullifier |
| 8 | A pre-existing genuine organizer reads their election | 200 |
| 9 | A finalized election: archive hash and results | byte-identical to values recorded before the deploy |
| 10 | `node hosted-web/scripts/verify-deployed-headers.mjs` against staging | passes |
| 11 (stage E) | Close a synthetic election while a ballot is submitted | requests serialize, no 5xx |
Any unexpected result triggers rollback.

## 9. Rollback
Triggers: health check fails; any genuine organizer gets 401; unexpected 5xx or `frozen_registry_inconsistent`; a smoke test fails; unsure.
```bash
B=/opt/private-ballot-hosted
sudo systemctl stop private-ballot-hosted
sudo mv $B/private-ballot-hosted $B/private-ballot-hosted.rejected-$(date -u +%Y%m%dT%H%M%SZ)
sudo mv $B/private-ballot-hosted.prev-<TS> $B/private-ballot-hosted
sha256sum $B/private-ballot-hosted      # must equal the hash recorded before the deploy
sudo systemctl start private-ballot-hosted
bash $B/source/deploy/staging/health-check.sh
```
Worker (stage E): `wrangler rollback` to the version recorded before deploying. No schema change, so no database restore is needed for a binary rollback; restore the backup only if the database itself is damaged and with explicit operator authorization (see the "Real restore" procedure in `docs/hosted/OPERATIONS.md`; verify it in your checkout).

## 10. Report back (no secrets)
Backup path and sha256; built SHA vs target; binary hash before/after; process count; `NRestarts`; step 4 results per election id (200/401 counts); step 5 codes; smoke test codes; any STOP.
