-- Read-only inspection for the December 2026 independent audit remediation.
--
-- NEVER run this against the live database file, and do not open the verified
-- backup in place (SQLite creates -shm/-wal sidecars next to a WAL-mode file,
-- even when opened read-only). Work on a private, read-only copy instead:
--
--   WORK="$(mktemp -d)" && chmod 700 "$WORK"
--   cp /var/lib/private-ballot-hosted/backups/<verified>.sqlite3 "$WORK/inspect.sqlite3"
--   chmod 400 "$WORK/inspect.sqlite3"
--   sha256sum "$WORK/inspect.sqlite3" | tee "$WORK/before.sha"
--   sqlite3 -readonly "file:$WORK/inspect.sqlite3?immutable=1" \
--     < deploy/staging/audit-2026-12-inspect.sql
--   sha256sum -c "$WORK/before.sha" && rm -rf "$WORK"
--
-- `immutable=1` makes SQLite ignore the (absent) WAL and refuse writes; it is
-- correct for a copy of a `.backup` file, which is self-contained.
--
-- Every statement is a SELECT. Output contains election ids, states and
-- counts only: no invitation verifiers, organizer verifiers, keys or ballot
-- bytes.
--
-- Interpretation: see docs/security/STAGING_DEPLOYMENT_PLAN_2026-12.md.
-- Q1 cannot recompute the canonical manifest; it checks the byte-level
-- registry/candidate binding only. A capability that passes Q1 can still be
-- refused by the patched backend if the stored manifest differs from a fresh
-- derivation, so the isolated-drill organizer check in the plan is mandatory.

.headers on
.mode column

-- Q1: organizer capabilities that share an id with a persisted election
-- which was NOT opened from that capability's own frozen draft. Any row is a
-- candidate id-squat on an admin-imported election (AUDIT-01). The patched
-- backend already refuses these capabilities; rows still need operator
-- review and removal of the squatted draft/capability.
SELECT o.election_id,
       e.state                    AS election_state,
       d.eligibility_state        AS draft_state,
       (f.election_id IS NULL)    AS frozen_row_missing,
       (d.candidate_cbor <> e.candidate_cbor) AS candidate_mismatch,
       (f.election_id IS NOT NULL
        AND lower(hex(e.registry_cbor)) <> lower(f.registry_cbor_hex)) AS registry_mismatch
FROM organizer_credentials o
JOIN elections e        ON e.id = o.election_id
LEFT JOIN election_drafts d   ON d.election_id = o.election_id
LEFT JOIN frozen_registries f ON f.election_id = o.election_id
WHERE d.election_id IS NULL
   OR d.eligibility_state <> 'REGISTRY_FROZEN'
   OR f.election_id IS NULL
   OR d.candidate_cbor <> e.candidate_cbor
   OR lower(hex(e.registry_cbor)) <> lower(f.registry_cbor_hex);

-- Q2: partially completed freezes or frozen registries that disagree with the
-- enrolled-credential rows (AUDIT-02 / AUDIT-02b). After the patch, elections
-- in ENROLLMENT_OPEN with a frozen row refuse new enrollment; a count
-- mismatch makes the freeze retry fail closed and needs manual review.
SELECT d.election_id,
       d.eligibility_state,
       f.enrolled_count AS frozen_enrolled_count,
       (SELECT COUNT(*) FROM enrolled_credentials c
         WHERE c.election_id = d.election_id) AS enrolled_rows
FROM election_drafts d
JOIN frozen_registries f ON f.election_id = d.election_id
WHERE d.eligibility_state = 'ENROLLMENT_OPEN'
   OR f.enrolled_count <> (SELECT COUNT(*) FROM enrolled_credentials c
                            WHERE c.election_id = d.election_id);

-- Q3: drafts/capabilities created for ids that are also imported elections
-- but where the capability is missing (informational; expected to be empty).
SELECT d.election_id, d.eligibility_state, e.state AS election_state
FROM election_drafts d
JOIN elections e ON e.id = d.election_id
LEFT JOIN organizer_credentials o ON o.election_id = d.election_id
WHERE o.election_id IS NULL
  AND d.eligibility_state <> 'REGISTRY_FROZEN';

-- Q4: schema version (must be exactly 7 for the supported recovery path).
SELECT value AS schema_version FROM meta WHERE key = 'schema_version';

-- Q5: inventory of every persisted election with its provenance, so the
-- operator can compare against their own records of which ids were imported
-- through the admin plane (the only ids that were squattable before the fix)
-- and which were created through the self-service organizer plane.
-- 'self_service_or_capability' cannot distinguish a genuine self-service
-- election from a squat; that is what Q1 is for.
SELECT e.id AS election_id,
       e.state AS election_state,
       CASE WHEN o.election_id IS NOT NULL AND d.election_id IS NOT NULL
                 THEN 'self_service_or_capability'
            WHEN d.election_id IS NOT NULL THEN 'admin_draft'
            WHEN o.election_id IS NOT NULL THEN 'orphan_capability'
            ELSE 'admin_import' END AS provenance
FROM elections e
LEFT JOIN election_drafts d       ON d.election_id = e.id
LEFT JOIN organizer_credentials o ON o.election_id = e.id
ORDER BY e.id;
