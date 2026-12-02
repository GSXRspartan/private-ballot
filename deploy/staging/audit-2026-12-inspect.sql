-- Read-only inspection for the December 2026 independent audit remediation.
--
-- Run ONLY against a verified backup copy opened read-only, never the live
-- database file, e.g.:
--   sqlite3 -readonly "file:/path/to/verified-backup.sqlite3?mode=ro" \
--     < deploy/staging/audit-2026-12-inspect.sql
-- Every statement is a SELECT. Output contains election ids and states only:
-- no invitation verifiers, organizer verifiers, keys or ballot bytes.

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
