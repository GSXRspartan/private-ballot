# Hosted Mode Threat Model (Phase 9)

Hosted/Web Mode is a **different privacy profile**, not an anonymous mode. It is easier to adopt (zero-install, browser-accessible) at the cost of network-metadata privacy.

## Actors

| Actor | Capability | Assumption |
|---|---|---|
| Voter browser | Creates ballot envelopes, Triptych proofs | Trusted for the voter's own secrets |
| Cloudflare (edge + Tunnel) | TLS terminator, WAF, rate limiting, caching, runs the Worker | Observes connection metadata (IP, timing, request sizes) **and the plaintext ballot choice** in the same request: hosted manifests use public (unencrypted) approval ballots, and Cloudflare terminates TLS. Trusted for ballot secrecy in Hosted Mode (corrected 2026-12, see `docs/security/AUDIT_REMEDIATION_REVIEW_2026-12.md`) |
| Hosted frontend (static/Worker) | Delivers UI + WASM | Untrusted for secrecy; all sensitive ops run in the browser |
| VPS backend (`private-ballot-hosted`) | Verifies and stores ballot packages, serves packages, Ootle adapter | Reads the plaintext choice (it tallies from it) and serves the voting JavaScript and the voter registry. May be malicious toward integrity (caught by archive verification) but is **trusted for ballot secrecy** in Hosted Mode |
| VPS operator | Controls the VPS + Ootle wallet/indexer | May be curious/malicious; backend verification must catch invalid envelopes |
| Ootle wallet/indexer | Anchor publication, receipt reads | Trusted for finality only when receipts verify; indexer reads are verified (`IndexerTrust::Verify` posture) |
| Election organizer | Defines election, publishes packages | May be malicious toward voters; clients verify election binding independently |
| Network observer | Sees Cloudflare edge traffic | Sees HTTPS metadata, not Tor-level anonymity |
| Malicious client | Submits arbitrary envelopes | Backend independently verifies all cryptographic/election invariants |
| Malicious backend | Alters/replays envelopes | Browser clients verify receipts, tallies, and anchors independently |
| Malicious organizer / backend | Equivocates election packages (e.g. serves one voter a different voter list) | Package hashes/registry binding detect equivocation **only when compared with an independently obtained value**. The hosted voting page currently checks the served registry only against the commitment in the same server response, so a targeted per-voter substitution is not detected by the page (2026-12 audit AUDIT-07). Compare the manifest hash with one published out of band. |

## Core principles

1. **Corrected (2026-12):** the hosted backend never needs voter *secrets*, but it does read ballot *choices*: hosted elections use `BallotConfidentialityV1::Public`, so the package contains the plaintext selection and the backend decodes it to verify and tally. There is no confidential (encrypted-choice) ballot mode today.
2. **Sensitive operations run in the browser where technically possible** (proof generation, nullifier construction, envelope creation) — see `BROWSER_PORTABILITY.md`. Secrets never leave the browser to “avoid a WASM port.”
3. **Content privacy ≠ network-metadata privacy.** The cryptography (Triptych, nullifiers, deterministc tally, verifiable anchors) hides *which enrolled credential* cast a ballot; it does not encrypt the choice, so ballot secrecy in Hosted Mode depends on the parties that see the submitting connection (Cloudflare, the operator) not linking it to the plaintext choice. It does **not** provide network anonymity: Cloudflare/VPS may observe timing and IP-derived metadata. Desktop/Tor Mode provides stronger network anonymity; Hosted Mode explicitly trades it for accessibility.
4. **Hosted Mode is not anonymous** and must never be marketed as “equally anonymous.” The UI must disclose the tradeoff before first use (see `docs/architecture/DUAL_MODE_ARCHITECTURE.md`).

## Content privacy (preserved)

- Voter credentials, Triptych witness material, wallet keys.
- Which enrolled credential cast a given ballot (Triptych ring anonymity) —
  against parties that do not also observe the submitting connection.
- **Not preserved: ballot choices against Cloudflare and the hosted operator.**
  The choice travels in readable form inside the HTTPS request they terminate,
  next to the client IP and timing. Request size can also differ between
  choices (hosted requests are not padded). See
  `docs/security/AUDIT_REMEDIATION_REVIEW_2026-12.md` §3.
- Enforced by: browser-side cryptography (secrets never leave the browser), canonical ballot packages (`docs/hosted/HOSTED_API_V1.md`), no-secret logging rules, and a storage model that stores no voter secret (`docs/hosted/HOSTED_STORAGE_MODEL.md`). Stored packages contain the plaintext choice by design (public approval ballots).
- Verified by: archive verification + anchor verification, both client-runnable.

## Network-metadata privacy (weakened — disclosed)

- IP address (as seen by Cloudflare), connection timing, request sizes, access patterns.
- Mitigations available (rate limiting, no-cache on ballots/receipts, graceful degradation) do not restore Tor anonymity. A user who needs network anonymity must use Desktop/Tor Mode.

## What the backend can do (and how it is caught)

| Backend attack | Detection |
|---|---|
| Accept an invalid ballot envelope | Independent cryptographic verification (Stage 2) — the backend itself must reject invalid envelopes; clients additionally verify tallies/archives |
| Silently alter voter intent | Envelope is signed/encrypted in the browser; alteration breaks verification and receipt binding |
| Bind an election to the wrong template | Deployment registry `CURRENT` check + ABI/hash verification (client-side) |
| Replay / duplicate | Idempotency keys, nullifier uniqueness, append-only semantics (Stage 2) |
| Censor valid ballots | Client receipt + organizer comparison (same as Tor mode) |

## Non-goals

- No anonymous-hosting claim.
- No server-side ballot decryption.
- No Cloudflare-specific cryptography in the domain core (see `CLOUDFLARE_VPS_ARCHITECTURE.md`).
- No production ballot ingestion in Stage 1 (skeleton only).
