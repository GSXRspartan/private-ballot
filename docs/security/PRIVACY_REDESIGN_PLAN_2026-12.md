# Versioned Privacy Redesign Plan — AUDIT-06 / AUDIT-07 / AUDIT-10

**Design plan only.** No protocol, proof, archive or API format is changed by
this document or by PR #2. Nothing here should be read as a claim that Hosted
Mode is, or will become, private from its operator. Observer-by-observer facts
are in `AUDIT_REMEDIATION_REVIEW_2026-12.md` §3; this plan decides what to do
about them and in what order.

## 1. What Hosted Mode guarantees today

* **Anonymous eligibility** among the enrolled registry (Triptych ring membership), with one counted ballot per enrolled credential per election.
* **Public approval ballots.** The choice is readable in the ballot package; the Desktop archive also publishes plaintext choices. The protocol's privacy goal is *unlinkability of a choice to a voter*, not secrecy of choices.
* In Hosted Mode the connection that carries a ballot is terminated by Cloudflare and then the operator. Both can see **IP + time + plaintext choice** together, so unlinkability holds only against parties that do not see the submitting connection. Header stripping at the Worker changes what the origin receives; it cannot change what Cloudflare itself sees.

## 2. Two constraints that shape every option

**C1 — Server-delivered code cannot defend against the server.** The operator
serves the voting JavaScript and the voter registry. A malicious operator can
ship a page that leaks the credential or the choice, or a forked registry (AUDIT-07).
Anything built purely on server-delivered JavaScript can at best protect
against an *honest-but-curious* operator or a *split* of trust between
independent parties. Protection from a malicious operator needs verifiable
client delivery (pinned and independently published bundle hash, or a signed
client) or the Desktop application.

**C2 — Encrypting the ballot is not enough while archives publish per-ballot
plaintext in acceptance order.** Cloudflare sees `(IP, time, ciphertext)`. If
the election later publishes each decrypted choice, or the archive keeps
acceptance order, anyone holding the edge log can match ciphertext or order to
the published plaintext and recover `IP → choice`. A confidentiality design is
effective only if (a) decryption is **tally-only** (homomorphic aggregate or
verifiable mixing, never per-ballot plaintext) **and** (b) archive order is
canonical, or transport is unlinkable to the network identity.

## 3. Tracks

Ordered by risk and by how much of the guarantee they change. Each track is an
independent work item; later tracks do not require earlier ones, but the early
ones are cheap and should not wait for the large ones.

### T1 — Metadata hygiene, no protocol change (small, recommended first)

| Item | Finding | Change |
|---|---|---|
| Request padding | AUDIT-10 | The voting page pads the JSON ballot request to a fixed bucket (for example the next 4 KiB, below the 32 KiB limit) using a field the backend already ignores. Defeats size-based inference by an on-path observer only; it does nothing against Cloudflare or the operator. |
| Registry plausibility | AUDIT-07 (partial) | The page shows the ring size and a short fingerprint of the manifest hash, requires the voter's **own public key to be present** in the ring, and refuses a ring below a stated floor. Detects crude substitution; a careful operator can still serve a forked ring that contains the voter's key plus decoys. |
| Worker header hygiene | AUDIT-06 (partial) | Strip `cf-connecting-ip`, `x-forwarded-for`, `x-real-ip`, `true-client-ip` before proxying. Reduces IP exposure in origin logs and application code. **Does not make ballots anonymous from Cloudflare.** |
| Receipts and logs | AUDIT-08 | Stop returning `seq` in receipts; log route templates instead of concrete paths. |

Exit criteria: tests that fix the padded size across choices and counts; a
hosted-web test for the own-key and floor checks; a Worker test for the
stripped headers; no change to canonical bytes, proofs or archives.

### T2 — Split-trust transport (no cryptographic change)

Goal: restore Desktop-like unlinkability — the operator sees choices but not
network identity; the relay sees network identity but not choices.

* **Oblivious HTTP (RFC 9458)** between the browser and the backend through a relay operated by a party **independent of the operator**. A relay operated by the same party that runs the gateway, or by Cloudflare while Cloudflare also fronts the gateway, adds nothing: the independence is the whole property. Whether any particular relay offering fits this deployment is **unverified** and must be established before design work.
* **Tor onion service** for the public plane for voters who use Tor Browser; no client code change, but excludes ordinary browsers.
* Cost: HPKE in the browser (WASM or audited JS), authentic key-config distribution (served by the operator, so C1 applies: it protects against a curious operator and a curious relay, not a malicious operator), timing and volume metadata remain, and the gateway still sees plaintext choices.

Exit criteria: a written statement of what relay, gateway and operator can each
observe; a deployed relay run by a different party; a test that the origin
receives no client network identifier; a documented fallback when the relay is
down (fail closed; never silently fall back to the direct path).

### T3 — Authentic election identity for voters (AUDIT-07)

Options, cheapest first. Each gives the voter a value the operator cannot
choose:

1. Organizer publishes the manifest hash or registry commitment in a second channel after freezing; the page asks the voter to confirm it.
2. Organizer-signed statement: a signing key derived from the organizer secret, public key carried in the invitation (which is delivered outside the operator's control), and a signature over the manifest hash checked by the page. Needs design review of key derivation and revocation.
3. Public anchor of the frozen manifest hash before voting opens (extends the Ootle anchor template or uses a separate transparency log). Heaviest: fee, template/ABI and deployment-registry changes.
4. Independent witnesses or mirrors that fetch and countersign the package hash.

Exit criteria: a test with a substituted registry that the page rejects when
the out-of-band value is supplied; documentation that, without it, the page
cannot detect substitution.

### T4 — Confidential ballots (new protocol version; large)

Only worth starting if the owner decides that Hosted Mode must be private from
Cloudflare and the operator for choices, and C1 is addressed. Design sketch:

* Ballot carries an encryption of the approval vector to an election key, with validity proofs (each entry is 0 or 1; the count respects the manifest's approval limits) and the existing Triptych membership proof bound to the ciphertext.
* Tally by **homomorphic aggregation** with threshold decryption of the aggregate only, or a **verifiable shuffle**. Never decrypt individual ballots (C2).
* Canonical archive order (for example by envelope hash), not acceptance order.
* Trustees and a key ceremony: privacy then depends on a threshold of trustees not colluding, and anyone who later obtains enough trustee keys can decrypt every stored ballot.

Versioned components that must change together (each is part of a hash or
signed identity today, so a change is a new version, never an edit):

| Component | Versioning rule |
|---|---|
| `BallotConfidentialityV1` | New variant committed in the manifest; the proof statement already includes `ballot_confidentiality_id`, so statements for old and new modes cannot be confused |
| Proof suite id | New suite for the ciphertext-bound statement |
| Ballot package schema | New schema/version; old parsers must reject it |
| Archive manifest and catalog | New version with canonical ordering, ciphertexts, decryption proofs |
| Anchor payload and template | New payload version; template/ABI change goes through the deployment registry |
| Hosted API and WASM | Versioned endpoints; WASM prover and verifier updated together |
| Desktop verifier and `tools/independent_vector_verifier.py` | Dispatch on (suite, confidentiality, archive version); keep verifying v1 forever |
| Test vectors | Add golden vectors **before** implementation |
| SQLite | Additive columns/tables; a schema bump to 8 requires updating `deploy/staging/schema-versions.sh` and a reviewed recovery qualification |

### T5 — Verifiable client delivery (C1)

Publish the bundle hash and a reproducible build recipe; ship the client as
something whose hash the voter or an independent monitor can check (pinned hash,
signed update, extension or Desktop). Without T5, T2–T4 protect against a
curious operator only.

## 4. Compatibility and migration rules (any track that changes bytes)

1. Opt-in per election, committed in the manifest so an operator cannot downgrade an election silently; the UI states the mode in plain words before first use.
2. No in-place conversion of an in-flight election. Existing elections stay public approval ballots and remain verifiable by the existing code paths indefinitely.
3. Verifiers dispatch on explicit identifiers and fail closed on unknown ones.
4. Backward-readable storage: the previous binary must keep reading existing rows; rollbacks must remain a binary swap.
5. Every new byte format starts with vectors and an independent second verifier.

## 5. Decisions required from the owner

1. **Threat model target.** Honest-but-curious operator and relay, or malicious operator? The second implies T5 or Desktop-only.
2. **Is "unlinkable but not secret" acceptable** (matches the Desktop model and needs only T1–T3), or must choices be secret from Cloudflare and the operator (needs T4, trustees, and canonical archive order)?
3. **Who may be the independent relay / trustees**, and what legal or operational commitments they will make.
4. **Whether Hosted Mode may host binding or contested votes** before T2/T3. Current guidance: no; it is a non-binding pilot.
5. **Budget and ordering.** Recommended order: T1 now; T3 option 1 and the T2 relay decision next; T4 and T5 only after decisions 1–3.

## 6. What must not be claimed until each track is done

* "Cloudflare cannot see your vote": false until T4 (or false in effect until T2 with an independent relay, for the IP link).
* "The operator cannot link you to your choice": false today.
* "Removing forwarded IP headers makes ballots anonymous from Cloudflare": false at every stage; Cloudflare terminates the connection.
* "Voters verify the registry": false until T3 provides an authentic value to compare against.
