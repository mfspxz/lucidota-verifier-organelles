# ADR-001 — Canonical emitter spec, chain-hash preimage, TriPartoken anchor format

Status: ADOPTED by treatment TREATMENT-VERIFIER-ORGANELLES (Zack's ruling,
2026-11-24 18:56 CST, ledger seq 18856). Date: 2026-11-24.
Boundary: this ADR is a specification artifact; the implementations it
governs are TEST-VERIFIED by the treatment's execution runs, not
OPERATIONALLY-VERIFIED (no production system has adopted the emitter yet).

## Context

Zack's ruling: every Lucidota system keeps its own local receipt chain and
anchors checkpoints onto the TriPartoken global ledger; systems hop on and
off at will; the verifier is a composition of six system-agnostic
organelles and is every system's verifier, including Noter's.

Execution on 2026-11-24 proved the gaps are emitter-side, not
verifier-side:

- NTX-103: shipped `noter-auditlog` has no hash chain and no verifier;
  raw truncation is undetectable by shipped code (0 of N+1).
- NTX-102: the adversarial verifier rejects all 5 Noter dev-loop receipt
  sets on full-send lane-shape checks (binding / status vocabulary /
  commit / test attestation) while the envelope signatures pass 5/5.
  Those checks are *policy*, hardcoded as if they were *verification*.
- IRX-117: 5 organelle manifests claim `manifest_hash_pinned_in_receipts:
  true`; their execution receipts carry no manifest_hash at all (0/5).
- IRX-085: a receipt-contract acceptance demanded literally identical
  receipt hashes across receipts — impossible by design, because the
  chain hash covers per-sealing fields (see Decision 2).

Estate search for this treatment established what "TriPartoken global
ledger" can and cannot mean today, from primary sources:

- **TriPartoken itself is not a ledger.** Per the WO-12 seek report
  (`~/workspace/full-send/projects/tripartoken/SEEK-REPORT.md`, ledger
  17619): TriPartoken is a GO-50 ontology vocabulary term — a three-lane
  tokenization system (FASTLANE / SLOWLANE / DEEPLANE) — "not a coin,
  not a crate, not a product. There is no code, no issuance, and no
  pt-ledger binding." Zack's ruling uses the name for the global
  anchoring layer; no implementation of that layer exists yet.
- **pt-ledger is the estate's real transparency log**
  (`~/workspace/full-send/projects/pt-ledger/WHAT-IT-IS.md`): one writer
  appends Ed25519-signed attestations to its own hash chain and
  periodically publishes a signed Merkle-root checkpoint — the same
  shape as Decision 4's anchor. It lives in a campaign tree under an
  execution gate, so this treatment does not build or execute there.
- Therefore the anchor round-trip proof uses a **stand-in** implementing
  Decision 4 byte-for-byte (the treatment order's own fallback). The
  natural production home for anchors is a pt-ledger attestation
  (subject = system_id, verb = "anchored", object = chain_head,
  evidence_hash = merkle_root) — recorded here as the integration path,
  not executed by this treatment. The anchor format below is written to
  be adoptable unchanged.

## Decision 1 — One envelope, one chain rule

The only receipt envelope is `lucidota-receipt/1` (see
`~/workspace/proof-ledger/RECEIPT-ENVELOPE.md`; new code MUST NOT invent a
second envelope). Canonical fields:

| field | rule |
|---|---|
| `env` | exactly `"lucidota-receipt/1"` |
| `ts` | RFC3339 UTC sealing time (opaque string to verifiers) |
| `actor` | sealing identity (service / device / human id) |
| `claim_id` | the claim the receipt speaks about |
| `status` | `claimed` \| `established` \| `authorized` (the receipt's standing; outcome lives in the payload) |
| `payload` | arbitrary JSON object; MAY carry `manifest_hash`, `commit`, `test_command`, `claimed_exit`, `evidence_paths` — attestation fields are verified when present, and their *requiredness* is policy (Decision 5), never a hardcoded verifier branch |
| `payload_hash` | sha256 over canonical JSON of `payload` |
| `prev_hash` | previous envelope's `seal`, or `"GENESIS"` |
| `sig` | `"HS256:<hex>"`, HMAC-SHA256 over canonical envelope minus `seal` minus `sig`, authority key; algorithm-agile by prefix |
| `seal` | sha256 over canonical envelope minus `seal` (covers `sig`) |

Canonical JSON is the PL contract: UTF-8 raw, keys sorted by codepoint,
compact separators, no floats anywhere, integers within i64 range.

**The chain rule (applies to every chained record, envelope or not):**
a chained record is a JSON object carrying `prev_hash` and `seal`, where
`seal = sha256(canonical(record minus seal))` and each record's
`prev_hash` equals the previous record's `seal` (first record:
`"GENESIS"`). Envelopes satisfy this rule; so does the Noter auditlog
chain export (Decision 6). One rule, every system — this is what lets a
single hash-chain organelle verify all of them unchanged.

## Decision 2 — Chain-hash preimage and the determinism definition (closes IRX-085)

The chain-hash (`seal`) preimage is the canonical record **minus only the
`seal` field itself**. It therefore covers per-sealing facts: `ts`,
`actor`, `claim_id`, `sig`, `prev_hash`, and `payload_hash`. Two sealings
of the same payload at different times — or by different actors — have
different seals *by design*: the seal is a **linkage hash**, identifying
one sealing event in one chain position.

Determinism is defined where it actually holds:

- `payload_hash` is deterministic: same payload ⇒ same hash, always.
  Payload equivalence of two receipts is `claim_id` + `payload_hash`
  equality. **Seal equality is never an equivalence relation and must
  never appear as an acceptance criterion.**
- Verification is deterministic: same bytes + same key + same policy ⇒
  same verdict, always.
- Seal *uniqueness* per sealing event is a feature (it is what makes
  insertion, reordering, and splicing detectable), not a defect.

Any acceptance text demanding identical seals/hashes across distinct
receipts is spec drift and is to be corrected to the payload-equivalence
definition above, never satisfied by faking deterministic seals (e.g. by
dropping `ts` or the receipt identity from the preimage — that would
destroy splice detection).

## Decision 3 — The verifier is six organelles, policy is data

The verifier is a composition of six system-agnostic organelles:

1. **envelope-parse** — structural validity: envelope version, required
   fields, status vocabulary, canonical-JSON rules (no floats, i64
   range), `payload_hash` recomputation.
2. **hash-chain** — the Decision-1 chain rule over any chained records.
3. **signature** — `sig` verification, dispatching on the `ALG:` prefix;
   key injected by the caller (never hardcoded, never logged).
4. **manifest-pin** — a receipt that claims a manifest pin must carry
   `manifest_hash`, and it must equal sha256 of the manifest's bytes.
   A pin claim with no hash, or a hash that does not match, FAILS.
5. **anchor-check** — recomputes chain head + Merkle root + count from
   the local chain and compares them to an anchor record (Decision 4).
   Any mismatch FAILS, naming the field(s) that differ.
6. **grant-policy** — evaluates a *policy document* (JSON) against the
   receipts: required payload fields, attestation modes
   (`required` \| `if-present` \| `forbidden`) for `commit` /
   `test_command` / `evidence_paths`, actor-vs-worker separation,
   capability grants. Lane-shape rules (full-send wave/lane binding,
   `done|failed|blocked` payload status) are one policy document among
   many — they are NOT verification and must never again be hardcoded
   into a verifier as if they were.

No organelle contains a branch on which system produced the input. The
same binary verifies Noter receipts, factory lane receipts, and any
future system's receipts; systems differ only in the policy document and
the anchor records they present.

## Decision 4 — Anchor record format (TriPartoken global ledger)

An anchor is a commitment, never a payload. One anchor record:

```json
{
  "anchor": "lucidota-anchor/1",
  "seq": 7,
  "system_id": "noter",
  "key_id": "d452a6b7bdefd1ac",
  "manifest_hash": "<sha256 of the system's manifest bytes>",
  "chain_head": "<seal of the last local record>",
  "merkle_root": "<sha256 Merkle root over the local records' seals>",
  "count": 128,
  "ts": "RFC3339 UTC",
  "prev_anchor_hash": "<anchor_hash of the previous anchor in the global ledger>",
  "anchor_hash": "<sha256 over canonical record minus anchor_hash>"
}
```

- The global ledger is itself a chain of anchor records under the same
  chain rule shape (`prev_anchor_hash` / `anchor_hash`), so the anchor
  organelle verifies the ledger with the same machinery.
- `merkle_root`: leaves are the local records' seals (hex-decoded);
  parent = sha256(left ‖ right); an odd leaf is promoted unchanged;
  the empty chain's root is sha256 of the empty string.
- Key ids only. No key material, no payloads, no record contents ever
  appear in an anchor.

## Decision 5 — Join / leave semantics (hop on / hop off)

- **Hop on:** a system registers `system_id` + manifest (whose sha256
  becomes its pinned `manifest_hash`) + public key id + capability grant
  with the ledger operator, then begins appending anchors. Registration
  is recorded as the system's first anchor with `count: 0` and
  `chain_head: "GENESIS"`.
- **While on:** the system anchors checkpoints at its own cadence. Its
  internal operation never depends on ledger availability; anchoring is
  asynchronous and retryable.
- **Hop off:** the system simply stops anchoring. No deregistration
  ritual, no history rewrite. Everything anchored while present remains
  verifiable forever: an exported anchor record + the local chain export
  verify standalone, with no ledger access (anchor-check organelle,
  exported-anchor mode).
- **Rejoin:** the system resumes anchoring from its current chain head;
  the gap is visible as anchor `ts`/`seq` spacing, not hidden.

## Decision 6 — Noter auditlog chain + canonical export

`noter-auditlog` records gain `seq` (u64, monotone from 0), `prev_hash`,
and `seal` under the Decision-1 chain rule, where the seal preimage is
the canonical record `{seq, ts, kind, detail, prev_hash}`. Legacy lines
(pre-chain, no chain fields) remain readable: they parse with defaulted
chain fields and are reported by the verifier as a legacy unchained
prefix — readable history, never silently upgraded to "chained".

Canonical export (`lucidota-chain-export/1`): a JSON document
`{format, system_id, key_id, manifest_hash, count, chain_head,
merkle_root, entries:[…]}` where `entries` are the chained records in
order. The verifier organelles consume this document unchanged — the
same hash-chain and anchor-check code that verifies envelope chains.

Truncation honesty: a bare chain cannot detect tail truncation (a
shorter valid prefix is still a valid chain). Tail truncation is
detected by anchor-check (count / chain_head / merkle_root mismatch
against the anchor). Interior truncation, insertion, and reordering are
detected by the chain rule itself. No artifact of this treatment claims
a bare chain detects tail truncation.

## Consequences

- Noter emitter fix and the IRX-117 manifest-pin fix are emitter-side
  changes only; no verifier change was needed to make them verifiable —
  which is the point of the architecture.
- adv-verifier's hardcoded lane policy is re-expressed as a policy
  document; adv-verifier gains a `--policy canonical` mode in which the
  canonical policy applies (lane policy remains the default, unchanged).
- The TriPartoken stand-in used for the anchor round-trip proof
  implements Decision 4 byte-for-byte; when the real ledger exists, the
  anchor records produced here are its input format unchanged.
