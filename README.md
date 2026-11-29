# Dolvero trust ledger

Public mirror of the Dolvero verified-review ledger behind [dolvero.com/trust](https://dolvero.com/trust).

Every review on Dolvero is tied to a paid account, signed by the reviewer (by the account with its verified e-mail, with a receipt sent to that address, or by the reviewer's own device with a WebAuthn passkey, ECDSA P-256), written into an append-only ledger and anchored on three independent networks:

| Network | What is written | Where to look |
|---|---|---|
| Bitcoin | the daily Merkle root, via OpenTimestamps | `proofs/<day>.root.ots`, verify with `ots verify` |
| Base (Ethereum L2) | an EAS attestation per daily root, review and reply | [base.easscan.org](https://base.easscan.org), schema `0x0f2a83ff4bb975b827339152156d315ee01aa9965a51dcf02bde2823ca5a7f9f`, attester `0x97FAeCe478665b52D56510cD7a0DFD2c1Bb73E33` |
| Arweave | a permanent JSON copy of each root, review and reply | tag `App-Name: Dolvero-Trust`, wallet `vFhb7afURcnMc0FsiNy8PksRnEvd4x2W8562kATZvls` |

This repository is updated by a cron job on dolvero.com. Every change to the ledger is a commit, so the git history is a second, independent timeline.

## Files

- `trust-feed.json`: the full public ledger (reviews, replies, signatures, Merkle paths, daily roots, on-chain references). Same file as https://dolvero.com/trust-feed.json.
- `roots.json`: the daily roots with their Bitcoin block, Base attestation and Arweave id.
- `proofs/`: OpenTimestamps proofs (`.ots`) and the raw 32-byte roots they stamp.
- `verify.mjs`: recomputes one review's leaf and Merkle path and compares it with the sealed root.
- `watchdog.mjs`: checks the whole ledger (every sealed leaf, every root against Base and Arweave) and the chain of previous-review fingerprints. Exits non-zero on any mismatch. Runs daily in GitHub Actions; anyone can run it anywhere.
- `src/`: the hashing scheme (`integrity_ledger.php`), the passkey verification code (`trust_verify.php`) and the on-chain writer (`chain_cli.py`).

## Scheme

```
payload_sha = sha256(canonical_json(payload))         keys sorted recursively, no whitespace, UTF-8 unescaped
leaf        = sha256(0x00 || "dolvero.leaf.v1" || salt || payload_sha)
node        = sha256(0x01 || left || right)
tree        = depth 16, fixed size, padded with keyed dummy leaves; one root per UTC day, also on empty days
```

A review's leaf payload is `{v: 1, kind: "review", review: <signed payload>, signature: <passkey assertion> | {method: "session"}}`. With a passkey the challenge is the sha256 of the canonical review payload, so the signature binds the exact text. `{method: "session"}` marks a review signed by the logged-in account with a verified e-mail and no device signature; the reviewer gets a receipt with the payload hash by e-mail.

Neither the root nor a Merkle path reveals how many records the tree holds.

## Run the checks

```
node verify.mjs                 # one review
node watchdog.mjs               # everything, exit 1 on mismatch
ots verify proofs/2026-10-30.root.ots
```

## What is never published

E-mail addresses, internal ids, IP addresses (country only), totals of a customer's accounts or payouts. Breach evidence is disclosed only next to the review it belongs to, with the signed rules, the forensic MT5 record and its own anchored proof.

MIT licence. Questions: michal@dolvero.com

### Staff-key signed replies (2 Nov 2026)

A Dolvero reply published from the admin desk while a staff member is logged in is signed with the Dolvero staff key: Ed25519 over the reply hash (sha256 of the canonical reply payload). Its leaf payload is `{v: 1, kind: "reply", ...reply, signature: {method: "staff_key", alg: "ed25519", public_key_hex, signature, signer_user_id}}`, the public key is published in the feed as `staff_signing_key`, and `watchdog.mjs` verifies the signature as well as the leaf. A passkey-signed reply (device-bound) keeps the passkey assertion in its leaf as before.

### Author edits and withdrawals (29 Nov 2026)

The author of a review can edit or withdraw it. The signed original is never changed. Each change is a new version signed by the author in the same way as the review (verified e-mail, or a passkey whose challenge is the version hash), and it is its own leaf:

```
{v: 1, kind: "review_edit", edit: {v: 1, kind: "review_edit" | "review_withdraw", rid, review_id, supersedes, rating, title, body, ts}, signature: ...}
```

`supersedes` is the hash of the version it replaces, starting with the original review hash, so the versions of one review form a chain that cannot be reordered or have a link removed. In the feed a review carries `versions` (oldest first) and shows the latest wording; the earlier wording stays public. A withdrawal has no text: the review's status becomes `withdrawn`, the feed keeps only the hashes of the original and of every version, and the review leaves the rating. Dolvero cannot create a version; only the author's signed session can. `watchdog.mjs` checks each version's hash, its link to the previous one and its leaf.
