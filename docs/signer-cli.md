# Offline anchor signer CLI

`sealrun signer` is the human side of the anchor signing ceremony
(see the ceremony design doc):
the AI/publisher prepares an unsigned anchor transaction, and this
signer — running on the human's machine, outside the builder's reach —
independently decodes it, enforces the ceremony's hard rules, shows
the decoded transaction for human review, requires username + password
+ TOTP authentication for this one transaction only, and signs.

Stdlib only. No network access anywhere in the signer: it never
fetches anything and never broadcasts. The builder broadcasts the
signed transaction separately.

## Setup

```sh
sealrun signer init --config ~/signer/signer.json --key-file ~/signer/anchor-key.txt
```

`init` generates a fresh **testnet** anchor key, sets your username and
password (typed twice), and prints a TOTP secret **once** — add it to
your authenticator app immediately. It refuses to overwrite existing
files. The key file and config are written with `0600` permissions.

Before each anchor, record what the next anchor must spend and anchor:

```sh
sealrun signer expect --config ~/signer/signer.json \
  --prev-txid <previous anchor txid> \
  --utxo-txid <funding UTXO txid> --utxo-vout <vout> --utxo-value <sats> \
  --expected-payload <84-byte anchor payload hex>
```

The expected payload is the full anchor payload hex you verified
out-of-band (e.g. against the journal head). The signer compares the
transaction's OP_RETURN bytes to it exactly.

## Signing

```sh
sealrun signer sign --config ~/signer/signer.json --tx <unsigned tx hex>
# or: --tx-file <file holding the unsigned tx hex>
# or: --expected-payload <hex> --override-expected
#     (overrides the recorded expectation for this signing; the
#      override flag is required — an unacknowledged override is
#      refused before any prompt. An acknowledged override is
#      bannered in the review display and recorded in the audit log
#      as `expectation_overridden`, so it cannot pass unnoticed.)
```

The flow:

1. **Decode + hard rules, before any prompt.** The signer parses the
   unsigned tx with the project's existing transaction parser and
   checks every hard rule below. A violation is refused here — you are
   never asked for credentials for a bad transaction.
2. **Human review.** The decoded transaction is displayed: network,
   unsigned tx hash, inputs, every output, fee, and the decoded
   payload (head hash, sequence range, release sequence, previous
   anchor txid). Compare the previous anchor txid and sequence range
   against the last anchor you know of. If the signing is checked
   against a command-line `--expected-payload` instead of the recorded
   expectation — or against a command-line payload with no recorded
   expectation at all — the display opens with a loud warning banner
   naming both values, and the override is written to the audit log
   before you are asked to authenticate.
3. **Authenticate + approve.** Username, password (no echo), then the
   current TOTP code from your authenticator app. Authentication
   unlocks signing for this one transaction only. The TOTP code is
   **single-use**: the time-step it matched is recorded, and the same
   code is refused from then on — one code signs exactly one
   transaction, even if it is observed (shoulder-surf, screen
   recording) or re-presented within the same 30-second step. The
   approval is bound to the exact hash of the unsigned transaction —
   any byte change voids it, and the signer re-hashes and re-checks the
   rules immediately before signing.
4. **Sign.** The signer prints `SIGNED_TX_HEX=<hex>` and the signed
   txid. Hand the signed hex to the builder for broadcast.

## Hard rules (enforced by the signer, no override)

- Exactly 1 input, with an empty script_sig (unsigned).
- Exactly one OP_RETURN output, carrying the `AIGUARD1` payload, with
  zero value.
- OP_RETURN payload matches the expected payload byte-for-byte, and
  its `prev_txid` matches the expected previous anchor.
- The input spends the expected UTXO (txid + vout).
- Every non-data output pays to the configured anchor address
  (change returns home; any other destination is refused).
- Fee = input value − output values is ≥ 0 and ≤ the configured fee
  cap (default 2000 sats; set deliberately per network before first use).
- Network matches the config and the key (WIF version byte checked).

## What the human checks

The signer enforces the rules above in code, but the human is the
last check: read the review display. Refuse if you do not recognize
the input, the chain position, or the journal range; if the fee is
near the cap; or if the request arrives with time pressure. Refusal
is a normal outcome — there is no emergency override.

## Failure modes

- **Authentication failure** (wrong username, password, or TOTP):
  refused, recorded as `auth_failure`. The message does not say which
  factor failed — and neither does timing: the username is compared
  in constant time and the password is always verified with the full
  PBKDF2, whatever the username was, so a wrong username costs the
  same as a wrong password. Failures also count toward consecutive-failure
  backoff: the first 4 consecutive failures are free, and from the
  5th on each failure sleeps a progressive delay (30s, then doubling
  to a 300s cap) before the CLI returns. There is no lockout: a
  correct attempt always succeeds immediately, and a success resets
  the counter to 0. The counter lives in `auth-failures.json` next
  to the config, with `0600` permissions.
- **TOTP code already used**: refused, recorded as `auth_failure` with
  the reason `TOTP code replay refused (code already used)`. The code
  was valid — it is refused because it has already signed a
  transaction. Wait for the next code; there is no way to reuse one.
- **TOTP single-use state unreadable, corrupt, or unauthenticated**:
  refused. The signer will not guess, because a lost state file could
  otherwise let a used code be accepted again. A state file with no
  authentication tag (written by a signer from before state
  authentication) or a bad tag (forged or corrupted) is refused the
  same way. Restore the file (it lives next to the config,
  `totp-state.json`) or delete it and sign again with a fresh code to
  re-establish the state — only do that when no code is currently in
  flight, since deleting the file resets single-use protection — or
  re-initialize the signer.
- **Key file / config group- or world-readable**: refused. Fix with
  `chmod 0600` (but if the key was ever readable by others, treat it
  as compromised: rotate).
- **Key does not match the configured anchor address**: refused.
- **Mainnet**: refused unconditionally in this build. There is no
  mainnet key config; creating one is a separate witnessed step that
  happens only after the TTN proof passes and the mainnet gate is
  addressed on its own terms.
- **Human unavailable**: requests wait. Nothing signs without a human.

## TOTP single-use state

The TOTP secret is static, and a TOTP code is valid for a whole
30-second step (plus a one-step clock-skew tolerance). Without
single-use enforcement, one observed code would authorize an unbounded
number of signatures within that window. The signer therefore records
the time-step of every accepted code and refuses any code from that
step or an earlier one.

The state lives in `totp-state.json`, next to the signer config. It
holds the last consumed step (`last_used_step`) plus an
authentication tag (`mac`): an HMAC-SHA256 over the step, keyed by a
key derived from the TOTP secret, so the signer can tell a step it
wrote from one somebody else forged. The tag reveals nothing about
the secret and the file holds no secret material. It is written
atomically (temp file → fsync → rename) with `0600` permissions, and
the check-and-consume sequence is guarded by an exclusive lock on
`totp-state.json.lock`, so two concurrent ceremonies cannot both
consume the same code — exactly one of them signs.

**Limits, stated honestly:**

- **Forging no longer works — but deleting still resets.** Rewriting
  `totp-state.json` with a lower step (or any step at all) is detected:
  without the TOTP secret nobody can compute a valid tag for the
  forged value, and the signer refuses to sign rather than trusting
  it. **Deleting** `totp-state.json` still makes the signer treat it
  as "no code has been used yet" — the next code works as if none had
  been. Deletion needs *write* access to the signer's directory, not
  read access and not the key, so treat the signer directory as part
  of the trust boundary: anyone who can write there can reset the
  replay counter, even though they cannot sign without the human's
  password and TOTP. (Reading the key is still strictly worse: it
  bypasses the ceremony entirely.) Keep the signer's directory
  integrity the same way you keep the key file's, and prefer a
  directory that is not writable by anything but you.
- **State files from before authentication are refused, not
  migrated.** A `totp-state.json` written by a signer from before
  this change has no `mac` field, and the signer refuses it rather
  than silently trusting its step — trusting it would let a file
  forged before the upgrade through. After upgrading, delete the old
  state file and sign again with a fresh code to re-establish the
  state. Only do this when no code is currently in flight, since
  deleting the file resets single-use protection.
- The state is keyed to the **config's directory**, not to the signer
  itself. A copy of `signer.json` (and the key file) in a different
  directory has no state file, so the same code would be accepted
  there. Copying the config means copying the TOTP secret too, so this
  is inside the "the secret is already exposed" boundary. (The tag
  does not change this: a copied config carries the same secret, so a
  copied state file would verify in the new directory too.)
- The file is plain state, not a secret. It reveals roughly when the
  last signing happened; it does not enable a signature.
- There is **no TOTP rotation command yet**. The secret is printed
  once by `init` and is never re-keyed. If the config is ever exposed,
  the second factor is permanently bypassed — treat a config leak as
  a full compromise and re-initialize the signer. Rotation tooling is
  tracked as a follow-up.

Authenticating the state file (a MAC over `last_used_step` keyed by the
TOTP secret, so a forged file is detected rather than trusted) is
implemented: see the state format and limits above.

## Audit log

Every request, refusal, authentication failure, and signature is
appended as JSONL to the configured log file (`signer-audit.jsonl`
next to the config by default): timestamp, txid, decision, rule /
reason. A rejected TOTP replay is recorded with a distinct reason
(`TOTP code replay refused (code already used)`) — the other factor
failures stay opaque so the log does not tell an attacker which
factor to work on. No passwords, TOTP codes, or key material are ever
logged.
A failed audit write fails the operation: a signed transaction must
not go unrecorded.

The log is **hash-chained, authenticated, and locked** — as strong
as the journal it anchors. Every entry links to the previous entry's
chain value (`prev`), carries a SHA-256 chain hash over its own
contents (`chain`) and an HMAC-SHA256 over that hash under a key
derived from the TOTP secret (`mac`), so an edited, deleted,
reordered, or forged entry is detectable. Appends hold an exclusive
lock and re-verify the existing chain first, so a tampered log fails
the ceremony instead of being silently extended, and two concurrent
ceremonies cannot fork the chain.

Verify the log with:

```sh
sealrun signer verify-log --config ~/signer/signer.json
```

It prints a JSON verdict (`verified`, entry counts, and the first
bad entry index with a reason) and exits 0 only when the whole chain
verifies. A missing log is a failed verdict, not a vacuous pass.
Logs written before chaining are accepted as a legacy prefix — the
first chained entry binds all preceding bytes into its `prev`, so
editing a legacy byte after the upgrade still breaks the chain —
but a legacy-only log has no tamper-evidence of its own until the
first chained entry lands.

**If verification fails:** do not sign on that log, and do not
delete the log to work around it — the break is the evidence. Find
the first bad entry from the verdict, check what changed (an edited
`txid`, a deleted entry, a forged line), and restore the log from a
backup you trust, or re-initialize the signer and start a fresh log
after investigating why the contents changed. A failed verification
caused by the wrong config (the MAC key derives from the TOTP
secret) means the log belongs to a different signer — verify with
that signer's config.

## Key storage honesty

The key file and config (which holds the TOTP secret) are protected
by `0600` file permissions, and the password gates *use* of the key.
The standard library has no vetted symmetric cipher, so this signer
deliberately does **not** hand-roll encryption for the key at rest —
at-rest protection relies on OS permissions plus full-disk encryption
on the signer's device. A vetted-library encryption layer is a future
upgrade. Until then, do not place the key file or config on a shared,
cloud-synced, or multi-user machine, and keep the signer on a device
the builder/AI cannot reach.
