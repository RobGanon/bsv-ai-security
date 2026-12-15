# Guided demo → real keys → anchoring flow: design

Approved by Rob, December 11, 2026. Status: approved; build slices 1–6
landed (design doc, stage 8, stage 9, stage 10, stage 11 + `sealrun
anchor`, stage 12); stage 12 built December 13, 2026.

## Problem

`sealrun setup` dead-ends at a demo: throwaway keys, testnet only, anchoring
always NOT PERFORMED. A user who finishes the wizard has seen SealRun work
but owns nothing real — no durable signing key, no funded anchor address, no
anchor on chain. The manual path exists (`docs/using-sealrun.md`,
`docs/ceremony-tester-walkthrough.md`) but nothing guides a non-technical
user through it. This flow closes that gap: one command carries the user
from the demo to a real, anchored setup, with every human gate intact.

## Non-negotiables (carried over unchanged)

- **Ceremony human gate intact.** The wizard prepares; the human signs.
  Username/password + authenticator-app TOTP live in the anchor signing
  ceremony, never in the wizard. The wizard never holds anchor key material
  beyond the ceremony boundary and never signs anything itself.
- **The 8 ceremony rules, no override:** change only to the anchor address;
  payload matches journal head; correct chain position; fee cap; one tx per
  approval; approval bound to the exact tx hash.
- **Network choice (Rob, Dec 7):** testnet is the default; mainnet requires
  explicit confirmation so it is never accidental. Existing guards stay:
  explicit `testnet|mainnet`, `SEALRUN_BSV_MAINNET_CONFIRM` plus
  `--confirm-mainnet` on the publishing path.
- **Fresh key on the user's machine.** Real keys are generated locally during
  the flow, never transmitted, never derived from demo keys. Demo keys are
  discarded, not promoted.
- **Fail closed, resumable.** Every stage follows the wizard's existing
  rules: resume where you left off (PR #128 pattern); stale journal =
  archive-and-start-fresh or stop, never delete, no append (PR #129).
- **Stdlib only, Python ≥ 3.10.** No new dependencies.

## Flow

`sealrun setup` keeps stages 1–7 as they are. After the demo launch
(stage 7), a new fork:

> That was a demo with throwaway keys. Set up your real keys now?
> [1] Yes, continue  [2] Stop here (demo only)

Choosing stop ends exactly as today. Choosing continue runs stages 8–12:

### Stage 8 — Real manifest signing key
- Generate a fresh keypair on this machine (same `keygen` path the manual
  flow uses). Show the key ID (first 16 characters of SHA-256 of the
  public key); the user types the key ID back to prove they recorded the
  backup (three attempts, then the stage stops fail-closed). The private
  key itself is never typed back.
- Re-seal: create and sign a real manifest for the same artifacts the demo
  used (user can adjust the artifact list first).
- Verify + first real launch, same mandatory-verify pattern as stage 6/7.
  From here the demo keys and demo journal are archived, not reused.

### Stage 9 — Anchor identity (signer config)
- Create the signer config: username, password, TOTP enrollment (show the
  secret/QR payload for the authenticator app; user enters one code to prove
  enrollment before continuing).
- Generate the anchor key inside the signer boundary. Show the anchor
  address. The wizard displays it; it does not retain the key.

As built (slice 3): stage 9 calls the ceremony's own `init_signer`, so
the config it creates is byte-compatible with the manual
`sealrun signer init` path in both directions. Paths are
`keys/signer-config.json` (config) and `keys/anchor-private.wif`
(key), next to stage 8's real keypair; the audit log is
`keys/signer-audit.jsonl`. The wizard passes absolute paths to
`init_signer`, so the key/log paths stored in the config resolve from
any directory (a relative `keys/...` key file would resolve against
the config's own directory as `keys/keys/...` at signing time). The config is testnet-only — the network
choice is stage 10, so there is no mainnet config path in this slice.
The enrollment payload is the `otpauth://` URI (terminal text only, no
QR image). The proof is a stateless TOTP check (three attempts, then
the stage stops fail-closed): it never records the code or its
time-step as used, so the same code may still authorize the first
signing. Whether enrollment was proven is recorded in the wizard-owned
`keys/signer-enrollment.json` (config path, anchor address, boolean —
no secrets), never in the ceremony config; a missing or mismatched
record means the proof runs again. An existing config is reused, never
regenerated, and never re-prompts for username/password. The wizard
never reads the anchor key file, never prints the key/WIF, and never
stores the password or TOTP secret in the report or journal.

### Stage 10 — Network choice and funding
- Ask network: testnet (default, pre-selected) or mainnet.
- **Testnet:** show the anchor address and the TTN faucet link; user claims
  100,000 sats in their browser, returns, wizard checks the balance and
  waits/retry-loops until funds are visible. No funds, no proceed — but the
  stage is resumable, so they can leave and come back.
- **Mainnet:** explicit confirmation screen (this spends real BSV; ~500 sats
  per anchor plus fee buffer; suggested funding amount shown). Show the
  address and amount; user funds from their own wallet; wizard checks
  balance the same way. Mainnet confirmation is required again at signing
  time (existing guards), not just here.

As built (slice 4): the network choice defaults to testnet (Enter
selects it). Choosing mainnet stops the stage immediately: the signer
refuses mainnet unconditionally and no mainnet signer config can be
created, so no mainnet funding is collected, no mainnet anchor can be
signed, and nothing is recorded — the stage stops before any funding
is asked for, with that stated. Testnet is the working path in this
build. The funding address is the
Stage 9 anchor address on testnet; on mainnet it would be the same key's
address re-encoded with the mainnet version byte — a pure
re-encoding of the public address, never key material — but that
branch is unreachable while mainnet stops, since no
mainnet signer config exists in this build and the wizard never reads
the anchor key. The suggested mainnet funding is 10,000 sats (~20
anchors), decided by Rob Dec 12, 2026, as the single named constant
`_STAGE10_SUGGESTED_MAINNET_FUNDING_SATS`; it is the amount the
mainnet branch will suggest when mainnet signing lands. The funded gate is
separate and lower — at least one anchor's worth (500 sats) visible.
The balance check queries the WoC confirmed + unconfirmed balance
endpoints for the selected network (reusing broadcast's request
helper); unconfirmed counts, because faucet funds arrive spendable on
receipt. Any lookup failure is "unknown", never zero: the stage stops
fail-closed and resumable, and the failure message points at the WoC
explorer link for the address so the user can confirm funding
out-of-band. The choice and funded state are recorded in the
wizard-owned `keys/stage10-funding.json` (no secrets), so a funded
address is re-checked on a later run — the record is a hint, not a
verdict: an uncheckable balance stops, and a balance below one
anchor's worth returns to the funding wait — while an unfunded one
resumes at the funding wait for the recorded network. The funding
address in the record is cross-checked against the anchor address on
read, so a hand-edited record pairing the state with an arbitrary
address is treated as no record at all.
When mainnet signing lands, the mainnet branch returns with its
confirmation screen and suggested funding (10,000 sats, ~20 anchors).
Note for live testing: WoC-TTN's confirmed/balance endpoint returned
HTTP 500 for an address with no history on 2026-12-13, in line with
its known-broken address index — and by 2026-12-15 it 500s for all
addresses, including ones with certain history, while the
Teratestnet explorer's own balance display reads 0 for every
address. The stage can still complete there: when the lookup does
not answer, the funding wait offers an out-of-band confirmation
([o]), and the user confirms from the faucet payout txid — the
explorer page alone cannot confirm the funding while the index is
down.

### Stage 11 — First anchor (ceremony)

As built (slice 5): the wizard runs the shared `_run_anchor_flow`
after stage 10 completes, and `sealrun anchor` repeats the same flow
later (see below). The funding UTXO is re-derived from the chain,
never from the stage-10 marker: a previous broadcast record's stored
`tx_hex` yields its change output, and the first anchor spends the
faucet payout outpoint the user pastes at the stage-11 prompt — the
value used downstream is always the chain-fetched value from
`fetch_prev_output`, never a user-typed one. The unsigned tx is built
by `Publisher.export_unsigned` (payload = current journal head,
change back to the anchor address, 500-sat fee, refused above
`min(2,000, load_fee_cap())` before export), shown in plain language
(head hash, sequence range, release sequence, funding outpoint and
value, change, fee, network, unsigned txid), then the expectation is
recorded with `signer_cli.set_expectation` and the tx is approved in
the ceremony via `sign_flow` with the recorded expectation only
(username/password + TOTP, bound to the exact tx hash, no override),
broadcast with `Publisher.broadcast_signed`, and recorded as an
`anchor_broadcast` journal event (txid, head hash, sequence range,
release sequence, network, explorer link) appended after broadcast
only — plus the `state/anchors.json` record the broadcast itself
writes. The explorer link is `https://woc-ttn.bsvblockchain.tech/tx/{txid}`
on testnet. A head that is already anchored reports the existing
txid and builds nothing. Testnet only: mainnet stops before any tx
is built ("mainnet signing is not enabled in this build: the signer
refuses mainnet, so no mainnet anchor can be signed yet."). A funding
output that covers the fee but leaves no change output is allowed as
a one-output tx, with an explicit warning that the next anchor will
need fresh funding. If the journal holds a `manifest_accepted`
event, the stage-8 signed manifest and real public key are supplied
for the binding check; if they are missing, the stage stops naming
the files. There is no stage-11 marker file: the anchor-record store
and the journal event are the record.

- Wizard prepares the unsigned anchor tx: payload = current journal head,
  change back to the anchor address, fee within cap.
- Show the decoded tx in plain language: what is being anchored (journal
  head hash), where change goes, the fee, the network.
- Hand off to the ceremony: user approves with username/password + TOTP.
  Approval is bound to the exact tx hash. One tx, one approval.
- Broadcast; record the txid in the journal; show the explorer link
  (TTN explorer on testnet).

### Stage 12 — Done, and what happens next
- Summary screen: real key ID, anchor address, network, first
  anchor txid, where things live on disk.
- Explain the ongoing rhythm in one screen: launch through SealRun as
  usual; anchor again whenever they want the journal head pinned (command
  shown); re-seal when the model/config changes.
- Point at `docs/using-sealrun.md` for the manual equivalents of everything
  the wizard just did.

As built (slice 6): stage 12 is display-only — it runs after stage 11
completes, asks the user nothing, and prints the summary screen plus
the ongoing rhythm from the report. The summary shows the real key ID
(stage 8), the anchor address and network (stages 9/10), and the first
anchor txid with its explorer link (stage 11), plus where things live
on disk: keys `keys/real-private.wif`, `keys/real-public.pub`,
`keys/signer-config.json`; state `state/manifest.real.signed.json`,
`state/anchors.json`; and the journal path (its end_seq is named on the first-anchor line). The
private key itself is never printed — only its path and mode. The
rhythm screen then says: launch through SealRun as usual; anchor again
whenever you want the journal head pinned, with `sealrun anchor`;
re-seal when the model or config changes, then anchor the new head;
manual equivalents of everything the wizard just did are in
`docs/using-sealrun.md`. Stage 12 only runs after a completed first
anchor — via the wizard the chain returns before stage 12 is ever
called if stage 11 did not complete; on a direct call it stops with
"Stage 11 did not complete; nothing to summarise" and prints no
summary. The self-check report gains a `Stage 12: COMPLETE — summary
shown; ongoing rhythm explained` line on a full run.

## Anchoring again later

The flow also needs the repeat path, or stage 11 is a one-off:
`sealrun anchor` (decided Dec 12, 2026) runs stages 11's prepare →
decoded-tx → ceremony → broadcast sequence against the existing
signer config and journal. Same gates, same decoded-tx display. This
is the command stage 12 teaches.

As built (slice 5): `sealrun anchor` now exists. It shares the stage-11
flow (`_run_anchor_flow`): `--journal` (default: the wizard journal
path), `--config` (default: `keys/signer-config.json`),
`--anchor-record` (default: `state/anchors.json`), `--manifest`
(repeatable, default: the stage-8 signed manifest), `--public-key`
(default: the stage-8 real public key), `--network` (default:
testnet; mainnet refused), `--fee-sats` (default: 500),
`--funding-txid` / `--funding-vout` (default 0, for the first anchor),
`--woc-base` (a non-default endpoint requires `--confirm-mainnet`).
When the wizard defaults do not exist it refuses with "run
`sealrun setup` first"; explicit flags override.

## What this deliberately does not do

- No BSV on-ramp inside setup (still queued separately; stage 10 mainnet
  assumes the user can get BSV to an address somehow).
- No auto-anchoring, no scheduled anchoring, no daemon. Every anchor is a
  deliberate human-approved act.
- No GUI. Terminal only, same visual language as the wizard
  (progress display, launch receipt, journal chain view).
- No change to the demo path for users who stop at stage 7.

## Build slices (each: branch → PR → verify from fresh clone → Rob merges)

1. **Design doc** into the repo (`docs/`) — this document, once approved.
   Landed December 12, 2026.
2. **Stage 8** — fork after demo + real manifest key + re-seal + real launch.
   Landed December 12, 2026.
3. **Stage 9** — signer config creation with TOTP enrollment proof.
   Landed December 13, 2026.
4. **Stage 10** — network choice + funding check (testnet faucet path first;
   mainnet confirmation screen in the same slice, funding check shared).
   Landed in this slice.
5. **Stage 11 + `sealrun anchor`** — prepare/decoded-tx/ceremony handoff/
   broadcast/record; repeat-anchor command shares the code path.
   Landed December 13, 2026.
6. **Stage 12 + docs** — summary screen, `docs/using-sealrun.md` and
   landing-page updates, tester walkthrough refresh.
   Landed December 13, 2026 (summary screen + docs; the landing page
   was out of scope for this slice, and the tester walkthrough needed
   no change — it never mentions stage 12).

Each slice ships with tests; CI green (Python 3.10/3.11/3.12 + CodeQL)
before merge. Security-sensitive slices (3 and 5) get an independent
AI review pass before Rob merges, per standing process.

## Open questions for Rob

1. ~~Command name for repeat anchoring: `sealrun anchor` or something else?~~
   **Answered Dec 12, 2026: `sealrun anchor`.**
2. ~~Stage 8 backup: is showing the key ID + backup location enough, or
   do you want a forced "type it back" confirmation?~~ **Answered Dec 12,
   2026: forced type-it-back.** The user types the key ID (first 16
   characters of SHA-256 of the public key) back to prove they recorded
   the backup; the private key itself is never typed back. "Fingerprint"
   is dropped from user-facing copy (it reads as biometric) in favour of
   "key ID".
3. ~~Mainnet suggested funding amount: enough for ~20 anchors (~10,000 sats)
   or a rounder number?~~ **Answered Dec 12, 2026: 10,000 sats (~20
   anchors at ~500 sats each).** Testnet stays the default; mainnet is
   picked explicitly by the user when they need it, never pushed.
