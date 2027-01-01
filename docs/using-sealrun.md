# User guide — using SealRun with your AI

This guide walks the full flow end to end with a small worked example:
point SealRun at the files that define one AI run, sign them, launch
your AI through SealRun so only the approved bytes can run, record the
run in the audit journal, and hand someone else the proof later.

Everything below was run against the current code. You can follow
along exactly — the "AI" in the example is a toy script, but every
sealrun command is the real one you would use with a real model.

## What you need

- Linux, Python 3.10 or newer.
- Your AI's files: whatever defines the run. Typically the model
  file, its config, a system prompt, and the code that runs it. If a
  file's bytes would change what the AI does, it belongs in the
  manifest.
- About ten minutes.

## Install

```bash
pip install -e .
```

## Guided setup (Stages 1–12)

Start the wizard as the privileged launcher:

```bash
sudo sealrun setup
```

The wizard requires `sudo` because Stage 7 uses the privileged v2
launcher to drop the demo command to the invoking user's `SUDO_UID` and
`SUDO_GID`. It refuses to continue when that non-root identity is
unavailable; it never runs the demo as root. The wizard checks Python
3.10+, pip, and that SealRun is installed and importable. If SealRun is
not installed, it displays `pip install -e .` and asks before running
the install. Declining stops the setup.

After the checks pass, it creates a demo keypair at
`keys/private.wif` and `keys/public.pub`. If either file already exists,
the wizard asks before overwriting. It displays the public key and key
information, but never displays the private key or signs a manifest.
These are **demonstration keys**; production keys must stay offline or
in an HSM and outside this workflow.

Stage 3 asks you to select either your own directory or file paths, or
a built-in demo set. Directories are searched recursively; file paths
with spaces can be quoted. The wizard checks that each selected file
exists and is readable, displays the final list, and asks you to confirm
it. The demo set is written to a temporary directory and clearly marked
as demo content. Declining the list stops setup. This stage only
collects artifacts; manifest creation is Stage 4.

Stage 4 asks for a release ID and sequence, then creates the unsigned
manifest at `state/manifest.json` using the confirmed artifact files. It
stops if that file already exists. The wizard displays the saved path,
the exact manifest JSON payload that a later stage will sign, and the
public key separately for later verification. The existing manifest
format keeps the public key out of the signed payload; it is supplied
out of band. Stage 4 does not sign the manifest.

Stage 5 displays the unsigned manifest again for review and prints the
existing manual signing command:

```bash
sudo sealrun manifest-sign \
  --manifest state/manifest.json \
  --private-key keys/private.wif \
  --output state/manifest.signed.json
```

Run this command yourself; Stage 5 will not run it or access the private
key. If `state/manifest.signed.json` already exists, the wizard requires
explicit approval before showing the command and checks that its contents
changed (by hash) before handing it off. After you confirm that signing
succeeded, setup checks that the signed manifest exists and is nonempty
and readable, then hands off its path as **not verified**.
Stage 5 does not validate the JSON or signature; Stage 6 verifies the
signature and artifact hashes before Stage 7 can run. Stage 5 does not
sign, verify, launch, or anchor, and stops if signing is refused or the
signed file is unavailable.

Stage 6 passes the just-verified envelope directly to Stage 7; Stage 7
does not reopen the manifest. After explicit confirmation, it calls the
real v2 `launch()` path with `--min-release-seq` equal to the verified
manifest's `release_seq`, a dedicated journal under the privileged
account's `~/.local/state/sealrun/`, and the invoking user's uid/gid.
The journal location is separate from the artifact and manifest state;
an existing journal is refused rather than reused or overwritten. The
new journal directory is checked against the v2 §5.7 isolation rules.
The first launch deliberately omits `--checkpoint-cache`: with no
nonce-bearing v2 event
yet, the first-launch exception uses checkpoint 0 and the `v2_launch`
event seeds the journal identity. Do not bootstrap a cache here; that
belongs to the later anchoring step.

The demo command reads each `SEALRUN_ARTIFACT_*` file descriptor and
prints a byte representation of its contents (the built-in demo files
are text); it does not reopen artifact paths. A launch or demo command
failure stops setup. Signing remains manual, and Stage 7 does not sign,
anchor, or create a checkpoint cache.

Every setup exit prints a self-check report, including stopped runs. It
summarizes the checks and stages that actually ran, the key and artifact
metadata, manifest/signing status, verification and launch results, and
journal status. It never prints private key material and does not perform
additional setup actions. Once Stage 11 runs, the report names the anchor
txid, network, explorer link, and journal end_seq; once Stage 12 runs, it
adds a `Stage 12: COMPLETE — summary shown; ongoing rhythm explained`
line. A run that stops before Stage 11 still reports anchoring as not performed (see below).

## Stages 8–12 — real keys, anchoring setup, and first anchor

After the demo launch (Stage 7), the wizard offers to continue with real
keys instead of stopping at the demo. See
[`docs/guided-anchoring-flow.md`](guided-anchoring-flow.md) for the full
design; in short:

- **Stage 8** generates a fresh real manifest signing keypair on this
  machine, shows its key ID for you to type back as backup proof,
  re-seals the artifacts with the real key, and runs a first real launch.
  The demo keys and demo journal are archived, never promoted.
- **Stage 9** creates the anchor signing ceremony's config and anchor key
  (username, password, authenticator-app TOTP enrollment with a proof
  code), testnet only. The wizard never reads the anchor key file.
- **Stage 10** asks which network the anchor lives on and checks funding
  for the anchor address: testnet (default) via the TTN faucet link, or
  mainnet — except mainnet funding is not collected in this build, because
  mainnet signing is not enabled yet; choosing mainnet stops the stage
  with that stated. A funded testnet address is re-checked on resume; the
  funding record is a hint, not a verdict.
- **Stage 12** prints the summary screen and the ongoing rhythm (see
  below).

### Mainnet funding (not yet enabled)

Mainnet signing is not enabled in this build: the wizard collects no mainnet funding, and choosing mainnet at Stage 10 stops the stage with that stated. When mainnet opens, the anchor address needs real BSV — about 500 sats per anchor at the default fee. Ways to get BSV: HandCash in-app Buy (card), Onramp.money (USD by bank transfer to your own wallet), or buy BTC and swap it to BSV through a swap service that serves US customers (verify before sending). No major exchange lists BSV for US customers, so the swap path is the fallback. The testnet faucet above is the first-run path; mainnet is the same flow with real funds.

Stage 11 (first anchor) is built: the wizard asks for the faucet payout
txid, shows the decoded anchor tx in plain language, hands it to the
signing ceremony (username, password, and an authenticator-app code),
broadcasts, and records the txid in the journal and in
`state/anchors.json`. Anchor again later with `sealrun anchor` — the
manual equivalent underneath is `sealrun anchor-payload`, then the
`sealrun signer expect` / `sealrun signer sign` ceremony, then
broadcast. Stage 12 then prints the summary screen — the real key ID,
the anchor address and network, the first anchor txid with its explorer
link, and where the keys, state, and journal live on disk — and explains
the ongoing rhythm (see below). The manual equivalents of everything the
wizard just did are in this guide.

## After setup: the ongoing rhythm

Setup ends; the routine doesn't. From here on:

- **Launch through SealRun as usual** — every run is verified against
  the signed manifest and recorded in the journal (Step 3 and Step 4).
- **Anchor again whenever you want the journal head pinned** — run
  `sealrun anchor`. Same ceremony, same checks as the first anchor.
- **Re-seal when the model or config changes** — make a new manifest
  with a higher `--release-seq` and sign it (Step 2), then anchor the
  new head so the change is pinned too.

## The example setup

A toy support agent in a folder called `my-ai/`:

- `model.bin` — the model (here, 2 KB of stand-in bytes)
- `config.json` — its settings (`temperature`, `max_tokens`, …)
- `system-prompt.txt` — the system prompt
- `infer.py` — the program that runs it. It reads the model, config,
  and prompt through the `SEALRUN_ARTIFACT_*` environment variables
  SealRun sets (explained in step 3) instead of opening file paths.

Keys and state live outside the artifact folder, in `keys/` and
`state/`.

## Step 1 — Generate a signing key

```bash
sealrun keygen --private-key keys/private.wif --public-key keys/public.pub
```

```
Development keypair generated. Protect the private key.
```

The private key is written with owner-only permissions (0600). Whoever
holds it can sign manifests as you, so treat it like any other signing
key. `keygen` is for development and this walkthrough; for production,
generate the key offline and keep it off the machine that runs the AI.

## Step 2 — Fingerprint the run and sign it

Create a manifest listing the artifacts. SealRun hashes each file's
exact bytes with SHA-256.

```bash
sealrun manifest-create \
  --root my-ai \
  --artifact model.bin --artifact config.json --artifact system-prompt.txt \
  --release-id support-agent-v3 --release-seq 1 \
  --output state/manifest.json
```

```
Unsigned manifest written: state/manifest.json
```

`--release-seq` is a counter you increase with every release. It is
what lets a verifier reject an older, legitimately signed release
later (rollback protection).

Sign it:

```bash
sealrun manifest-sign \
  --manifest state/manifest.json \
  --private-key keys/private.wif \
  --output state/manifest.signed.json
```

```
Signed manifest written: state/manifest.signed.json
```

## Step 3 — Launch your AI through SealRun

You can check a manifest without running anything:

```bash
sealrun verify \
  --root my-ai \
  --manifest state/manifest.signed.json \
  --public-key keys/public.pub
```

```
VERIFIED: 3 artifact(s): model.bin, config.json, system-prompt.txt
```

But `verify` alone leaves a gap: it checks the files and exits, and
your program then opens the files by path — something could swap them
in between. `launch` closes that gap. It verifies, keeps the verified
files open, and starts your command with the open files handed to it:

```bash
sealrun launch \
  --root my-ai \
  --manifest state/manifest.signed.json \
  --public-key keys/public.pub \
  -- python3 my-ai/infer.py
```

```
model loaded: 2048 bytes, temperature=0.2
system prompt: You are a support agent. Be concise. Never invent prices.
answer: (toy model output)
```

How your program receives the artifacts: SealRun sets one environment
variable per artifact, named `SEALRUN_ARTIFACT_` + the file name in
upper case with dots and dashes as underscores (`model.bin` →
`SEALRUN_ARTIFACT_MODEL_BIN`). Each variable holds a path to the
already-open, already-verified file, so your program reads the exact
bytes that were checked — never a path that could have been swapped
after the check.

By default, SealRun first copies each artifact into a sealed, frozen
snapshot in memory, so the running program is insulated even if a
writer keeps changing the original files during the run:

```bash
sealrun launch \
  --root my-ai \
  --manifest state/manifest.signed.json \
  --public-key keys/public.pub \
  -- python3 my-ai/infer.py
```

Sealing copies every artifact into RAM. Pass `--no-seal` only if you
accept the in-place-mutation risk — an unsealed launch prints a warning
and the child reads the verified descriptors directly.

From here on, your AI runs exactly as before. SealRun does not wrap,
sandbox, or slow down the model itself — it guards the door, not the
room.

## Step 4 — Record the run in the audit journal

The journal is a hash-chained log: every entry contains the hash of
the one before it, so editing any earlier entry breaks the chain.

Record that you adopted this release. The acceptance is bound to the
signed manifest's hash, so it names exactly which bytes were adopted.
The manifest's signature is checked against your public key *before*
the acceptance is recorded, so both are required:

```bash
sealrun audit-manifest-accepted \
  --journal state/audit.jsonl \
  --release-seq 1 --release-id support-agent-v3 \
  --manifest state/manifest.signed.json \
  --public-key keys/public.pub
```

```
Manifest acceptance recorded: seq=1 hash=4b7be6fb…
```

Append operational events as they happen:

```bash
sealrun audit-append \
  --journal state/audit.jsonl \
  --event-type model-run \
  --detail "support-agent-v3 answered ticket #4821"
```

```
Audit event appended: seq=2 hash=32b7869a…
```

Verify the chain any time:

```bash
sealrun audit-verify --journal state/audit.jsonl
```

```
AUDIT OK: 2 event(s)
```

## Step 5 — Prove it later

Months from now, someone asks: *which model and settings produced
that answer?* You hand them three things — the signed manifest, the
public key, and the journal. They run the same two commands
(`sealrun verify` and `sealrun audit-verify`) against the artifact
folder. They do not need your private key, your word, or access to
your systems: the signature proves the manifest is yours, the hashes
prove the files are the ones it names, and the journal proves the
record was not edited afterwards.

If you serve many verifiers, `--min-release-seq` on `verify` and
`launch` rejects any manifest older than the sequence you name, so a
stale but validly signed release cannot be quietly rolled back in.

## Try breaking it

Two one-minute experiments, so you can watch it fail closed instead
of taking the claim on faith:

**1. Change one setting.** Edit `config.json` (for example,
`temperature` 0.2 → 0.9) and launch again:

```
ERROR: artifact integrity mismatch: config.json
```

Exit code 1 — the AI never starts. Restore the file and the launch
succeeds again.

**2. Rewrite the journal.** Edit any word in an entry in
`state/audit.jsonl` and run `sealrun audit-verify` again:

```
ERROR: audit event hash mismatch at sequence 2
```

Editing history is detectable, always, because every entry is chained
to the next.

## Optional — anchor the journal to a public ledger

Everything above is local: it proves the record was not altered
*since it was written*, to anyone holding the journal. A local
administrator with full access could still rewrite the whole journal
from scratch and re-chain it. Anchoring closes that last hole: the
journal's head hash is periodically committed to a blockchain (BSV),
so the history is pinned to something no local administrator
controls.

Anchoring is an upgrade, not a prerequisite — start without it. When
you want it, anchor signing goes through a human, not the machine:
the publisher prepares an unsigned transaction, a person reviews and
signs it with their own credentials, and only then is it broadcast.
See [`docs/anchoring-protocol.md`](anchoring-protocol.md) for the
design, [`docs/offline-signing-handoff.md`](offline-signing-handoff.md)
for the flow, and
[`docs/ceremony-tester-walkthrough.md`](ceremony-tester-walkthrough.md)
to run the whole ceremony yourself on testnet play money.

## What SealRun does not do

- It does not prove the recorded events are *true* or *complete* —
  only that they were not altered after being recorded.
- It does not sandbox the AI or judge its outputs. It proves what
  ran, not whether the model behaved well.
- It does not stop prompt injection, data poisoning, or scraping.
  Those are different problems; this is the provenance layer.

## Where to go next

- [`docs/high-assurance-profile.md`](high-assurance-profile.md) — the strongest launch configuration: v2 + sealed artifacts + verified executable binding.
- [`docs/launcher.md`](launcher.md) — the `launch` contract in
  detail, including privilege dropping and residual limits.
- [`docs/reviewer-quickstart.md`](reviewer-quickstart.md) — verify
  this repository itself in about five minutes.
- [`REVIEW.md`](../REVIEW.md) — the scoped request for independent
  security review, including known limitations.
- [`SECURITY.md`](../SECURITY.md) — how to report a vulnerability
  privately.

## Updating

Check the version you have:

```bash
sealrun --version
```

```
sealrun 1.0.0
```

If you installed from PyPI, update with:

```bash
pip install --upgrade sealrun
```

To get a specific version instead:

```bash
pip install sealrun==1.0.0
```

If you installed from a clone with `pip install -e .`, update by
pulling main in the clone folder — no reinstall needed:

```bash
git pull
```

New features only arrive with a new PyPI release; main is ahead of
PyPI. Docs-only changes, like this guide, do not need a new release.

## Uninstalling

To remove SealRun completely, remove the package, the state
directory, and the files the wizard created.

Remove the package:

```bash
pip uninstall sealrun
```

Remove the state directory (the audit journal lives here):

```bash
rm -rf ~/.local/state/sealrun/
```

If you ran the wizard with `sudo`, also remove the privileged copy:

```bash
sudo rm -rf /root/.local/state/sealrun/
```

Remove the wizard-created `keys/` and `state/` folders from the
folder where you ran setup, and delete the repo clone if you cloned
it:

```bash
rm -rf keys/ state/
```

Deleting `keys/private.wif` is fine if you only want to verify old
work later — verification needs only the public key and the signed
manifests. Anything already anchored stays on the public testnet
ledger (hashes only, no private data) and cannot be removed.
