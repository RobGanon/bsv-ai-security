# Phase 2 publishing foundation: current implementation

> Status note (Dec 13, 2026): this doc describes the original branch
> state, when the publishing config was the only code and no BSV client,
> serializer, signer, broadcaster, or SPV/header verifier existed. That
> has changed: a BSV client, transaction serializer, signer, and WoC
> broadcaster all exist (`sealrun.bsv`, `sealrun.broadcast`), three
> anchors are confirmed on-chain, and SPV / BUMP / BEEF / header-chain
> verification is implemented (`sealrun.spv`). What is still true of
> *this module* (`sealrun.publishing`): `load_publishing_config`
> validates a publishing configuration, and no production code consumes
> that configuration yet — the live broadcast path takes its network and
> endpoint from CLI flags and enforces the mainnet guards
> (`SEALRUN_BSV_MAINNET_CONFIRM` + `--confirm-mainnet`) directly. For
> the current state see [anchoring-protocol.md](anchoring-protocol.md).

This branch adds the first code foundation for the Phase 2 publishing design. It deliberately does **not** implement a BSV client, transaction serializer, wallet, signer, broadcast call, or SPV/header consensus verifier.

## Implemented

- `sealrun.publishing.PublishingConfig` and `load_publishing_config()` validate a publishing configuration: testnet by default, mainnet only together with the separate confirmation value `SEALRUN_BSV_MAINNET_CONFIRM=I_UNDERSTAND_MAINNET_RISK`.
- The backend selection is explicit: `provider` or `node`.
- Provider endpoints must use HTTPS. Node RPC may use HTTP only on loopback; remote node RPC requires HTTPS.
- Credentials embedded in endpoint URLs are rejected. Configuration representations redact tokens, credentials, and endpoint URLs.
- Fee rate and maximum fee must be positive integers.
- Typed protocol interfaces define the future provider/node adapter, independent verifier source, and signer boundary.
- Unit tests cover the mainnet confirmation gate (rejected without the confirmation value, accepted with it), backend validation, transport safeguards, redaction, and fee policy.

## Configuration examples

Provider backend:

```sh
export SEALRUN_BSV_NETWORK=testnet
export SEALRUN_BSV_BACKEND=provider
export SEALRUN_BSV_PROVIDER_URL=https://your-provider.example/api
export SEALRUN_BSV_PROVIDER_TOKEN='set-outside-the-repository'
export SEALRUN_BSV_FEE_RATE=1
export SEALRUN_BSV_MAX_FEE_SAT=10000
```

Self-hosted node backend:

```sh
export SEALRUN_BSV_NETWORK=testnet
export SEALRUN_BSV_BACKEND=node
export SEALRUN_BSV_NODE_RPC_URL=http://127.0.0.1:8332
# If required, set username/password using a local secret manager or shell.
export SEALRUN_BSV_NODE_RPC_USERNAME='operator'
export SEALRUN_BSV_NODE_RPC_PASSWORD='set-outside-the-repository'
```

These examples are illustrative only. No adapter consumes these settings yet — the loader is a validated configuration, not a live backend. Do not paste real credentials into source files, issues, pull requests, or chat. Mainnet values are accepted only together with the explicit confirmation value `SEALRUN_BSV_MAINNET_CONFIRM=I_UNDERSTAND_MAINNET_RISK`; without it, mainnet is rejected. Testnet remains the default, and mainnet must never be enabled by a single variable or by accident.

## Important limits

- Interfaces are contracts, not working network implementations — for
  *this module*. Working network implementations now exist elsewhere in
  the codebase (`sealrun.broadcast.WoCBroadcaster`, `sealrun.spv`).
- `load_publishing_config` does not prove that an endpoint is really a BSV testnet endpoint. Before any network call, a future adapter must verify the configured network identity against trusted chain parameters and fail closed.
- No private-key field exists in the configuration. Signing belongs behind the `Signer` protocol and should preferably be performed by an offline or external signer.
- No transaction is created or broadcast by this code (`sealrun.publishing`); transactions are built and broadcast by `sealrun.publisher` / `sealrun.broadcast`. No on-chain inclusion or confirmation claim can be made from this module alone.
- Mainnet publishing is gated by the explicit confirmation value `SEALRUN_BSV_MAINNET_CONFIRM=I_UNDERSTAND_MAINNET_RISK` (see `sealrun/publishing.py: MAINNET_CONFIRM_VALUE`); it must never be enabled by a single variable or by accident. This supersedes the earlier "mainnet blocked" position: the loader accepts mainnet with the confirmation literal, and testnet remains the default.

## Next implementation stage

1. Select and review a maintained BSV transaction library and consensus-compatible SPV/header validation implementation.
2. Implement mock adapters and a shared conformance suite.
3. Implement transaction serialization and local txid computation using tested library functionality.
4. Add independent Merkle proof and header-chain verification before any “accepted” result is possible.
5. Only after deterministic tests pass, add a manually enabled testnet integration test using a dedicated test key or external signer.
