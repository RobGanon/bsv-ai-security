# STATUS — SealRun security fixes

Branch: docs batch (from `main` @ `a3fd789b`).
Counts and fixed-list entries for PR #67 / PR #68 are marked as
not yet merged in this draft; they become merged entries only
after those PRs merge and a full suite on merged bytes confirms
the counts.

**Legend.** *proven* = a regression test exists that **fails on the
pre-fix code** and passes here. *fixed, unproven* = the behaviour is
fixed but no test proves it. *open* = not fixed.

## Fixed and proven (fail-on-old-code regression test exists)

| Item | Fix | Test |
|---|---|---|
| **A1** | Injected record store: the publisher now re-derives the payload from the journal for **both** the `pending` and the `broadcast` branch of the dedupe path, and refuses to anchor on a store that disagrees with the journal | `tests/test_round2_regressions.py::test_a1_injected_pending_record_is_not_broadcast`, `::test_a1_injected_broadcast_record_is_not_reported_as_anchored` |
| **A2** | The broadcast txid is compared against the locally computed txid; a mismatch is refused | `::test_a2_broadcast_txid_must_match_the_locally_computed_one` |
| **A3** | The "already known" body heuristic now requires a 2xx status; a rejected broadcast is never recorded as a success (covered on 400 and 500, with and without the "already"/"258:" text) | `::test_a3_rejected_broadcast_is_never_treated_as_success[400]`, `[500]`, and `::test_a3_already_known_on_success_is_still_a_success` |
| **A4** | TOTP codes are single-use: the matched time-step is persisted and re-used codes are refused; the consume is guarded by an exclusive lock | `tests/test_signer_cli.py` — 11 tests (`test_totp_code_cannot_be_replayed`, `::test_concurrent_ceremonies_consume_a_code_only_once`, …) |
| **A5** | An acceptance is only recorded against a manifest whose signature verifies against a trusted key; the hash-only binding (which could never be verified) is refused | `::test_a5_acceptance_for_an_invalid_signature_manifest_is_refused`, `::test_a5_acceptance_bound_to_an_unverifiable_hash_is_refused` |
| **A6** | The launcher does not forward the caller's environment to the child (only `PATH` is carried over) | `::test_a6_launcher_does_not_forward_the_parent_environment`, `::test_a6_launcher_child_does_not_see_parent_secrets` |
| **A7** | `sealrun publish --broadcast` exits non-zero when the broadcast fails | `::test_a7_publish_broadcast_exits_non_zero_when_the_broadcast_fails` |
| **A10** | BEEF transactions: the txid is the hash of the raw bytes, and non-canonical CompactSize encodings are rejected | `tests/test_beef.py::test_parse_beef_rejects_noncanonical_varint`, `::test_parse_beef_rejects_txid_that_does_not_match_raw_bytes` |
| **A11** | Key material can no longer be written into an attacker-pre-created file: `generate_keypair` creates with `O_EXCL` (non-force) or a fresh 0600 temp file + rename (force), and signer config rewrites go through a fresh 0600 temp file + rename; modes are set with `fchmod()` before writing. The suggested parent-dir writability refusal was deliberately NOT implemented: `keygen` defaults to a `keys/` dir created with umask-dependent mode (0775 under umask 0002), so a refusal would break the default flow — and planting is harmless once writes are atomic | `tests/test_core.py::test_generate_keypair_force_replaces_precreated_hardlink_without_writing_through[private]`, `[public]`, `::test_generate_keypair_never_writes_into_planted_file`, `tests/test_signer_cli.py::test_set_expectation_replaces_config_without_writing_through_hardlink` |
| **A12 (8a only)** | The header-chain walk (no-`--daa` path) rejects any header above the checkpoint whose declared target exceeds 16x the checkpoint header's own target; a fabricated chain with bits `0x1f00ffff` (~195,815x easier than the checkpoint target) is rejected | `tests/test_a12_target_ceiling.py` (4 tests: fabricated easy-bits chain rejected via `verify_chain_to_checkpoint` and via `HeaderChainVerifier`, single fabricated header rejected with the height in the reason, real TTN chain still verifies) |
| **A15** | Aggregate `verified` is the conjunction of the checks actually applied: every `apply_*` helper (SPV/BUMP/BEEF inclusion, header chain, anchor signatures, payload binding) folds its outcome into top-level `verified`, in both the plain and journal result shapes, and `anchor-chain-verify` also fails the process on a false aggregate; the initial `chain_inclusion_verified: False` still means "not yet checked", so local-only verification keeps `verified: True` | `tests/test_a15_aggregate_verified.py` — 12 tests (failed SPV/header-chain/signatures/binding/BUMP/BEEF each flip the aggregate, plain shape, passing checks keep it True, CLI stdout `verified: false` on failed SPV with exit 1; the CLI test parses stdout as JSON and asserts top-level `verified`, since the old substring assertion also matched the nested per-anchor `chain_inclusion` flag and passed vacuously on unfixed code). Nested `chain["verified"]` stays continuity-only by design — folding applied checks into it would misreport them as "anchor chain continuity is not verified" in the v2 acceptance verdict — so the aggregate lives at top-level `verified` only. |
| **A16** | `launch()` now seals by default (`seal=True`); `--seal` is still accepted, a new `--no-seal` flag covers operators who accept the risk, and an unsealed launch prints a stderr warning after verification, before exec. Behaviour change: sealed launch requires `memfd_create`, so `--no-seal` is needed on non-Linux. A fresh memfd is mode 0777, so `_seal_fd` now `fchmod`s the sealed copy to the source mode (a 0644 artifact no longer becomes executable in the child). | `tests/test_a16_seal_by_default.py` — 6 tests (default launch freezes bytes, `--no-seal` warns, CLI default / `--no-seal` / `--seal`, sealed copy preserves source mode) |
| **A17** | Documentation-only fix: the README rollback bullet now states rollback protection is opt-in for `verify` and enforced in v2 launches, and the "Rollback protection" section states the no-flag default explicitly. Enforcement was rejected: `verify` is stateless, so a persisted high-water mark would live in the same trust domain as the manifest (an attacker presenting an old manifest could reset it — no security gain), with bricking risks on fresh machines and deliberate rollbacks. | `tests/test_a17_rollback_readme.py` — 4 tests (3 wording tests fail on the unfixed README; 1 pins the default behaviourally) |
| **A18** | `Publisher._save_store` now flushes and `fsync`s the temp file before `os.replace()`, then fsyncs the parent directory; failures raise fail-closed `PublisherError` instead of silently losing the txid. | `tests/test_publisher_store.py::test_save_fsyncs_file_before_replace_and_directory_after`, `::test_save_file_fsync_failure_fails_closed`, `::test_save_directory_fsync_failure_fails_closed` |
| **A19** | `create_anchor_payload` takes an optional `events` snapshot, re-verified in memory, instead of re-reading the journal file; `build_checkpoint` / `run_once` read once and pass the snapshot through. A concurrent append no longer aborts the run as "internal error". | `tests/test_a19_journal_read_once.py` — 5 tests (deterministic repro, threaded writer, snapshot/file equivalence, later appends ignored, tampered snapshot fails closed) |
| **A20** | A prepared-but-never-broadcast head now reports `"already-prepared"`; only a real broadcast record reports `"already-anchored"`. | `tests/test_publisher.py::test_run_once_prepared_never_broadcast_reports_already_prepared`, `::test_run_once_broadcast_head_still_reports_already_anchored` |
| **N1** | The TOTP single-use state file is now authenticated: it stores `{"last_used_step": N, "mac": HMAC-SHA256}` with the MAC key derived from the TOTP secret and the MAC over the decimal step, verified with `hmac.compare_digest`; a missing or bad MAC fails closed. Pre-fix state files (no `mac`) are refused with an error telling the operator to delete `totp-state.json` and sign again with a fresh code — no silent migration, since trusting the stored step would let a pre-forged file through. Residuals (deletion still resets; state is directory-keyed, not signer-keyed) are documented in `docs/signer-cli.md`. | `tests/test_signer_cli.py::test_forged_totp_state_file_is_refused`, `::test_totp_state_file_carries_a_valid_mac`, `::test_totp_state_step_tampered_under_a_stale_mac_is_refused`, `::test_totp_state_mac_from_another_secret_is_refused`, `::test_pre_fix_totp_state_file_without_mac_fails_closed` |
| **N2** | The launcher carries `PATH` into the child, so a command found only on `PATH` still launches by name; the `launch()` docstring now describes this | `::test_n2_launch_finds_a_command_by_name_via_path`, `::test_n2_child_environment_carries_path_only` |
| **N3** | A non-ASCII-digit TOTP code fails closed instead of raising `TypeError` out of the CLI | `::test_n3_non_ascii_totp_code_fails_closed_without_raising`, `::test_n3_non_ascii_totp_code_does_not_escape_as_an_exception` |
| **N4** | The BUMP varint reader rejects non-canonical CompactSize, consistent with the transaction and envelope readers | `::test_n4_bump_rejects_noncanonical_varint` (3 cases), `::test_n4_beef_envelope_with_a_noncanonical_bump_is_rejected` |

## Fixed without a test (documentation only — no behaviour to regress)

| Item | Change |
|---|---|
| **N5** | The inline deliberation left in `sealrun/cli.py` (the "should we require the public key?" commentary) is gone; the code states the rule. |
| **N6** | `docs/using-sealrun.md` and `docs/phase2-implementation.md` now show `audit-manifest-accepted` with `--public-key`, matching the CLI. The end-user guide previously failed at the first anchor. |

## Batch 1 triage — A13/A14 (branch `fix/a13-journal-parent-symlink`)

Re-verified Dec 12, 2026 against `main` @ `09798a5`. Both findings were
still open in the form described below; the Oct 21 PoCs reproduce on
current main (repro scripts in the PR description).

| Item | Fix | Test |
|---|---|---|
| **A13** | The journal is now opened through a component-wise `O_NOFOLLOW` traversal (`_open_parent_dir_fd` in `sealrun/core.py`): every path component from `/` down is opened with `O_DIRECTORY \| O_NOFOLLOW` and the journal itself with `openat` on the parent descriptor, so a symlinked parent *or* ancestor is refused instead of redirecting the append. `pin_journal_identity` pins through the same traversal. The false comment (that `O_NOFOLLOW` closes a parent-directory swap) is corrected at the append site and at the module constant. | `tests/test_finding_a13_a14.py::test_append_refuses_symlinked_parent_directory`, `::test_append_refuses_symlinked_ancestor_directory`, `::test_append_refuses_symlinked_parent_with_existing_attacker_journal`, `::test_pin_journal_identity_refuses_symlinked_ancestor`, `::test_append_creates_no_directories_through_symlinked_ancestor` |
| **A14** | Partly fixed before this PR: the append path already read prior events from the locked fd (`_read_jsonl_fd`), proven by `test_prior_events_are_read_from_the_locked_fd_not_the_path`. The residual was real: `verify_audit_journal` and `read_journal_prefix` still re-read **by path** after only an `is_symlink()` pre-check, and followed a symlinked parent to an attacker's journal. Both now open through `_open_journal_fd` (traversal + fstat regular-file check) and read from the descriptor; a symlinked parent/ancestor is refused rather than misreported as a missing journal. | `tests/test_finding_a13_a14.py::test_verify_audit_journal_refuses_symlinked_parent`, `::test_verify_audit_journal_refuses_symlinked_ancestor`, `::test_read_journal_prefix_refuses_symlinked_parent`, `::test_read_journal_prefix_refuses_symlinked_ancestor` |

Notes: the same parent-symlink shape exists in `sealrun/checkpoint_cache.py::append_checkpoint_cache` (same false comment) — not the journal, so out of scope here; flagged as a follow-up. The detached channel-list side files (`write_detached_channel_list` / `load_channel_list`) open by path through the journal parent but are gated by the §5.7 ownership predicate and, when a pinned identity is passed, by the parent-inode re-check; with `pin_journal_identity` now traversal-pinned, a pre-existing symlinked ancestor can no longer be pinned silently. No change made there in this PR.

Follow-ups on the same branch: `create_bundle` in `sealrun/proof_bundle.py` now reads the journal from a descriptor (`_open_journal_fd` / `_read_all_fd`) instead of `Path.read_bytes()` after verification, closing the verify-to-read path swap; `_ensure_journal_parent` refuses before creating directories when an existing ancestor is a symlink, so no directories are created inside an attacker target. Behaviour change (intended posture, noted for the release notes): a legitimate journal under a symlinked ancestor (e.g. a symlinked home directory) is now refused instead of followed.

## Round 3 — A1 residual + A9 (branch `a1-predecessor-verification`)

| Item | Fix | Test |
|---|---|---|
| **A1 residual** | `create_anchor_payload` takes an explicit `end_seq` (historical re-derivation), and the publisher re-derives **every** broadcast record from the journal, in chain order, before acting on the store (`_verify_broadcast_chain`). The store loader's continuity checks (issue #8) never bound records to the journal; now a store that is internally consistent yet journal-false is refused | `tests/test_round2_regressions.py::test_a1r_*` (6 tests; the tip-payload and transplanted-store cases fail on the pre-fix code, the rest are layered coverage) |
| **A9** | `signer sign --expected-payload` requires `--override-expected` as an explicit acknowledgment; unacknowledged overrides refuse before any prompt | `tests/test_signer_cli.py::test_expected_payload_override_requires_the_flag`, `::test_main_return_codes` |
| **A8** | Accepted, no code: the rationale is written into REVIEW.md's known limitations (signer config integrity is part of the signer-host trust domain) | — |

## Accepted residual — A12 (8b)

- **A12 8b (single-block `--spv` / `--bump` alone)** still accepts a
  fully self-consistent fabricated block: one block carries no trust
  anchor to bound its declared bits against, so no code change
  inside a single-block check can fix it. Recorded as an **accepted
  documented residual**, not a fix. Mitigation: use `--spv` together
  with the header-chain walk — which now rejects fabricated
  easy-bits chains (A12 8a, fixed above) — not a lone block check;
  a lone block check is not hostile-provider proof.

## Known residual (identified in round 2, not yet fixed)
- **`audit-append --event-type manifest_accepted` still writes an
  acceptance with no verification at all** (issue #11, the operator's
  journal write access is trusted by design). The CLI's
  `audit-manifest-accepted` now verifies, but the generic append path
  does not. Fix in PR #68 (not yet merged): refuse generic
  `manifest_accepted` in `audit-append`, directing users to
  `audit-manifest-accepted`. A chain-preserving repair path for
  already-poisoned journals is still not implemented.
- **A11 residual:** a group/world-writable parent directory still
  permits DoS and post-write substitution of the fresh key/config;
  atomic writes fix planting only. Follow-up idea: create a new
  `keys/` dir with mode 0700.

## Still open (from the 2026-10-21 independent review)

A21, A22, A23, A24, A25, A27, A28, A29, A30, A34,
A35, A36, A37, A38.
(A8 accepted with a written rationale and A9 fixed in round 3 — see
the round-3 table above. A12 8a is fixed — see the fixed table above;
A12 8b is an accepted documented residual — see above. A11–A20 and N1
were fixed in the Dec 12, 2026 triage batches — see the fixed table above.)
