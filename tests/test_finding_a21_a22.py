"""Regression tests for findings A21 / A22 (Oct 21, 2026 independent review).

A21: `signer expect` / config writes were non-atomic — the whole config,
including the TOTP secret, was truncated and rewritten in place, so a
crash between truncate and write destroyed the secret irrecoverably.
Batch 1 (A11) already fixed this: every signer config/state write goes
through `_write_private_text`, a fresh 0600 temp file + fsync +
``os.replace`` + directory fsync. These tests prove the A21 crash
scenario against current main — all three fail on the pre-A11 code
(same inode after `expect`; no error when the rename/write fails).

A22: `--expected-payload` / `expect` bypass the operator's out-of-band
check entirely. Round 3 (A9) fixed the silent half: `sign
--expected-payload` without `--override-expected` refuses before any
prompt. The residual fixed here is the acknowledged override: with the
flag, the signing proceeded with no banner in the review display and
no trace in the audit log, so the operator could not tell the recorded
expectation had been bypassed. These tests fail on the pre-fix code
(no banner, no `expectation_overridden` entry, no payload source on
the request/signed entries).

The `expect` half of A22 is the same surface as A8 (unauthenticated
`signer expect` re-points the recorded expectation); A8 was accepted
with a written rationale in REVIEW.md known limitations (signer config
integrity is part of the signer-host trust domain), so no code change
is claimed for it here.
"""

import base64
import json
import os
from unittest import mock

import pytest

from sealrun.anchor import encode_anchor_payload
from sealrun.bsv import (
    PrivKey,
    Tx,
    TxIn,
    TxOut,
    build_op_return_script,
    build_p2pkh_script_for_address,
)
from sealrun.signer_cli import (
    SignerError,
    hash_password,
    load_config,
    set_expectation,
    sign_flow,
    totp_code,
)

RFC_SECRET_B32 = base64.b32encode(b"12345678901234567890").decode("ascii")
PASSWORD = "correct horse"
FIXED_TIME = 59
PREV_TXID = "11" * 32
UTXO_VALUE = 99_500
FEE = 500


@pytest.fixture
def env(tmp_path):
    """A valid signer setup: throwaway key, config, expected UTXO/payload."""
    key = PrivKey.generate()
    addr = key.address("testnet")
    payload = encode_anchor_payload(
        head_hash="ab" * 32, start_seq=5, end_seq=5,
        release_seq=0, prev_txid=PREV_TXID)
    key_path = tmp_path / "anchor-key.txt"
    key_path.write_text(key.wif("testnet"), encoding="ascii")
    os.chmod(key_path, 0o600)
    config = {
        "version": 1,
        "network": "testnet",
        "username": "operator",
        "anchor_address": addr,
        "key_file": "anchor-key.txt",
        "log_file": "audit.jsonl",
        "fee_cap_sats": 2000,
        "expected_prev_txid": PREV_TXID,
        "expected_utxo": {"txid": PREV_TXID, "vout": 1, "value": UTXO_VALUE},
        "expected_payload_hex": payload.hex(),
        "password": hash_password(PASSWORD),
        "totp": {"secret": RFC_SECRET_B32, "digits": 6},
    }
    config_path = tmp_path / "signer.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    os.chmod(config_path, 0o600)
    return {
        "dir": tmp_path,
        "key": key,
        "addr": addr,
        "payload": payload,
        "config_path": config_path,
        "key_path": key_path,
        "config": config,
    }


def _other_payload():
    """A different valid payload with the same prev_txid (so the
    prev_txid hard rule still passes; only the journal head / sequence
    range / release_seq differ) — the builder-forged override."""
    return encode_anchor_payload(
        head_hash="cd" * 32, start_seq=9, end_seq=9,
        release_seq=7, prev_txid=PREV_TXID)


def _unsigned_tx(env, *, payload=None):
    payload = env["payload"] if payload is None else payload
    outputs = [TxOut(0, build_op_return_script(payload)),
               TxOut(UTXO_VALUE - FEE,
                     build_p2pkh_script_for_address(env["addr"], "testnet"))]
    return Tx(inputs=[TxIn(PREV_TXID, 1)], outputs=outputs)


def _auth_fns(env):
    code = totp_code(RFC_SECRET_B32, FIXED_TIME, digits=6)

    def input_fn(prompt):
        if "Username" in prompt:
            return "operator"
        if "TOTP" in prompt or "code" in prompt:
            return code
        raise AssertionError(f"unexpected prompt: {prompt!r}")

    def getpass_fn(prompt):
        return PASSWORD

    return input_fn, getpass_fn


def _log_entries(env):
    log_path = env["dir"] / "audit.jsonl"
    if not log_path.exists():
        return []
    return [json.loads(line) for line in log_path.read_text().splitlines()
            if line.strip()]


def _sign(env, *, payload=None, cli_payload_hex=None):
    """Run one ceremony; return (display text, log entries)."""
    tx = _unsigned_tx(env, payload=payload)
    shown: list[str] = []
    input_fn, getpass_fn = _auth_fns(env)
    sign_flow(env["config_path"], tx.serialize().hex(),
              expected_payload_hex=cli_payload_hex,
              input_fn=input_fn, getpass_fn=getpass_fn,
              output_fn=shown.append, time_fn=lambda: float(FIXED_TIME))
    return "\n".join(shown), _log_entries(env)


# --- A21: config writes are atomic (already fixed by A11) -------------------


def test_expect_replaces_the_config_inode(env):
    """A21: `expect` renames a fresh file into place; it never truncates
    the live config in place."""
    config_path = env["config_path"]
    ino_before = os.stat(config_path).st_ino
    secret_before = env["config"]["totp"]["secret"]
    set_expectation(config_path, prev_txid="44" * 32,
                    utxo_txid="44" * 32, utxo_vout=1, utxo_value=98_000)
    assert os.stat(config_path).st_ino != ino_before
    assert load_config(config_path)["totp"]["secret"] == secret_before


def test_expect_crash_at_rename_leaves_the_config_intact(env):
    """A21: a crash at the rename step leaves the previous config —
    and its TOTP secret — byte-identical."""
    config_path = env["config_path"]
    bytes_before = config_path.read_bytes()
    secret_before = env["config"]["totp"]["secret"]
    with mock.patch("sealrun.signer_cli.os.replace",
                    side_effect=OSError("simulated crash at rename")):
        with pytest.raises(SignerError):
            set_expectation(config_path, prev_txid="55" * 32,
                            utxo_txid="55" * 32, utxo_vout=1,
                            utxo_value=97_000)
    assert config_path.read_bytes() == bytes_before
    assert load_config(config_path)["totp"]["secret"] == secret_before


def test_expect_crash_during_write_leaves_the_config_intact(env):
    """A21: a crash while the new bytes are being written leaves the
    previous config — and its TOTP secret — byte-identical."""
    config_path = env["config_path"]
    bytes_before = config_path.read_bytes()
    secret_before = env["config"]["totp"]["secret"]
    with mock.patch("sealrun.signer_cli.os.fsync",
                    side_effect=OSError("simulated crash during write")):
        with pytest.raises(SignerError):
            set_expectation(config_path, prev_txid="66" * 32,
                            utxo_txid="66" * 32, utxo_vout=1,
                            utxo_value=96_000)
    assert config_path.read_bytes() == bytes_before
    assert load_config(config_path)["totp"]["secret"] == secret_before


# --- A22: an acknowledged --expected-payload override must be visible ------


def test_override_signing_banners_the_override_in_the_review_display(env):
    """A22: with --expected-payload (acknowledged), the review display
    opens with a warning naming the recorded and override payloads."""
    other = _other_payload()
    display, _ = _sign(env, payload=other, cli_payload_hex=other.hex())
    assert "OVERRIDES the recorded expectation" in display
    assert env["payload"].hex() in display
    assert other.hex() in display
    assert display.index("OVERRIDES") < display.index("=== Anchor transaction")


def test_override_signing_is_recorded_in_the_audit_log(env):
    """A22: the override is written to the audit log before the review
    display, and the request/signed entries name the payload source."""
    other = _other_payload()
    _, entries = _sign(env, payload=other, cli_payload_hex=other.hex())
    decisions = [e["decision"] for e in entries]
    assert "expectation_overridden" in decisions
    override = next(e for e in entries
                    if e["decision"] == "expectation_overridden")
    assert override["recorded_payload_hex"] == env["payload"].hex()
    assert override["override_payload_hex"] == other.hex()
    request = next(e for e in entries if e["decision"] == "request")
    assert request["expected_payload_source"] == "override"
    assert request["expected_payload_hex"] == other.hex()
    signed = next(e for e in entries if e["decision"] == "signed")
    assert signed["expected_payload_source"] == "override"


def test_signing_against_the_recorded_expectation_has_no_banner(env):
    """A22 guard: a normal signing against the recorded expectation
    shows no override warning and is logged as recorded."""
    display, entries = _sign(env)
    assert "OVERRIDES" not in display
    assert "WARNING" not in display
    request = next(e for e in entries if e["decision"] == "request")
    assert request["expected_payload_source"] == "recorded"
    assert request["expected_payload_hex"] == env["payload"].hex()
    assert "expectation_overridden" not in [e["decision"] for e in entries]


def test_command_line_payload_without_a_recorded_expectation_is_bannered(env):
    """A22: with no recorded expectation, a command-line payload is
    still bannered — there is no out-of-band value to compare against."""
    config = dict(env["config"])
    config["expected_payload_hex"] = None
    env["config_path"].write_text(json.dumps(config), encoding="utf-8")
    os.chmod(env["config_path"], 0o600)
    other = _other_payload()
    display, entries = _sign(env, payload=other, cli_payload_hex=other.hex())
    assert "no expectation was recorded" in display
    request = next(e for e in entries if e["decision"] == "request")
    assert request["expected_payload_source"] == "command_line"


def test_override_with_a_payload_identical_to_the_recorded_one_is_not_an_override(env):
    """A22 guard: a command-line payload identical to the recorded one
    (even in different hex case) is not an override — no false alarm."""
    display, entries = _sign(env, cli_payload_hex=env["payload"].hex().upper())
    assert "OVERRIDES" not in display
    assert "WARNING" not in display
    request = next(e for e in entries if e["decision"] == "request")
    assert request["expected_payload_source"] == "recorded"
    assert "expectation_overridden" not in [e["decision"] for e in entries]
