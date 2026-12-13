"""Tests for the offline anchor signer CLI (sealrun/signer_cli.py).

Test-first: these tests were written before the implementation. All
key material here is freshly generated throwaway keys; no real key
material, no network, no mainnet.
"""

import base64
import hashlib
import hmac
import json
import os
import stat
from pathlib import Path

import pytest

from sealrun import signer_cli
from sealrun.anchor import decode_anchor_payload, encode_anchor_payload
from sealrun.bsv import (
    SIGHASH_ALL_FORKID,
    PrivKey,
    Tx,
    TxIn,
    TxOut,
    build_op_return_script,
    build_p2pkh_script_for_address,
    parse_tx,
    sighash_forkid,
    verify_sig,
)
from sealrun.signer_cli import (
    AUTH_FAILURES_FILENAME,
    Refusal,
    SignerError,
    _authenticate,
    _read_failure_count,
    backoff_delay_for_failures,
    check_hard_rules,
    format_review,
    hash_password,
    init_signer,
    load_config,
    main,
    run_sign,
    set_expectation,
    sign_approved_tx,
    sign_flow,
    totp_code,
    totp_verify,
    verify_password,
)

# RFC 6238 Appendix B: secret is the ASCII string "12345678901234567890".
RFC_SECRET_ASCII = b"12345678901234567890"
RFC_SECRET_B32 = base64.b32encode(RFC_SECRET_ASCII).decode("ascii")
# (timestamp, 8-digit TOTP) from the published RFC 6238 SHA-1 vectors.
RFC_VECTORS = [
    (59, "94287082"),
    (1111111109, "07081804"),
    (1111111111, "14050471"),
    (1234567890, "89005924"),
    (2000000000, "69279037"),
    (20000000000, "65353130"),
]

PASSWORD = "correct horse battery staple"
FIXED_TIME = 59
PREV_TXID = "11" * 32
UTXO_VALUE = 99_500
FEE = 500


def _exploding(*args, **kwargs):
    raise AssertionError("prompted for credentials during a pre-approval refusal")


@pytest.fixture
def env(tmp_path):
    """A valid signer setup: throwaway key, config, expected UTXO/payload."""
    key = PrivKey.generate()
    addr = key.address("testnet")
    payload = encode_anchor_payload(
        head_hash="ab" * 32,
        start_seq=5,
        end_seq=5,
        release_seq=0,
        prev_txid=PREV_TXID,
    )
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


def _unsigned_tx(env, *, payload=None, change_value=UTXO_VALUE - FEE,
                 change_addr=None, prev_txid=PREV_TXID, vout=1,
                 n_inputs=1, script_sig=b"", extra_outputs=()):
    payload = env["payload"] if payload is None else payload
    change_addr = env["addr"] if change_addr is None else change_addr
    outputs = [TxOut(0, build_op_return_script(payload))]
    if change_value is not None:
        outputs.append(
            TxOut(change_value, build_p2pkh_script_for_address(change_addr, "testnet"))
        )
    outputs.extend(extra_outputs)
    inputs = [TxIn(prev_txid, vout, script_sig=script_sig)]
    for _ in range(n_inputs - 1):
        inputs.append(TxIn("22" * 32, 0))
    return Tx(inputs=inputs, outputs=outputs)


def _auth_fns(env, *, password=PASSWORD, totp_time=FIXED_TIME, username="operator"):
    code = totp_code(env["config"]["totp"]["secret"], totp_time, digits=6)

    def input_fn(prompt):
        if "Username" in prompt:
            return username
        if "TOTP" in prompt or "code" in prompt:
            return code
        raise AssertionError(f"unexpected prompt: {prompt!r}")

    def getpass_fn(prompt):
        return password

    return input_fn, getpass_fn


def _log_entries(env):
    log_path = env["dir"] / "audit.jsonl"
    if not log_path.exists():
        return []
    return [json.loads(line) for line in log_path.read_text().splitlines() if line.strip()]


# --- TOTP: RFC 6238 vectors ------------------------------------------------


@pytest.mark.parametrize("timestamp,expected", RFC_VECTORS)
def test_totp_rfc6238_vectors_8_digit(timestamp, expected):
    assert totp_code(RFC_SECRET_B32, timestamp, digits=8) == expected


@pytest.mark.parametrize("timestamp,expected8", RFC_VECTORS)
def test_totp_rfc6238_vectors_6_digit(timestamp, expected8):
    # 6-digit codes are the same dynamic truncation modulo 10**6.
    assert totp_code(RFC_SECRET_B32, timestamp, digits=6) == expected8[-6:]


def test_totp_verify_window():
    code_now = totp_code(RFC_SECRET_B32, FIXED_TIME, digits=6)
    assert totp_verify(RFC_SECRET_B32, code_now, FIXED_TIME, digits=6)
    # One step either side is accepted.
    assert totp_verify(RFC_SECRET_B32, totp_code(RFC_SECRET_B32, FIXED_TIME - 30, digits=6),
                       FIXED_TIME, digits=6)
    assert totp_verify(RFC_SECRET_B32, totp_code(RFC_SECRET_B32, FIXED_TIME + 30, digits=6),
                       FIXED_TIME, digits=6)
    # Two steps out is rejected.
    assert not totp_verify(RFC_SECRET_B32, totp_code(RFC_SECRET_B32, FIXED_TIME + 60, digits=6),
                           FIXED_TIME, digits=6)
    assert not totp_verify(RFC_SECRET_B32, "000000", FIXED_TIME, digits=6)


def test_totp_wrong_secret_rejected():
    other = base64.b32encode(b"AAAAAAAAAAAAAAAAAAAA").decode("ascii")
    code = totp_code(RFC_SECRET_B32, FIXED_TIME, digits=6)
    assert not totp_verify(other, code, FIXED_TIME, digits=6)


# --- password hashing ------------------------------------------------------


def test_password_roundtrip_and_wrong_password():
    record = hash_password(PASSWORD)
    assert verify_password(PASSWORD, record)
    assert not verify_password("wrong password", record)
    assert record["iterations"] >= 100_000
    assert record["salt"] != record["hash"]


def test_password_record_is_not_plaintext():
    record = hash_password(PASSWORD)
    assert PASSWORD.encode() not in json.dumps(record).encode()


# --- private file loading: one descriptor, no stat-then-read window --------


def test_load_config_refuses_symlink(env):
    """Regression (outside review, 2026-10-20): the config path is opened
    once with O_NOFOLLOW and fstat()d on that descriptor, so a symlink
    in place of the config is refused rather than checked-then-read."""
    link = env["dir"] / "linked-config.json"
    link.symlink_to(env["config_path"])
    with pytest.raises(SignerError):
        load_config(link)


def test_config_totp_digits_bool_refused(env):
    """Regression (A33): JSON true passed the int check as 1, silently
    weakening TOTP to 1 digit. Both booleans are refused; 6 is accepted."""
    for bad in (True, False):
        config = dict(env["config"])
        config["totp"] = {"secret": RFC_SECRET_B32, "digits": bad}
        path = env["dir"] / "signer-bad-digits.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        os.chmod(path, 0o600)
        with pytest.raises(SignerError, match="digits"):
            load_config(path)
    config = dict(env["config"])
    config["totp"] = {"secret": RFC_SECRET_B32, "digits": 6}
    path = env["dir"] / "signer-good-digits.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    os.chmod(path, 0o600)
    assert load_config(path)["totp"]["digits"] == 6


def test_totp_code_digits_bool_refused():
    """Regression (A33, defense in depth): totp_code rejects bool digits."""
    for bad in (True, False):
        with pytest.raises(SignerError, match="digits"):
            totp_code(RFC_SECRET_B32, FIXED_TIME, digits=bad)
    assert len(totp_code(RFC_SECRET_B32, FIXED_TIME, digits=6)) == 6


def test_load_signer_key_refuses_symlink(env):
    from sealrun.signer_cli import load_signer_key

    config = load_config(env["config_path"])
    link = env["dir"] / "linked-key.txt"
    link.symlink_to(env["key_path"])
    config["key_file"] = "linked-key.txt"
    with pytest.raises(SignerError):
        load_signer_key(config, env["dir"])


# --- hard rules: refused pre-approval, before any credential prompt --------


def test_change_to_wrong_address_refused_before_prompt(env):
    other = PrivKey.generate().address("testnet")
    tx = _unsigned_tx(env, change_addr=other)
    with pytest.raises(Refusal) as exc:
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=_exploding, getpass_fn=_exploding,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)
    assert exc.value.rule == "change_address"


def test_bad_op_return_magic_refused(env):
    bad_payload = b"BADMAGIC" + env["payload"][8:]
    tx = _unsigned_tx(env, payload=bad_payload)
    with pytest.raises(Refusal) as exc:
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=bad_payload.hex(),
                  input_fn=_exploding, getpass_fn=_exploding,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)
    assert exc.value.rule == "payload_format"


def test_payload_mismatch_refused(env):
    other_payload = encode_anchor_payload(
        head_hash="cd" * 32, start_seq=5, end_seq=5, release_seq=0, prev_txid=PREV_TXID)
    tx = _unsigned_tx(env, payload=other_payload)
    with pytest.raises(Refusal) as exc:
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=_exploding, getpass_fn=_exploding,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)
    assert exc.value.rule == "payload_match"


def test_payload_prev_txid_mismatch_refused(env):
    payload = encode_anchor_payload(
        head_hash="ab" * 32, start_seq=5, end_seq=5, release_seq=0, prev_txid="22" * 32)
    tx = _unsigned_tx(env, payload=payload)
    with pytest.raises(Refusal) as exc:
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=payload.hex(),
                  input_fn=_exploding, getpass_fn=_exploding,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)
    assert exc.value.rule == "prev_txid"


def test_fee_over_cap_refused(env):
    tx = _unsigned_tx(env, change_value=UTXO_VALUE - 5000)
    with pytest.raises(Refusal) as exc:
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=_exploding, getpass_fn=_exploding,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)
    assert exc.value.rule == "fee_cap"


def test_negative_fee_refused(env):
    tx = _unsigned_tx(env, change_value=UTXO_VALUE + 1)
    with pytest.raises(Refusal) as exc:
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=_exploding, getpass_fn=_exploding,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)
    assert exc.value.rule == "fee"


def test_negative_output_value_refused_before_approval(env):
    env["config"]["expected_utxo"]["value"] = 100
    env["config_path"].write_text(json.dumps(env["config"]), encoding="utf-8")
    tx = _unsigned_tx(env, change_value=-1)  # fee = 101, within the cap
    with pytest.raises(Refusal) as exc:
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=_exploding, getpass_fn=_exploding,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)
    assert exc.value.rule == "output_value"


def test_wrong_utxo_refused(env):
    tx = _unsigned_tx(env, prev_txid="33" * 32)
    with pytest.raises(Refusal) as exc:
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=_exploding, getpass_fn=_exploding,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)
    assert exc.value.rule == "utxo"


def test_multi_input_refused(env):
    tx = _unsigned_tx(env, n_inputs=2)
    with pytest.raises(Refusal) as exc:
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=_exploding, getpass_fn=_exploding,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)
    assert exc.value.rule == "inputs"


def test_presigned_input_refused(env):
    tx = _unsigned_tx(env, script_sig=b"\x01\x02")
    with pytest.raises(Refusal) as exc:
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=_exploding, getpass_fn=_exploding,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)
    assert exc.value.rule == "unsigned"


def test_extra_output_refused(env):
    other = PrivKey.generate().address("testnet")
    extra = TxOut(100, build_p2pkh_script_for_address(other, "testnet"))
    tx = _unsigned_tx(env, extra_outputs=(extra,))
    with pytest.raises(Refusal) as exc:
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=_exploding, getpass_fn=_exploding,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)
    assert exc.value.rule in ("change_address", "outputs")


def test_missing_expected_payload_refused(env):
    env["config"]["expected_payload_hex"] = None
    env["config_path"].write_text(json.dumps(env["config"]), encoding="utf-8")
    tx = _unsigned_tx(env)
    with pytest.raises(Refusal) as exc:
        sign_flow(env["config_path"], tx.serialize().hex(),
                  input_fn=_exploding, getpass_fn=_exploding,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)
    assert exc.value.rule == "expected_payload"


def test_garbage_tx_refused(env):
    with pytest.raises((Refusal, SignerError)):
        sign_flow(env["config_path"], "00ff",
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=_exploding, getpass_fn=_exploding,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)


# --- authentication --------------------------------------------------------


def test_wrong_password_rejected(env):
    tx = _unsigned_tx(env)
    input_fn, getpass_fn = _auth_fns(env, password="wrong password")
    with pytest.raises(SignerError, match="authentication failed"):
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=input_fn, getpass_fn=getpass_fn,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)
    assert _log_entries(env)[-1]["decision"] == "auth_failure"


def test_wrong_username_rejected(env):
    tx = _unsigned_tx(env)
    input_fn, getpass_fn = _auth_fns(env, username="mallory")
    with pytest.raises(SignerError, match="authentication failed"):
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=input_fn, getpass_fn=getpass_fn,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)


def test_wrong_totp_rejected(env):
    tx = _unsigned_tx(env)

    def input_fn(prompt):
        if "Username" in prompt:
            return "operator"
        return "000000"

    with pytest.raises(SignerError, match="authentication failed"):
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=input_fn, getpass_fn=lambda p: PASSWORD,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)


# --- TOTP single use (A4) ---------------------------------------------------
#
# A TOTP code is valid for a whole 30-second step, so a stateless
# check lets one observed code authorize an unbounded number of
# signatures. The signer must consume the step: one code, one
# signature.


def test_totp_code_cannot_be_replayed(env):
    """A4 regression: the same TOTP code must not authorize a second
    signature.

    On the unfixed code both ceremonies succeed — the code is valid
    for the whole step, and nothing records that it was already used.
    """
    tx = _unsigned_tx(env)
    input_fn, getpass_fn = _auth_fns(env)

    first = sign_flow(env["config_path"], tx.serialize().hex(),
                      expected_payload_hex=env["payload"].hex(),
                      input_fn=input_fn, getpass_fn=getpass_fn,
                      output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)
    assert first

    # The very same code, presented again in the same time step.
    replay_fn, replay_getpass = _auth_fns(env)
    with pytest.raises(SignerError, match="authentication failed"):
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=replay_fn, getpass_fn=replay_getpass,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)


def test_totp_code_cannot_be_replayed_for_a_different_transaction(env):
    """A4 regression: a replayed code must not sign a *different*
    transaction either — the code is consumed, not the transaction."""
    first_tx = _unsigned_tx(env)
    input_fn, getpass_fn = _auth_fns(env)
    sign_flow(env["config_path"], first_tx.serialize().hex(),
              expected_payload_hex=env["payload"].hex(),
              input_fn=input_fn, getpass_fn=getpass_fn,
              output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)

    # A different (but equally valid) transaction, same code.
    other_tx = _unsigned_tx(env, change_value=UTXO_VALUE - FEE - 1)
    replay_fn, replay_getpass = _auth_fns(env)
    with pytest.raises(SignerError, match="authentication failed"):
        sign_flow(env["config_path"], other_tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=replay_fn, getpass_fn=replay_getpass,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)


def test_totp_step_is_consumed_across_skew_window(env):
    """A4 regression: the skew window must not reopen a consumed step.

    ``_auth_fns`` builds a code for the current step. A code from the
    *previous* step is also inside the accepted +-1 step window, so it
    is a valid code — but it must be refused once the current step has
    been consumed, because accepting it would let a shoulder-surfed
    code authorize a second signature.
    """
    tx = _unsigned_tx(env)
    input_fn, getpass_fn = _auth_fns(env)
    sign_flow(env["config_path"], tx.serialize().hex(),
              expected_payload_hex=env["payload"].hex(),
              input_fn=input_fn, getpass_fn=getpass_fn,
              output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)

    # The previous step's code, presented at the same timestamp. It is
    # within the skew window, so a stateless check accepts it.
    stale = totp_code(env["config"]["totp"]["secret"], FIXED_TIME - 30, digits=6)
    assert totp_verify(env["config"]["totp"]["secret"], stale, FIXED_TIME, digits=6)

    def stale_input_fn(prompt):
        if "Username" in prompt:
            return "operator"
        return stale

    with pytest.raises(SignerError, match="authentication failed"):
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=stale_input_fn, getpass_fn=lambda p: PASSWORD,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)


def test_totp_state_file_records_the_consumed_step(env):
    """The consumed time-step is persisted, so a second signer process
    (or a later invocation) sees that the code was already used."""
    tx = _unsigned_tx(env)
    input_fn, getpass_fn = _auth_fns(env)
    sign_flow(env["config_path"], tx.serialize().hex(),
              expected_payload_hex=env["payload"].hex(),
              input_fn=input_fn, getpass_fn=getpass_fn,
              output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)

    state_path = env["dir"] / "totp-state.json"
    assert state_path.exists()
    state = json.loads(state_path.read_text())
    assert state["last_used_step"] == FIXED_TIME // 30
    # The state file holds no secret material.
    assert "secret" not in state_path.read_text()


def test_totp_state_file_is_private(env):
    tx = _unsigned_tx(env)
    input_fn, getpass_fn = _auth_fns(env)
    sign_flow(env["config_path"], tx.serialize().hex(),
              expected_payload_hex=env["payload"].hex(),
              input_fn=input_fn, getpass_fn=getpass_fn,
              output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)
    mode = stat.S_IMODE(os.stat(env["dir"] / "totp-state.json").st_mode)
    assert mode == 0o600


def test_totp_replay_is_recorded_in_the_audit_log(env):
    """A replay attempt is worth seeing in the audit log, unlike the
    other factor failures whose cause is deliberately not disclosed."""
    tx = _unsigned_tx(env)
    input_fn, getpass_fn = _auth_fns(env)
    sign_flow(env["config_path"], tx.serialize().hex(),
              expected_payload_hex=env["payload"].hex(),
              input_fn=input_fn, getpass_fn=getpass_fn,
              output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)

    replay_fn, replay_getpass = _auth_fns(env)
    with pytest.raises(SignerError, match="authentication failed"):
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=replay_fn, getpass_fn=replay_getpass,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)

    reasons = [e.get("reason", "") for e in _log_entries(env)]
    assert any("replay" in r for r in reasons)


def test_broken_symlink_totp_state_fails_closed(env):
    """A broken symlink at the state path must not read as "no state
    yet": that would silently reset single-use protection. The signer
    refuses instead."""
    tx = _unsigned_tx(env)
    input_fn, getpass_fn = _auth_fns(env)
    sign_flow(env["config_path"], tx.serialize().hex(),
              expected_payload_hex=env["payload"].hex(),
              input_fn=input_fn, getpass_fn=getpass_fn,
              output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)

    state_path = env["dir"] / "totp-state.json"
    state_path.unlink()
    state_path.symlink_to(env["dir"] / "does-not-exist")

    replay_fn, replay_getpass = _auth_fns(env)
    with pytest.raises(SignerError):
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=replay_fn, getpass_fn=replay_getpass,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)


def test_corrupt_totp_state_fails_closed(env):
    """A corrupt state file must not silently re-enable a used code:
    the signer refuses rather than guessing."""
    tx = _unsigned_tx(env)
    input_fn, getpass_fn = _auth_fns(env)
    sign_flow(env["config_path"], tx.serialize().hex(),
              expected_payload_hex=env["payload"].hex(),
              input_fn=input_fn, getpass_fn=getpass_fn,
              output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)

    (env["dir"] / "totp-state.json").write_text("{not json", encoding="utf-8")
    os.chmod(env["dir"] / "totp-state.json", 0o600)

    replay_fn, replay_getpass = _auth_fns(env)
    with pytest.raises(SignerError):
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=replay_fn, getpass_fn=replay_getpass,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)


# --- TOTP single-use state authentication (N1) ---------------------------
#
# PR #56's A4 fix persisted the consumed step in totp-state.json with no
# authentication, so a write-only attacker (no read of the key or the
# config, no TOTP secret) could rewrite the file with a lower step and
# re-enable a consumed code. The state now carries an HMAC-SHA256 over
# the step, keyed by a key derived from the TOTP secret; a forged file
# is refused instead of trusted.


def _expected_totp_state_mac(secret_b32, step):
    """The state-file MAC as specified: HMAC-SHA256 over the decimal
    step, keyed by HMAC-SHA256(secret, b"sealrun/totp-state-mac/v1").
    Kept in the test (not imported from the implementation) so the
    tests stay black-box: they check the file format, not the helper.
    """
    secret = base64.b32decode(secret_b32, casefold=True)
    key = hmac.new(secret, b"sealrun/totp-state-mac/v1", hashlib.sha256).digest()
    return hmac.new(key, str(step).encode("ascii"), hashlib.sha256).hexdigest()


def _sign_once(env, *, totp_time=FIXED_TIME):
    """One successful ceremony; returns the unsigned tx used."""
    tx = _unsigned_tx(env)
    input_fn, getpass_fn = _auth_fns(env, totp_time=totp_time)
    sign_flow(env["config_path"], tx.serialize().hex(),
              expected_payload_hex=env["payload"].hex(),
              input_fn=input_fn, getpass_fn=getpass_fn,
              output_fn=lambda s: None, time_fn=lambda: totp_time)
    return tx


def _replay(env, tx, *, totp_time=FIXED_TIME):
    """Present the same code again; returns the signed hex or raises."""
    input_fn, getpass_fn = _auth_fns(env, totp_time=totp_time)
    return sign_flow(env["config_path"], tx.serialize().hex(),
                     expected_payload_hex=env["payload"].hex(),
                     input_fn=input_fn, getpass_fn=getpass_fn,
                     output_fn=lambda s: None, time_fn=lambda: totp_time)


def test_forged_totp_state_file_is_refused(env):
    """N1 regression: rewriting totp-state.json with a lower step —
    the write-only attack, no secret needed — must not re-enable a
    consumed code.

    On the unfixed code the replay succeeds: the signer trusts
    whatever step the file says.
    """
    tx = _sign_once(env)

    state_path = env["dir"] / "totp-state.json"
    state_path.write_text(
        json.dumps({"last_used_step": -1}), encoding="utf-8"
    )
    os.chmod(state_path, 0o600)

    with pytest.raises(SignerError, match="no authentication tag"):
        _replay(env, tx)


def test_totp_state_file_carries_a_valid_mac(env):
    """N1: the state file the signer writes carries an HMAC over the
    step, verifiable with the TOTP secret — and nothing else in the
    file changes what the signer accepts.

    On the unfixed code there is no ``mac`` field at all.
    """
    tx = _sign_once(env)
    state_path = env["dir"] / "totp-state.json"
    state = json.loads(state_path.read_text())
    step = FIXED_TIME // 30
    assert state["last_used_step"] == step
    mac = state["mac"]
    assert isinstance(mac, str) and len(mac) == 64
    assert all(c in "0123456789abcdef" for c in mac)
    assert mac == _expected_totp_state_mac(env["config"]["totp"]["secret"], step)
    # The state file still holds no secret material.
    assert "secret" not in state_path.read_text()


def test_totp_state_step_tampered_under_a_stale_mac_is_refused(env):
    """N1: lowering the step while keeping the original MAC must be
    refused — the MAC binds the step, so a copied tag does not
    authenticate a different value.

    On the unfixed code the replay succeeds: the MAC is ignored.
    """
    tx = _sign_once(env)
    state_path = env["dir"] / "totp-state.json"
    state = json.loads(state_path.read_text())
    state["last_used_step"] = -1  # keep the MAC computed for step 1
    state_path.write_text(json.dumps(state), encoding="utf-8")
    os.chmod(state_path, 0o600)

    with pytest.raises(SignerError, match="failed authentication"):
        _replay(env, tx)


def test_totp_state_mac_from_another_secret_is_refused(env):
    """N1: a MAC computed under a different TOTP secret must not
    authenticate this signer's state — the MAC is bound to this
    signer's secret, not just to the step value.

    On the unfixed code the replay succeeds: no MAC is checked.
    """
    tx = _sign_once(env)
    other_secret = base64.b32encode(b"AAAAAAAAAAAAAAAAAAAA").decode("ascii")
    state_path = env["dir"] / "totp-state.json"
    state_path.write_text(
        json.dumps({
            "last_used_step": -1,
            "mac": _expected_totp_state_mac(other_secret, -1),
        }),
        encoding="utf-8",
    )
    os.chmod(state_path, 0o600)

    with pytest.raises(SignerError, match="failed authentication"):
        _replay(env, tx)


def test_pre_fix_totp_state_file_without_mac_fails_closed(env):
    """N1 migration: a state file written by the pre-fix signer —
    ``{"last_used_step": N}`` with no MAC — is refused, not silently
    migrated. Trusting its step would let a file forged before the
    upgrade through. The operator re-establishes state by deleting
    the file and signing again with a fresh code.

    On the unfixed code the fresh code signs: the legacy file is
    trusted as-is.
    """
    tx = _sign_once(env)
    state_path = env["dir"] / "totp-state.json"
    state_path.write_text(
        json.dumps({"last_used_step": FIXED_TIME // 30}), encoding="utf-8"
    )
    os.chmod(state_path, 0o600)

    # A fresh code from a later step: valid, and strictly newer than
    # the stored step, so it would sign if the legacy file were
    # trusted.
    later_time = FIXED_TIME + 60
    input_fn, getpass_fn = _auth_fns(env, totp_time=later_time)
    with pytest.raises(SignerError, match="no authentication tag"):
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=input_fn, getpass_fn=getpass_fn,
                  output_fn=lambda s: None, time_fn=lambda: later_time)


def test_fresh_signer_with_no_state_file_can_still_sign(env):
    """A signer that has never signed has no state file: the first
    ceremony must work (the state is created, not required)."""
    tx = _unsigned_tx(env)
    assert not (env["dir"] / "totp-state.json").exists()
    input_fn, getpass_fn = _auth_fns(env)
    signed = sign_flow(env["config_path"], tx.serialize().hex(),
                       expected_payload_hex=env["payload"].hex(),
                       input_fn=input_fn, getpass_fn=getpass_fn,
                       output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)
    assert signed
    assert (env["dir"] / "totp-state.json").exists()


def test_new_code_in_a_later_step_is_accepted(env):
    """Single use must not break the normal flow: the next step's
    code authorizes the next signature."""
    tx = _unsigned_tx(env)
    input_fn, getpass_fn = _auth_fns(env)
    sign_flow(env["config_path"], tx.serialize().hex(),
              expected_payload_hex=env["payload"].hex(),
              input_fn=input_fn, getpass_fn=getpass_fn,
              output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)

    next_input, next_getpass = _auth_fns(env, totp_time=FIXED_TIME + 30)
    signed = sign_flow(env["config_path"], tx.serialize().hex(),
                       expected_payload_hex=env["payload"].hex(),
                       input_fn=next_input, getpass_fn=next_getpass,
                       output_fn=lambda s: None, time_fn=lambda: FIXED_TIME + 30)
    assert signed


def test_concurrent_ceremonies_consume_a_code_only_once(env):
    """A4 regression: the check-and-consume sequence is atomic, so two
    ceremonies racing on the same code produce exactly one signature.

    Without the lock, both would read the same (unused) state and both
    would sign.
    """
    import threading

    tx = _unsigned_tx(env)
    code = totp_code(env["config"]["totp"]["secret"], FIXED_TIME, digits=6)
    results = []
    barrier = threading.Barrier(8)

    def input_fn(prompt):
        if "Username" in prompt:
            return "operator"
        return code

    def worker():
        barrier.wait()
        try:
            sign_flow(env["config_path"], tx.serialize().hex(),
                      expected_payload_hex=env["payload"].hex(),
                      input_fn=input_fn, getpass_fn=lambda p: PASSWORD,
                      output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)
            results.append("signed")
        except SignerError:
            results.append("refused")

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("signed") == 1


# --- approval binding ------------------------------------------------------


def test_modified_tx_after_approval_refuses(env):
    tx = _unsigned_tx(env)
    approved = tx.txid()
    tx.outputs[1].value += 1  # mutate after approval
    with pytest.raises(Refusal) as exc:
        sign_approved_tx(tx, approved, env["config"], env["key"])
    assert exc.value.rule == "approval_binding"


def test_wrong_approved_hash_refuses(env):
    tx = _unsigned_tx(env)
    with pytest.raises(Refusal) as exc:
        sign_approved_tx(tx, "00" * 32, env["config"], env["key"])
    assert exc.value.rule == "approval_binding"


# --- happy path ------------------------------------------------------------


def test_happy_path_signs_and_signature_verifies(env):
    tx = _unsigned_tx(env)
    input_fn, getpass_fn = _auth_fns(env)
    shown = []
    signed_hex = sign_flow(env["config_path"], tx.serialize().hex(),
                           expected_payload_hex=env["payload"].hex(),
                           input_fn=input_fn, getpass_fn=getpass_fn,
                           output_fn=shown.append, time_fn=lambda: FIXED_TIME)
    signed = parse_tx(bytes.fromhex(signed_hex))
    assert signed.inputs[0].script_sig
    # ScriptSig is push(DER + sighash byte) + push(pubkey).
    sig_push_len = signed.inputs[0].script_sig[0]
    der_plus_flag = signed.inputs[0].script_sig[1:1 + sig_push_len]
    assert der_plus_flag[-1] == SIGHASH_ALL_FORKID
    pubkey_len = signed.inputs[0].script_sig[1 + sig_push_len]
    pubkey = signed.inputs[0].script_sig[2 + sig_push_len:2 + sig_push_len + pubkey_len]
    assert pubkey == env["key"].pubkey_compressed()
    prev_script = build_p2pkh_script_for_address(env["addr"], "testnet")
    digest = sighash_forkid(signed, 0, prev_script, UTXO_VALUE)
    assert verify_sig(pubkey, digest, der_plus_flag[:-1])
    # The signed tx differs from the unsigned one (script_sig added).
    assert signed.txid() != tx.txid()
    # Review display was shown and names the network + fee.
    display = "\n".join(shown)
    assert "testnet" in display
    assert "500" in display
    # Log records request + signed result.
    decisions = [e["decision"] for e in _log_entries(env)]
    assert "request" in decisions
    assert "signed" in decisions


def test_refusal_is_logged(env):
    other = PrivKey.generate().address("testnet")
    tx = _unsigned_tx(env, change_addr=other)
    with pytest.raises(Refusal):
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=_exploding, getpass_fn=_exploding,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)
    entries = _log_entries(env)
    assert entries[-1]["decision"] == "refusal"
    assert entries[-1]["rule"] == "change_address"
    assert "password" not in json.dumps(entries).lower()
    assert "totp" not in json.dumps(entries).lower()


def test_review_display_shows_decoded_payload(env):
    tx = _unsigned_tx(env)
    info = check_hard_rules(tx, env["config"], env["payload"].hex())
    display = format_review(tx, info, env["config"])
    decoded = decode_anchor_payload(env["payload"])
    assert decoded["head_hash"] in display
    assert str(decoded["start_seq"]) in display
    assert decoded["prev_txid"] in display
    assert env["addr"] in display


# --- file permissions ------------------------------------------------------


def test_group_readable_key_file_refused(env):
    os.chmod(env["key_path"], 0o640)
    tx = _unsigned_tx(env)
    input_fn, getpass_fn = _auth_fns(env)
    with pytest.raises(SignerError, match="must not be group- or world-readable"):
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=input_fn, getpass_fn=getpass_fn,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)


def test_group_readable_config_refused(env):
    os.chmod(env["config_path"], 0o644)
    with pytest.raises(SignerError, match="must not be group- or world-readable"):
        load_config(env["config_path"])


def test_group_readable_totp_config_refused(env):
    # The TOTP secret lives in the config file, so the config file gets
    # the same permission treatment as the key file.
    os.chmod(env["config_path"], 0o604)
    with pytest.raises(SignerError, match="must not be group- or world-readable"):
        load_config(env["config_path"])


# --- mainnet -----------------------------------------------------------------


def test_mainnet_config_refused_at_sign(env):
    env["config"]["network"] = "mainnet"
    env["config_path"].write_text(json.dumps(env["config"]), encoding="utf-8")
    tx = _unsigned_tx(env)
    with pytest.raises(SignerError, match="mainnet"):
        sign_flow(env["config_path"], tx.serialize().hex(),
                  expected_payload_hex=env["payload"].hex(),
                  input_fn=_exploding, getpass_fn=_exploding,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME)


def test_main_return_codes(env, monkeypatch, capsys):
    import time as _time

    tx = _unsigned_tx(env)
    # main() uses real wall-clock time, so the TOTP code must be for now.
    input_fn, getpass_fn = _auth_fns(env, totp_time=_time.time())
    monkeypatch.setattr("builtins.input", input_fn)
    monkeypatch.setattr("getpass.getpass", getpass_fn)
    rc = main(["sign", "--config", str(env["config_path"]),
               "--tx", tx.serialize().hex(),
               "--expected-payload", env["payload"].hex(),
               "--override-expected"])
    assert rc == 0
    rc = main(["sign", "--config", str(env["config_path"]),
               "--tx", tx.serialize().hex(),
               "--expected-payload", env["payload"].hex(),
               "--override-expected",
               "--network", "mainnet"])
    assert rc == 1


# --- init / expect -----------------------------------------------------------


def test_init_creates_config_and_key_0600(tmp_path, monkeypatch):
    config_path = tmp_path / "signer.json"
    key_path = tmp_path / "key.txt"
    inputs = iter(["operator", "newtotp"])

    def input_fn(prompt):
        return next(inputs)

    passwords = iter([PASSWORD, PASSWORD])

    def getpass_fn(prompt):
        return next(passwords)

    init_signer(config_path, key_path, input_fn=input_fn, getpass_fn=getpass_fn,
                output_fn=lambda s: None)
    assert oct(stat.S_IMODE(os.stat(config_path).st_mode)) == "0o600"
    assert oct(stat.S_IMODE(os.stat(key_path).st_mode)) == "0o600"
    cfg = load_config(config_path)
    assert cfg["network"] == "testnet"
    assert cfg["anchor_address"]
    assert cfg["totp"]["secret"]
    assert verify_password(PASSWORD, cfg["password"])
    # The generated key matches the config address.
    assert PrivKey.from_wif(key_path.read_text().strip(), "testnet").address("testnet") == cfg["anchor_address"]


def test_init_refuses_existing_config(env):
    with pytest.raises(SignerError, match="already exists"):
        init_signer(env["config_path"], env["key_path"],
                    input_fn=lambda p: "x", getpass_fn=lambda p: "y",
                    output_fn=lambda s: None)


@pytest.mark.parametrize("alias", [False, True])
def test_init_refuses_colliding_config_and_key_paths(tmp_path, alias):
    config_path = tmp_path / "signer.json"
    key_path = tmp_path / "nested" / ".." / "signer.json" if alias else config_path
    with pytest.raises(SignerError, match="must be different"):
        init_signer(
            config_path, key_path,
            input_fn=_exploding, getpass_fn=_exploding,
            output_fn=lambda s: None,
        )
    assert not config_path.exists()


def test_init_password_mismatch_refused(tmp_path):
    config_path = tmp_path / "signer.json"
    key_path = tmp_path / "key.txt"
    passwords = iter([PASSWORD, "different"])

    with pytest.raises(SignerError, match="do not match"):
        init_signer(config_path, key_path,
                    input_fn=lambda p: "operator",
                    getpass_fn=lambda p: next(passwords),
                    output_fn=lambda s: None)
    assert not config_path.exists()
    assert not key_path.exists()


def test_set_expectation_updates_config(env):
    new_payload = encode_anchor_payload(
        head_hash="cd" * 32, start_seq=6, end_seq=6, release_seq=0, prev_txid="44" * 32)
    set_expectation(env["config_path"], prev_txid="44" * 32,
                    utxo_txid="44" * 32, utxo_vout=1, utxo_value=98_000,
                    expected_payload_hex=new_payload.hex())
    cfg = load_config(env["config_path"])
    assert cfg["expected_prev_txid"] == "44" * 32
    assert cfg["expected_utxo"] == {"txid": "44" * 32, "vout": 1, "value": 98_000}
    assert cfg["expected_payload_hex"] == new_payload.hex()


def test_set_expectation_replaces_config_without_writing_through_hardlink(env):
    """A11: rewriting the config replaces the inode; a planted hardlink
    keeps its old content instead of receiving the new secrets.

    The config is rewritten via a fresh 0600 temp file + rename, so
    the bytes never pass through a pre-existing inode.
    """
    config_path = env["config_path"]
    target = env["dir"] / "attacker.txt"
    fake = dict(env["config"])
    fake["totp"] = {"secret": "AAAAAAAAAAAAAAAA", "digits": 6}
    fake["password"] = {"algorithm": "none", "hash": "00" * 32, "salt": "00" * 16}
    target.write_text(json.dumps(fake), encoding="utf-8")
    os.chmod(target, 0o600)
    config_path.unlink()
    os.link(target, config_path)

    set_expectation(config_path, prev_txid="44" * 32,
                    utxo_txid="44" * 32, utxo_vout=1, utxo_value=98_000)

    assert json.loads(target.read_text())["totp"]["secret"] == "AAAAAAAAAAAAAAAA"
    assert os.stat(config_path).st_ino != os.stat(target).st_ino
    cfg = load_config(config_path)
    assert cfg["expected_prev_txid"] == "44" * 32
    assert cfg["totp"]["secret"] == "AAAAAAAAAAAAAAAA"


def test_set_expectation_rejects_bad_hex(env):
    with pytest.raises(SignerError):
        set_expectation(env["config_path"], prev_txid="not-hex",
                        utxo_txid="44" * 32, utxo_vout=1, utxo_value=98_000)


# --- no network in this module ------------------------------------------------


def test_signer_module_has_no_network_access():
    import pathlib
    import re

    source = pathlib.Path(__file__).parent.parent.joinpath("sealrun", "signer_cli.py").read_text()
    # Match import statements, not prose (the word "requests" is legitimate
    # in "signing requests").
    for match in re.finditer(r"^\s*(?:import|from)\s+([a-zA-Z0-9_.]+)", source, re.M):
        module = match.group(1)
        assert module.split(".")[0] not in (
            "urllib", "socket", "requests", "http", "httpx", "aiohttp",
        ), f"signer_cli must not import {module}"


def test_expected_payload_override_requires_the_flag(env, capsys):
    """A9: --expected-payload silently overrode the recorded
    expectation. It now requires --override-expected as an explicit
    acknowledgment; without it the sign command refuses before any
    prompt or signing attempt."""
    tx = _unsigned_tx(env)
    rc = main(["sign", "--config", str(env["config_path"]),
               "--tx", tx.serialize().hex(),
               "--expected-payload", env["payload"].hex()])
    assert rc == 1
    assert "--override-expected" in capsys.readouterr().err


# --- A26: failed-attempt backoff ----------------------------------------------
#
# All backoff tests inject a recording sleep_fn, so no test ever waits
# a real delay: the delay is asserted, never slept. A fresh env has no
# counter file (count 0); failures are wrong-password unless stated.


def _counter_path(env):
    return env["dir"] / AUTH_FAILURES_FILENAME


def _counter_value(env):
    return json.loads(_counter_path(env).read_text())["consecutive_failures"]


def _try_auth(env, *, password=PASSWORD, username="operator",
              code=None, sleeps=None):
    """One _authenticate call; returns (ok, sleeps recorded)."""
    if sleeps is None:
        sleeps = []
    if code is None:
        input_fn, getpass_fn = _auth_fns(env, password=password, username=username)
    else:
        def input_fn(prompt):
            if "Username" in prompt:
                return username
            if "TOTP" in prompt or "code" in prompt:
                return code
            raise AssertionError(f"unexpected prompt: {prompt!r}")

        def getpass_fn(prompt):
            return password

    ok = _authenticate(env["config"], input_fn=input_fn, getpass_fn=getpass_fn,
                       time_fn=lambda: FIXED_TIME, sleep_fn=sleeps.append,
                       config_dir=env["dir"])
    return ok, sleeps


def test_a26_backoff_schedule():
    assert backoff_delay_for_failures(0) == 0
    assert backoff_delay_for_failures(4) == 0
    assert backoff_delay_for_failures(5) == 30
    assert backoff_delay_for_failures(6) == 60
    assert backoff_delay_for_failures(7) == 120
    assert backoff_delay_for_failures(8) == 240
    assert backoff_delay_for_failures(9) == 300
    assert backoff_delay_for_failures(10) == 300
    assert backoff_delay_for_failures(100) == 300
    assert backoff_delay_for_failures(1000) == 300


def test_a26_five_failures_then_backoff_enforced(env):
    sleeps = []
    for _ in range(4):
        ok, sleeps = _try_auth(env, password="wrong password", sleeps=sleeps)
        assert not ok
    assert sleeps == []  # first four failures are free
    assert _counter_value(env) == 4
    ok, sleeps = _try_auth(env, password="wrong password", sleeps=sleeps)
    assert not ok
    assert sleeps == [30]  # 5th failure sleeps 30s (mocked, not waited)
    assert _counter_value(env) == 5
    ok, sleeps = _try_auth(env, password="wrong password", sleeps=sleeps)
    assert not ok
    assert sleeps == [30, 60]  # 6th failure doubles to 60s
    # Continuing through the real increment path reaches the cap.
    for _ in range(3):
        ok, sleeps = _try_auth(env, password="wrong password", sleeps=sleeps)
        assert not ok
    assert sleeps == [30, 60, 120, 240, 300]
    assert _counter_value(env) == 9


def test_a26_wrong_totp_failures_also_count(env):
    # Failure means ANY factor: correct password, wrong TOTP code.
    # "000000" is not the valid code at FIXED_TIME (valid is 287082).
    sleeps = []
    for _ in range(5):
        ok, sleeps = _try_auth(env, code="000000", sleeps=sleeps)
        assert not ok
    assert sleeps == [30]
    assert _counter_value(env) == 5


def test_a26_counter_resets_on_success(env):
    sleeps = []
    for _ in range(3):
        ok, sleeps = _try_auth(env, password="wrong password", sleeps=sleeps)
        assert not ok
    assert _counter_value(env) == 3
    ok, sleeps = _try_auth(env, sleeps=sleeps)  # correct credentials
    assert ok
    assert sleeps == []  # success never sleeps
    assert _counter_value(env) == 0
    # The next failure restarts from 1, with no backoff.
    ok, sleeps = _try_auth(env, password="wrong password", sleeps=sleeps)
    assert not ok
    assert sleeps == []
    assert _counter_value(env) == 1


def test_a26_never_permanent_after_many_failures(env):
    # The counter is seeded directly to 100 instead of performing 100
    # real failed authentications (each would pay a PBKDF2 password
    # verification; the increment path itself is covered by the tests
    # above). The seeded state is exactly what 100 failures produce.
    _counter_path(env).write_text(
        json.dumps({"consecutive_failures": 100}), encoding="utf-8")
    os.chmod(_counter_path(env), 0o600)
    assert _read_failure_count(env["dir"]) == 100
    assert backoff_delay_for_failures(100) == 300  # capped, never grows
    # A correct attempt still succeeds immediately (no sleep on success)
    # and resets the counter — no lockout window exists to expire.
    sleeps = []
    ok, sleeps = _try_auth(env, sleeps=sleeps)
    assert ok
    assert sleeps == []
    assert _counter_value(env) == 0


def test_a26_counter_file_is_private_and_persists_across_calls(env):
    sleeps = []
    ok, sleeps = _try_auth(env, password="wrong password", sleeps=sleeps)
    assert not ok
    path = _counter_path(env)
    assert path.exists()
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert _counter_value(env) == 1
    # A second, separate call reads the persisted count (not memory).
    ok, sleeps = _try_auth(env, password="wrong password", sleeps=sleeps)
    assert not ok
    assert _counter_value(env) == 2


def test_a26_success_with_counter_zero_has_no_delay_and_no_file(env):
    sleeps = []
    ok, sleeps = _try_auth(env, sleeps=sleeps)
    assert ok
    assert sleeps == []
    assert not _counter_path(env).exists()  # reset is a no-op at 0
    assert _read_failure_count(env["dir"]) == 0


def test_a26_corrupt_counter_file_does_not_brick_ceremony(env):
    _counter_path(env).write_text("this is not json", encoding="utf-8")
    os.chmod(_counter_path(env), 0o600)
    assert _read_failure_count(env["dir"]) == 0  # corrupt reads as 0
    sleeps = []
    ok, sleeps = _try_auth(env, password="wrong password", sleeps=sleeps)
    assert not ok
    assert sleeps == []
    assert _counter_value(env) == 1  # self-healed on next failure
    ok, sleeps = _try_auth(env, sleeps=sleeps)  # correct creds still work
    assert ok
    assert _counter_value(env) == 0


def test_a26_backoff_engages_through_sign_flow(env):
    # Threading check: the real ceremony path passes sleep_fn through.
    tx = _unsigned_tx(env)
    sleeps = []
    for _ in range(5):
        input_fn, getpass_fn = _auth_fns(env, password="wrong password")
        with pytest.raises(SignerError, match="authentication failed"):
            sign_flow(env["config_path"], tx.serialize().hex(),
                      input_fn=input_fn, getpass_fn=getpass_fn,
                      output_fn=lambda s: None, time_fn=lambda: FIXED_TIME,
                      sleep_fn=sleeps.append)
    assert sleeps == [30]
    assert _counter_value(env) == 5


# --- A27: username timing oracle ---------------------------------------------
#
# The rate-limit half of A27 was already closed by PR #65 (progressive
# backoff, A26 section above). The residual fixed here is the timing
# oracle: a wrong username used to return before the 600k-iteration
# PBKDF2 ran (0.3 ms vs ~700 ms), so timing said which factor failed.
# Both factors are now always checked. The counting test is the
# deterministic regression test (it fails on unfixed code, where
# verify_password is never called for a wrong username); the timing
# test measures the property directly.


def test_a27_wrong_username_still_runs_the_password_check(env, monkeypatch):
    calls = []
    real_verify = signer_cli.verify_password

    def counting(password, record):
        calls.append(password)
        return real_verify(password, record)

    monkeypatch.setattr(signer_cli, "verify_password", counting)
    ok, _ = _try_auth(env, username="mallory")
    assert not ok
    assert len(calls) == 1  # unfixed code: 0 — it returned before the KDF


def test_a27_wrong_username_and_wrong_password_cost_the_same(env):
    import time

    def median_seconds(username, password, runs=3):
        samples = []
        for _ in range(runs):
            start = time.perf_counter()
            ok, _ = _try_auth(env, username=username, password=password)
            assert not ok
            samples.append(time.perf_counter() - start)
        samples.sort()
        return samples[len(samples) // 2]

    t_wrong_user = median_seconds("mallory", PASSWORD)
    t_wrong_pass = median_seconds("operator", "wrong password")
    # Both paths run the full PBKDF2; the bound is generous (fixed
    # code measures ~1.0x; unfixed code measured ~0.0004x).
    assert t_wrong_user >= 0.5 * t_wrong_pass


def test_a27_non_ascii_username_fails_closed(env):
    # compare_digest on str rejects non-ASCII; the implementation
    # compares UTF-8 bytes, so this must return False, not raise.
    # (Passes on unfixed code too — it guards the new comparison.)
    ok, _ = _try_auth(env, username="opérator")
    assert not ok


# --- A28: signer audit log chained, authenticated, locked --------------------
#
# Before this fix the log was plain JSONL: no chain, no MAC, no lock,
# and no verify function at all, so an edited, deleted, reordered, or
# forged entry was undetectable. New names are reached through the
# signer_cli module so these tests fail (AttributeError) on unfixed
# code instead of failing the whole file at collection.


def _sign_twice(env):
    _sign_once(env, totp_time=FIXED_TIME)
    _sign_once(env, totp_time=FIXED_TIME + 60)


def _rewrite_log(env, entries):
    log_path = env["dir"] / "audit.jsonl"
    log_path.write_text(
        "".join(json.dumps(e, sort_keys=True) + "\n" for e in entries),
        encoding="utf-8")
    os.chmod(log_path, 0o600)
    return log_path


def test_a28_entries_are_chained_and_authenticated(env):
    _sign_once(env)
    entries = _log_entries(env)
    assert len(entries) == 2
    assert entries[0]["prev"] == signer_cli._audit_log_genesis()
    assert entries[1]["prev"] == entries[0]["chain"]
    secret = env["config"]["totp"]["secret"]
    for entry in entries:
        body = {k: v for k, v in entry.items() if k not in ("prev", "chain", "mac")}
        payload = {"prev": entry["prev"], **body}
        expected_chain = hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":"))
            .encode("utf-8")).hexdigest()
        assert entry["chain"] == expected_chain
        expected_mac = hmac.new(
            signer_cli._audit_log_mac_key(secret),
            entry["chain"].encode("ascii"), hashlib.sha256).hexdigest()
        assert hmac.compare_digest(entry["mac"], expected_mac)
    verdict = signer_cli.verify_signer_audit_log(env["config_path"])
    assert verdict["verified"] is True
    assert verdict["entries"] == 2
    assert verdict["chained_entries"] == 2
    assert verdict["legacy_entries"] == 0


def test_a28_edited_entry_is_detected(env):
    _sign_once(env)
    entries = _log_entries(env)
    entries[-1]["txid"] = "ee" * 32  # a signature that never happened
    _rewrite_log(env, entries)
    verdict = signer_cli.verify_signer_audit_log(env["config_path"])
    assert verdict["verified"] is False
    assert verdict["first_bad_index"] == 1
    assert "chain hash" in verdict["reason"]


def test_a28_deleted_entry_is_detected(env):
    _sign_twice(env)
    assert len(_log_entries(env)) == 4
    entries = _log_entries(env)
    del entries[1]  # remove the first "signed" entry
    _rewrite_log(env, entries)
    verdict = signer_cli.verify_signer_audit_log(env["config_path"])
    assert verdict["verified"] is False
    assert verdict["first_bad_index"] == 1  # next entry no longer links


def test_a28_forged_entry_is_detected(env):
    _sign_once(env)
    entries = _log_entries(env)
    entries.append({"decision": "signed", "reason": "signed after approval",
                    "ts": "2026-12-12T00:00:00+00:00", "txid": "ff" * 32,
                    "unsigned_txid": "00" * 32})
    _rewrite_log(env, entries)
    verdict = signer_cli.verify_signer_audit_log(env["config_path"])
    assert verdict["verified"] is False
    assert verdict["first_bad_index"] == 2


def test_a28_reordered_entries_are_detected(env):
    _sign_twice(env)
    entries = _log_entries(env)
    entries[2], entries[3] = entries[3], entries[2]
    _rewrite_log(env, entries)
    verdict = signer_cli.verify_signer_audit_log(env["config_path"])
    assert verdict["verified"] is False
    assert verdict["first_bad_index"] == 2


def test_a28_legacy_log_verifies_and_binds_the_prefix(env):
    legacy = [
        {"decision": "request", "reason": "signing requested",
         "ts": "2026-10-01T00:00:00+00:00", "txid": "aa" * 32},
        {"decision": "signed", "reason": "signed after approval",
         "ts": "2026-10-01T00:00:01+00:00", "txid": "bb" * 32,
         "unsigned_txid": "aa" * 32},
    ]
    _rewrite_log(env, legacy)
    _sign_once(env)  # first chained entries bind the legacy prefix
    verdict = signer_cli.verify_signer_audit_log(env["config_path"])
    assert verdict["verified"] is True
    assert verdict["legacy_entries"] == 2
    assert verdict["chained_entries"] == 2
    # Editing one legacy byte afterwards still breaks the chain.
    entries = _log_entries(env)
    entries[0]["reason"] = "signing requested (edited)"
    _rewrite_log(env, entries)
    verdict = signer_cli.verify_signer_audit_log(env["config_path"])
    assert verdict["verified"] is False
    assert verdict["first_bad_index"] == 2  # first chained entry's prev


def test_a28_append_refuses_a_tampered_log(env):
    _sign_once(env)
    entries = _log_entries(env)
    entries[-1]["txid"] = "ee" * 32
    _rewrite_log(env, entries)
    tx = _unsigned_tx(env)
    input_fn, getpass_fn = _auth_fns(env, totp_time=FIXED_TIME + 60)
    with pytest.raises(SignerError, match="audit log failed verification"):
        sign_flow(env["config_path"], tx.serialize().hex(),
                  input_fn=input_fn, getpass_fn=getpass_fn,
                  output_fn=lambda s: None, time_fn=lambda: FIXED_TIME + 60)


def test_a28_concurrent_appends_do_not_fork_the_chain(env):
    import threading

    def append_one(i):
        signer_cli._append_log(env["config"], env["dir"],
                               {"decision": f"concurrent-{i}",
                                "reason": "test"})

    threads = [threading.Thread(target=append_one, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    entries = _log_entries(env)
    assert len(entries) == 8
    assert entries[0]["prev"] == signer_cli._audit_log_genesis()
    for prev_entry, entry in zip(entries, entries[1:]):
        assert entry["prev"] == prev_entry["chain"]
    verdict = signer_cli.verify_signer_audit_log(env["config_path"])
    assert verdict["verified"] is True
    assert verdict["entries"] == 8


def test_a28_verify_log_cli(env, capsys):
    rc = main(["verify-log", "--config", str(env["config_path"])])
    assert rc == 1  # missing log is a failed verdict, not a vacuous pass
    _sign_once(env)
    rc = main(["verify-log", "--config", str(env["config_path"])])
    assert rc == 0
    verdict = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert verdict["verified"] is True
    entries = _log_entries(env)
    entries[-1]["txid"] = "ee" * 32
    _rewrite_log(env, entries)
    rc = main(["verify-log", "--config", str(env["config_path"])])
    assert rc == 1


def test_a28_missing_log_is_not_a_vacuous_pass(env):
    verdict = signer_cli.verify_signer_audit_log(env["config_path"])
    assert verdict["verified"] is False
    assert verdict["entries"] == 0
    assert "does not exist" in verdict["reason"]


def test_a28_truncated_log_is_detected(env):
    _sign_once(env)
    log_path = env["dir"] / "audit.jsonl"
    raw = log_path.read_bytes()
    log_path.write_bytes(raw[:-10])  # cut the last entry mid-line, no newline
    verdict = signer_cli.verify_signer_audit_log(env["config_path"])
    assert verdict["verified"] is False


# --- B4/B5: expectation chained to the last signed anchor -----------------


def _sign_once_with_change(env):
    """Run one happy-path signing; return (signed_txid, change_value)."""
    tx = _unsigned_tx(env)
    input_fn, getpass_fn = _auth_fns(env)
    signed_hex = sign_flow(
        env["config_path"], tx.serialize().hex(),
        expected_payload_hex=env["payload"].hex(),
        input_fn=input_fn, getpass_fn=getpass_fn,
        output_fn=lambda s: None, time_fn=lambda: FIXED_TIME,
    )
    signed = parse_tx(bytes.fromhex(signed_hex))
    change = [o.value for o in signed.outputs if o.script[0] != 0x6A]
    return signed.txid(), change[0] if change else None


def test_signed_audit_entry_records_change_value_and_fee(env):
    # B4: the signed entry carries the change output + fee, so the
    # next expectation can be chained against real values.
    signed_txid, change = _sign_once_with_change(env)
    assert change == UTXO_VALUE - FEE
    signed_entries = [
        e for e in _log_entries(env) if e["decision"] == "signed"
    ]
    assert len(signed_entries) == 1
    assert signed_entries[0]["txid"] == signed_txid
    assert signed_entries[0]["change_value_sats"] == UTXO_VALUE - FEE
    assert signed_entries[0]["fee_sats"] == FEE


def test_set_expectation_chains_to_last_signed_anchor(env):
    # B5: the next prev_txid must equal the last signed anchor's txid.
    signed_txid, change = _sign_once_with_change(env)
    with pytest.raises(SignerError, match="last signed anchor"):
        set_expectation(env["config_path"], prev_txid="22" * 32,
                        utxo_txid=signed_txid, utxo_vout=1,
                        utxo_value=change)
    # Continuing from the signed anchor is accepted.
    set_expectation(env["config_path"], prev_txid=signed_txid,
                    utxo_txid=signed_txid, utxo_vout=1,
                    utxo_value=change)
    assert load_config(env["config_path"])["expected_prev_txid"] == signed_txid


def test_set_expectation_rejects_deflated_utxo_value(env):
    # B4: the funding UTXO is the previous anchor's change output, so
    # its recorded value must equal the recorded change value — a
    # deflated value that would understate the real fee is refused.
    signed_txid, change = _sign_once_with_change(env)
    with pytest.raises(SignerError, match="change output"):
        set_expectation(env["config_path"], prev_txid=signed_txid,
                        utxo_txid=signed_txid, utxo_vout=1,
                        utxo_value=change - 1000)
    # The exact change value is accepted.
    set_expectation(env["config_path"], prev_txid=signed_txid,
                    utxo_txid=signed_txid, utxo_vout=1,
                    utxo_value=change)


def test_set_expectation_chains_on_legacy_signed_entry_txid_only(env):
    # Entries signed before change values were recorded carry no
    # change_value_sats: the txid chain check still applies, the
    # value check is skipped.
    log_path = env["dir"] / "audit.jsonl"
    log_path.write_text(json.dumps({
        "decision": "signed", "txid": "33" * 32,
        "reason": "signed after approval",
    }) + "\n", encoding="utf-8")
    with pytest.raises(SignerError, match="last signed anchor"):
        set_expectation(env["config_path"], prev_txid="22" * 32,
                        utxo_txid="33" * 32, utxo_vout=0,
                        utxo_value=12345)
    # Any value is accepted when the last signed entry records none.
    set_expectation(env["config_path"], prev_txid="33" * 32,
                    utxo_txid="33" * 32, utxo_vout=0, utxo_value=12345)
    assert load_config(env["config_path"])["expected_prev_txid"] == "33" * 32


def test_set_expectation_rejects_mismatched_payload_prev_txid(env):
    # L-C3: the payload's embedded prev_txid must equal --prev-txid.
    payload = encode_anchor_payload(
        head_hash="cd" * 32, start_seq=6, end_seq=6, release_seq=0,
        prev_txid="44" * 32)
    with pytest.raises(SignerError, match="does not match --prev-txid"):
        set_expectation(env["config_path"], prev_txid="55" * 32,
                        utxo_txid="44" * 32, utxo_vout=1,
                        utxo_value=98_000,
                        expected_payload_hex=payload.hex())


def test_set_expectation_logs_expectation_changed(env):
    # L-C1: an expectation change leaves an audit trail (old vs new).
    new_payload = encode_anchor_payload(
        head_hash="cd" * 32, start_seq=6, end_seq=6, release_seq=0,
        prev_txid="44" * 32)
    set_expectation(env["config_path"], prev_txid="44" * 32,
                    utxo_txid="44" * 32, utxo_vout=1, utxo_value=98_000,
                    expected_payload_hex=new_payload.hex())
    entries = [
        e for e in _log_entries(env) if e["decision"] == "expectation_changed"
    ]
    assert len(entries) == 1
    assert entries[0]["old"]["prev_txid"] == PREV_TXID
    assert entries[0]["old"]["utxo"]["value"] == UTXO_VALUE
    assert entries[0]["new"]["prev_txid"] == "44" * 32
    assert entries[0]["new"]["utxo"]["value"] == 98_000
    assert entries[0]["new"]["payload_hex"] == new_payload.hex()


def test_check_hard_rules_refuses_two_change_outputs(env):
    # Review follow-up on B4: the recorded change value is the single
    # non-OP_RETURN output. That is exact, not an assumption: the
    # output-count rule caps the tx at 2 outputs and decode_op_return
    # requires exactly one OP_RETURN output, so a second change output
    # cannot exist — an OP_RETURN + 2 change tx has 3 outputs and is
    # refused here, before any approval.
    tx = _unsigned_tx(
        env,
        extra_outputs=(
            TxOut(
                1000,
                build_p2pkh_script_for_address(env["addr"], "testnet"),
            ),
        ),
    )
    assert len(tx.outputs) == 3
    with pytest.raises(Refusal, match="1-2 outputs"):
        check_hard_rules(tx, env["config"], env["payload"].hex())


def test_set_expectation_records_chain_reset_when_log_missing(env):
    # Review follow-up on B4: a missing/empty log while an expectation
    # was already recorded must not silently reset the chain to
    # genesis. The fresh log opens with a chain_reset entry naming
    # the old expectation, so any later auditor sees history was lost
    # here; the expectation change itself still lands.
    assert not (env["dir"] / "audit.jsonl").exists()
    set_expectation(env["config_path"], prev_txid="44" * 32,
                    utxo_txid="44" * 32, utxo_vout=1, utxo_value=98_000)
    entries = _log_entries(env)
    assert entries[0]["decision"] == "chain_reset"
    assert entries[0]["old_prev_txid"] == PREV_TXID
    assert entries[1]["decision"] == "expectation_changed"
    # A second change, with the log now present, adds no reset.
    set_expectation(env["config_path"], prev_txid="55" * 32,
                    utxo_txid="55" * 32, utxo_vout=1, utxo_value=97_000)
    entries = _log_entries(env)
    assert [e["decision"] for e in entries] == [
        "chain_reset", "expectation_changed", "expectation_changed",
    ]


def test_set_expectation_no_chain_reset_on_fresh_signer(env):
    # No prior expectation (init_signer state): a missing log is
    # genuine genesis, not a reset — no marker is recorded.
    config = dict(env["config"])
    config["expected_prev_txid"] = None
    config["expected_utxo"] = None
    config["expected_payload_hex"] = None
    env["config_path"].write_text(json.dumps(config), encoding="utf-8")
    set_expectation(env["config_path"], prev_txid="44" * 32,
                    utxo_txid="44" * 32, utxo_vout=1, utxo_value=98_000)
    entries = _log_entries(env)
    assert [e["decision"] for e in entries] == ["expectation_changed"]


def test_init_signer_relative_config_resolves_log_next_to_config(tmp_path, monkeypatch):
    # Review follow-up: init_signer stored log_file as
    # config_path.parent / name, which double-prefixes when the config
    # was created with a relative path ("state" + "state/..." =
    # "state/state/...") and every log append fails to open it. The
    # stored value is now the bare filename, resolved against the
    # config's directory — so init + expect work from a relative path.
    monkeypatch.chdir(tmp_path)
    config_path = Path("state/signer.json")
    key_path = Path("state/anchor-key.txt")
    config_path.parent.mkdir()
    init_signer(config_path, key_path,
                input_fn=lambda p: "operator",
                getpass_fn=lambda p: "correct horse battery staple",
                output_fn=lambda s: None)
    assert load_config(config_path)["log_file"] == "signer-audit.jsonl"
    set_expectation(config_path, prev_txid="44" * 32,
                    utxo_txid="44" * 32, utxo_vout=1, utxo_value=98_000)
    assert (tmp_path / "state" / "signer-audit.jsonl").exists()
    assert not (tmp_path / "state" / "state").exists()
    assert load_config(config_path)["expected_prev_txid"] == "44" * 32
