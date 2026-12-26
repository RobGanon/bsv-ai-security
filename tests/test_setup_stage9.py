"""Stage 9 (guided anchoring flow) wizard tests.

Covers the signer-config creation after the Stage 8 real launch: the
fresh testnet signer config + anchor key created through the ceremony's
own ``init_signer``, the otpauth:// enrollment payload, the one-code
TOTP enrollment proof (wrong codes refuse, three failures stop
fail-closed), resume (existing config reused, unproven enrollment
still requires proof, proven enrollment not re-asked), and interop
with the manual ceremony path. Drives cli.main(argv) in-process with
canned input, like tests/test_setup_stage8.py.
"""

import builtins
import getpass
import json
import stat
import time
from pathlib import Path

import pytest

import sealrun.cli as cli
from sealrun.signer_cli import (
    init_signer,
    load_config,
    load_signer_key,
    set_expectation,
    totp_code,
    verify_signer_audit_log,
)
from test_setup_stage8 import (
    _demo_responses,
    _set_stage8_responses,
    _stage8_responses,
)
from test_setup_wizard import (
    _run_elevated_launch_in_process,
    _set_environment,
    _setup_args,
)

_USERNAME = "alice"
_PASSWORD = "correct horse battery staple"


@pytest.fixture(autouse=True)
def _stage9_test_environment(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "_setup_caller_identity", lambda: (1000, 1000))
    monkeypatch.setattr(
        cli,
        "_setup_journal_path",
        lambda child_uid, report=None, **kwargs: tmp_path / "journal.jsonl",
    )
    monkeypatch.setattr(cli, "launch", lambda *args, **kwargs: 0)


def _run_stage9_setup(
    tmp_path,
    monkeypatch,
    responses,
    *,
    stage8_sign_key="real",
    type_back="correct",
    username=_USERNAME,
    password=_PASSWORD,
    totp_answers="correct",
):
    """Drive the wizard with explicit answers, plus Stage 9 prompts.

    Returns (result, seen). ``seen`` records the Stage 9 prompts the
    run hit: "username" (each "Username: " prompt), "password_prompts"
    (each getpass prompt), and "codes" (each enrollment-code prompt).
    ``totp_answers`` is "correct" (compute the live code from the
    config on disk), "wrong" (a code guaranteed not to match), a list
    of those (answered in order), or a literal code string.
    """
    _set_environment(monkeypatch)
    _run_elevated_launch_in_process(monkeypatch)
    monkeypatch.chdir(tmp_path)
    # The launches are faked, but they still write a marker line into
    # the journal, so the journal file exists with real content: the
    # "no secrets in the journal" assertions check something.
    def marking_launch(root, envelope, public_key, command, **kwargs):
        journal = kwargs["journal"]
        journal.parent.mkdir(parents=True, exist_ok=True)
        with journal.open("a", encoding="utf-8") as handle:
            handle.write("launch\n")
        return 0

    monkeypatch.setattr(cli, "launch", marking_launch)
    _set_stage8_responses(
        monkeypatch,
        responses,
        stage8_sign_key=stage8_sign_key,
        type_back=type_back,
    )
    previous_input = builtins.input
    seen = {"username": [], "password_prompts": [], "codes": []}
    totp_queue = list(totp_answers) if isinstance(totp_answers, list) else None

    def answer_totp():
        if totp_queue:
            value = totp_queue.pop(0)
        elif totp_queue is not None:
            value = "correct"
        else:
            value = totp_answers
        if value in {"correct", "wrong"}:
            config = load_config(Path("keys/signer-config.json"))
            digits = config["totp"].get("digits", 6)
            correct = totp_code(config["totp"]["secret"], time.time(), digits=digits)
            if value == "correct":
                return correct
            return "000000" if correct != "000000" else "111111"
        return value

    def answer(prompt):
        if prompt == "Username: ":
            seen["username"].append(prompt)
            return username
        if prompt.startswith("Enter the 6-digit code"):
            seen["codes"].append(prompt)
            return answer_totp()
        return previous_input(prompt)

    monkeypatch.setattr("builtins.input", answer)

    def fake_getpass(prompt):
        seen["password_prompts"].append(prompt)
        return password

    monkeypatch.setattr(getpass, "getpass", fake_getpass)
    return (
        cli.main(_setup_args(tmp_path / "private.wif", tmp_path / "public.pub")),
        seen,
    )


def _resume_responses(artifact):
    """Answers for a second run that reuses everything from run 1."""
    return [
        "1", str(artifact), "yes",  # stage 3
        "1",  # stage 4: reuse the demo manifest
        "yes", "yes",  # stage 5: overwrite approval + manual signing
        "yes",  # stage 7 launch
        "1",  # fork: continue
        "1",  # stage 8: reuse the real keypair
        "yes",  # keep the same artifacts
        "1",  # stage 8: reuse the real manifest
        "yes", "yes",  # stage 8: overwrite approval + manual signing
        "yes",  # real launch
    ]


def _report_tail(output):
    """The self-check report: everything from its header onward.

    The TOTP secret is legitimately on screen earlier (the one-time
    enrollment display), so "no secret in the report" is asserted on
    this tail, never on the whole output.
    """
    marker = "Self-check report:"
    assert marker in output
    return output[output.index(marker):]


def test_stage9_creates_testnet_config_and_proves_enrollment(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, seen = _run_stage9_setup(
        tmp_path,
        monkeypatch,
        [*_demo_responses(artifact), *_stage8_responses()],
    )

    assert result == 0
    assert seen["username"] == ["Username: "]
    assert seen["password_prompts"] == ["New password: ", "Confirm password: "]
    assert len(seen["codes"]) == 1
    output = capsys.readouterr().out
    config_path = tmp_path / "keys" / "signer-config.json"
    key_path = tmp_path / "keys" / "anchor-private.wif"
    assert config_path.is_file()
    assert key_path.is_file()
    assert stat.S_IMODE(config_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    config = load_config(config_path)
    assert config["version"] == 1
    assert config["network"] == "testnet"
    assert config["username"] == _USERNAME
    assert config["fee_cap_sats"] == 2000
    # The wizard passes absolute paths to init_signer, so the stored
    # key path resolves from any directory (a relative "keys/..."
    # key_file would resolve against the config's own directory as
    # "keys/keys/..." at signing time). The stored log path is the bare
    # filename, resolved against the config's own directory by
    # _resolve — storing the parent-prefixed path double-prefixed on
    # relative-path configs.
    assert Path(config["key_file"]) == key_path.resolve()
    assert config["log_file"] == "signer-audit.jsonl"
    assert (config_path.parent / config["log_file"]).resolve() == (
        tmp_path / "keys" / "signer-audit.jsonl"
    ).resolve()
    assert config["expected_prev_txid"] is None
    assert config["expected_utxo"] is None
    assert config["expected_payload_hex"] is None
    assert config["totp"]["digits"] == 6
    assert len(config["totp"]["secret"]) == 32
    assert "password" in config and "hash" in config["password"]
    assert config["password"]["hash"] != _PASSWORD

    # The enrollment proof consumed nothing: no TOTP single-use state
    # file exists, so the same code may still authorize the first signing.
    assert not (tmp_path / "keys" / "totp-state.json").exists()
    marker = json.loads(
        (tmp_path / "keys" / "signer-enrollment.json").read_text(encoding="utf-8")
    )
    assert marker == {
        "config": "keys/signer-config.json",
        "anchor_address": config["anchor_address"],
        "enrollment_proven": True,
    }

    assert "Stage 9 — Anchor identity (signer config)" in output
    assert "Anchor address (testnet): " in output
    assert f"otpauth://totp/SealRun:{_USERNAME}?secret=" in output
    assert "&issuer=SealRun&digits=6&period=30" in output
    assert "TOTP enrollment proven." in output
    assert "Stage 9: COMPLETE" in output
    assert f"anchor address {config['anchor_address']}" in output
    assert "TOTP enrollment proven: yes" in output
    assert "Stage 9 creates a testnet signer config" in output

    # No key material, password, or TOTP secret in the self-check
    # report or the journal. (The secret is on screen earlier, in the
    # one-time enrollment display — that is the display, not the report.)
    report = _report_tail(output)
    assert key_path.read_text(encoding="utf-8").strip() not in report
    assert _PASSWORD not in report
    assert config["totp"]["secret"] not in report
    journal = (tmp_path / "journal.jsonl").read_text(encoding="utf-8")
    assert key_path.read_text(encoding="utf-8").strip() not in journal
    assert _PASSWORD not in journal
    assert config["totp"]["secret"] not in journal


def test_stage9_wrong_code_three_times_stops_fail_closed(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, seen = _run_stage9_setup(
        tmp_path,
        monkeypatch,
        [*_demo_responses(artifact), *_stage8_responses()],
        totp_answers="wrong",
    )

    assert result == 1
    assert len(seen["codes"]) == 3
    output = capsys.readouterr()
    assert "TOTP enrollment was not proven after 3 attempts" in output.err
    assert "Self-check report: STOPPED at Stage 9" in output.out
    assert "Stage 9: STOPPED" in output.out
    assert output.out.count("That code was not accepted.") == 2
    assert "1 attempt(s) left." in output.out
    # The config and key were created before the proof...
    assert (tmp_path / "keys" / "signer-config.json").is_file()
    assert (tmp_path / "keys" / "anchor-private.wif").is_file()
    # ...but no enrollment was recorded, so a later run must prove it.
    assert not (tmp_path / "keys" / "signer-enrollment.json").exists()


def test_stage9_wrong_code_then_correct_proceeds(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, seen = _run_stage9_setup(
        tmp_path,
        monkeypatch,
        [*_demo_responses(artifact), *_stage8_responses()],
        totp_answers=["wrong", "correct"],
    )

    assert result == 0
    assert len(seen["codes"]) == 2
    output = capsys.readouterr().out
    assert output.count("That code was not accepted.") == 1
    assert "2 attempt(s) left." in output
    assert "Stage 9: COMPLETE" in output
    assert (tmp_path / "keys" / "signer-enrollment.json").is_file()


def test_stage9_resume_reuses_config_and_requires_unproven_enrollment(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    # Run 1: stop at the enrollment proof.
    result, _ = _run_stage9_setup(
        tmp_path,
        monkeypatch,
        [*_demo_responses(artifact), *_stage8_responses()],
        totp_answers="wrong",
    )
    assert result == 1
    config_path = tmp_path / "keys" / "signer-config.json"
    key_path = tmp_path / "keys" / "anchor-private.wif"
    config_before = config_path.read_bytes()
    key_before = key_path.read_bytes()

    # Run 2: the config is reused, not regenerated; the proof still runs.
    result, seen = _run_stage9_setup(
        tmp_path, monkeypatch, _resume_responses(artifact)
    )

    assert result == 0
    assert config_path.read_bytes() == config_before
    assert key_path.read_bytes() == key_before
    assert seen["username"] == []
    assert seen["password_prompts"] == []
    assert len(seen["codes"]) == 1
    output = capsys.readouterr().out
    assert "Reusing existing signer config" in output
    assert "TOTP enrollment was not proven yet" in output
    assert "Stage 9: COMPLETE" in output
    assert (tmp_path / "keys" / "signer-enrollment.json").is_file()


def test_stage9_resume_with_proven_enrollment_does_not_reask(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    result, _ = _run_stage9_setup(
        tmp_path,
        monkeypatch,
        [*_demo_responses(artifact), *_stage8_responses()],
    )
    assert result == 0
    config_path = tmp_path / "keys" / "signer-config.json"
    key_path = tmp_path / "keys" / "anchor-private.wif"
    config_before = config_path.read_bytes()
    key_before = key_path.read_bytes()

    result, seen = _run_stage9_setup(
        tmp_path, monkeypatch, _resume_responses(artifact)
    )

    assert result == 0
    assert config_path.read_bytes() == config_before
    assert key_path.read_bytes() == key_before
    assert seen["username"] == []
    assert seen["password_prompts"] == []
    assert seen["codes"] == []
    output = capsys.readouterr().out
    assert "TOTP enrollment was already proven on an earlier run." in output
    assert "Stage 9: COMPLETE" in output


def test_stage9_wizard_config_works_with_ceremony_path(tmp_path, monkeypatch):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, _ = _run_stage9_setup(
        tmp_path,
        monkeypatch,
        [*_demo_responses(artifact), *_stage8_responses()],
    )

    assert result == 0
    config_path = tmp_path / "keys" / "signer-config.json"
    config = load_config(config_path)
    key = load_signer_key(config, tmp_path / "keys")
    assert key.address("testnet") == config["anchor_address"]

    # The stored paths are absolute, so the ceremony path works from
    # a different working directory too — not just the wizard's.
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    config_elsewhere = load_config(config_path)
    key_elsewhere = load_signer_key(
        config_elsewhere, config_path.parent
    )
    assert key_elsewhere.address("testnet") == config["anchor_address"]

    # No signing has happened yet, so the audit log does not exist:
    # the verifier says so, rather than failing on the config itself.
    verdict = verify_signer_audit_log(config_path)
    assert verdict["verified"] is False
    assert verdict["entries"] == 0
    assert "audit log does not exist" in verdict["reason"]

    # The manual ceremony path accepts the wizard-created config.
    set_expectation(
        config_path,
        prev_txid="ab" * 32,
        utxo_txid="cd" * 32,
        utxo_vout=0,
        utxo_value=100000,
    )
    reloaded = load_config(config_path)
    assert reloaded["expected_prev_txid"] == "ab" * 32
    assert reloaded["expected_utxo"] == {
        "txid": "cd" * 32,
        "vout": 0,
        "value": 100000,
    }
    assert reloaded["anchor_address"] == config["anchor_address"]


def test_stage9_accepts_config_created_by_signer_init(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    config_path = keys_dir / "signer-config.json"
    key_path = keys_dir / "anchor-private.wif"
    inputs = iter(["bob"])
    init_signer(
        config_path,
        key_path,
        input_fn=lambda prompt: next(inputs),
        getpass_fn=lambda prompt: "manual ceremony password",
        output_fn=lambda message: None,
    )
    config_before = config_path.read_bytes()
    key_before = key_path.read_bytes()

    result, seen = _run_stage9_setup(
        tmp_path,
        monkeypatch,
        [*_demo_responses(artifact), *_stage8_responses()],
    )

    assert result == 0
    assert config_path.read_bytes() == config_before
    assert key_path.read_bytes() == key_before
    assert seen["username"] == []
    assert seen["password_prompts"] == []
    assert len(seen["codes"]) == 1
    output = capsys.readouterr().out
    assert "Reusing existing signer config" in output
    assert "Stage 9: COMPLETE" in output
    marker = json.loads(
        (tmp_path / "keys" / "signer-enrollment.json").read_text(encoding="utf-8")
    )
    assert marker["enrollment_proven"] is True
    assert marker["anchor_address"] == load_config(config_path)["anchor_address"]


def test_stage9_fork_stop_skips_stage9(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, seen = _run_stage9_setup(
        tmp_path, monkeypatch, [*_demo_responses(artifact), "2"]
    )

    assert result == 0
    assert seen["username"] == []
    assert seen["password_prompts"] == []
    assert seen["codes"] == []
    output = capsys.readouterr().out
    assert "Stage 9:" not in output
    assert "Stage 8:" not in output
    assert not (tmp_path / "keys" / "signer-config.json").exists()
    assert not (tmp_path / "keys" / "anchor-private.wif").exists()


def test_stage9_orphan_key_file_stops_fail_closed(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    orphan = keys_dir / "anchor-private.wif"
    orphan.write_text("not a real key\n", encoding="utf-8")

    result, seen = _run_stage9_setup(
        tmp_path,
        monkeypatch,
        [*_demo_responses(artifact), *_stage8_responses()],
    )

    assert result == 1
    assert seen["username"] == []
    assert seen["password_prompts"] == []
    output = capsys.readouterr()
    assert "anchor key file already exists without a signer config" in output.err
    assert "Stage 9: STOPPED" in output.out
    assert not (tmp_path / "keys" / "signer-config.json").exists()
    assert orphan.read_text(encoding="utf-8") == "not a real key\n"


def test_stage9_otpauth_uri_quotes_label_and_carries_digits():
    uri = cli._stage9_otpauth_uri("alice bob@example", "ABCDEFGH", digits=6)
    assert uri.startswith("otpauth://totp/SealRun:alice%20bob@example?")
    assert "secret=ABCDEFGH" in uri
    assert "issuer=SealRun" in uri
    assert "digits=6" in uri
    assert "period=30" in uri


def test_stage9_enrollment_marker_mismatch_means_unproven(tmp_path):
    marker = tmp_path / "signer-enrollment.json"
    config = Path("keys/signer-config.json")
    address = "mtTestAddress"

    marker.write_text(
        json.dumps(
            {
                "config": str(config),
                "anchor_address": address,
                "enrollment_proven": True,
            }
        ),
        encoding="utf-8",
    )
    assert cli._stage9_enrollment_proven(marker, config, address) is True
    assert cli._stage9_enrollment_proven(marker, config, "other") is False
    assert (
        cli._stage9_enrollment_proven(marker, Path("keys/other.json"), address)
        is False
    )

    marker.write_text("{not json", encoding="utf-8")
    assert cli._stage9_enrollment_proven(marker, config, address) is False
    marker.unlink()
    assert cli._stage9_enrollment_proven(marker, config, address) is False


def test_stage9_shows_totp_secret_once_via_otpauth_only(
    tmp_path, monkeypatch, capsys
):
    # L-C6: the bare TOTP secret print from init_signer is suppressed
    # in the wizard path; the otpauth:// URI is the single display.
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, _ = _run_stage9_setup(
        tmp_path,
        monkeypatch,
        [*_demo_responses(artifact), *_stage8_responses()],
    )

    assert result == 0
    output = capsys.readouterr().out
    config = load_config(tmp_path / "keys" / "signer-config.json")
    secret = config["totp"]["secret"]
    assert "TOTP secret (shown once" not in output
    assert "otpauth://totp/SealRun:alice?secret=" in output
    # The secret appears exactly once in the whole output: inside the
    # otpauth URI. It is not repeated bare anywhere.
    assert output.count(secret) == 1


def test_stage9_reuse_refuses_mismatched_key_file(
    tmp_path, monkeypatch, capsys
):
    # L-W4: on the reuse path the config's key_file must be the key
    # file the wizard permission-checks; a config pointing elsewhere
    # stops fail-closed instead of passing stage 9 on an unrelated file.
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, _ = _run_stage9_setup(
        tmp_path,
        monkeypatch,
        [*_demo_responses(artifact), *_stage8_responses()],
    )
    assert result == 0

    config_path = tmp_path / "keys" / "signer-config.json"
    config = load_config(config_path)
    config["key_file"] = str((tmp_path / "keys" / "elsewhere.wif").resolve())
    config_path.write_text(json.dumps(config), encoding="utf-8")
    config_path.chmod(0o600)

    result, _ = _run_stage9_setup(
        tmp_path, monkeypatch, _resume_responses(artifact)
    )

    assert result == 1
    output = capsys.readouterr()
    assert "does not match the wizard anchor key file" in output.err
    assert "Stage 9: STOPPED" in output.out


def test_stage9_save_this_alerts_cover_credentials_totp_and_address(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, _ = _run_stage9_setup(
        tmp_path,
        monkeypatch,
        [*_demo_responses(artifact), *_stage8_responses()],
    )

    assert result == 0
    output = capsys.readouterr().out
    assert "SAVE THIS — your signer username and password" in output
    assert "SAVE THIS — the authenticator entry you just added" in output
    assert "SAVE THIS — your anchor address" in output
