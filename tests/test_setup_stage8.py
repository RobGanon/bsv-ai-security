"""Stage 8 (guided anchoring flow) wizard tests.

Covers the fork after the Stage 7 demo launch, the fresh real
keypair, the type-it-back key ID confirmation, the re-seal, the
mandatory re-verification, and the first real verified launch — plus
resume (reuse of the real keypair/manifest on a later run) and the demo
journal archive. Drives cli.main(argv) in-process with canned input,
like tests/test_setup_wizard.py.
"""

import getpass
import hashlib
import json
import os
import stat
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import sealrun.cli as cli
import sealrun.launcher as launcher_module
from sealrun.core import (
    load_private_key,
    load_public_key,
    sign_manifest as core_sign_manifest,
)
from sealrun.launcher import launch as actual_launch
from sealrun.signer_cli import load_config, totp_code
from test_setup_wizard import (
    _run_elevated_launch_in_process,
    _set_environment,
    _setup_args,
    _setup_journal_path_impl,
)


@pytest.fixture(autouse=True)
def _stage8_test_environment(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "_setup_caller_identity", lambda: (1000, 1000))
    monkeypatch.setattr(
        cli,
        "_setup_journal_path",
        lambda child_uid, report=None, **kwargs: tmp_path / "journal.jsonl",
    )
    monkeypatch.setattr(cli, "launch", lambda *args, **kwargs: 0)


def _set_stage8_responses(
    monkeypatch,
    responses,
    *,
    stage8_sign_key="real",
    type_back="correct",
    stage10_network="1",
    stage10_balance=100_000,
    stage10_wait="s",
    stage10_confirm="MAINNET",
):
    """Canned input for a Stage 8 run, with two-key auto-signing.

    Mirrors test_setup_wizard._set_responses, except the manual-signing
    auto-sign uses the demo key for the first signing (Stage 5) and the
    real key for the second (Stage 8) — unless ``stage8_sign_key`` is
    "demo", which signs the real manifest with the wrong key so the
    mandatory verification must fail.

    The type-it-back prompt is answered from the real public key on
    disk, not from the canned list: ``type_back="correct"`` types the
    key ID back, ``type_back="wrong"`` always types a wrong value, and
    a list answers in order ("correct" entries are computed, anything
    else is typed literally).

    Stage 9 follows Stage 8 and Stage 10 follows Stage 9, so this
    helper also answers those prompts: Stage 9 runs on default
    credentials (its own behaviour is covered in
    tests/test_setup_stage9.py), and Stage 10 takes the testnet
    default with a mocked balance check — no live network.
    ``stage10_balance`` is sats (an int) or None for an uncheckable
    balance. Tests that need a balance sequence install their own
    ``cli._stage10_address_balance`` fake after calling this helper.

    Stage 11 is deliberately NOT run here: the shared harness's
    journal is not a valid hash-chained journal (the fake launches
    write plain "launch" marker lines, or nothing at all), and the
    wizard passes no ``request_fn`` seam to the anchor flow, so the
    real Stage 11 would stop every full wizard run in this file (and
    in test_setup_stage9.py / test_setup_stage10.py, which reuse this
    helper) at journal verification, before any Stage 8/9/10
    assertion could run. The stub below returns 0 and leaves
    ``report["stage11"]`` as "not run", so those tests keep asserting
    exactly what they mean to (stages 8/9/10) and the self-check
    report keeps its "stops before anchoring" line. Stage 11 itself
    is covered end to end in tests/test_setup_stage11.py, whose
    helper restores the real ``cli._setup_stage11`` after calling
    this one and drives it with a valid journal plus a fake WoC.
    Stage 12 is stubbed the same way, as redundant belt-and-braces:
    with Stage 11 stubbed the wizard chain returns before stage 12
    is ever called, so the real stage 12 could never run or print
    in these files even without the stub. Stage 12 is covered end
    to end in tests/test_setup_stage12.py, whose helper restores the
    real ``cli._setup_stage11`` and ``cli._setup_stage12``.
    """
    monkeypatch.setattr(cli, "_setup_stage11", lambda report, stop: 0)
    monkeypatch.setattr(cli, "_setup_stage12", lambda report, stop: 0)
    answers = iter(responses)
    sign_count = {"n": 0}
    type_back_queue = list(type_back) if isinstance(type_back, list) else None

    def fake_balance(address, network, **kwargs):
        return stage10_balance

    monkeypatch.setattr(cli, "_stage10_address_balance", fake_balance)

    def type_back_answer():
        if type_back_queue:
            value = type_back_queue.pop(0)
        elif type_back_queue is not None:
            value = "correct"
        else:
            value = type_back
        if value == "correct":
            public_key = load_public_key(Path("keys/real-public.pub"))
            return cli._stage8_key_id(public_key)
        return value

    def answer(prompt):
        if prompt.startswith("Type the key ID back"):
            return type_back_answer()
        if prompt == "Username: ":
            # Stage 9 follows Stage 8: these tests exercise Stage 8, so
            # Stage 9 runs on default credentials. Its own behaviour is
            # covered in tests/test_setup_stage9.py.
            return "stage8-tester"
        if prompt.startswith("Enter the 6-digit code"):
            # Prove enrollment with the live code from the config Stage 9
            # just created.
            config = load_config(Path("keys/signer-config.json"))
            return totp_code(
                config["totp"]["secret"],
                time.time(),
                digits=config["totp"].get("digits", 6),
            )
        if prompt.startswith("Choose a network"):
            # Stage 10 follows Stage 9: testnet default unless the test
            # asked otherwise. Its own behaviour is covered in
            # tests/test_setup_stage10.py.
            return stage10_network
        if prompt.startswith("Type MAINNET"):
            return stage10_confirm
        if prompt.startswith("Check the balance again"):
            return stage10_wait
        try:
            response = next(answers)
        except StopIteration:
            if prompt.startswith("Run the first verified launch"):
                response = "yes"
            elif prompt.startswith("Run the first real verified launch"):
                response = "yes"
            elif prompt == "Choose [1/2]: ":
                response = "2"
            elif prompt.startswith("Choose a network"):
                response = "1"
            elif prompt.startswith("Type MAINNET"):
                response = "MAINNET"
            elif prompt.startswith("Check the balance again"):
                response = "s"
            else:
                pytest.fail(f"unexpected setup prompt: {prompt}")
        if (
            prompt.startswith("After running it successfully")
            and response.strip().lower() in {"y", "yes"}
        ):
            sign_count["n"] += 1
            if sign_count["n"] == 1:
                # Stage 5: the demo manifest, signed with the demo key.
                payload = cli._read_json(Path("state/manifest.json"))
                signed = core_sign_manifest(
                    payload, load_private_key(Path("private.wif"))
                )
                signed_path = Path("state/manifest.signed.json")
            else:
                # Stage 8: the real manifest.
                payload = cli._read_json(Path("state/manifest.real.json"))
                if stage8_sign_key == "real":
                    key_path = Path("keys/real-private.wif")
                else:
                    # The demo key was archived when Stage 8 started;
                    # sign with it to simulate the wrong key.
                    backups = sorted(Path(".").glob("private.wif.*-backup"))
                    assert backups, "no archived demo private key to sign with"
                    key_path = backups[-1]
                signed = core_sign_manifest(
                    payload, load_private_key(key_path)
                )
                signed_path = Path("state/manifest.real.signed.json")
            signed_path.parent.mkdir(parents=True, exist_ok=True)
            signed_path.write_bytes(json.dumps(signed).encode("utf-8"))
        return response

    monkeypatch.setattr("builtins.input", answer)
    # Stage 9 asks for the ceremony password through getpass (no echo);
    # the same default credentials as the username above.
    monkeypatch.setattr(
        getpass, "getpass", lambda prompt: "stage8-test-password"
    )


def _demo_responses(artifact):
    """Answers for stages 1-7, through the Stage 7 launch approval."""
    return ["1", str(artifact), "yes", "demo-release", "1", "yes", "yes"]


def _stage8_responses(
    *,
    fork="1",
    keep="yes",
    manual="yes",
    launch="yes",
):
    """Answers for Stage 8: fork, keep artifacts, sign, launch."""
    return [fork, keep, manual, launch]


def _run_stage8_setup(
    tmp_path, monkeypatch, responses, *, stage8_sign_key="real", type_back="correct"
):
    """Drive the wizard with explicit answers.

    Returns (result, demo private-key path, demo public-key path).
    The demo keypair lives at tmp_path/private.wif and
    tmp_path/public.pub, so the real keypair lands under keys/ as the
    wizard's Stage 8 defaults.
    """
    _set_environment(monkeypatch)
    _run_elevated_launch_in_process(monkeypatch)
    monkeypatch.chdir(tmp_path)
    _set_stage8_responses(
        monkeypatch,
        responses,
        stage8_sign_key=stage8_sign_key,
        type_back=type_back,
    )
    private_path = tmp_path / "private.wif"
    public_path = tmp_path / "public.pub"
    return (
        cli.main(_setup_args(private_path, public_path)),
        private_path,
        public_path,
    )


def test_stage8_fork_stop_ends_demo_only(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, private_path, public_path = _run_stage8_setup(
        tmp_path, monkeypatch, [*_demo_responses(artifact), "2"]
    )

    assert result == 0
    output = capsys.readouterr().out
    assert (
        "That was a demo with throwaway keys. Set up your real keys now?"
        in output
    )
    assert "[1] Yes, continue" in output
    assert "[2] Stop here (demo only)" in output
    assert "Self-check report: COMPLETE" in output
    # The demo-only report has no Stage 8 lines at all.
    assert "Stage 8:" not in output
    # Demo files untouched; nothing real was created.
    assert private_path.is_file()
    assert public_path.is_file()
    assert not (tmp_path / "keys" / "real-private.wif").exists()
    assert not (tmp_path / "keys" / "real-public.pub").exists()
    assert not (tmp_path / "state" / "manifest.real.json").exists()
    assert not (tmp_path / "state" / "manifest.real.signed.json").exists()
    assert not list(tmp_path.glob("private.wif.*-backup"))
    assert not list(tmp_path.glob("public.pub.*-backup"))
    assert (tmp_path / "state" / "manifest.json").is_file()
    assert (tmp_path / "state" / "manifest.signed.json").is_file()


def test_stage8_fork_reprompts_on_invalid_input(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, _, _ = _run_stage8_setup(
        tmp_path, monkeypatch, [*_demo_responses(artifact), "bogus", "2"]
    )

    assert result == 0
    output = capsys.readouterr().out
    assert output.count("Choose 1 or 2.") == 1
    assert "That was a demo with throwaway keys." in output


def test_stage8_continue_generates_fresh_real_key_and_relaunches(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    launched = []
    fake_launch = cli.launch

    def capture_launch(root, envelope, public_key, command, **kwargs):
        launched.append((envelope, kwargs))
        return fake_launch(root, envelope, public_key, command, **kwargs)

    monkeypatch.setattr(cli, "launch", capture_launch)

    result, private_path, public_path = _run_stage8_setup(
        tmp_path,
        monkeypatch,
        [*_demo_responses(artifact), *_stage8_responses()],
    )

    assert result == 0
    output = capsys.readouterr().out
    real_private = tmp_path / "keys" / "real-private.wif"
    real_public = tmp_path / "keys" / "real-public.pub"
    assert real_private.is_file()
    assert real_public.is_file()
    assert stat.S_IMODE(real_private.stat().st_mode) == 0o600
    assert stat.S_IMODE(real_public.stat().st_mode) == 0o644
    real_public_key = load_public_key(real_public)
    assert real_public_key == load_private_key(real_private).pubkey_compressed()

    # Demo keys archived, never deleted or reused.
    assert not private_path.exists()
    assert not public_path.exists()
    demo_private_backups = sorted(tmp_path.glob("private.wif.*-backup"))
    demo_public_backups = sorted(tmp_path.glob("public.pub.*-backup"))
    assert len(demo_private_backups) == 1
    assert len(demo_public_backups) == 1
    demo_public = load_public_key(demo_public_backups[0])
    assert real_public_key != demo_public
    assert (
        demo_public_backups[0].read_text(encoding="utf-8").strip()
        == demo_public.hex()
    )
    assert (
        load_private_key(demo_private_backups[0]).pubkey_compressed()
        == demo_public
    )

    # The real manifest re-seals the demo release: same payload, new key.
    demo_manifest = json.loads(
        (tmp_path / "state" / "manifest.json").read_text(encoding="utf-8")
    )
    real_manifest = json.loads(
        (tmp_path / "state" / "manifest.real.json").read_text(encoding="utf-8")
    )
    assert real_manifest == demo_manifest
    real_signed = json.loads(
        (tmp_path / "state" / "manifest.real.signed.json").read_text(
            encoding="utf-8"
        )
    )
    assert real_signed["payload"] == demo_manifest

    # Both launches ran; the real one used the real envelope, v2, sealed.
    assert len(launched) == 2
    real_envelope, real_kwargs = launched[1]
    assert real_envelope == real_signed
    assert real_kwargs["mode"] == "v2"
    assert real_kwargs["min_release_seq"] == 1
    assert real_kwargs["journal"] == tmp_path / "journal.jsonl"
    assert "checkpoint_cache" not in real_kwargs

    # The self-check report names the real key and real journal.
    key_id = cli._stage8_key_id(real_public_key)
    assert f"Key ID: {key_id}" in output
    assert key_id == hashlib.sha256(real_public_key).hexdigest()[:16]
    assert "Stage 8: COMPLETE" in output
    assert f"real public key {real_public_key.hex()}" in output
    assert "Stage 8 journal: " in output
    assert "journal.jsonl" in output
    assert "Anchoring: NOT PERFORMED — this wizard run stops before anchoring" in output
    # No private material is ever printed.
    assert real_private.read_text(encoding="utf-8").strip() not in output
    assert (
        demo_private_backups[0].read_text(encoding="utf-8").strip()
        not in output
    )


def test_stage8_type_back_wrong_three_times_stops_fail_closed(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, private_path, _ = _run_stage8_setup(
        tmp_path,
        monkeypatch,
        [*_demo_responses(artifact), "1"],
        type_back="wrong",
    )

    assert result == 1
    output = capsys.readouterr()
    assert "key ID was not typed back correctly after 3 attempts" in output.err
    assert "Self-check report: STOPPED at Stage 8" in output.out
    assert "Stage 8: STOPPED" in output.out
    assert output.out.count("That does not match the key ID.") == 2
    assert "1 attempt(s) left." in output.out
    # The real keypair was generated before the confirmation...
    real_private = tmp_path / "keys" / "real-private.wif"
    real_public = tmp_path / "keys" / "real-public.pub"
    assert real_private.is_file()
    assert real_public.is_file()
    # ...but nothing was sealed or launched with it.
    assert not (tmp_path / "state" / "manifest.real.json").exists()
    assert not (tmp_path / "state" / "manifest.real.signed.json").exists()
    # The demo keys were already archived when the stage started.
    assert not private_path.exists()
    assert len(list(tmp_path.glob("private.wif.*-backup"))) == 1


def test_stage8_type_back_reprompts_then_succeeds(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, _, _ = _run_stage8_setup(
        tmp_path,
        monkeypatch,
        [*_demo_responses(artifact), *_stage8_responses()],
        type_back=["0000000000000000", "correct"],
    )

    assert result == 0
    output = capsys.readouterr().out
    assert output.count("That does not match the key ID.") == 1
    assert "2 attempt(s) left." in output
    assert "Stage 8: COMPLETE" in output


def test_stage8_resumes_and_reuses_real_keypair(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    # Run 1: stop at the type-it-back confirmation.
    result, _, _ = _run_stage8_setup(
        tmp_path, monkeypatch, [*_demo_responses(artifact), "1"], type_back="wrong"
    )
    assert result == 1
    real_private = tmp_path / "keys" / "real-private.wif"
    real_public = tmp_path / "keys" / "real-public.pub"
    private_before = real_private.read_bytes()
    public_before = real_public.read_bytes()

    # Run 2: fresh demo keys (the old ones were archived), reuse the
    # demo manifest, re-sign it, then reuse the real keypair.
    result, _, _ = _run_stage8_setup(
        tmp_path,
        monkeypatch,
        [
            "1", str(artifact), "yes",  # stage 3
            "1",  # stage 4: reuse the demo manifest
            "yes", "yes",  # stage 5: overwrite approval + manual signing
            "yes",  # stage 7 launch
            "1",  # fork: continue
            "1",  # stage 8: reuse the real keypair
            "yes",  # keep the same artifacts
            "yes",  # stage 8 manual signing
            "yes",  # real launch
        ],
    )

    assert result == 0
    assert real_private.read_bytes() == private_before
    assert real_public.read_bytes() == public_before
    output = capsys.readouterr().out
    assert "Reusing existing real keypair" in output
    assert "Reusing existing manifest" in output
    assert "Stage 8: COMPLETE" in output


def test_stage8_resumes_and_reuses_real_manifest(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    result, _, _ = _run_stage8_setup(
        tmp_path, monkeypatch, [*_demo_responses(artifact), *_stage8_responses()]
    )
    assert result == 0
    real_manifest_path = tmp_path / "state" / "manifest.real.json"
    manifest_before = real_manifest_path.read_bytes()

    # Re-run; reuse everything, including the real manifest.
    result, _, _ = _run_stage8_setup(
        tmp_path,
        monkeypatch,
        [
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
        ],
    )

    assert result == 0
    assert real_manifest_path.read_bytes() == manifest_before
    output = capsys.readouterr().out
    assert "Reusing existing real manifest" in output
    assert "Reusing existing real keypair" in output
    assert "Stage 8: COMPLETE" in output


def test_stage8_reuse_real_keypair_declined_stops(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    result, _, _ = _run_stage8_setup(
        tmp_path, monkeypatch, [*_demo_responses(artifact), *_stage8_responses()]
    )
    assert result == 0
    real_private = tmp_path / "keys" / "real-private.wif"
    real_public = tmp_path / "keys" / "real-public.pub"
    private_before = real_private.read_bytes()
    public_before = real_public.read_bytes()

    # Re-run; decline at the real-key reuse prompt.
    result, _, _ = _run_stage8_setup(
        tmp_path,
        monkeypatch,
        [
            "1", str(artifact), "yes",  # stage 3
            "1",  # stage 4: reuse the demo manifest
            "yes", "yes",  # stage 5: overwrite approval + manual signing
            "yes",  # stage 7 launch
            "1",  # fork: continue
            "q",  # stage 8: stop at the real-key reuse prompt
        ],
    )

    assert result == 1
    assert real_private.read_bytes() == private_before
    assert real_public.read_bytes() == public_before
    assert "existing real key files were not changed" in capsys.readouterr().err


def test_stage8_adjusts_artifact_list_when_asked(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    replacement = tmp_path / "replacement.txt"
    replacement.write_text("replacement", encoding="utf-8")

    result, _, _ = _run_stage8_setup(
        tmp_path,
        monkeypatch,
        [
            *_demo_responses(artifact),
            "1",  # fork: continue
            "no",  # do not keep the same artifacts
            str(replacement),  # replacement artifact
            "yes",  # confirm the new list
            "yes",  # stage 8 manual signing
            "yes",  # real launch
        ],
    )

    assert result == 0
    real_manifest = json.loads(
        (tmp_path / "state" / "manifest.real.json").read_text(encoding="utf-8")
    )
    assert [item["path"] for item in real_manifest["artifacts"]] == [
        "replacement.txt"
    ]
    assert real_manifest["artifacts"][0]["sha256"] == hashlib.sha256(
        b"replacement"
    ).hexdigest()
    demo_manifest = json.loads(
        (tmp_path / "state" / "manifest.json").read_text(encoding="utf-8")
    )
    assert [item["path"] for item in demo_manifest["artifacts"]] == [
        "artifact.txt"
    ]


def test_stage8_stops_when_real_manifest_verification_fails(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    launch_calls = []
    fake_launch = cli.launch

    def capture_launch(*args, **kwargs):
        launch_calls.append((args, kwargs))
        return fake_launch(*args, **kwargs)

    monkeypatch.setattr(cli, "launch", capture_launch)

    # Sign the real manifest with the demo key: verification must fail.
    result, _, _ = _run_stage8_setup(
        tmp_path,
        monkeypatch,
        [*_demo_responses(artifact), *_stage8_responses()],
        stage8_sign_key="demo",
    )

    assert result == 1
    output = capsys.readouterr()
    assert "mandatory verification failed" in output.err
    assert "Stage 8: STOPPED" in output.out
    # Only the Stage 7 launch ran; the real launch never did.
    assert len(launch_calls) == 1


def _run_stage8_with_real_journal_path(tmp_path, monkeypatch, responses):
    """Drive the wizard with the real _setup_journal_path.

    Mirrors test_setup_wizard._run_setup_with_stale_journal: the
    journal lives at tmp_path/.local/state/sealrun/journal.jsonl and
    the fake launch writes a marker line into it, so Stage 8's launch
    sees the demo journal and must archive it.
    """
    _set_environment(monkeypatch)
    _run_elevated_launch_in_process(monkeypatch)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        cli.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_dir=str(tmp_path))
    )
    monkeypatch.setattr(
        cli, "_assert_root_owned_journal_directory", lambda *args: None
    )
    monkeypatch.setattr(
        cli, "assert_journal_writer_isolation", lambda *args: None
    )
    monkeypatch.setattr(cli, "_setup_journal_path", _setup_journal_path_impl)
    launch_marks = {"n": 0}

    def marking_launch(root, envelope, public_key, command, **kwargs):
        launch_marks["n"] += 1
        journal = kwargs["journal"]
        journal.parent.mkdir(parents=True, exist_ok=True)
        with journal.open("a", encoding="utf-8") as handle:
            handle.write(f"launch {launch_marks['n']}\n")
        return 0

    monkeypatch.setattr(cli, "launch", marking_launch)
    _set_stage8_responses(monkeypatch, responses)
    return cli.main(
        _setup_args(tmp_path / "private.wif", tmp_path / "public.pub")
    )


def test_stage8_archives_demo_journal_and_starts_fresh_real_journal(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result = _run_stage8_with_real_journal_path(
        tmp_path,
        monkeypatch,
        [
            *_demo_responses(artifact),
            "1",  # fork: continue
            "yes",  # keep the same artifacts
            "yes",  # stage 8 manual signing
            "yes",  # real launch approval
            "1",  # archive the demo journal
        ],
    )

    assert result == 0
    journal = tmp_path / ".local" / "state" / "sealrun" / "journal.jsonl"
    assert journal.read_text(encoding="utf-8") == "launch 2\n"
    backups = sorted(journal.parent.glob("journal.jsonl.*-backup"))
    assert len(backups) == 1
    assert backups[0].read_text(encoding="utf-8") == "launch 1\n"
    output = capsys.readouterr().out
    assert "An earlier run already left a journal" in output
    assert "Archived the existing journal" in output
    assert "Stage 8: COMPLETE" in output


def test_stage8_elevated_launch_uses_real_manifest_and_stage(
    tmp_path, monkeypatch
):
    captured = {}

    def fake_privileged(argv):
        captured["argv"] = argv
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(cli, "_run_privileged_setup_launch", fake_privileged)
    report = {
        "launch": {"status": "not run", "detail": ""},
        "journal": {"path": None, "status": "not created"},
    }
    envelope = {"payload": {"release_seq": 3}}

    result = cli._setup_elevated_launch(
        envelope,
        root=tmp_path,
        public_key_path=tmp_path / "keys" / "real-public.pub",
        child_uid=1000,
        child_gid=1000,
        report=report,
        manifest_path=Path("state/manifest.real.signed.json"),
        stage_number=8,
        stage_name="First real verified launch",
        stage_key="launch",
        journal_key="journal",
        command_name="first real launch command",
        launch_prompt="Run the first real verified launch now? [y/N]: ",
    )

    assert result == 0
    argv = captured["argv"]
    assert argv[0] == "sudo"
    assert "setup-launch" in argv
    assert argv[argv.index("--manifest") + 1] == str(
        Path("state/manifest.real.signed.json").resolve()
    )
    assert argv[argv.index("--stage-number") + 1] == "8"
    assert argv[argv.index("--stage-name") + 1] == "First real verified launch"
    assert argv[argv.index("--command-name") + 1] == "first real launch command"
    assert argv[argv.index("--launch-prompt") + 1] == (
        "Run the first real verified launch now? [y/N]: "
    )
    assert report["launch"]["status"] == "launched"
    assert report["journal"]["status"] == "seeded checkpoint 0"


def test_stage8_setup_launch_subcommand_passes_stage_args(
    tmp_path, monkeypatch
):
    manifest = tmp_path / "manifest.real.signed.json"
    manifest.write_text("{}", encoding="utf-8")
    args = SimpleNamespace(
        manifest=manifest,
        root=tmp_path,
        public_key=tmp_path / "real-public.pub",
        uid=1000,
        gid=1000,
        stage_number=8,
        stage_name="First real verified launch",
        command_name="first real launch command",
        launch_prompt="Run the first real verified launch now? [y/N]: ",
    )
    seen = {}

    def fake_after_verification(envelope, **kwargs):
        seen.update(kwargs)
        return 0

    monkeypatch.setattr(cli, "_setup_after_verification", fake_after_verification)

    assert cli._setup_launch(args) == 0
    assert seen["stage_number"] == 8
    assert seen["stage_name"] == "First real verified launch"
    assert seen["command_name"] == "first real launch command"
    assert seen["launch_prompt"] == "Run the first real verified launch now? [y/N]: "


def test_stage8_real_v2_launch_reads_verified_artifact_descriptors(
    tmp_path, monkeypatch, capfd
):
    if os.getuid() == 0 or os.getgid() == 0:
        pytest.skip("real v2 child test requires a non-root test identity")

    artifact = tmp_path / "artifact.txt"
    artifact.write_text("verified by the real v2 child\n", encoding="utf-8")
    _set_environment(monkeypatch)
    monkeypatch.chdir(tmp_path)
    uid, gid = os.getuid(), os.getgid()
    monkeypatch.setattr(cli, "_setup_caller_identity", lambda: (uid, gid))
    # Unprivileged wizard elevates Stage 7 via sudo; run the launches
    # in-process here so the real v2 launch itself is what gets tested.
    _run_elevated_launch_in_process(monkeypatch)
    # The shim fakes the launch identity to (1000, 1000), but the real
    # v2 launch must run as the real test user: a non-root process
    # cannot drop to a different uid. Restore the real identity here.
    monkeypatch.setattr(cli, "_setup_launch_identity", lambda: (uid, gid))
    monkeypatch.setattr(
        cli.pwd, "getpwuid", lambda uid_: SimpleNamespace(pw_dir=str(tmp_path))
    )
    monkeypatch.setattr(
        cli, "_assert_root_owned_journal_directory", lambda *args: None
    )
    monkeypatch.setattr(
        cli, "assert_journal_writer_isolation", lambda *args: None
    )
    monkeypatch.setattr(cli, "_setup_journal_path", _setup_journal_path_impl)
    monkeypatch.setattr(
        launcher_module, "assert_journal_writer_isolation", lambda *args, **kwargs: None
    )
    monkeypatch.setattr(launcher_module, "_require_v2_supervision", lambda: None)
    monkeypatch.setattr(launcher_module, "pin_journal_identity", lambda journal: None)

    verified_envelopes = []
    launched_envelopes = []
    verify = cli._setup_verify

    def capture_verification(*args, **kwargs):
        envelope = verify(*args, **kwargs)
        verified_envelopes.append(envelope)
        return envelope

    def run_real_launch(root, envelope, public_key, command, **kwargs):
        launched_envelopes.append(envelope)
        assert envelope is verified_envelopes[-1]
        assert kwargs["mode"] == "v2"
        assert kwargs["min_release_seq"] == envelope["payload"]["release_seq"]
        assert "checkpoint_cache" not in kwargs
        return actual_launch(root, envelope, public_key, command, **kwargs)

    monkeypatch.setattr(cli, "_setup_verify", capture_verification)
    monkeypatch.setattr(cli, "launch", run_real_launch)
    _set_stage8_responses(
        monkeypatch,
        [
            *_demo_responses(artifact),
            "1",  # fork: continue
            "yes",  # keep the same artifacts
            "yes",  # stage 8 manual signing
            "yes",  # real launch approval
            "1",  # archive the demo journal
        ],
    )

    result = cli.main(_setup_args(tmp_path / "private.wif", tmp_path / "public.pub"))
    output = capfd.readouterr().out
    journal = tmp_path / ".local" / "state" / "sealrun" / "journal.jsonl"

    assert result == 0
    assert len(launched_envelopes) == 2
    assert launched_envelopes[1] is verified_envelopes[1]
    assert (
        "SEALRUN_ARTIFACT_ARTIFACT_TXT: b'verified by the real v2 child\\n'"
        in output
    )
    events = [json.loads(line) for line in journal.read_text().splitlines()]
    assert [event["event_type"] for event in events] == [
        "v2_launch",
        "v2_finish",
    ]
    backups = sorted(journal.parent.glob("journal.jsonl.*-backup"))
    assert len(backups) == 1
    demo_events = [
        json.loads(line) for line in backups[0].read_text().splitlines()
    ]
    assert [event["event_type"] for event in demo_events] == [
        "v2_launch",
        "v2_finish",
    ]


def test_stage8_save_this_alerts_cover_key_totp_address_and_funding(
    tmp_path, monkeypatch, capsys
):
    """Stages 8–10 print a SAVE THIS alert for every item the user must keep.

    Regression test for the Dec 14 re-test finding: the Stage 8 backup
    step said only "record where it is backed up" and Rob needed a
    helper in chat to know what to do. The wizard itself must now say
    what each item is, how to label/store it, and why it matters.
    """
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, _, _ = _run_stage8_setup(
        tmp_path, monkeypatch, [*_demo_responses(artifact), *_stage8_responses()]
    )

    assert result == 0
    output = capsys.readouterr().out
    assert "Continuing sets up a real signing key" in output
    assert "SAVE THIS — your real private key file" in output
    assert "SealRun real manifest signing key — key ID" in output
    assert "SAVE THIS — your signer username and password" in output
    assert "SAVE THIS — the authenticator entry you just added" in output
    assert "SAVE THIS — your anchor address" in output
    assert "SAVE THIS — the faucet payout txid" in output
