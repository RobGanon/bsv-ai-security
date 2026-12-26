import hashlib
import json
import os
import stat
import subprocess
from datetime import datetime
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


_DEFAULT_SIGNED_MANIFEST = object()
_setup_caller_identity_impl = cli._setup_caller_identity
_setup_journal_path_impl = cli._setup_journal_path


@pytest.fixture(autouse=True)
def _stage7_test_environment(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "_setup_caller_identity", lambda: (1000, 1000))
    monkeypatch.setattr(
        cli,
        "_setup_journal_path",
        lambda child_uid, report=None, **kwargs: tmp_path / "journal.jsonl",
    )
    monkeypatch.setattr(cli, "launch", lambda *args, **kwargs: 0)


def _fake_root_owned_path_metadata(monkeypatch, *, child_owned_path=None):
    original_lstat = Path.lstat

    def lstat(path):
        info = original_lstat(path)
        mode = info.st_mode & ~0o022
        owner = 12345 if path == child_owned_path else 0
        return SimpleNamespace(st_mode=mode, st_uid=owner)

    monkeypatch.setattr(Path, "lstat", lstat)


@pytest.mark.parametrize(
    "values",
    [
        {"SUDO_UID": "1000"},
        {"SUDO_GID": "1000"},
        {"SUDO_UID": "bad", "SUDO_GID": "1000"},
        {"SUDO_UID": "1000", "SUDO_GID": "bad"},
        {"SUDO_UID": "0", "SUDO_GID": "1000"},
        {"SUDO_UID": "1000", "SUDO_GID": "0"},
    ],
)
def test_setup_caller_identity_rejects_missing_invalid_and_root_ids(
    monkeypatch, values
):
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    monkeypatch.delenv("SUDO_UID", raising=False)
    monkeypatch.delenv("SUDO_GID", raising=False)
    for name, value in values.items():
        monkeypatch.setenv(name, value)

    with pytest.raises(cli.VerificationError):
        _setup_caller_identity_impl()


def test_setup_caller_identity_parses_non_root_sudo_ids(monkeypatch):
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    monkeypatch.setenv("SUDO_UID", "1234")
    monkeypatch.setenv("SUDO_GID", "2345")

    assert _setup_caller_identity_impl() == (1234, 2345)


def test_setup_journal_path_creates_isolated_directories(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(
        cli.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_dir=str(tmp_path))
    )
    _fake_root_owned_path_metadata(monkeypatch)
    isolation_checks = []
    monkeypatch.setattr(
        cli,
        "assert_journal_writer_isolation",
        lambda journal, uid: isolation_checks.append((journal, uid)),
    )

    journal = _setup_journal_path_impl(12345)

    assert journal == tmp_path / ".local" / "state" / "sealrun" / "journal.jsonl"
    assert all(path.is_dir() for path in (journal.parent, journal.parent.parent))
    assert stat.S_IMODE(journal.parent.stat().st_mode) & 0o077 == 0
    assert isolation_checks == [(journal, 12345)]


def test_setup_journal_path_rejects_child_owned_ancestor(tmp_path, monkeypatch):
    child_owned_path = tmp_path.parent
    monkeypatch.setattr(
        cli.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_dir=str(tmp_path))
    )
    _fake_root_owned_path_metadata(
        monkeypatch, child_owned_path=child_owned_path
    )
    monkeypatch.setattr(cli, "assert_journal_writer_isolation", lambda *args: None)

    with pytest.raises(cli.VerificationError, match="root-owned"):
        _setup_journal_path_impl(12345)

    assert not (tmp_path / ".local").exists()


def test_setup_journal_path_refuses_existing_journal_without_overwriting(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(
        cli.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_dir=str(tmp_path))
    )
    _fake_root_owned_path_metadata(monkeypatch)
    monkeypatch.setattr(cli, "assert_journal_writer_isolation", lambda *args: None)
    journal = _setup_journal_path_impl(12345)
    journal.parent.mkdir(parents=True, exist_ok=True)
    existing = b"existing journal bytes\n"
    journal.write_bytes(existing)

    with pytest.raises(cli.VerificationError, match="journal already exists"):
        _setup_journal_path_impl(12345)

    assert journal.read_bytes() == existing


def test_setup_journal_path_archives_existing_journal_when_chosen(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(
        cli.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_dir=str(tmp_path))
    )
    _fake_root_owned_path_metadata(monkeypatch)
    monkeypatch.setattr(cli, "assert_journal_writer_isolation", lambda *args: None)
    journal = _setup_journal_path_impl(12345)
    journal.parent.mkdir(parents=True, exist_ok=True)
    existing = b"existing journal bytes\n"
    journal.write_bytes(existing)

    archived = _setup_journal_path_impl(12345, on_existing=lambda path: "archive")

    assert archived == journal
    assert not journal.exists()
    backups = sorted(journal.parent.glob("journal.jsonl.*-backup"))
    assert len(backups) == 1
    assert backups[0].read_bytes() == existing


def test_setup_journal_path_refuses_existing_journal_when_stop_chosen(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(
        cli.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_dir=str(tmp_path))
    )
    _fake_root_owned_path_metadata(monkeypatch)
    monkeypatch.setattr(cli, "assert_journal_writer_isolation", lambda *args: None)
    journal = _setup_journal_path_impl(12345)
    journal.parent.mkdir(parents=True, exist_ok=True)
    existing = b"existing journal bytes\n"
    journal.write_bytes(existing)

    with pytest.raises(cli.VerificationError, match="journal already exists"):
        _setup_journal_path_impl(12345, on_existing=lambda path: None)

    assert journal.read_bytes() == existing
    assert not list(journal.parent.glob("journal.jsonl.*-backup"))


def test_setup_journal_archive_name_does_not_overwrite_an_earlier_backup(tmp_path):
    journal = tmp_path / "journal.jsonl"
    fixed = datetime(2026, 12, 6, 20, 30, 15)
    journal.write_bytes(b"first run\n")
    first = cli._archive_existing_journal(journal, now=fixed)
    assert first.name == "journal.jsonl.2026-12-06-203015-backup"
    assert first.read_bytes() == b"first run\n"

    journal.write_bytes(b"second run\n")
    second = cli._archive_existing_journal(journal, now=fixed)
    assert second.name == "journal.jsonl.2026-12-06-203015-backup-2"
    assert second.read_bytes() == b"second run\n"
    assert first.read_bytes() == b"first run\n"


def test_choose_existing_journal_stops_on_eof(monkeypatch):
    def eof(prompt):
        raise EOFError

    monkeypatch.setattr("builtins.input", eof)

    assert cli._choose_existing_journal(Path("journal.jsonl")) is None


def _set_environment(
    monkeypatch, *, installed=True, importable=True, pip=True, version=(3, 11, 0)
):
    monkeypatch.setattr(cli.sys, "version_info", version)
    monkeypatch.setattr(
        cli.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0 if pip else 1,
            stdout="pip 25.0" if pip else "",
            stderr="" if pip else "No module named pip",
        ),
    )

    def distribution(name):
        if installed:
            return object()
        raise cli.PackageNotFoundError(name)

    def import_module(name):
        if importable:
            return object()
        raise ImportError("module unavailable")

    monkeypatch.setattr(cli, "distribution", distribution)
    monkeypatch.setattr(cli, "import_module", import_module)


def _setup_args(private_path, public_path):
    return [
        "setup",
        "--private-key", str(private_path),
        "--public-key", str(public_path),
    ]


def _set_responses(
    monkeypatch,
    responses,
    *,
    signed_manifest_bytes=_DEFAULT_SIGNED_MANIFEST,
    private_key_path=Path("private.wif"),
):
    answers = iter(responses)

    def answer(prompt):
        try:
            response = next(answers)
        except StopIteration:
            if prompt.startswith("Run the first verified launch"):
                response = "yes"
            elif prompt == "Choose [1/2]: ":
                # The Stage 8 fork: stopping at the demo is the default
                # for tests that predate the fork and supply no answer
                # for it. (The key/manifest reuse prompts use the same
                # text but always have explicit answers.)
                response = "2"
            else:
                pytest.fail(f"unexpected setup prompt: {prompt}")
        if (
            prompt.startswith("After running it successfully")
            and response.strip().lower() in {"y", "yes"}
        ):
            signed_path = Path("state/manifest.signed.json")
            signed_path.parent.mkdir(parents=True, exist_ok=True)
            content = (
                signed_manifest_bytes()
                if callable(signed_manifest_bytes)
                else signed_manifest_bytes
            )
            if content is _DEFAULT_SIGNED_MANIFEST:
                payload = cli._read_json(Path("state/manifest.json"))
                signed = core_sign_manifest(
                    payload, load_private_key(private_key_path)
                )
                content = json.dumps(signed).encode("utf-8")
            if content is not None:
                signed_path.write_bytes(content)
        return response

    monkeypatch.setattr("builtins.input", answer)


def test_setup_checks_environment_and_generates_demo_keypair(tmp_path, monkeypatch, capsys):
    _set_environment(monkeypatch)
    monkeypatch.chdir(tmp_path)
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    private_path = tmp_path / "keys" / "private.wif"
    public_path = tmp_path / "keys" / "public.pub"
    _set_responses(
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "1", "yes"],
        private_key_path=Path("keys/private.wif"),
    )

    assert cli.main(_setup_args(private_path, public_path)) == 0

    output = capsys.readouterr().out
    assert "PASS: Python >= 3.10" in output
    assert "PASS: pip available" in output
    assert "PASS: SealRun installed and importable" in output
    assert "DEMONSTRATION keys" in output
    public_key = load_public_key(public_path)
    private_key = load_private_key(private_path)
    assert public_key == private_key.pubkey_compressed()
    assert private_path.read_text(encoding="ascii").strip() not in output
    assert f"Public key: {public_key.hex()}" in output
    assert f"Public key SHA-256: {hashlib.sha256(public_key).hexdigest()}" in output
    assert stat.S_IMODE(private_path.stat().st_mode) == 0o600
    assert f"mode {stat.S_IMODE(private_path.stat().st_mode):04o}" in output


def test_setup_stops_when_python_is_too_old(tmp_path, monkeypatch, capsys):
    _set_environment(monkeypatch, installed=False, version=(3, 9, 9))
    monkeypatch.setattr("builtins.input", lambda prompt: pytest.fail("unexpected prompt"))
    private_path = tmp_path / "private.wif"
    public_path = tmp_path / "public.pub"

    assert cli.main(_setup_args(private_path, public_path)) == 1

    output = capsys.readouterr()
    assert "FAIL: Python >= 3.10" in output.out
    assert "PASS: pip available" in output.out
    assert "FAIL: SealRun installed and importable" in output.out
    assert "Recommended install command" in output.out
    assert "requires Python 3.10 or newer" in output.err
    assert not private_path.exists()
    assert not public_path.exists()


def test_setup_stops_when_pip_is_unavailable(tmp_path, monkeypatch, capsys):
    _set_environment(monkeypatch, installed=False, pip=False)
    monkeypatch.setattr("builtins.input", lambda prompt: pytest.fail("unexpected prompt"))
    private_path = tmp_path / "private.wif"
    public_path = tmp_path / "public.pub"

    assert cli.main(_setup_args(private_path, public_path)) == 1

    output = capsys.readouterr()
    assert "FAIL: pip available" in output.out
    assert "Recommended install command" in output.out
    assert "Setup stopped: pip is unavailable" in output.err
    assert not private_path.exists()
    assert not public_path.exists()


def test_setup_requires_approval_to_install_sealrun(tmp_path, monkeypatch, capsys):
    _set_environment(monkeypatch, installed=False)
    monkeypatch.setattr("builtins.input", lambda prompt: "no")
    private_path = tmp_path / "private.wif"
    public_path = tmp_path / "public.pub"

    assert cli.main(_setup_args(private_path, public_path)) == 1

    output = capsys.readouterr()
    assert "FAIL: SealRun installed and importable" in output.out
    assert "Recommended install command" in output.out
    assert "installation was not approved" in output.err
    assert not private_path.exists()
    assert not public_path.exists()


def test_setup_installs_only_after_approval_and_rechecks(tmp_path, monkeypatch, capsys):
    _set_environment(monkeypatch, installed=False)
    # Force the unprivileged Stage 7 path in every environment: as root
    # the wizard would take the in-process launch and never call sudo,
    # so the elevated-launch assertions below would see nothing.
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(cli.os, "getuid", lambda: 1000)
    monkeypatch.setattr(cli.os, "getgid", lambda: 1000)
    installation = {"complete": False}
    original_distribution = cli.distribution

    def distribution(name):
        if installation["complete"]:
            return object()
        return original_distribution(name)

    monkeypatch.setattr(cli, "distribution", distribution)
    commands = []
    elevated = []

    def run(command, *, cwd, check):
        commands.append((command, cwd, check))
        installation["complete"] = True
        return SimpleNamespace(returncode=0)

    def run_with_pip_check(command, **kwargs):
        if command[-1] == "--version":
            return SimpleNamespace(returncode=0, stdout="pip 25.0", stderr="")
        if command[0] == "sudo" and "setup-launch" in command:
            # Unprivileged Stage 7 elevates via sudo; it is not a pip
            # install, so record it separately and let it succeed.
            elevated.append(command)
            return SimpleNamespace(returncode=0)
        return run(command, **kwargs)

    monkeypatch.setattr(cli.subprocess, "run", run_with_pip_check)
    monkeypatch.chdir(tmp_path)
    private_path = tmp_path / "private.wif"
    public_path = tmp_path / "public.pub"
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    _set_responses(
        monkeypatch,
        ["yes", "1", str(artifact), "yes", "demo-release", "1", "yes"],
    )

    assert cli.main(_setup_args(private_path, public_path)) == 0

    assert commands == [
        (
            [cli.sys.executable, "-m", "pip", "install", "-e", "."],
            Path(cli.__file__).resolve().parent.parent,
            False,
        )
    ]
    assert len(elevated) == 1
    elevated_argv = elevated[0]
    assert elevated_argv[0] == "sudo"
    assert "setup-launch" in elevated_argv
    assert elevated_argv[elevated_argv.index("--manifest") + 1] == str(
        (tmp_path / "state" / "manifest.signed.json").resolve()
    )
    assert elevated_argv[elevated_argv.index("--root") + 1] == str(
        tmp_path.resolve()
    )
    assert elevated_argv[elevated_argv.index("--public-key") + 1] == str(
        public_path.resolve()
    )
    assert elevated_argv[elevated_argv.index("--uid") + 1] == "1000"
    assert elevated_argv[elevated_argv.index("--gid") + 1] == "1000"
    assert capsys.readouterr().out.count("PASS: SealRun installed and importable") == 1
    assert (
        load_public_key(public_path)
        == load_private_key(private_path).pubkey_compressed()
    )


def test_setup_does_not_overwrite_existing_keys_without_approval(tmp_path, monkeypatch, capsys):
    _set_environment(monkeypatch)
    private_path = tmp_path / "private.wif"
    public_path = tmp_path / "public.pub"
    private_path.write_bytes(b"existing private bytes")
    public_path.write_bytes(b"existing public bytes")
    monkeypatch.setattr("builtins.input", lambda prompt: "q")

    assert cli.main(_setup_args(private_path, public_path)) == 1

    output = capsys.readouterr()
    assert "existing key files were not changed" in output.err
    assert private_path.read_bytes() == b"existing private bytes"
    assert public_path.read_bytes() == b"existing public bytes"


def test_setup_overwrites_existing_keys_only_after_approval(tmp_path, monkeypatch):
    _set_environment(monkeypatch)
    monkeypatch.chdir(tmp_path)
    private_path = tmp_path / "private.wif"
    public_path = tmp_path / "public.pub"
    private_path.write_bytes(b"old private")
    public_path.write_bytes(b"old public")
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    _set_responses(
        monkeypatch,
        ["2", "1", str(artifact), "yes", "demo-release", "1", "yes"],
    )

    assert cli.main(_setup_args(private_path, public_path)) == 0
    assert (
        load_public_key(public_path)
        == load_private_key(private_path).pubkey_compressed()
    )


def test_setup_does_not_install_when_installed_package_is_not_importable(
    tmp_path, monkeypatch, capsys
):
    _set_environment(monkeypatch, importable=False)
    monkeypatch.setattr("builtins.input", lambda prompt: pytest.fail("unexpected prompt"))
    private_path = tmp_path / "private.wif"
    public_path = tmp_path / "public.pub"

    assert cli.main(_setup_args(private_path, public_path)) == 1

    output = capsys.readouterr()
    assert "FAIL: SealRun installed and importable" in output.out
    assert "installed but could not be imported" in output.err
    assert not private_path.exists()
    assert not public_path.exists()


def _run_setup_with_responses(
    tmp_path,
    monkeypatch,
    responses,
    *,
    manual_sign_response="yes",
    signed_manifest_bytes=_DEFAULT_SIGNED_MANIFEST,
):
    _set_environment(monkeypatch)
    monkeypatch.chdir(tmp_path)
    _set_responses(
        monkeypatch,
        [*responses, manual_sign_response],
        signed_manifest_bytes=signed_manifest_bytes,
    )
    private_path = tmp_path / "private.wif"
    public_path = tmp_path / "public.pub"
    return cli.main(_setup_args(private_path, public_path)), private_path, public_path


def _run_elevated_launch_in_process(monkeypatch):
    """Route unprivileged Stage 7 through the in-process launch.

    When the wizard runs unprivileged, Stage 7 elevates via sudo and the
    in-process `launch` (and `_setup_after_verification`) is never
    reached. Tests that assert on the launch itself — the envelope handed
    to v2, the failure message, the manifest flowing into Stage 7 —
    install this shim so they exercise the launch path directly instead
    of the sudo subprocess. The sudo invocation itself is covered by
    test_setup_stage7_elevates_only_the_launch_when_unprivileged.

    The Stage 7 child identity is faked to (1000, 1000) here, matching
    the autouse `_setup_caller_identity` fake: `_setup_launch_identity`
    reads the real process uid/gid when unprivileged, so without this the
    child identity — and any assertion on it — would depend on the uid
    of whoever runs the tests. The one test that runs the real v2 launch
    (test_setup_stage7_real_v2_launch_reads_verified_artifact_descriptors)
    must run the child as the real test user, so it re-fakes
    `_setup_launch_identity` to the real (uid, gid) after this shim.
    """

    def run_elevated_in_process(
        verified_manifest,
        *,
        root,
        public_key_path,
        child_uid,
        child_gid,
        report=None,
        **kwargs,
    ):
        return cli._setup_after_verification(
            verified_manifest,
            root=root,
            public_key_path=public_key_path,
            child_uid=child_uid,
            child_gid=child_gid,
            report=report,
            stage_number=kwargs.get("stage_number", 7),
            stage_name=kwargs.get("stage_name", "First verified v2 launch"),
            stage_key=kwargs.get("stage_key", "stage7"),
            journal_key=kwargs.get("journal_key", "journal"),
            command_name=kwargs.get("command_name", "demo command"),
            launch_prompt=kwargs.get(
                "launch_prompt", "Run the first verified launch now? [y/N]: "
            ),
        )

    monkeypatch.setattr(cli, "_setup_elevated_launch", run_elevated_in_process)
    monkeypatch.setattr(cli, "_setup_launch_identity", lambda: (1000, 1000))


def test_setup_self_check_report_covers_completed_run_without_private_material(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    # Stage 7's child identity comes from _setup_launch_identity, which
    # reads the real process uid/gid when unprivileged; fake it so the
    # reported "child uid=1000, gid=1000" holds for any test runner.
    monkeypatch.setattr(cli, "_setup_launch_identity", lambda: (1000, 1000))
    result, private_path, public_path = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "4"],
    )

    output = capsys.readouterr().out
    public_key = load_public_key(public_path)
    private_material = private_path.read_text(encoding="utf-8").strip()
    assert result == 0
    assert "Self-check report: COMPLETE" in output
    assert "Environment: Python 3.11.0 (PASS); pip PASS; SealRun importable YES" in output
    assert f"public key {public_key.hex()}" in output
    assert f"SHA-256 {hashlib.sha256(public_key).hexdigest()}" in output
    assert f"private key {private_path} (mode 0600); newly generated" in output
    assert "Artifacts: 1 from user-provided: artifact.txt" in output
    assert "release_id=demo-release; release_seq=4" in output
    assert "created this run" in output
    assert "produced/refreshed and confirmed this run by the manual command" in output
    assert "the wizard did not sign" in output
    assert "Stage 6: VERIFIED with 1 artifact(s)" in output
    assert "Stage 7: launched with child uid=1000, gid=1000" in output
    assert "Anchoring: NOT PERFORMED — this wizard run stops before anchoring" in output
    assert "journal.jsonl — seeded checkpoint 0" in output
    assert private_material not in output


def test_setup_self_check_reports_declined_key_overwrite(tmp_path, monkeypatch, capsys):
    private_path = tmp_path / "private.wif"
    public_path = tmp_path / "public.pub"
    private_path.write_text("private-key-bytes", encoding="utf-8")
    private_path.chmod(0o644)
    public_path.write_text("public-key-bytes", encoding="utf-8")

    result, _, _ = _run_setup_with_responses(
        tmp_path, monkeypatch, ["q"]
    )

    output = capsys.readouterr().out
    assert result == 1
    assert "Self-check report: STOPPED at Stage 2 — keys — existing key overwrite was declined" in output
    assert f"private key {private_path} (mode 0644); pre-existing" in output
    assert "Stage 6: NOT RUN" in output
    assert "Stage 7: NOT RUN" in output
    assert "Anchoring: NOT PERFORMED" in output
    assert "COMPLETE" not in output


def test_setup_self_check_reports_stage6_failure_without_claiming_later_stages(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    def fail_verification(*args, **kwargs):
        raise cli.VerificationError("synthetic Stage 6 failure")

    monkeypatch.setattr(cli, "verify_manifest", fail_verification)
    result, _, _ = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "1"],
    )

    output = capsys.readouterr().out
    assert result == 1
    assert (
        "Self-check report: STOPPED at Stage 6 — verification — "
        "synthetic Stage 6 failure"
    ) in output
    assert "Stage 6: FAILED — synthetic Stage 6 failure" in output
    assert "Stage 7: NOT RUN — setup stopped before Stage 7" in output
    assert "Stage 7: launched" not in output
    assert "Anchoring: NOT PERFORMED" in output


def test_setup_report_printer_does_not_claim_unrecorded_success(capsys):
    report = {
        "outcome": {"status": "stopped", "stage": "Stage 6", "detail": "failed"},
        "environment": {
            "python_version": "3.9.0",
            "python_ok": False,
            "pip_available": False,
            "sealrun_importable": False,
        },
        "keys": {
            "public_key_hex": None,
            "public_key_sha256": None,
            "private_key_path": Path("private.wif"),
            "private_mode": None,
            "status": "pre-existing",
        },
        "artifacts": {"names": None, "source": None},
        "manifest": {
            "release_id": "not set",
            "release_seq": "not set",
            "path": Path("state/manifest.json"),
            "created": False,
        },
        "signing": {
            "path": Path("state/manifest.signed.json"),
            "detail": "not confirmed",
        },
        "stage6": {"status": "failed", "detail": "verification failed"},
        "stage7": {"status": "not run", "detail": "verification failed"},
        "journal": {"path": None, "status": "not created"},
    }

    cli._setup_self_check_report(report)

    output = capsys.readouterr().out
    assert "Python 3.9.0 (FAIL)" in output
    assert "pip FAIL" in output
    assert "SealRun importable NO" in output
    assert "NOT RUN" in output
    assert "FAILED — verification failed" in output
    assert "VERIFIED" not in output
    assert "launched with" not in output
    assert "path=state/manifest.json (created this run)" not in output
    assert "produced/refreshed" not in output


def test_setup_on_verified_hook_prints_report_and_skips_stage7(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    _set_environment(monkeypatch)
    monkeypatch.chdir(tmp_path)
    _set_responses(
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "1", "yes"],
    )
    private_path = tmp_path / "private.wif"
    public_path = tmp_path / "public.pub"
    verified = []

    result = cli._setup(
        SimpleNamespace(private_key=private_path, public_key=public_path),
        on_verified=lambda manifest: verified.append(manifest) or 0,
    )

    output = capsys.readouterr().out
    assert result == 0
    assert len(verified) == 1
    assert (
        "Self-check report: completed through Stage 6; Stage 7 was skipped by "
        "the on_verified test hook"
    ) in output
    assert "Self-check report: COMPLETE" not in output
    assert "Stage 6: VERIFIED with 1 artifact(s)" in output
    assert "Stage 7: NOT RUN — skipped by the on_verified test hook" in output
    assert "Stage 7: launched" not in output


def test_setup_keyboard_interrupt_reports_active_stage_and_reraises(
    tmp_path, monkeypatch, capsys
):
    _set_environment(monkeypatch)
    monkeypatch.chdir(tmp_path)

    def interrupt_environment_check():
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_check_setup_environment", interrupt_environment_check)

    with pytest.raises(KeyboardInterrupt):
        cli.main(_setup_args(tmp_path / "private.wif", tmp_path / "public.pub"))

    output = capsys.readouterr().out
    assert (
        "Self-check report: STOPPED at Stage 1 — environment — interrupted"
        in output
    )
    assert "STOPPED at setup — setup stopped" not in output


def _assert_stage6_stops(result, output):
    assert result == 1
    assert "VERIFIED:" not in output.out
    assert "sealrun launch" not in output.out
    assert "sealrun anchor" not in output.out


def test_setup_collects_recursive_directory_artifacts_and_confirms_list(
    tmp_path, monkeypatch, capsys
):
    root = tmp_path / "artifacts"
    nested = root / "nested"
    nested.mkdir(parents=True)
    first = root / "first.txt"
    second = nested / "second.txt"
    first.write_text("first", encoding="utf-8")
    second.write_text("second", encoding="utf-8")
    result, _, _ = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(root), "yes", "demo-release", "1"],
    )

    assert result == 0
    output = capsys.readouterr().out
    assert f"- {first}" in output
    assert f"- {second}" in output
    assert "Stage 3 complete: 2 artifact(s) confirmed." in output
    manifest = json.loads((tmp_path / "state" / "manifest.json").read_text())
    assert [item["path"] for item in manifest["artifacts"]] == [
        "first.txt",
        "nested/second.txt",
    ]


def test_setup_accepts_quoted_file_paths(tmp_path, monkeypatch, capsys):
    first = tmp_path / "one file.txt"
    second = tmp_path / "two file.txt"
    first.write_text("one", encoding="utf-8")
    second.write_text("two", encoding="utf-8")
    raw_paths = f'"{first}" "{second}"'

    result, _, _ = _run_setup_with_responses(
        tmp_path, monkeypatch, ["1", raw_paths, "yes", "demo-release", "1"]
    )

    assert result == 0
    output = capsys.readouterr().out
    assert f"- {first}" in output
    assert f"- {second}" in output


def test_setup_expands_tilde_key_and_artifact_paths(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    artifact = home / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    private_path = home / "keys" / "private.wif"
    public_path = home / "keys" / "public.pub"
    _set_environment(monkeypatch)
    monkeypatch.chdir(tmp_path)
    _set_responses(
        monkeypatch,
        ["1", "~/artifact.txt", "yes", "demo-release", "1", "yes"],
        private_key_path=private_path,
    )
    verified = []

    result = cli._setup(
        SimpleNamespace(
            private_key=Path("~/keys/private.wif"),
            public_key=Path("~/keys/public.pub"),
        ),
        on_verified=lambda manifest: verified.append(manifest) or 0,
    )

    assert result == 0
    assert len(verified) == 1
    assert private_path.is_file()
    assert public_path.is_file()
    assert load_public_key(public_path) == load_private_key(private_path).pubkey_compressed()
    # No literal `~` directory was created under the working directory.
    assert not (tmp_path / "~").exists()
    output = capsys.readouterr().out
    assert f"- {artifact}" in output
    assert f"Private key: {private_path}" in output
    assert f"--private-key {private_path}" in output


def test_setup_tilde_expands_to_invoking_user_home_under_sudo(monkeypatch, tmp_path):
    import pwd

    uid = os.getuid()
    invoking_home = Path(pwd.getpwuid(uid).pw_dir)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setenv("SUDO_UID", str(uid))
    monkeypatch.setenv("HOME", str(tmp_path / "root-home"))

    assert cli._expand_user_path(Path("~/keys/private.wif")) == (
        invoking_home / "keys" / "private.wif"
    )
    assert cli._expand_user_path(Path("~")) == invoking_home


def test_setup_reports_missing_path_and_allows_retry(tmp_path, monkeypatch, capsys):
    missing = tmp_path / "missing.txt"
    existing = tmp_path / "existing.txt"
    existing.write_text("content", encoding="utf-8")

    result, _, _ = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(missing), "r", str(existing), "yes", "demo-release", "1"],
    )

    assert result == 0
    output = capsys.readouterr()
    assert f"path does not exist: {missing}" in output.err
    assert f"- {existing}" in output.out
    assert f"- {missing}" not in output.out


def test_setup_reports_unreadable_file_and_stops_cleanly(
    tmp_path, monkeypatch, capsys
):
    unreadable = tmp_path / "unreadable.txt"
    unreadable.write_text("content", encoding="utf-8")
    check_path = cli._artifact_path_error

    def reject_file(path):
        if path == unreadable:
            return f"file is not readable: {path} (permission denied)"
        return check_path(path)

    monkeypatch.setattr(cli, "_artifact_path_error", reject_file)

    result, _, _ = _run_setup_with_responses(
        tmp_path, monkeypatch, ["1", str(unreadable), "q"]
    )

    assert result == 1
    output = capsys.readouterr()
    assert f"file is not readable: {unreadable}" in output.err
    assert "no valid artifacts were provided" in output.err


def test_setup_rejects_empty_directory_and_allows_stop(tmp_path, monkeypatch, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()

    result, _, _ = _run_setup_with_responses(
        tmp_path, monkeypatch, ["1", str(empty), "q"]
    )

    assert result == 1
    output = capsys.readouterr()
    assert f"directory contains no files: {empty}" in output.err
    assert "no valid artifacts were provided" in output.err


def test_setup_creates_and_confirms_marked_demo_artifacts(
    tmp_path, monkeypatch, capsys
):
    demo_root = tmp_path / "demo-artifacts"

    def make_demo_directory(prefix):
        demo_root.mkdir()
        return str(demo_root)

    monkeypatch.setattr(cli.tempfile, "mkdtemp", make_demo_directory)
    result, _, _ = _run_setup_with_responses(
        tmp_path, monkeypatch, ["2", "yes", "demo-release", "1"]
    )

    assert result == 0
    demo_files = sorted(demo_root.iterdir())
    assert len(demo_files) == 3
    assert all(
        "DEMO CONTENT ONLY" in path.read_text(encoding="utf-8")
        for path in demo_files
    )
    output = capsys.readouterr().out
    assert "Created three DEMO CONTENT ONLY text artifacts." in output
    assert all(str(path) in output for path in demo_files)
    assert (tmp_path / "state" / "manifest.json").is_file()


def test_setup_removes_unconfirmed_demo_artifacts(tmp_path, monkeypatch, capsys):
    demo_root = tmp_path / "demo-artifacts"

    def make_demo_directory(prefix):
        demo_root.mkdir()
        return str(demo_root)

    monkeypatch.setattr(cli.tempfile, "mkdtemp", make_demo_directory)

    result, _, _ = _run_setup_with_responses(
        tmp_path, monkeypatch, ["2", "no"]
    )

    assert result == 1
    assert not demo_root.exists()
    assert "artifact list was not confirmed" in capsys.readouterr().err


def test_setup_stops_when_user_declines_artifact_list(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "sample.txt"
    artifact.write_text("content", encoding="utf-8")
    result, _, _ = _run_setup_with_responses(
        tmp_path, monkeypatch, ["1", str(artifact), "no"]
    )

    assert result == 1
    assert "artifact list was not confirmed" in capsys.readouterr().err
    assert artifact.is_file()


def test_setup_stage4_shows_exact_unsigned_manifest_and_public_key(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "model-notes.txt"
    artifact.write_text("demo artifact", encoding="utf-8")
    monkeypatch.setattr(
        cli,
        "sign_manifest",
        lambda *args, **kwargs: pytest.fail("Stage 4 must not sign the manifest"),
    )

    result, private_path, public_path = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(artifact), "yes", "", "1"],
    )

    assert result == 0
    output = capsys.readouterr().out
    manifest_path = tmp_path / "state" / "manifest.json"
    manifest_text = manifest_path.read_text(encoding="utf-8")
    manifest = json.loads(manifest_text)
    public_key = load_public_key(public_path)
    assert f"Unsigned manifest written: {Path('state/manifest.json')}" in output
    assert (
        "Public key for later verification (out of band; not embedded in "
        f"the signed manifest): {public_key.hex()}"
    ) in output
    assert "Unsigned manifest contents (the exact payload Stage 5 will sign):" in output
    assert manifest_text in output
    assert manifest["release_id"] == "local-dev-release"
    assert manifest["release_seq"] == 1
    assert manifest["artifacts"] == [
        {
            "path": artifact.name,
            "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
            "size": len(artifact.read_bytes()),
        }
    ]
    assert "public_key" not in manifest
    assert "signature" not in manifest
    assert private_path.is_file()


def test_setup_stage4_refuses_existing_manifest_without_overwriting(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "input.txt"
    artifact.write_text("input", encoding="utf-8")
    manifest_path = tmp_path / "state" / "manifest.json"
    manifest_path.parent.mkdir()
    existing = b"existing manifest bytes\n"
    manifest_path.write_bytes(existing)

    result, _, _ = _run_setup_with_responses(
        tmp_path, monkeypatch, ["1", str(artifact), "yes", "q"]
    )

    assert result == 1
    assert manifest_path.read_bytes() == existing
    output = capsys.readouterr()
    assert "is not a valid manifest" in output.out
    assert "Reuse the existing manifest" not in output.out
    assert f"manifest file already exists: {Path('state/manifest.json')}" in (
        output.err
    )


def test_setup_stage4_reports_manifest_creation_errors(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "input.txt"
    artifact.write_text("input", encoding="utf-8")

    def fail_manifest(*args, **kwargs):
        raise cli.VerificationError("synthetic manifest failure")

    monkeypatch.setattr(cli, "create_manifest", fail_manifest)
    result, _, _ = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "1"],
    )

    assert result == 1
    assert "manifest creation failed: synthetic manifest failure" in (
        capsys.readouterr().err
    )
    assert not (tmp_path / "state" / "manifest.json").exists()


def test_setup_stage5_manual_signing_flows_into_stage6_verification(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("contents", encoding="utf-8")
    _run_elevated_launch_in_process(monkeypatch)
    monkeypatch.setattr(
        cli,
        "sign_manifest",
        lambda *args, **kwargs: pytest.fail("Stage 5 must not sign the manifest"),
    )
    received_manifests = []
    after_verification = cli._setup_after_verification

    def capture_verified_manifest(manifest, **kwargs):
        received_manifests.append(manifest)
        return after_verification(manifest, **kwargs)

    monkeypatch.setattr(
        cli, "_setup_after_verification", capture_verified_manifest
    )

    result, private_path, _ = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "1"],
    )

    assert result == 0
    signed_manifest = json.loads(
        (tmp_path / "state" / "manifest.signed.json").read_text(encoding="utf-8")
    )
    assert received_manifests == [signed_manifest]
    output = capsys.readouterr().out
    assert "Stage 5 — Manual manifest signing" in output
    assert "Review the unsigned manifest. This exact payload will be signed:" in output
    assert '"sha256":' in output
    assert (
        "sudo sealrun manifest-sign --manifest state/manifest.json --private-key "
        f"{private_path} --output state/manifest.signed.json"
    ) in output
    assert "Stage 5 will not run the signing command or access the private key." in output
    assert f"Signed manifest received: {Path('state/manifest.signed.json')}" in output
    assert "NOT VERIFIED. Stage 6 must verify the signature and artifact hashes" in output
    assert "Stage 6 — Mandatory manifest verification" in output
    assert "VERIFIED: 1 artifact(s): artifact.txt" in output
    assert "Stage 7 complete: the verified artifacts were read through their descriptors." in output
    assert "sealrun launch" not in output
    assert "sealrun anchor" not in output


def test_setup_stage7_hands_verified_envelope_to_v2_launch_and_reads_descriptors(
    tmp_path, monkeypatch, capsys
):
    run_child = subprocess.run
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("verified demo bytes\n", encoding="utf-8")
    _set_environment(monkeypatch)
    _run_elevated_launch_in_process(monkeypatch)
    monkeypatch.chdir(tmp_path)
    events = []
    verify = cli._setup_verify

    def verify_and_capture(*args):
        envelope = verify(*args)
        events.append(("verified", envelope))
        return envelope

    def launch_and_supply_descriptor(root, envelope, public_key, command, **kwargs):
        events.append(("launch", envelope, kwargs))
        assert events[0][0] == "verified"
        assert envelope is events[0][1]
        assert envelope["payload"]["release_seq"] == 7
        assert kwargs["mode"] == "v2"
        assert kwargs["min_release_seq"] == 7
        assert "checkpoint_cache" not in kwargs
        assert kwargs["uid"] == 1000
        assert kwargs["gid"] == 1000
        assert kwargs["journal"] == tmp_path / "journal.jsonl"

        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, b"verified demo bytes\n")
            os.close(write_fd)
            child_env = {
                "PATH": os.environ.get("PATH", ""),
                "SEALRUN_ARTIFACT_ARTIFACT_TXT": f"/proc/self/fd/{read_fd}",
            }
            result = run_child(
                command,
                env=child_env,
                pass_fds=(read_fd,),
                capture_output=True,
                text=True,
                check=False,
            )
        finally:
            os.close(read_fd)
        assert result.returncode == 0
        assert "verified demo bytes" in result.stdout
        return result.returncode

    monkeypatch.setattr(cli, "_setup_verify", verify_and_capture)
    monkeypatch.setattr(cli, "launch", launch_and_supply_descriptor)
    _set_responses(
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "7", "yes", "yes"],
    )

    assert cli.main(
        _setup_args(tmp_path / "private.wif", tmp_path / "public.pub")
    ) == 0
    assert [event[0] for event in events] == ["verified", "launch"]
    output = capsys.readouterr().out
    assert "Stage 7 complete" in output


def _run_setup_with_stale_journal(tmp_path, monkeypatch, responses):
    """Drive the wizard with a stale journal waiting at Stage 7.

    Restores the real `_setup_journal_path` (the autouse fixture fakes
    it) pointed at tmp_path, and pre-creates the journal there. The
    ownership/isolation checks are mocked out — the direct tests cover
    them — so this exercises the prompt and the archive, not the
    filesystem guards.
    """
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    _set_environment(monkeypatch)
    _run_elevated_launch_in_process(monkeypatch)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        cli.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_dir=str(tmp_path))
    )
    monkeypatch.setattr(
        cli, "_assert_root_owned_journal_directory", lambda *args: None
    )
    monkeypatch.setattr(cli, "assert_journal_writer_isolation", lambda *args: None)
    monkeypatch.setattr(cli, "_setup_journal_path", _setup_journal_path_impl)
    stale = tmp_path / ".local" / "state" / "sealrun" / "journal.jsonl"
    stale.parent.mkdir(parents=True, exist_ok=True)
    existing = b'{"event": "earlier run"}\n'
    stale.write_bytes(existing)
    _set_responses(
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "1", "yes", "yes", *responses],
    )
    result = cli.main(_setup_args(tmp_path / "private.wif", tmp_path / "public.pub"))
    return result, stale, existing


def test_setup_stage7_archives_stale_journal_and_continues(
    tmp_path, monkeypatch, capsys
):
    result, stale, existing = _run_setup_with_stale_journal(
        tmp_path, monkeypatch, ["1"]
    )

    assert result == 0
    assert not stale.exists()
    backups = sorted(stale.parent.glob("journal.jsonl.*-backup"))
    assert len(backups) == 1
    assert backups[0].read_bytes() == existing
    output = capsys.readouterr().out
    assert "An earlier run already left a journal" in output
    assert "Archived the existing journal" in output
    assert "Stage 7 complete" in output


def test_setup_stage7_stop_at_stale_journal_leaves_it_untouched(
    tmp_path, monkeypatch, capsys
):
    result, stale, existing = _run_setup_with_stale_journal(
        tmp_path, monkeypatch, ["q"]
    )

    assert result == 1
    assert stale.read_bytes() == existing
    assert not list(stale.parent.glob("journal.jsonl.*-backup"))
    output = capsys.readouterr().out
    assert "An earlier run already left a journal" in output
    assert "already existed and was refused" in output
    assert "Stage 7 complete" not in output


def test_setup_stage7_real_v2_launch_reads_verified_artifact_descriptors(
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
    # Unprivileged wizard elevates Stage 7 via sudo; run the launch
    # in-process here so the real v2 launch itself is what gets tested.
    _run_elevated_launch_in_process(monkeypatch)
    # The shim fakes the Stage 7 child identity to (1000, 1000), but the
    # real v2 launch must run as the real test user: a non-root process
    # cannot drop to a different uid. Restore the real identity here.
    monkeypatch.setattr(cli, "_setup_launch_identity", lambda: (uid, gid))
    monkeypatch.setattr(
        launcher_module, "assert_journal_writer_isolation", lambda *args, **kwargs: None
    )
    monkeypatch.setattr(launcher_module, "_require_v2_supervision", lambda: None)
    monkeypatch.setattr(launcher_module, "pin_journal_identity", lambda journal: None)

    verified_envelopes = []
    launched_envelopes = []
    verify = cli._setup_verify

    def capture_verification(*args):
        envelope = verify(*args)
        verified_envelopes.append(envelope)
        return envelope

    def run_real_launch(root, envelope, public_key, command, **kwargs):
        launched_envelopes.append(envelope)
        assert envelope is verified_envelopes[-1]
        assert kwargs["mode"] == "v2"
        assert kwargs["min_release_seq"] == envelope["payload"]["release_seq"]
        assert "checkpoint_cache" not in kwargs
        return actual_launch(
            root, envelope, public_key, command, **kwargs
        )

    monkeypatch.setattr(cli, "_setup_verify", capture_verification)
    monkeypatch.setattr(cli, "launch", run_real_launch)
    _set_responses(
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "4", "yes", "yes"],
    )

    result = cli.main(
        _setup_args(tmp_path / "private.wif", tmp_path / "public.pub")
    )
    output = capfd.readouterr().out
    journal = tmp_path / "journal.jsonl"

    assert result == 0
    assert len(launched_envelopes) == 1
    assert "VERIFIED: 1 artifact(s): artifact.txt" in output
    assert "SEALRUN_ARTIFACT_ARTIFACT_TXT: b'verified by the real v2 child\\n'" in output
    events = [json.loads(line) for line in journal.read_text().splitlines()]
    assert [event["event_type"] for event in events] == [
        "v2_launch",
        "v2_finish",
    ]


def test_setup_stage7_refuses_when_child_identity_is_unavailable(
    tmp_path, monkeypatch, capsys
):
    """Stages 1-6 run unprivileged; Stage 7 refuses without a child identity."""
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("contents", encoding="utf-8")
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)

    def refuse_unprivileged_setup():
        raise cli.VerificationError("Stage 7 requires a privileged launcher")

    monkeypatch.setattr(cli, "_setup_caller_identity", refuse_unprivileged_setup)

    result, private_path, public_path = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "1"],
    )

    output = capsys.readouterr()
    assert result == 1
    assert "Stage 7 requires a privileged launcher" in output.err
    # Stages 1-6 ran before the Stage 7 refusal: keys and manifests exist.
    assert private_path.exists()
    assert public_path.exists()
    assert (tmp_path / "state" / "manifest.json").exists()
    assert (tmp_path / "state" / "manifest.signed.json").exists()
    assert "Stage 7 complete" not in output.out


def test_setup_stage7_elevates_only_the_launch_when_unprivileged(
    tmp_path, monkeypatch, capsys
):
    """Stages 1-6 run as the user; only Stage 7 goes through sudo."""
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("contents", encoding="utf-8")
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(cli.os, "getuid", lambda: 1000)
    monkeypatch.setattr(cli.os, "getgid", lambda: 1000)
    captured = {}

    def fake_elevated(argv):
        captured["argv"] = argv
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(cli, "_run_privileged_setup_launch", fake_elevated)
    result, _, _ = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "1"],
    )

    output = capsys.readouterr()
    assert result == 0
    assert captured["argv"][0] == "sudo"
    assert "setup-launch" in captured["argv"]
    assert captured["argv"][captured["argv"].index("--uid") + 1] == "1000"
    assert captured["argv"][captured["argv"].index("--gid") + 1] == "1000"
    assert "Stage 7 needs privilege for the launch only" in output.out
    assert "Stage 7 complete" in output.out


def test_setup_stage7_elevated_launch_failure_stops_without_continue_anyway(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("contents", encoding="utf-8")
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(cli.os, "getuid", lambda: 1000)
    monkeypatch.setattr(cli.os, "getgid", lambda: 1000)

    def fail_elevated(argv):
        return SimpleNamespace(returncode=1)

    monkeypatch.setattr(cli, "_run_privileged_setup_launch", fail_elevated)
    result, _, _ = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "1"],
    )

    output = capsys.readouterr()
    assert result == 1
    assert "privileged Stage 7 launch failed" in output.err
    assert "continue-anyway" in output.err
    assert "Stage 7 complete" not in output.out
    assert "Stage 7: FAILED" in output.out


def test_setup_stage7_elevated_launch_decline_reports_not_run(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("contents", encoding="utf-8")
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(cli.os, "getuid", lambda: 1000)
    monkeypatch.setattr(cli.os, "getgid", lambda: 1000)

    def decline_elevated(argv):
        return SimpleNamespace(returncode=2)

    monkeypatch.setattr(cli, "_run_privileged_setup_launch", decline_elevated)
    result, _, _ = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "1"],
    )

    output = capsys.readouterr()
    assert result == 1
    assert "first launch was not approved" in output.err
    assert "Stage 7 complete" not in output.out
    assert "Stage 7: NOT RUN — first launch was not approved" in output.out


def test_setup_launch_subcommand_maps_exit_status(tmp_path, monkeypatch):
    """setup-launch exit codes: 0 launched, 2 declined, 1 failed."""
    manifest = tmp_path / "manifest.signed.json"
    manifest.write_text("{}", encoding="utf-8")
    args = SimpleNamespace(
        manifest=manifest,
        root=tmp_path,
        public_key=tmp_path / "public.pub",
        uid=1000,
        gid=1000,
        stage_number=7,
        stage_name="First verified v2 launch",
        command_name="demo command",
        launch_prompt="Run the first verified launch now? [y/N]: ",
    )

    def fake_after_verification(
        envelope,
        *,
        root,
        public_key_path,
        child_uid,
        child_gid,
        report=None,
        **kwargs,
    ):
        if report is not None:
            report["stage7"] = {
                "status": fake_after_verification.status,
                "detail": "test",
            }
        return fake_after_verification.result

    monkeypatch.setattr(cli, "_setup_after_verification", fake_after_verification)

    fake_after_verification.status = "launched"
    fake_after_verification.result = 0
    assert cli._setup_launch(args) == 0

    fake_after_verification.status = "not run"
    fake_after_verification.result = 1
    assert cli._setup_launch(args) == 2

    fake_after_verification.status = "failed"
    fake_after_verification.result = 1
    assert cli._setup_launch(args) == 1


def test_setup_stage7_launch_failure_stops_without_continue_anyway(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("contents", encoding="utf-8")
    _run_elevated_launch_in_process(monkeypatch)

    def fail_launch(*args, **kwargs):
        raise cli.VerificationError("synthetic v2 launch refusal")

    monkeypatch.setattr(cli, "launch", fail_launch)
    result, _, _ = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "1"],
    )

    output = capsys.readouterr()
    assert result == 1
    assert "Stage 7 first launch failed: synthetic v2 launch refusal" in output.err
    assert "continue-anyway" in output.err
    assert "Stage 7 complete" not in output.out


def test_v2_launch_refuses_manifest_below_pinned_minimum(tmp_path, monkeypatch):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("contents", encoding="utf-8")
    result, _, public_path = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "1"],
    )
    assert result == 0

    envelope = cli._read_json(Path("state/manifest.signed.json"))
    marker = tmp_path / "child-ran"
    monkeypatch.setattr(
        launcher_module, "assert_journal_writer_isolation", lambda *args, **kwargs: None
    )
    monkeypatch.setattr(launcher_module, "_require_v2_supervision", lambda: None)
    monkeypatch.setattr(
        launcher_module, "pin_journal_identity", lambda journal: None
    )
    with pytest.raises(cli.VerificationError, match="rollback"):
        actual_launch(
            tmp_path,
            envelope,
            load_public_key(public_path),
            [
                cli.sys.executable,
                "-c",
                f"from pathlib import Path; Path({str(marker)!r}).touch()",
            ],
            mode="v2",
            journal=tmp_path / "v2-journal.jsonl",
            uid=1000,
            gid=1000,
            min_release_seq=2,
        )
    assert not marker.exists()


def test_setup_stage5_stops_when_manual_signing_is_refused(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("contents", encoding="utf-8")

    result, _, _ = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "1"],
        manual_sign_response="no",
    )

    assert result == 1
    assert not (tmp_path / "state" / "manifest.signed.json").exists()
    assert "manual signing was refused or not confirmed" in capsys.readouterr().err


def test_setup_stage5_stops_when_manual_signing_does_not_produce_a_file(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("contents", encoding="utf-8")

    # The extra "yes" answers the manual-signing confirm (no file is
    # produced); "q" answers the check-again prompt that follows.
    result, _, _ = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "1", "yes", "q"],
        signed_manifest_bytes=None,
    )

    assert result == 1
    assert not (tmp_path / "state" / "manifest.signed.json").exists()
    output = capsys.readouterr()
    assert "signed manifest was not produced" in output.err
    assert "Check the second terminal" in output.out
    assert "If the fingerprint times out" in output.out


def _manual_signing_files(tmp_path):
    """Unsigned manifest + keypair for direct _setup_manual_signing tests."""
    from sealrun.core import create_manifest, generate_keypair

    artifact = tmp_path / "artifact.txt"
    artifact.write_text("contents", encoding="utf-8")
    private_path = tmp_path / "private.wif"
    public_path = tmp_path / "public.pub"
    generate_keypair(private_path, public_path)
    manifest = create_manifest(tmp_path, ["artifact.txt"], "demo-release", 1)
    manifest_path = tmp_path / "state" / "manifest.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return (
        manifest_path,
        tmp_path / "state" / "manifest.signed.json",
        private_path,
        manifest,
    )


def test_manual_signing_check_again_succeeds_when_file_appears(
    tmp_path, monkeypatch, capsys
):
    manifest_path, signed_path, private_path, manifest = _manual_signing_files(
        tmp_path
    )

    def answer(prompt):
        if prompt.startswith("After running it successfully"):
            return "yes"
        if prompt.startswith("Press Enter to check again"):
            # The signing "happens" between the two checks: the second
            # terminal's command writes the file now.
            signed = core_sign_manifest(manifest, load_private_key(private_path))
            signed_path.write_bytes(json.dumps(signed).encode("utf-8"))
            return ""
        return pytest.fail(f"unexpected prompt: {prompt}")

    monkeypatch.setattr("builtins.input", answer)

    assert cli._setup_manual_signing(manifest_path, signed_path, private_path) == 0

    output = capsys.readouterr()
    assert "If the fingerprint times out" in output.out
    assert "Check the second terminal" in output.out
    assert "Signed manifest received:" in output.out
    assert signed_path.is_file()


def test_manual_signing_check_again_quit_stops_fail_closed(
    tmp_path, monkeypatch, capsys
):
    manifest_path, signed_path, private_path, _ = _manual_signing_files(tmp_path)
    answers = iter(["yes", "q"])
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))

    assert cli._setup_manual_signing(manifest_path, signed_path, private_path) == 1

    output = capsys.readouterr()
    assert "signed manifest was not produced" in output.err
    assert "Check the second terminal" in output.out
    assert "No verification, launch, or anchoring was run" in output.err
    assert not signed_path.exists()


def test_manual_signing_check_again_eof_stops(tmp_path, monkeypatch, capsys):
    manifest_path, signed_path, private_path, _ = _manual_signing_files(tmp_path)

    def answer(prompt):
        if prompt.startswith("After running it successfully"):
            return "yes"
        raise EOFError

    monkeypatch.setattr("builtins.input", answer)

    assert cli._setup_manual_signing(manifest_path, signed_path, private_path) == 1
    assert "signed manifest was not produced" in capsys.readouterr().err
    assert not signed_path.exists()


def test_manual_signing_check_again_uses_stage8_heading(
    tmp_path, monkeypatch, capsys
):
    # The check-again loop is the shared _setup_manual_signing path:
    # Stage 8 calls it with its own heading, so pin that call too.
    manifest_path, signed_path, private_path, _ = _manual_signing_files(tmp_path)
    answers = iter(["yes", "q"])
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))

    assert (
        cli._setup_manual_signing(
            manifest_path,
            signed_path,
            private_path,
            heading="Stage 8 — Manual signing of the real manifest",
            progress_number=8,
            progress_name="Real manifest signing key",
        )
        == 1
    )

    output = capsys.readouterr()
    assert "Stage 8 — Manual signing of the real manifest" in output.out
    assert "Check the second terminal" in output.out
    assert "signed manifest was not produced" in output.err


def test_setup_stage6_stops_on_bad_signature(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("contents", encoding="utf-8")
    signed_manifest_bytes = (
        b'{"payload": {"release_seq": 1}, "signature": "invalid-signature"}\n'
    )
    launch_calls = []
    monkeypatch.setattr(
        cli,
        "launch",
        lambda *args, **kwargs: launch_calls.append((args, kwargs)),
    )

    result, _, _ = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "1"],
        signed_manifest_bytes=signed_manifest_bytes,
    )

    output = capsys.readouterr()
    _assert_stage6_stops(result, output)
    assert (tmp_path / "state" / "manifest.signed.json").read_bytes() == (
        signed_manifest_bytes
    )
    assert "Signed manifest received:" in output.out
    assert "NOT VERIFIED. Stage 6 must verify the signature and artifact hashes" in output.out
    assert "mandatory verification failed" in output.err
    assert launch_calls == []


def test_setup_stage6_stops_on_tampered_signed_payload(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("contents", encoding="utf-8")

    def sign_then_tamper():
        payload = cli._read_json(Path("state/manifest.json"))
        signed = cli.sign_manifest(payload, load_private_key(Path("private.wif")))
        signed["payload"]["release_id"] = "tampered-after-signing"
        return json.dumps(signed).encode("utf-8")

    result, _, _ = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "1"],
        signed_manifest_bytes=sign_then_tamper,
    )

    output = capsys.readouterr()
    signed = json.loads(
        (tmp_path / "state" / "manifest.signed.json").read_text(encoding="utf-8")
    )
    _assert_stage6_stops(result, output)
    assert signed["payload"]["release_id"] == "tampered-after-signing"
    assert "signature" in signed
    assert "Signed manifest received:" in output.out
    assert "NOT VERIFIED. Stage 6 must verify the signature and artifact hashes" in output.out
    assert "mandatory verification failed" in output.err


def test_setup_stage6_stops_when_artifact_hash_does_not_match(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("original contents", encoding="utf-8")
    manual_signing = cli._setup_manual_signing

    def sign_then_tamper(*args, **kwargs):
        result = manual_signing(*args, **kwargs)
        artifact.write_text("tampered contents", encoding="utf-8")
        return result

    monkeypatch.setattr(cli, "_setup_manual_signing", sign_then_tamper)
    result, _, _ = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "1"],
    )

    output = capsys.readouterr()
    _assert_stage6_stops(result, output)
    assert "artifact integrity mismatch: artifact.txt" in output.err


def test_setup_stage6_stops_when_signed_manifest_is_missing(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("contents", encoding="utf-8")
    manual_signing = cli._setup_manual_signing

    def sign_then_remove(*args, **kwargs):
        result = manual_signing(*args, **kwargs)
        Path("state/manifest.signed.json").unlink()
        return result

    monkeypatch.setattr(cli, "_setup_manual_signing", sign_then_remove)
    result, _, _ = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "1"],
    )

    output = capsys.readouterr()
    _assert_stage6_stops(result, output)
    assert "mandatory verification failed" in output.err


def test_setup_stage5_does_not_overwrite_existing_signed_manifest_without_approval(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("contents", encoding="utf-8")
    signed_path = tmp_path / "state" / "manifest.signed.json"
    signed_path.parent.mkdir()
    existing = b'{"existing": "signed manifest"}\n'
    signed_path.write_bytes(existing)

    result, _, _ = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "1"],
        manual_sign_response="no",
    )

    output = capsys.readouterr()
    assert result == 1
    assert signed_path.read_bytes() == existing
    assert "Existing signed manifest found:" in output.out
    assert "existing signed manifest was not approved for overwrite" in output.err


def test_setup_stage5_rejects_unrefreshed_existing_signed_manifest(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("contents", encoding="utf-8")
    signed_path = tmp_path / "state" / "manifest.signed.json"
    signed_path.parent.mkdir()
    existing = b'{"existing": "signed manifest"}\n'
    signed_path.write_bytes(existing)

    # Driven directly (not via _run_setup_with_responses) so the
    # check-again prompt after the unrefreshed file gets its own
    # answer: "q" stops the run instead of looping.
    _set_environment(monkeypatch)
    monkeypatch.chdir(tmp_path)
    _set_responses(
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "1", "yes", "yes", "q"],
        signed_manifest_bytes=None,
    )
    result = cli.main(
        _setup_args(tmp_path / "private.wif", tmp_path / "public.pub")
    )

    output = capsys.readouterr()
    assert result == 1
    assert signed_path.read_bytes() == existing
    assert "signed manifest was not refreshed" in output.err
    assert "Check the second terminal" in output.out
    assert "Signed manifest received:" not in output.out
    assert "NOT VERIFIED." not in output.out


def test_setup_stage5_touch_alone_is_not_a_refresh(
    tmp_path, monkeypatch, capsys
):
    # L-W8: the refresh check compares content hashes, not
    # (mtime, size). Rewriting the signed manifest with identical
    # bytes — a touch in substance, new mtime — must still be
    # rejected: under the old mtime check it would have passed as
    # "refreshed" without any new signature.
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("contents", encoding="utf-8")
    signed_path = tmp_path / "state" / "manifest.signed.json"
    signed_path.parent.mkdir()
    existing = b'{"existing": "signed manifest"}\n'
    signed_path.write_bytes(existing)

    # Driven directly (not via _run_setup_with_responses) so the
    # check-again prompt after the unrefreshed file gets its own
    # answer: "q" stops the run instead of looping.
    _set_environment(monkeypatch)
    monkeypatch.chdir(tmp_path)
    _set_responses(
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "1", "yes", "yes", "q"],
        signed_manifest_bytes=lambda: existing,
    )
    result = cli.main(
        _setup_args(tmp_path / "private.wif", tmp_path / "public.pub")
    )

    output = capsys.readouterr()
    assert result == 1
    assert signed_path.read_bytes() == existing
    assert "signed manifest was not refreshed" in output.err
    assert "Check the second terminal" in output.out
    assert "Signed manifest received:" not in output.out


_PROGRESS_CHECKLIST_LINES = (
    "[ ] 1. Environment — Python, pip, SealRun installed",
    "[ ] 2. Keys — demo keypair",
    "[ ] 3. Artifacts — files to seal",
    "[ ] 4. Manifest — unsigned, awaiting signing",
    "[ ] 5. Manual signing — you sign in a second terminal",
    "[ ] 6. Verification — signature and artifact hashes",
    "[ ] 7. First verified launch",
    "[ ] 8. Real manifest key — real keypair, re-seal, real launch",
    "[ ] 9. Anchor identity — signer config, TOTP enrollment",
    "[ ] 10. Network choice and funding — testnet faucet or mainnet funding",
    "[ ] 11. First anchor — ceremony approval, broadcast, explorer link",
    "[ ] 12. Done, and what happens next — summary, ongoing rhythm, docs pointer",
)


def test_setup_progress_display_shows_checklist_and_one_tick_per_stage(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    result, _, _ = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "4"],
    )

    output = capsys.readouterr()
    assert result == 0
    assert output.out.count("SealRun setup — 12 stages") == 1
    for line in _PROGRESS_CHECKLIST_LINES:
        assert output.out.count(line) == 1
    # No upfront sudo preflight: Stages 1-6 run unprivileged, and only
    # Stage 7 elevates (in-process here, since the test runs privileged).
    assert "[✓] Preflight — running as sudo for " not in output.out
    assert output.out.count("[>] 1. Environment ...") == 1
    assert output.out.count("[✓] 1. Environment — Python 3.11.0, pip available, SealRun importable") == 1
    assert output.out.count("[>] 2. Keys ...") == 1
    assert output.out.count("[✓] 2. Keys — demo keypair generated") == 1
    assert output.out.count("[>] 3. Artifacts ...") == 1
    assert output.out.count("[✓] 3. Artifacts — 1 artifact(s) confirmed") == 1
    assert output.out.count("[>] 4. Manifest ...") == 1
    assert output.out.count("[✓] 4. Manifest — unsigned manifest written") == 1
    assert output.out.count("[>] 5. Manual signing ...") == 1
    assert output.out.count("[✓] 5. Manual signing — signed manifest received") == 1
    assert output.out.count("[>] 6. Verification ...") == 1
    assert output.out.count("[✓] 6. Verification — 1 artifact(s) verified") == 1
    assert output.out.count("[>] 7. First verified launch ...") == 1
    assert output.out.count(
        "[✓] 7. First verified launch — verified artifacts read through "
        "their descriptors"
    ) == 1
    assert "[✗]" not in output.out
    assert "[✗]" not in output.err
    assert "Self-check report: COMPLETE" in output.out


def test_setup_progress_display_marks_failing_stage_and_stops(
    tmp_path, monkeypatch, capsys
):
    private_path = tmp_path / "private.wif"
    public_path = tmp_path / "public.pub"
    private_path.write_text("private-key-bytes", encoding="utf-8")
    private_path.chmod(0o644)
    public_path.write_text("public-key-bytes", encoding="utf-8")

    result, _, _ = _run_setup_with_responses(
        tmp_path, monkeypatch, ["q"]
    )

    output = capsys.readouterr()
    assert result == 1
    assert output.out.count("SealRun setup — 12 stages") == 1
    assert "[>] 1. Environment ..." in output.out
    assert "[✓] 1. Environment —" in output.out
    assert "[>] 2. Keys ..." in output.out
    assert (
        "[✗] Stage 2 — keys — existing key overwrite was declined" in output.err
    )
    assert "[✓] 2. Keys" not in output.out
    assert "[>] 3." not in output.out
    assert "[✓] 3." not in output.out
    assert "[>] 4." not in output.out
    assert "[>] 5." not in output.out
    assert "[>] 6." not in output.out
    assert "[>] 7." not in output.out
    assert "Self-check report: STOPPED at Stage 2 — keys" in output.out


def test_setup_progress_display_shows_stage5_waiting_line(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    result, _, _ = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "4"],
    )

    output = capsys.readouterr().out
    assert result == 0
    waiting_line = (
        "[>] 5. Manual signing — waiting for you: run the signing command "
        "in a second terminal, then answer yes here"
    )
    assert output.count(waiting_line) == 1
    assert output.index(waiting_line) < output.index("Signed manifest received:")
    # The confirm prompt itself is not printed: the test harness answers
    # input() without echoing the prompt, so ordering against it is
    # asserted by code inspection (the waiting line is printed immediately
    # before the _confirm_setup call in _setup_manual_signing).


def test_setup_reuses_existing_keypair_when_chosen(tmp_path, monkeypatch, capsys):
    _set_environment(monkeypatch)
    monkeypatch.chdir(tmp_path)
    private_path = tmp_path / "private.wif"
    public_path = tmp_path / "public.pub"
    cli.generate_keypair(private_path, public_path)
    private_before = private_path.read_bytes()
    public_before = public_path.read_bytes()
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    _set_responses(
        monkeypatch,
        ["1", "1", str(artifact), "yes", "demo-release", "3", "yes"],
    )

    assert cli.main(_setup_args(private_path, public_path)) == 0

    output = capsys.readouterr().out
    assert private_path.read_bytes() == private_before
    assert public_path.read_bytes() == public_before
    assert "Reusing existing keypair" in output
    assert "existing keypair reused" in output
    assert f"private key {private_path} (mode 0600); reused" in output
    assert "newly generated" not in output


def test_setup_reuse_keypair_stops_when_keys_are_invalid(
    tmp_path, monkeypatch, capsys
):
    _set_environment(monkeypatch)
    monkeypatch.chdir(tmp_path)
    private_path = tmp_path / "private.wif"
    public_path = tmp_path / "public.pub"
    private_path.write_bytes(b"not a valid wif")
    public_path.write_bytes(b"not a valid public key")
    _set_responses(monkeypatch, ["1"])

    assert cli.main(_setup_args(private_path, public_path)) == 1

    output = capsys.readouterr()
    assert "existing keypair could not be reused" in output.err
    assert private_path.read_bytes() == b"not a valid wif"
    assert public_path.read_bytes() == b"not a valid public key"


def test_setup_partial_keypair_keeps_overwrite_confirmation(
    tmp_path, monkeypatch, capsys
):
    # Only one half of the pair exists, so reuse is impossible and the
    # wizard keeps the overwrite confirmation instead of offering it.
    _set_environment(monkeypatch)
    monkeypatch.chdir(tmp_path)
    private_path = tmp_path / "private.wif"
    public_path = tmp_path / "public.pub"
    private_path.write_bytes(b"only a private key, no public key")
    _set_responses(monkeypatch, ["no"])

    assert cli.main(_setup_args(private_path, public_path)) == 1

    output = capsys.readouterr()
    assert "existing key files were not changed" in output.err
    assert private_path.read_bytes() == b"only a private key, no public key"
    assert not public_path.exists()


def test_setup_resumes_from_stopped_run_and_reuses_manifest(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    # First run: stop at Stage 5 by declining the manual signing step.
    result, _, _ = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", str(artifact), "yes", "demo-release", "7"],
        manual_sign_response="no",
    )
    assert result == 1
    manifest_path = tmp_path / "state" / "manifest.json"
    manifest_before = manifest_path.read_bytes()
    assert not (tmp_path / "state" / "manifest.signed.json").exists()

    # Second run: reuse the keypair and the manifest, then complete.
    result, _, _ = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", "1", str(artifact), "yes", "1"],
    )
    assert result == 0
    assert manifest_path.read_bytes() == manifest_before
    output = capsys.readouterr().out
    assert "Reusing existing keypair" in output
    assert "Reusing existing manifest" in output
    assert "existing manifest reused" in output


def test_setup_regenerates_manifest_when_chosen(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    result, _, _ = _run_setup_with_responses(
        tmp_path, monkeypatch, ["1", str(artifact), "yes", "demo-release", "7"]
    )
    assert result == 0
    manifest_path = tmp_path / "state" / "manifest.json"
    manifest_before = json.loads(manifest_path.read_text(encoding="utf-8"))

    result, _, _ = _run_setup_with_responses(
        tmp_path,
        monkeypatch,
        ["1", "1", str(artifact), "yes", "2", "demo-release-2", "8", "yes"],
    )
    assert result == 0
    manifest_after = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest_after["release_id"] == "demo-release-2"
    assert manifest_after["release_seq"] == 8
    assert manifest_after != manifest_before
    assert "Unsigned manifest written" in capsys.readouterr().out


def test_setup_stale_manifest_offers_regenerate_but_not_reuse(
    tmp_path, monkeypatch, capsys
):
    artifact_a = tmp_path / "artifact-a.txt"
    artifact_a.write_text("aaa", encoding="utf-8")
    artifact_b = tmp_path / "artifact-b.txt"
    artifact_b.write_text("bbb", encoding="utf-8")
    result, _, _ = _run_setup_with_responses(
        tmp_path, monkeypatch, ["1", str(artifact_a), "yes", "demo-release", "7"]
    )
    assert result == 0
    manifest_path = tmp_path / "state" / "manifest.json"
    manifest_before = manifest_path.read_bytes()

    # Second run selects a different artifact, so the old manifest is stale.
    result, _, _ = _run_setup_with_responses(
        tmp_path, monkeypatch, ["1", "1", str(artifact_b), "yes", "q"]
    )
    assert result == 1
    assert manifest_path.read_bytes() == manifest_before
    output = capsys.readouterr()
    assert "does not match the selected artifacts" in output.out
    assert "Reuse the existing manifest" not in output.out
