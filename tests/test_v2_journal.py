"""Tests for launch-flow v2 plan item 6: journal durability (§6.1).

Covers directory fsync on journal creation, the detached channel-list write
protocol and its verification (missing means missing, never reconstructed),
the torn-line rule and torn-tolerant prefix primitive, reading prior events
from the locked descriptor plus the pre-open inode rule, and the launch cap
that reserves two slots for launch + finish.
"""

import hashlib
import json
import os
import secrets
import uuid
from pathlib import Path

import pytest

import sealrun.core as core
import sealrun.launcher as launcher
from sealrun.checkpoint_cache import (
    append_checkpoint_cache,
    cache_key_path,
    load_cache_key,
    write_cache_key,
)
from sealrun.cli import main
from sealrun.core import (
    V2_FINISH_EVENT_TYPE,
    V2_LAUNCH_EVENT_TYPE,
    VerificationError,
    append_audit_event,
    append_v2_event,
    canonical_json_bytes,
    create_manifest,
    generate_keypair,
    journal_genesis_identity,
    journal_has_genesis_nonce,
    load_channel_list,
    load_private_key,
    pin_journal_identity,
    read_journal_prefix,
    record_manifest_acceptance,
    sign_manifest,
    verify_audit_journal,
    verify_audit_journal_report,
    verify_audit_prefix,
    write_detached_channel_list,
)
from sealrun.launcher import artifact_env_name, launch


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def launch_detail(run_id: str | None = None, **overrides) -> dict:
    detail = {
        "launch_mode": "v2",
        "run_id": run_id or str(uuid.uuid4()),
        "journal_nonce": "a" * 32,
        "manifest_hash": "b" * 64,
        "artifact_count": 1,
        "argv_fingerprint": "c" * 64,
        "env_fingerprint": "d" * 64,
        "executable": "true",
        "cwd": "/tmp",
        "seal": False,
        "uid": 12345,
        "gid": 12345,
    }
    detail.update(overrides)
    return detail


def finish_detail(run_id: str | None = None, **overrides) -> dict:
    detail = {
        "launch_mode": "v2",
        "run_id": run_id or str(uuid.uuid4()),
        "exit_code": 0,
        "launcher_signal": 0,
        "escalated": False,
        "duration_ms": 1,
    }
    detail.update(overrides)
    return detail


def read_events(journal: Path) -> list[tuple[str, dict]]:
    return [
        (event["event_type"], json.loads(event["detail"]))
        for event in map(json.loads, journal.read_text(encoding="utf-8").splitlines())
    ]


class _RunSpy:
    def __init__(self, returncode: int = 0):
        self.returncode = returncode
        self.pass_fds = ()

    def __call__(self, argv, *, pass_fds, child_env, uid, gid, drop_groups,
                 signals, exec_hook=None):
        self.pass_fds = tuple(pass_fds)
        return launcher._V2RunResult(self.returncode, 0, False)


class Bundle:
    def __init__(self, base: Path, files: dict[str, bytes], uid: int, gid: int):
        self.base = base
        self.root = base / "root"
        self.root.mkdir(parents=True)
        for relative, data in files.items():
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        self.private_path = base / "private.wif"
        self.public = base / "public.pub"
        generate_keypair(self.private_path, self.public)
        self.private = load_private_key(self.private_path)
        payload = create_manifest(
            self.root, list(files), "journal-durability-release", 1
        )
        self.envelope = sign_manifest(payload, self.private)
        self.journal = base / "audit.jsonl"
        self.checkpoint = base / "checkpoint.jsonl"
        self.uid = uid
        self.gid = gid

    def _write_checkpoint(self) -> None:
        events, _fragment = read_journal_prefix(self.journal)
        if not journal_has_genesis_nonce(events):
            # No v2 identity yet: the cache cannot exist (§7 decision d),
            # so the first launch below takes the first-launch exception.
            return
        append_checkpoint_cache(
            self.checkpoint,
            release_seq=0,
            anchor_end_seq=len(events),
            head_hash=events[-1]["event_hash"] if events else "0" * 64,
            key=self._deployment_key(),
            journal_identity=journal_genesis_identity(events)["identity"],
        )

    def _deployment_key(self) -> bytes:
        key_path = cache_key_path(self.checkpoint)
        if key_path.exists():
            return load_cache_key(key_path)
        key = secrets.token_bytes(32)
        write_cache_key(key_path, key)
        return key

    def run(self, command=("true",), **kwargs):
        self._write_checkpoint()
        return launch(
            self.root,
            self.envelope,
            self.private.pubkey_compressed(),
            list(command),
            mode="v2",
            journal=self.journal,
            uid=self.uid,
            gid=self.gid,
            min_release_seq=0,
            checkpoint_cache=self.checkpoint,
            env={"PATH": "/usr/bin:/bin"},
            **kwargs,
        )


@pytest.fixture
def make_bundle(tmp_path, monkeypatch):
    if os.geteuid() == 0:
        pytest.skip("the fake child runs as the test uid; v2 refuses child uid 0")
    monkeypatch.setattr(
        launcher, "assert_journal_writer_isolation", lambda *args, **kwargs: None
    )
    # The cache is a second trust store checked under the same §5.7 rules;
    # those also need a privileged launcher, so bypass them together.
    monkeypatch.setattr(
        launcher, "assert_checkpoint_cache_isolation", lambda *args, **kwargs: None
    )
    spy = _RunSpy()
    monkeypatch.setattr(launcher, "_run_v2_child", spy)
    counter = 0

    def make(files: dict[str, bytes]) -> Bundle:
        nonlocal counter
        counter += 1
        return Bundle(
            tmp_path / f"bundle{counter}",
            files,
            child_uid_other_than_owner(),
            os.getgid() + 1,
        )

    make.spy = spy
    return make


def child_uid_other_than_owner() -> int:
    return os.getuid() + 1


# --------------------------------------------------------------------------
# directory durability
# --------------------------------------------------------------------------

def test_new_journal_creation_fsyncs_its_directory(tmp_path, monkeypatch):
    journal = tmp_path / "audit.jsonl"
    fsynced: list[int] = []
    real_fsync = os.fsync

    def record(fd):
        fsynced.append(os.fstat(fd).st_ino)
        return real_fsync(fd)

    monkeypatch.setattr(os, "fsync", record)

    append_audit_event(journal, "test", "created")

    assert journal.exists()
    assert tmp_path.stat().st_ino in fsynced


def test_launch_creation_fsyncs_the_journal_directory(make_bundle, monkeypatch):
    bundle = make_bundle({"model.bin": b"model"})
    fsynced: list[int] = []
    real_fsync = os.fsync

    def record(fd):
        fsynced.append(os.fstat(fd).st_ino)
        return real_fsync(fd)

    monkeypatch.setattr(os, "fsync", record)

    assert bundle.run() == 0

    assert bundle.journal.parent.stat().st_ino in fsynced


def test_pin_creation_fsyncs_the_journal_directory(tmp_path, monkeypatch):
    journal = tmp_path / "audit.jsonl"
    fsynced: list[int] = []
    real_fsync = os.fsync

    def record(fd):
        fsynced.append(os.fstat(fd).st_ino)
        return real_fsync(fd)

    monkeypatch.setattr(os, "fsync", record)

    identity = pin_journal_identity(journal, create=True)

    assert journal.exists()
    assert identity.file_inode == journal.stat().st_ino
    assert tmp_path.stat().st_ino in fsynced


# --------------------------------------------------------------------------
# append atomicity: locked fd and pre-open inode rule
# --------------------------------------------------------------------------

def test_prior_events_are_read_from_the_locked_fd_not_the_path(
    tmp_path, monkeypatch
):
    journal = tmp_path / "audit.jsonl"
    append_audit_event(journal, "test", "one")

    def forbidden(path):
        raise AssertionError("append must not re-read the journal by path")

    monkeypatch.setattr(core, "_read_jsonl", forbidden)
    append_audit_event(journal, "test", "two")

    events, fragment = read_journal_prefix(journal)
    assert [event["detail"] for event in events] == ["one", "two"]
    assert fragment is None


def test_pinned_identity_refuses_a_pre_open_journal_replacement(
    tmp_path, monkeypatch
):
    journal = tmp_path / "audit.jsonl"
    append_audit_event(journal, "test", "original")
    identity = pin_journal_identity(journal)

    replacement = tmp_path / "replacement.jsonl"
    append_audit_event(replacement, "test", "replacement")
    os.replace(replacement, journal)

    with pytest.raises(VerificationError, match="replaced after it was pinned"):
        append_v2_event(
            journal,
            V2_FINISH_EVENT_TYPE,
            finish_detail(),
            journal_identity=identity,
        )
    assert "v2_finish" not in journal.read_text(encoding="utf-8")


def test_pinned_identity_refuses_a_pre_open_parent_replacement(
    tmp_path, monkeypatch
):
    isolated = tmp_path / "isolated"
    isolated.mkdir()
    journal = isolated / "audit.jsonl"
    append_audit_event(journal, "test", "original")
    identity = pin_journal_identity(journal)

    isolated.rename(tmp_path / "old")
    isolated.mkdir()
    append_audit_event(journal, "test", "replacement")

    with pytest.raises(VerificationError, match="directory .* was replaced"):
        append_v2_event(
            journal,
            V2_FINISH_EVENT_TYPE,
            finish_detail(),
            journal_identity=identity,
        )


def test_pinned_identity_refuses_a_journal_that_appeared_after_the_check(
    tmp_path, monkeypatch
):
    journal = tmp_path / "audit.jsonl"
    identity = pin_journal_identity(journal)
    assert identity.file_inode is None
    append_audit_event(journal, "test", "appeared")

    with pytest.raises(VerificationError, match="appeared after the isolation check"):
        append_v2_event(
            journal,
            V2_FINISH_EVENT_TYPE,
            finish_detail(),
            journal_identity=identity,
        )


def test_pinned_journal_vanishing_at_open_is_not_recreated(
    tmp_path, monkeypatch
):
    journal = tmp_path / "audit.jsonl"
    append_audit_event(journal, "test", "original")
    identity = pin_journal_identity(journal)

    real_check = core._assert_journal_identity_before_open

    def check_then_vanish(path, pinned):
        must_create = real_check(path, pinned)
        path.unlink()
        return must_create

    monkeypatch.setattr(
        core, "_assert_journal_identity_before_open", check_then_vanish
    )

    with pytest.raises(VerificationError):
        append_v2_event(
            journal,
            V2_FINISH_EVENT_TYPE,
            finish_detail(),
            journal_identity=identity,
        )
    assert not journal.exists()


# --------------------------------------------------------------------------
# torn-line rule and torn-tolerant prefix primitive
# --------------------------------------------------------------------------

def test_complete_json_without_a_trailing_newline_is_an_event(tmp_path):
    journal = tmp_path / "audit.jsonl"
    append_audit_event(journal, "test", "one")
    append_audit_event(journal, "test", "two")
    journal.write_bytes(journal.read_bytes()[:-1])

    events, fragment = read_journal_prefix(journal)
    assert len(events) == 2
    assert fragment is None
    assert verify_audit_journal(journal) == 2
    assert verify_audit_prefix(journal)["events"] == 2


def test_incomplete_final_json_is_a_fragment_not_an_event(tmp_path):
    journal = tmp_path / "audit.jsonl"
    append_audit_event(journal, "test", "one")
    append_audit_event(journal, "test", "two")
    with journal.open("ab") as handle:
        handle.write(b'{"seq":3,"event_type":"test"')

    events, fragment = read_journal_prefix(journal)
    assert len(events) == 2
    assert fragment == b'{"seq":3,"event_type":"test"'
    assert verify_audit_prefix(journal)["fragment_bytes"] == len(fragment)
    assert verify_audit_journal_report(journal)["fragment_bytes"] == len(fragment)

    # The strict verifier still refuses an incomplete line; only the
    # prefix primitive tolerates it.
    with pytest.raises(VerificationError, match="invalid JSON"):
        verify_audit_journal(journal)


def test_anchor_prefix_verification_reports_a_torn_tail_without_raising(
    tmp_path,
):
    from sealrun.anchor import create_anchor_payload, verify_journal_against_anchor

    journal = tmp_path / "audit.jsonl"
    for detail in ("one", "two", "three"):
        append_audit_event(journal, "test", detail)
    payload = bytes.fromhex(create_anchor_payload(journal, start_seq=1)["payload_hex"])
    with journal.open("ab") as handle:
        handle.write(b'{"seq":4,"event_type":')

    result = verify_journal_against_anchor(journal, payload)
    assert result["verified"] is True
    assert result["journal_events"] == 3
    assert result["journal_fragment_bytes"] > 0


# --------------------------------------------------------------------------
# channel list: inline versus detached, protocol, verification
# --------------------------------------------------------------------------

def test_small_channel_list_is_inline_and_verifies(make_bundle):
    files = {"model.bin": b"model-v1", "config.json": b'{"safe":true}\n'}
    bundle = make_bundle(files)
    assert bundle.run() == 0

    launch_event, _ = read_events(bundle.journal)
    recorded = launch_event[1]
    assert "channel_list" in recorded
    assert "channel_list_sha256" not in recorded
    assert "channel_list_file" not in recorded
    assert len(recorded["channel_list"]) == 2
    for record in recorded["channel_list"]:
        assert set(record) == {"path", "env", "sha256", "fd"}
        assert record["env"] == artifact_env_name(record["path"])
        assert record["sha256"] == hashlib.sha256(files[record["path"]]).hexdigest()
        assert record["fd"] in make_bundle.spy.pass_fds

    report = verify_audit_journal_report(bundle.journal)
    assert report["channel_lists"][0]["present"] is True
    assert report["channel_lists"][0]["inline"] is True
    assert len(report["channel_lists"][0]["records"]) == 2


def test_large_channel_list_is_detached_and_verifies(make_bundle):
    files = {f"artifact-{index:02d}.bin": f"value-{index}".encode()
             for index in range(40)}
    bundle = make_bundle(files)
    assert bundle.run() == 0

    launch_event, _ = read_events(bundle.journal)
    recorded = launch_event[1]
    assert "channel_list" not in recorded
    assert recorded["channel_list_file"] == (
        f"{bundle.journal.name}.channels.{recorded['run_id']}.json"
    )
    side_file = bundle.journal.parent / recorded["channel_list_file"]
    side_bytes = side_file.read_bytes()
    assert hashlib.sha256(side_bytes).hexdigest() == recorded["channel_list_sha256"]
    side_records = json.loads(side_bytes)
    assert len(side_records) == 40
    assert {record["path"] for record in side_records} == set(files)

    report = verify_audit_journal_report(bundle.journal)
    entry = report["channel_lists"][0]
    assert entry["present"] is True
    assert entry["inline"] is False
    assert len(entry["records"]) == 40


def test_missing_detached_channel_list_is_reported_not_reconstructed(
    make_bundle, capsys
):
    files = {f"artifact-{index:02d}.bin": f"value-{index}".encode()
             for index in range(40)}
    bundle = make_bundle(files)
    assert bundle.run() == 0
    recorded = read_events(bundle.journal)[0][1]
    (bundle.journal.parent / recorded["channel_list_file"]).unlink()

    # The hash chain is intact; the map is simply gone.
    assert verify_audit_journal(bundle.journal) == 2
    report = verify_audit_journal_report(bundle.journal)
    entry = report["channel_lists"][0]
    assert entry["present"] is False
    assert entry["records"] is None
    assert "missing" in entry["reason"]

    assert main(["audit-verify", "--journal", str(bundle.journal)]) == 0
    output = capsys.readouterr().out
    assert "CHANNEL LIST MISSING" in output
    assert "not reconstructable" in output


def test_detached_map_refuses_a_directory_that_became_child_writable(
    make_bundle,
):
    files = {f"artifact-{index:02d}.bin": f"value-{index}".encode()
             for index in range(40)}
    bundle = make_bundle(files)
    assert bundle.run() == 0
    bundle.journal.parent.chmod(0o777)

    with pytest.raises(VerificationError, match="group- or world-writable"):
        verify_audit_journal_report(bundle.journal)


def test_detached_channel_list_write_protocol(tmp_path):
    journal = tmp_path / "audit.jsonl"
    journal.write_text("", encoding="utf-8")
    journal.chmod(0o600)
    run_id = str(uuid.uuid4())
    records = [
        {
            "path": "model.bin",
            "env": "SEALRUN_ARTIFACT_MODEL_BIN",
            "sha256": "a" * 64,
            "fd": 3,
        }
    ]
    name, digest = write_detached_channel_list(
        journal,
        run_id,
        records,
        child_uid=child_uid_other_than_owner(),
    )

    path = journal.parent / name
    assert name == f"{journal.name}.channels.{run_id}.json"
    assert digest == hashlib.sha256(canonical_json_bytes(records)).hexdigest()
    assert path.read_bytes() == canonical_json_bytes(records)
    assert stat_mode(path) & 0o022 == 0

    with pytest.raises(VerificationError, match="cannot create"):
        write_detached_channel_list(
            journal,
            run_id,
            records,
            child_uid=child_uid_other_than_owner(),
        )


def stat_mode(path: Path) -> int:
    return path.stat().st_mode & 0o777


def test_replacing_the_side_file_during_the_write_does_not_commit_it(
    tmp_path, monkeypatch
):
    journal = tmp_path / "audit.jsonl"
    journal.write_text("", encoding="utf-8")
    run_id = str(uuid.uuid4())
    records = [
        {
            "path": "model.bin",
            "env": "SEALRUN_ARTIFACT_MODEL_BIN",
            "sha256": "a" * 64,
            "fd": 3,
        }
    ]
    original_digest = hashlib.sha256(canonical_json_bytes(records)).hexdigest()

    real_write_all = core._write_all_fd

    def write_then_replace(fd, data):
        real_write_all(fd, data)
        path = journal.parent / f"{journal.name}.channels.{run_id}.json"
        path.write_bytes(b"attacker replacement")

    monkeypatch.setattr(core, "_write_all_fd", write_then_replace)

    name, digest = write_detached_channel_list(
        journal, run_id, records, child_uid=child_uid_other_than_owner()
    )
    assert digest == original_digest

    detail = {
        "artifact_count": 1,
        "run_id": run_id,
        "channel_list_file": name,
        "channel_list_sha256": digest,
    }
    with pytest.raises(VerificationError, match="hash does not match"):
        load_channel_list(journal, detail)


def test_detached_channel_list_refuses_a_child_writable_directory(tmp_path):
    isolated = tmp_path / "isolated"
    isolated.mkdir()
    isolated.chmod(0o777)
    journal = isolated / "audit.jsonl"
    journal.write_text("", encoding="utf-8")

    with pytest.raises(VerificationError, match="group- or world-writable"):
        write_detached_channel_list(
            journal,
            str(uuid.uuid4()),
            [
                {
                    "path": "model.bin",
                    "env": "SEALRUN_ARTIFACT_MODEL_BIN",
                    "sha256": "a" * 64,
                    "fd": 3,
                }
            ],
            child_uid=child_uid_other_than_owner(),
        )


def test_detached_channel_list_verification_refuses_a_hash_mismatch(
    make_bundle,
):
    files = {f"artifact-{index:02d}.bin": f"value-{index}".encode()
             for index in range(40)}
    bundle = make_bundle(files)
    assert bundle.run() == 0
    recorded = read_events(bundle.journal)[0][1]
    side_file = bundle.journal.parent / recorded["channel_list_file"]
    side_file.write_bytes(b"rewritten")

    with pytest.raises(VerificationError, match="hash does not match"):
        verify_audit_journal_report(bundle.journal)


def test_detached_channel_list_filename_must_match_the_run(make_bundle):
    files = {f"artifact-{index:02d}.bin": f"value-{index}".encode()
             for index in range(40)}
    bundle = make_bundle(files)
    assert bundle.run() == 0
    recorded = read_events(bundle.journal)[0][1]
    recorded["channel_list_file"] = "elsewhere.json"
    with pytest.raises(VerificationError, match="channel_list_file must be"):
        load_channel_list(bundle.journal, recorded)


@pytest.mark.parametrize(
    "mutator, match",
    [
        (lambda d: d.update({"channel_list": [{"path": "x"}]}), "missing field"),
        (
            lambda d: d.update(
                {
                    "channel_list": [
                        {
                            "path": "x",
                            "env": "SEALRUN_ARTIFACT_X",
                            "sha256": "a" * 64,
                            "fd": 3,
                        },
                        {
                            "path": "y",
                            "env": "SEALRUN_ARTIFACT_Y",
                            "sha256": "b" * 64,
                            "fd": 4,
                        },
                    ]
                }
            ),
            "artifact_count",
        ),
        (
            lambda d: d.update(
                {
                    "channel_list": [],
                    "channel_list_sha256": "a" * 64,
                    "channel_list_file": "x.json",
                }
            ),
            "both",
        ),
        (
            lambda d: d.update({"channel_list_sha256": "a" * 64}),
            "missing required detached",
        ),
        (
            lambda d: d.update(
                {
                    "channel_list_sha256": "a" * 64,
                    "channel_list_file": "../escape.json",
                }
            ),
            "bare filename",
        ),
    ],
)
def test_channel_list_schema_is_strict(tmp_path, mutator, match):
    journal = tmp_path / "audit.jsonl"
    detail = launch_detail()
    mutator(detail)
    with pytest.raises(VerificationError, match=match):
        append_v2_event(journal, V2_LAUNCH_EVENT_TYPE, detail)
    assert not journal.exists()


# --------------------------------------------------------------------------
# journal cap
# --------------------------------------------------------------------------

def test_launch_refuses_when_fewer_than_two_slots_remain(
    tmp_path, make_bundle, monkeypatch
):
    bundle = make_bundle({"model.bin": b"model"})
    monkeypatch.setattr(core, "MAX_JOURNAL_EVENTS", 3)
    append_audit_event(bundle.journal, "test", "one")
    append_audit_event(bundle.journal, "test", "two")

    with pytest.raises(VerificationError, match="fewer than 2"):
        bundle.run()

    assert len(read_journal_prefix(bundle.journal)[0]) == 2
    assert verify_audit_journal(bundle.journal) == 2


def test_launch_is_allowed_when_exactly_two_slots_remain(
    tmp_path, make_bundle, monkeypatch
):
    bundle = make_bundle({"model.bin": b"model"})
    monkeypatch.setattr(core, "MAX_JOURNAL_EVENTS", 3)
    append_audit_event(bundle.journal, "test", "one")

    assert bundle.run() == 0
    assert verify_audit_journal(bundle.journal) == 3


def test_practical_operating_limit_is_stated():
    assert core.PRACTICAL_JOURNAL_EVENT_LIMIT == 100_000
    docs = Path(__file__).resolve().parents[1] / "docs" / "launcher.md"
    text = docs.read_text(encoding="utf-8")
    assert "100,000" in text
    assert "1.25" in text and "113" in text


# --------------------------------------------------------------------------
# journal chain view (terminal visual #3): audit-verify --show-chain
# --------------------------------------------------------------------------

_CHAIN_MANIFEST_HASH = "9f2c41ab" * 8
_CHAIN_RUN_A = "3f9a1c2e-1111-4000-8000-000000000001"
_CHAIN_RUN_B = "7b2e94aa-2222-4000-8000-000000000002"


def _five_event_journal(journal: Path) -> Path:
    """A 5-event v2 journal: acceptance, launch, finish, launch, finish."""
    record_manifest_acceptance(
        journal, 1, "local-dev-release", _CHAIN_MANIFEST_HASH
    )
    append_v2_event(
        journal,
        "v2_launch",
        launch_detail(
            run_id=_CHAIN_RUN_A,
            executable="/bin/sh",
            artifact_count=3,
            manifest_hash=_CHAIN_MANIFEST_HASH,
        ),
    )
    append_v2_event(
        journal,
        "v2_finish",
        finish_detail(run_id=_CHAIN_RUN_A, exit_code=0, duration_ms=420),
    )
    append_v2_event(
        journal,
        "v2_launch",
        launch_detail(
            run_id=_CHAIN_RUN_B,
            executable="/bin/sh",
            artifact_count=3,
            manifest_hash=_CHAIN_MANIFEST_HASH,
        ),
    )
    append_v2_event(
        journal,
        "v2_finish",
        finish_detail(run_id=_CHAIN_RUN_B, exit_code=3, duration_ms=180),
    )
    return journal


def _long_journal(journal: Path, pairs: int = 6) -> Path:
    """A journal with 1 + 2 * pairs events (acceptance + launch/finish)."""
    record_manifest_acceptance(
        journal, 1, "local-dev-release", _CHAIN_MANIFEST_HASH
    )
    for _ in range(pairs):
        run_id = str(uuid.uuid4())
        append_v2_event(
            journal,
            "v2_launch",
            launch_detail(
                run_id=run_id,
                executable="/bin/sh",
                artifact_count=1,
                manifest_hash=_CHAIN_MANIFEST_HASH,
            ),
        )
        append_v2_event(
            journal,
            "v2_finish",
            finish_detail(run_id=run_id, exit_code=0, duration_ms=100),
        )
    return journal


def _failed_detail(run_id=None, **overrides):
    detail = {
        "launch_mode": "v2",
        "run_id": run_id or str(uuid.uuid4()),
        "stage": "launch",
        "reason": "artifact missing",
    }
    detail.update(overrides)
    return detail


def _rewrite_journal(journal: Path, events) -> None:
    journal.write_text(
        "".join(
            json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n"
            for event in events
        ),
        encoding="utf-8",
    )


def _read_journal_events(journal: Path) -> list[dict]:
    return [json.loads(line) for line in journal.read_text().splitlines()]


def test_audit_verify_default_output_has_no_chain_view(tmp_path, capsys):
    journal = _five_event_journal(tmp_path / "audit.jsonl")
    assert main(["audit-verify", "--journal", str(journal)]) == 0
    output = capsys.readouterr().out
    assert "AUDIT OK: 5 event(s)" in output
    assert "SealRun journal chain" not in output
    assert "[✓] seq 1" not in output

    # --all without --show-chain is accepted and does nothing.
    assert main(["audit-verify", "--journal", str(journal), "--all"]) == 0
    assert capsys.readouterr().out == output


def test_show_chain_output_starts_with_unchanged_summary(tmp_path, capsys):
    journal = _five_event_journal(tmp_path / "audit.jsonl")
    assert main(["audit-verify", "--journal", str(journal)]) == 0
    default_output = capsys.readouterr().out
    assert main(["audit-verify", "--journal", str(journal), "--show-chain"]) == 0
    shown_output = capsys.readouterr().out
    assert shown_output.startswith(default_output)
    assert "SealRun journal chain" in shown_output


def test_show_chain_renders_five_event_v2_chain_exactly(tmp_path, capsys):
    journal = _five_event_journal(tmp_path / "audit.jsonl")
    assert main(["audit-verify", "--journal", str(journal), "--show-chain"]) == 0
    output = capsys.readouterr().out
    events, _fragment = read_journal_prefix(journal)
    head = events[-1]["event_hash"][:12] + "..."
    manifest = _CHAIN_MANIFEST_HASH[:12] + "..."
    view = output.split(f"SealRun journal chain — {journal}\n", 1)[1]
    expected = (
        f"Chain intact: 5 events, head {head}, each hash verified against the previous one.\n"
        "(hashes truncated to 12 chars; full values are in the journal file)\n"
        "\n"
        f"[✓] seq 1 (genesis)  manifest_accepted  release local-dev-release (seq 1)  manifest {manifest}\n"
        f"        hash {events[0]['event_hash'][:12]}...  prev 000000000000...\n"
        "  |\n"
        f"[✓] seq 2  v2_launch  run {_CHAIN_RUN_A[:8]}...  /bin/sh  3 artifact(s)  manifest {manifest}\n"
        f"        hash {events[1]['event_hash'][:12]}...  prev {events[0]['event_hash'][:12]}...\n"
        "  |\n"
        f"[✓] seq 3  v2_finish  run {_CHAIN_RUN_A[:8]}...  exit 0  0.42s\n"
        f"        hash {events[2]['event_hash'][:12]}...  prev {events[1]['event_hash'][:12]}...\n"
        "  |\n"
        f"[✓] seq 4  v2_launch  run {_CHAIN_RUN_B[:8]}...  /bin/sh  3 artifact(s)  manifest {manifest}\n"
        f"        hash {events[3]['event_hash'][:12]}...  prev {events[2]['event_hash'][:12]}...\n"
        "  |\n"
        f"[✓] seq 5  v2_finish  run {_CHAIN_RUN_B[:8]}...  exit 3  0.18s\n"
        f"        hash {events[4]['event_hash'][:12]}...  prev {events[3]['event_hash'][:12]}...\n"
        "\n"
        "Chain intact: 5 events verified. This shows the recorded events link\n"
        "together with matching hashes. It does NOT prove the journal is\n"
        "complete — an older internally-valid copy of this journal would also\n"
        "verify — or that any event is anchored.\n"
    )
    assert view == expected


def test_show_chain_draws_broken_chain_and_keeps_exit_1(tmp_path, capsys):
    journal = _five_event_journal(tmp_path / "audit.jsonl")
    events = _read_journal_events(journal)
    events[1]["detail"] = events[1]["detail"].replace("/bin/sh", "/bin/xx")
    _rewrite_journal(journal, events)
    assert main(["audit-verify", "--journal", str(journal), "--show-chain"]) == 1
    captured = capsys.readouterr()
    assert "AUDIT OK" not in captured.out
    assert (
        "Chain BROKEN at seq 2: audit event hash mismatch at sequence 2."
        in captured.out
    )
    assert "[✓] seq 1 (genesis)" in captured.out
    assert "[✗] seq 2  v2_launch" in captured.out
    assert "(stored hash does not match the recomputed hash)" in captured.out
    assert "[?] seq 3  v2_finish" in captured.out
    assert "[?] seq 5  v2_finish" in captured.out
    assert "Chain BROKEN at seq 2. Events after seq 2 were not verified" in captured.out
    assert "ERROR: audit event hash mismatch at sequence 2" in captured.err


def test_show_chain_on_empty_and_missing_journal(tmp_path, capsys):
    # A23: a missing or empty journal verifies nothing, so audit-verify
    # fails closed instead of printing "AUDIT OK: 0 event(s)". The
    # chain view is still drawn as a diagnostic; the ERROR line and
    # exit 1 stand.
    missing = tmp_path / "missing.jsonl"
    assert main(["audit-verify", "--journal", str(missing), "--show-chain"]) == 1
    captured = capsys.readouterr()
    assert "AUDIT OK" not in captured.out
    assert f"SealRun journal chain — {missing}" in captured.out
    assert "Journal is empty: no events recorded." in captured.out
    assert "Chain intact" not in captured.out
    assert "ERROR: no audit events to verify" in captured.err

    empty = tmp_path / "empty.jsonl"
    empty.write_text("", encoding="utf-8")
    assert main(["audit-verify", "--journal", str(empty), "--show-chain"]) == 1
    captured = capsys.readouterr()
    assert "AUDIT OK" not in captured.out
    assert "Journal is empty: no events recorded." in captured.out
    assert "ERROR: no audit events to verify" in captured.err


def test_audit_verify_fails_closed_on_missing_empty_and_fragment_only_journal(
    tmp_path, capsys
):
    # A23: vacuous verification is an error at the CLI layer. A journal
    # holding only an incomplete trailing fragment verified zero
    # complete events, so it fails the same way.
    missing = tmp_path / "missing.jsonl"
    assert main(["audit-verify", "--journal", str(missing)]) == 1
    captured = capsys.readouterr()
    assert "AUDIT OK" not in captured.out
    assert "ERROR: no audit events to verify" in captured.err

    empty = tmp_path / "empty.jsonl"
    empty.write_text("", encoding="utf-8")
    assert main(["audit-verify", "--journal", str(empty)]) == 1
    captured = capsys.readouterr()
    assert "AUDIT OK" not in captured.out
    assert "ERROR: no audit events to verify" in captured.err

    fragment_only = tmp_path / "fragment.jsonl"
    fragment_only.write_text('{"seq": 1, "event_type": "verif', encoding="utf-8")
    assert main(["audit-verify", "--journal", str(fragment_only)]) == 1
    captured = capsys.readouterr()
    assert "AUDIT OK" not in captured.out
    assert "no complete audit events to verify" in captured.err
    assert "incomplete trailing fragment" in captured.err


def test_show_chain_windows_long_journals(tmp_path, capsys):
    journal = _long_journal(tmp_path / "audit.jsonl")  # 13 events
    assert main(["audit-verify", "--journal", str(journal), "--show-chain"]) == 0
    output = capsys.readouterr().out
    for seq in (1, 2, 3, 4, 5, 9, 10, 11, 12, 13):
        assert f"seq {seq} " in output
    for seq in (6, 7, 8):
        assert f"seq {seq} " not in output
    assert "3 event(s) omitted — verified, not shown (use --all)" in output

    assert (
        main(["audit-verify", "--journal", str(journal), "--show-chain", "--all"])
        == 0
    )
    output = capsys.readouterr().out
    for seq in range(1, 14):
        assert f"seq {seq} " in output
    assert "omitted" not in output


def test_show_chain_shows_ten_event_journal_whole(tmp_path, capsys):
    # Ten events is the window boundary: everything shows, no omission line.
    journal = _long_journal(tmp_path / "audit.jsonl", pairs=4)  # 9 events
    append_audit_event(journal, "test", "tenth")
    assert main(["audit-verify", "--journal", str(journal), "--show-chain"]) == 0
    output = capsys.readouterr().out
    assert "omitted" not in output
    for seq in range(1, 11):
        assert f"seq {seq} " in output


def test_show_chain_never_windows_away_a_break(tmp_path, capsys):
    journal = _long_journal(tmp_path / "audit.jsonl")  # 13 events
    events = _read_journal_events(journal)
    events[5]["detail"] = events[5]["detail"].replace("/bin/sh", "/bin/xx")
    _rewrite_journal(journal, events)
    assert main(["audit-verify", "--journal", str(journal), "--show-chain"]) == 1
    output = capsys.readouterr().out
    assert "Chain BROKEN at seq 6: audit event hash mismatch at sequence 6." in output
    assert "[✓] seq 5  v2_finish" in output
    assert "[✗] seq 6  v2_launch" in output
    assert "[?] seq 7  v2_finish" in output
    assert "1 event(s) omitted — not shown (use --all)" in output
    assert "verified, not shown" not in output


def test_show_chain_torn_tail(tmp_path, capsys):
    journal = _five_event_journal(tmp_path / "audit.jsonl")
    with journal.open("a", encoding="utf-8") as handle:
        handle.write('{"seq": 6, "event_type": "v2_la')
    assert main(["audit-verify", "--journal", str(journal), "--show-chain"]) == 0
    output = capsys.readouterr().out
    # The summary already reports the torn tail; the view does not repeat it.
    assert output.count("TORN TAIL:") == 1
    assert '{"seq": 6' not in output
    assert "[✓] seq 5  v2_finish" in output


def test_show_chain_summary_lines_for_signal_failed_and_legacy(tmp_path, capsys):
    journal = tmp_path / "audit.jsonl"
    run_signal = str(uuid.uuid4())
    run_sigint = str(uuid.uuid4())
    run_failed = str(uuid.uuid4())
    append_audit_event(journal, "note", "hello world")
    append_v2_event(
        journal,
        "v2_launch",
        launch_detail(
            run_id=run_signal,
            executable="/bin/sh",
            artifact_count=1,
            manifest_hash=_CHAIN_MANIFEST_HASH,
        ),
    )
    append_v2_event(
        journal,
        "v2_finish",
        finish_detail(run_id=run_signal, exit_code=-9, duration_ms=100),
    )
    append_v2_event(
        journal,
        "v2_launch",
        launch_detail(
            run_id=run_sigint,
            executable="/bin/sh",
            artifact_count=1,
            manifest_hash=_CHAIN_MANIFEST_HASH,
        ),
    )
    append_v2_event(
        journal,
        "v2_finish",
        finish_detail(
            run_id=run_sigint,
            exit_code=0,
            duration_ms=100,
            launcher_signal=2,
            escalated=True,
        ),
    )
    append_v2_event(
        journal,
        "v2_launch_failed",
        _failed_detail(run_id=run_failed, reason="x" * 70),
    )
    assert main(["audit-verify", "--journal", str(journal), "--show-chain"]) == 0
    output = capsys.readouterr().out
    assert "[✓] seq 1 (genesis)  note  hello world" in output
    assert (
        f"[✓] seq 3  v2_finish  run {run_signal[:8]}...  "
        "terminated by signal 9  0.10s" in output
    )
    assert (
        f"[✓] seq 5  v2_finish  run {run_sigint[:8]}...  "
        "exit 0  0.10s  launcher got SIGINT  escalated" in output
    )
    assert (
        f"[✓] seq 6  v2_launch_failed  run {run_failed[:8]}...  "
        f"stage launch: {'x' * 60}..." in output
    )


def test_show_chain_locates_first_fault_not_later_tamper(tmp_path, capsys):
    """A schema-invalid detail at seq 2 plus a tampered hash at seq 4:
    the verifier raises on seq 2, so the view must mark seq 2, not seq 4."""
    journal = _five_event_journal(tmp_path / "audit.jsonl")
    events = _read_journal_events(journal)
    # Break seq 2's schema (drop "seal") and re-sign its hash so the
    # hash/prev/seq checks pass and the schema check is what fails.
    detail2 = json.loads(events[1]["detail"])
    del detail2["seal"]
    events[1]["detail"] = json.dumps(detail2, sort_keys=True, separators=(",", ":"))
    body2 = {k: v for k, v in events[1].items() if k != "event_hash"}
    events[1]["event_hash"] = hashlib.sha256(
        canonical_json_bytes(body2)
    ).hexdigest()
    # Tamper seq 4's detail without re-signing: a second, later fault.
    events[3]["detail"] = events[3]["detail"].replace("/bin/sh", "/bin/xx")
    _rewrite_journal(journal, events)
    assert main(["audit-verify", "--journal", str(journal), "--show-chain"]) == 1
    captured = capsys.readouterr()
    assert "Chain BROKEN at seq 2" in captured.out
    assert "[✗] seq 2  v2_launch" in captured.out
    assert "(event detail does not satisfy the v2 schema)" in captured.out
    assert "[?] seq 3  v2_finish" in captured.out
    assert "[?] seq 4  v2_launch" in captured.out
    assert "ERROR:" in captured.err
