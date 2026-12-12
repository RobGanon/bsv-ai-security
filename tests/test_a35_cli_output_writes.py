"""A35: CLI output writes follow symlinks, are non-atomic and 0644.

``_write_json`` (``manifest-create`` / ``manifest-sign`` /
``anchor-payload`` ``--output``) and ``publish --export-unsigned`` used
bare ``Path.write_text``: a trailing symlink redirected the bytes into
another file, the write truncated in place (same inode, non-atomic),
and the mode was whatever the umask left (0644 under 022).

The fix writes through ``_write_text_atomic``: a fresh temp file in the
same directory, fchmod to an explicit 0644 before any byte is written,
installed with os.replace(), with a symlink at the destination refused
before and after the temp write.
"""

import json
import os
import stat

import pytest

import sealrun.cli as cli_module
from sealrun.cli import _write_json, main
from sealrun.core import VerificationError

# The fix adds this helper; resolving it lazily keeps the file
# collectable on unfixed code, so each test fails (rather than the
# module erroring at import) when the fix is absent.
_write_text_atomic = getattr(cli_module, "_write_text_atomic", None)


def _mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def test_write_json_refuses_symlink_output(tmp_path):
    """A35: a symlink at --output must not redirect the bytes."""
    target = tmp_path / "target.json"
    target.write_text('{"keep": "me"}\n', encoding="utf-8")
    link = tmp_path / "out.json"
    os.symlink(target, link)

    with pytest.raises(VerificationError, match="symlink"):
        _write_json(link, {"hello": "world"})

    assert json.loads(target.read_text()) == {"keep": "me"}
    assert link.is_symlink()


def test_write_json_replaces_via_fresh_inode(tmp_path):
    """A35: the write installs via rename, not an in-place truncate."""
    out = tmp_path / "out.json"
    out.write_text("X" * 5000, encoding="utf-8")
    before = os.stat(out).st_ino

    _write_json(out, {"a": 1})

    assert os.stat(out).st_ino != before
    assert json.loads(out.read_text()) == {"a": 1}


def test_write_json_sets_explicit_0644_mode(tmp_path):
    """A35: the mode is explicit 0644, not umask-dependent.

    Under umask 027 the old write_text create left 0640.
    """
    out = tmp_path / "out.json"
    old_umask = os.umask(0o027)
    try:
        _write_json(out, {"a": 1})
    finally:
        os.umask(old_umask)

    assert _mode(out) == 0o644


def test_write_json_overwrites_existing_regular_file(tmp_path):
    """Re-running to the same --output path still works (no O_EXCL)."""
    out = tmp_path / "out.json"
    _write_json(out, {"a": 1})
    _write_json(out, {"a": 2})
    assert json.loads(out.read_text()) == {"a": 2}


def test_write_text_atomic_removes_temp_file_on_failed_install(tmp_path):
    """A failed install must not leave a temp file behind."""
    assert _write_text_atomic is not None, "helper missing (unfixed code)"
    out = tmp_path / "out.txt"
    out.mkdir()  # os.replace() onto a non-empty dir fails
    (out / "keep").write_bytes(b"x")

    with pytest.raises(OSError):
        _write_text_atomic(out, "hello\n")

    assert list(tmp_path.iterdir()) == [out]
    assert (out / "keep").read_bytes() == b"x"


def test_cli_manifest_create_refuses_symlink_output(tmp_path):
    """A35 end-to-end: manifest-create --output through a symlink."""
    root = tmp_path / "root"
    (root / "art").mkdir(parents=True)
    (root / "art" / "model.bin").write_bytes(b"MODEL")
    target = tmp_path / "target.json"
    target.write_text('{"keep": "me"}\n', encoding="utf-8")
    link = tmp_path / "manifest.json"
    os.symlink(target, link)

    rc = main([
        "manifest-create", "--root", str(root),
        "--artifact", "art/model.bin", "--release-id", "r1",
        "--release-seq", "1", "--output", str(link),
    ])

    assert rc == 1
    assert json.loads(target.read_text()) == {"keep": "me"}


class _FakePublisher:
    """Stands in for Publisher so the CLI export path needs no network."""

    def __init__(self, config, broadcaster=None):
        self.config = config

    def export_unsigned(self, **kwargs):
        return {
            "unsigned_hex": "aa" * 32,
            "unsigned_txid": "bb" * 32,
            "payload": {"head_hash": "cc" * 32},
            "fee_sats": 500,
            "change_address": "tb1qtest",
            "funding_txid": "dd" * 32,
            "funding_vout": 0,
            "funding_value": 100_000,
            "network": "testnet",
            "record": {"status": "pending"},
        }


def test_cli_export_unsigned_refuses_symlink_output(tmp_path, monkeypatch):
    """A35 end-to-end: publish --export-unsigned through a symlink."""
    import sealrun.cli as cli_module

    monkeypatch.delenv("ANCHOR_WIF", raising=False)
    monkeypatch.setattr(cli_module, "Publisher", _FakePublisher)
    target = tmp_path / "target.hex"
    target.write_text("keep me\n", encoding="utf-8")
    link = tmp_path / "unsigned.hex"
    os.symlink(target, link)

    rc = main([
        "publish",
        "--journal", str(tmp_path / "audit.jsonl"),
        "--anchor-record", str(tmp_path / "anchors.json"),
        "--funding-txid", "ee" * 32,
        "--change-address", "tb1qtest",
        "--export-unsigned", str(link),
    ])

    assert rc == 1
    assert target.read_text() == "keep me\n"


def test_cli_export_unsigned_writes_file(tmp_path, monkeypatch):
    """The export path still works for a normal destination."""
    import sealrun.cli as cli_module

    monkeypatch.delenv("ANCHOR_WIF", raising=False)
    monkeypatch.setattr(cli_module, "Publisher", _FakePublisher)
    out = tmp_path / "unsigned.hex"

    rc = main([
        "publish",
        "--journal", str(tmp_path / "audit.jsonl"),
        "--anchor-record", str(tmp_path / "anchors.json"),
        "--funding-txid", "ee" * 32,
        "--change-address", "tb1qtest",
        "--export-unsigned", str(out),
    ])

    assert rc == 0
    assert out.read_text() == "aa" * 32 + "\n"
    assert _mode(out) == 0o644
