"""A16 regression: sealing is the default for `sealrun launch`.

Before this fix the shipped default was unsealed: the launcher pinned
the artifact *inode* but not its bytes, so a writer with access to the
verified inode could change what the child read after verification
(the reviewer's PoC 2: the child read ``EVIL-INJECTED-BYTES`` while the
verified hash was of the original bytes). Sealing is now the default in
both the library ``launch()`` API and the CLI; ``--no-seal`` /
``seal=False`` opts out and prints a warning at launch time.

Every test here FAILS on the pre-fix code:
- the default-freeze tests read the mutated bytes instead of the
  verified ones (and the receipt says ``Sealed: no``);
- the ``--no-seal`` tests pass the byte assertions but fail on the
  missing launch-time warning.
"""

import json
import os
import subprocess
import sys
import types
from pathlib import Path

import pytest
from sealrun.bsv import PrivKey

import sealrun.launcher as launcher
from sealrun.cli import main
from sealrun.core import (
    create_manifest,
    generate_keypair,
    load_private_key,
    sign_manifest,
)
from sealrun.launcher import launch

ORIGINAL = b"ORIGINAL-MODEL-BYTES"
EVIL = b"EVIL-INJECTED-BYTES!"  # same length: a size-only check would miss it
UNSEALED_WARNING = "WARNING: launching unsealed (--no-seal)"


def setup_artifacts(tmp_path: Path) -> Path:
    root = tmp_path / "root"
    root.mkdir()
    (root / "model.bin").write_bytes(ORIGINAL)
    return root


def make_signed(root: Path):
    private = PrivKey.generate()
    payload = create_manifest(root, ["model.bin"], "a16-release", 1)
    return private, sign_manifest(payload, private)


def _read_fd(fd: int) -> bytes:
    os.lseek(fd, 0, os.SEEK_SET)
    chunks = []
    while True:
        block = os.read(fd, 4096)
        if not block:
            break
        chunks.append(block)
    return b"".join(chunks)


class _RunSpy:
    """Stand-in for ``subprocess.run``; the action runs while the verified
    handles are still open — the window a real attacker would need."""

    def __init__(self, action=None, returncode: int = 0):
        self.action = action
        self.returncode = returncode
        self.pass_fds = ()

    def __call__(self, argv, *, pass_fds=(), env=None, user=None, group=None,
                 extra_groups=None, check=False):
        self.pass_fds = tuple(pass_fds)
        if self.action is not None:
            self.action(self)
        return subprocess.CompletedProcess(argv, self.returncode)


def install_spy(monkeypatch, spy: _RunSpy) -> None:
    monkeypatch.setattr(launcher, "subprocess", types.SimpleNamespace(run=spy))


def _mutate_then_read(root: Path):
    def action(spy):
        with open(root / "model.bin", "r+b") as handle:
            handle.write(EVIL)
        spy.reads = [_read_fd(fd) for fd in spy.pass_fds]
    return action


# --------------------------------------------------------------------------
# library default: launch() with no seal argument seals
# --------------------------------------------------------------------------

def test_default_launch_freezes_bytes_against_in_place_mutation(tmp_path, monkeypatch):
    """PoC 2: the default launch path freezes the verified bytes."""
    root = setup_artifacts(tmp_path)
    private, envelope = make_signed(root)
    spy = _RunSpy(_mutate_then_read(root))
    install_spy(monkeypatch, spy)
    rc = launch(root, envelope, private.pubkey_compressed(), ["true"])
    assert rc == 0
    assert spy.reads == [ORIGINAL]


def test_no_seal_launch_still_runs_unsealed_with_warning(tmp_path, monkeypatch, capsys):
    """The opt-out still works, but the child sees mutated bytes and the
    operator is warned at launch time."""
    root = setup_artifacts(tmp_path)
    private, envelope = make_signed(root)
    spy = _RunSpy(_mutate_then_read(root))
    install_spy(monkeypatch, spy)
    rc = launch(root, envelope, private.pubkey_compressed(), ["true"], seal=False)
    assert rc == 0
    assert spy.reads == [EVIL]
    captured = capsys.readouterr()
    assert UNSEALED_WARNING in captured.err
    assert "Sealed: no" in captured.out


# --------------------------------------------------------------------------
# CLI default: `sealrun launch` with no --seal flag seals
# --------------------------------------------------------------------------

def _write_signed_bundle(tmp_path: Path):
    root = setup_artifacts(tmp_path)
    priv = tmp_path / "private.wif"
    pub = tmp_path / "public.pub"
    generate_keypair(priv, pub)
    payload = create_manifest(root, ["model.bin"], "a16-cli-release", 1)
    envelope = sign_manifest(payload, load_private_key(priv))
    manifest = tmp_path / "manifest.signed.json"
    manifest.write_text(json.dumps(envelope), encoding="utf-8")
    return root, manifest, pub


def _mutating_child_script() -> str:
    """The child mutates the artifact through its *path*, then reads it
    through the verified descriptor the launcher handed over. Sealed,
    it reads the frozen snapshot; unsealed, it reads the mutated bytes."""
    return (
        "import os, sys\n"
        "open(sys.argv[1], 'r+b').write(b'EVIL-INJECTED-BYTES!')\n"
        "data = open(os.environ['SEALRUN_ARTIFACT_MODEL_BIN'], 'rb').read()\n"
        "open(sys.argv[2], 'wb').write(data)\n"
    )


def test_cli_default_launch_freezes_bytes(tmp_path, capsys):
    """PoC 2c: the CLI default (no --seal flag) freezes verified bytes."""
    root, manifest, pub = _write_signed_bundle(tmp_path)
    out = tmp_path / "child-read.bin"
    rc = main([
        "launch",
        "--root", str(root),
        "--manifest", str(manifest),
        "--public-key", str(pub),
        "--", sys.executable, "-c", _mutating_child_script(),
        str(root / "model.bin"), str(out),
    ])
    assert rc == 0
    assert out.read_bytes() == ORIGINAL
    assert "Sealed: yes" in capsys.readouterr().out


def test_cli_no_seal_launches_unsealed_with_warning(tmp_path, capsys):
    """`--no-seal` opts out: the child sees mutated bytes, the receipt
    says so, and a warning is printed at launch time."""
    root, manifest, pub = _write_signed_bundle(tmp_path)
    out = tmp_path / "child-read.bin"
    rc = main([
        "launch", "--no-seal",
        "--root", str(root),
        "--manifest", str(manifest),
        "--public-key", str(pub),
        "--", sys.executable, "-c", _mutating_child_script(),
        str(root / "model.bin"), str(out),
    ])
    assert rc == 0
    assert out.read_bytes() == EVIL
    captured = capsys.readouterr()
    assert "Sealed: no" in captured.out
    assert UNSEALED_WARNING in captured.err


def test_cli_seal_flag_still_accepted(tmp_path, capsys):
    """Backward compatibility: an explicit `--seal` still seals."""
    root, manifest, pub = _write_signed_bundle(tmp_path)
    out = tmp_path / "child-read.bin"
    rc = main([
        "launch", "--seal",
        "--root", str(root),
        "--manifest", str(manifest),
        "--public-key", str(pub),
        "--", sys.executable, "-c", _mutating_child_script(),
        str(root / "model.bin"), str(out),
    ])
    assert rc == 0
    assert out.read_bytes() == ORIGINAL
    captured = capsys.readouterr()
    assert "Sealed: yes" in captured.out
    assert UNSEALED_WARNING not in captured.err


# --------------------------------------------------------------------------
# the sealed copy preserves the source mode (A16 follow-up)
# --------------------------------------------------------------------------

def test_seal_fd_preserves_source_mode(tmp_path):
    """A fresh memfd is 0777: without preserving the source mode, a
    sealed copy of a non-executable artifact would be executable, and
    verified executable binding would run an artifact the original
    file's mode refuses (the old default sealed only on request, so
    the mode was enforced by execveat on the original descriptor)."""
    from sealrun.launcher import _seal_fd

    src = tmp_path / "model.bin"
    src.write_bytes(b"model-v1")
    src.chmod(0o644)
    src_fd = os.open(src, os.O_RDONLY)
    try:
        sealed = _seal_fd(src_fd)
    finally:
        os.close(src_fd)
    try:
        import stat as stat_module
        assert stat_module.S_IMODE(os.fstat(sealed).st_mode) == 0o644
        assert os.fstat(sealed).st_mode & 0o111 == 0
    finally:
        os.close(sealed)

    src.chmod(0o755)
    src_fd = os.open(src, os.O_RDONLY)
    try:
        sealed = _seal_fd(src_fd)
    finally:
        os.close(src_fd)
    try:
        import stat as stat_module
        assert stat_module.S_IMODE(os.fstat(sealed).st_mode) == 0o755
        assert os.fstat(sealed).st_mode & 0o111 != 0
    finally:
        os.close(sealed)
