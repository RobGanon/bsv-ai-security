"""Regression tests for A29 + A30 (publisher read paths).

A29 — the anchor-record store *read* path followed symlinks and was
unbounded, while the *write* path was already hardened (``O_NOFOLLOW``
tmp + fsync). A30 — ``_load_manifests`` read every ``*.json`` in the
manifests directory with no size limit, followed symlinks (a symlink
to ``/dev/zero`` hung the publisher / grew memory until ``MemoryError``)
and re-read the directory on every derivation step while the store
lock was held.

Each test asserts the secure behaviour, so it fails against code that
does not provide it. The ``/dev/zero`` and FIFO tests would hang (not
just fail) on unfixed code; they are verified against the unfixed code
with ``timeout`` rather than by running them in-suite there.
"""

import json
import os
from pathlib import Path

import pytest

from sealrun.bsv import PrivKey
from sealrun.core import (
    append_audit_event,
    manifest_hash,
    record_manifest_acceptance,
    sign_manifest,
)
from sealrun.publisher import (
    MAX_ANCHOR_STORE_BYTES,
    MAX_MANIFEST_BYTES,
    Publisher,
    PublisherConfig,
    PublisherError,
    _read_bounded_file,
)


def _config(tmp_path, **kw):
    base = dict(
        journal=tmp_path / "audit.jsonl",
        anchor_record=tmp_path / "anchors.json",
        genesis_txid="0" * 64,
        checkpoint_interval_seconds=3600,
        broadcast_enabled=False,
        manifests=(),
        public_key=None,
        manifests_dir=None,
    )
    base.update(kw)
    return PublisherConfig(**base)


def _envelope(key, release_seq, release_id):
    payload = {
        "schema": "sealrun-manifest-v1",
        "release_id": release_id,
        "release_seq": release_seq,
        "artifacts": [{"path": "a.txt", "sha256": "a" * 64, "size": 1}],
    }
    return sign_manifest(payload, key)


def _accept_to_dir(journal, key, directory, release_seq, release_id):
    envelope = _envelope(key, release_seq, release_id)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{release_id}.json").write_text(
        json.dumps(envelope), encoding="utf-8"
    )
    return record_manifest_acceptance(
        journal, release_seq, release_id, manifest_hash(envelope)
    )


# --- A29: the anchor-record store read path --------------------------


def test_store_symlink_refused(tmp_path):
    """A symlink at the store path is refused, not followed.

    The attacker file holds a *valid* store with the configured
    genesis, so on unfixed code _load_store returns it silently;
    only the symlink refusal makes this raise.
    """
    attacker = tmp_path / "attacker-store.json"
    attacker.write_text(
        json.dumps({"genesis_txid": "0" * 64, "anchors": []}),
        encoding="utf-8",
    )
    os.symlink(attacker, tmp_path / "anchors.json")
    publisher = Publisher(_config(tmp_path))
    with pytest.raises(PublisherError, match="symlink"):
        publisher._load_store()


def test_store_symlinked_parent_refused(tmp_path):
    """A symlinked parent directory cannot redirect the store read."""
    evil_dir = tmp_path / "evil-dir"
    evil_dir.mkdir()
    (evil_dir / "anchors.json").write_text(
        json.dumps({"genesis_txid": "0" * 64, "anchors": []}),
        encoding="utf-8",
    )
    os.symlink(evil_dir, tmp_path / "link-parent")
    publisher = Publisher(
        _config(tmp_path, anchor_record=tmp_path / "link-parent" / "anchors.json")
    )
    with pytest.raises(PublisherError, match="symlink"):
        publisher._load_store()


def test_store_oversize_refused(tmp_path):
    """A store over MAX_ANCHOR_STORE_BYTES is refused, not read whole."""
    big = tmp_path / "anchors.json"
    big.write_text(
        json.dumps(
            {
                "genesis_txid": "0" * 64,
                "anchors": [],
                "pad": "x" * (MAX_ANCHOR_STORE_BYTES + 1),
            }
        ),
        encoding="utf-8",
    )
    publisher = Publisher(_config(tmp_path))
    with pytest.raises(PublisherError, match="exceeds maximum"):
        publisher._load_store()


def test_store_fifo_refused(tmp_path):
    """A FIFO at the store path is refused instead of blocking on open."""
    os.mkfifo(tmp_path / "anchors.json")
    publisher = Publisher(_config(tmp_path))
    with pytest.raises(PublisherError, match="not a regular file"):
        publisher._load_store()


def test_read_bounded_file_cap(tmp_path):
    """The bounded reader enforces its cap and returns small files."""
    small = tmp_path / "small.txt"
    small.write_bytes(b"0123456789")
    assert _read_bounded_file(small, max_bytes=10, what="test file") == b"0123456789"
    with pytest.raises(PublisherError, match="exceeds maximum"):
        _read_bounded_file(small, max_bytes=9, what="test file")


# --- A30: the manifests directory read path --------------------------


def test_manifest_symlink_refused(tmp_path):
    """A symlink inside manifests_dir is refused, not followed."""
    mdir = tmp_path / "manifests"
    mdir.mkdir()
    victim = tmp_path / "victim.json"
    victim.write_text(json.dumps({"planted": True}), encoding="utf-8")
    os.symlink(victim, mdir / "evil.json")
    publisher = Publisher(_config(tmp_path, manifests_dir=mdir))
    with pytest.raises(PublisherError, match="symlink"):
        publisher._load_manifests()


def test_manifest_dev_zero_symlink_refused(tmp_path):
    """A symlink to /dev/zero is refused at open, not read forever."""
    mdir = tmp_path / "manifests"
    mdir.mkdir()
    os.symlink("/dev/zero", mdir / "zero.json")
    publisher = Publisher(_config(tmp_path, manifests_dir=mdir))
    with pytest.raises(PublisherError, match="symlink"):
        publisher._load_manifests()


def test_manifest_oversize_refused(tmp_path):
    """A single envelope over MAX_MANIFEST_BYTES is refused."""
    mdir = tmp_path / "manifests"
    mdir.mkdir()
    (mdir / "big.json").write_text(
        json.dumps({"pad": "x" * (MAX_MANIFEST_BYTES + 1)}),
        encoding="utf-8",
    )
    publisher = Publisher(_config(tmp_path, manifests_dir=mdir))
    with pytest.raises(PublisherError, match="exceeds maximum"):
        publisher._load_manifests()


def test_manifests_dir_symlink_refused(tmp_path):
    """A symlinked manifests_dir itself is refused, not traversed."""
    real = tmp_path / "real-manifests"
    real.mkdir()
    (real / "a.json").write_text(json.dumps({"a": 1}), encoding="utf-8")
    os.symlink(real, tmp_path / "manifests-link")
    publisher = Publisher(
        _config(tmp_path, manifests_dir=tmp_path / "manifests-link")
    )
    with pytest.raises(PublisherError, match="symlink"):
        publisher._load_manifests()


def test_manifests_read_once_per_checkpoint(tmp_path):
    """One checkpoint reads each manifest file from disk at most once.

    build_checkpoint used to re-derive through _load_manifests on
    every step (chain verification, dedupe, payload creation), so the
    same file was read twice while the store lock was held. The
    per-operation cache shares one read; the fixed path reads via a
    bounded fd helper, so the Path.read_text count is 0.
    """
    journal = tmp_path / "audit.jsonl"
    append_audit_event(journal, "test", "first")
    key = PrivKey.generate()
    mdir = tmp_path / "manifests"
    _accept_to_dir(journal, key, mdir, 5, "r-5")
    publisher = Publisher(
        _config(
            tmp_path,
            manifests_dir=mdir,
            public_key=key.pubkey_compressed(),
        )
    )
    reads: list[str] = []
    real_read_text = Path.read_text

    def counting_read_text(self, *args, **kwargs):
        if str(self).startswith(str(mdir)):
            reads.append(str(self))
        return real_read_text(self, *args, **kwargs)

    Path.read_text = counting_read_text  # type: ignore[method-assign]
    try:
        record = publisher.build_checkpoint("scheduled")
    finally:
        Path.read_text = real_read_text  # type: ignore[method-assign]
    assert record["status"] == "pending"
    assert record["release_seq"] == 5
    assert len(reads) <= 1


def test_manifests_fresh_each_checkpoint(tmp_path):
    """The per-operation cache does not go stale across checkpoints.

    A second checkpoint after a new envelope lands must see it: the
    cache lives only for one locked operation, never across ticks.
    """
    journal = tmp_path / "audit.jsonl"
    append_audit_event(journal, "test", "first")
    key = PrivKey.generate()
    mdir = tmp_path / "manifests"
    _accept_to_dir(journal, key, mdir, 5, "r-5")
    publisher = Publisher(
        _config(
            tmp_path,
            manifests_dir=mdir,
            public_key=key.pubkey_compressed(),
        )
    )
    first = publisher.build_checkpoint("scheduled")
    assert first["release_seq"] == 5
    _accept_to_dir(journal, key, mdir, 7, "r-7")
    second = publisher.on_release_accepted()
    assert second["release_seq"] == 7
    assert second["payload_hex"] != first["payload_hex"]
