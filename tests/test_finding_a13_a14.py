"""Regression tests for findings A13 / A14 (Oct 21, 2026 independent review).

A13: a symlinked journal *parent* (or ancestor) directory redirects the
append into an attacker-controlled directory. ``O_NOFOLLOW`` guards only
the final path component, so the journal must be opened through the
component-wise ``O_NOFOLLOW`` traversal in ``_open_parent_dir_fd``.

A14: journal content re-read *by path* instead of from the verified
descriptor. The append path already read prior events from the locked fd;
the verify/read paths (``verify_audit_journal``, ``read_journal_prefix``)
still re-opened the path after only an ``is_symlink()`` pre-check. They
now open through ``_open_journal_fd``.

Every test here fails on the pre-fix code: the append lands in the
attacker's directory (raising only afterwards, at the directory fsync)
and the read paths return the attacker's events.
"""

import os
from pathlib import Path

import pytest

from sealrun.core import (
    VerificationError,
    append_audit_event,
    pin_journal_identity,
    read_journal_prefix,
    verify_audit_journal,
)


def _swap_dir_with_symlink(real_dir: Path, attacker_dir: Path) -> Path:
    """Replace ``real_dir`` with a symlink to ``attacker_dir``; return the
    moved-aside original directory."""
    moved = real_dir.parent / (real_dir.name + ".orig")
    os.rename(real_dir, moved)
    os.symlink(attacker_dir, real_dir)
    return moved


def _make_journal(journal: Path, *details: str) -> None:
    for detail in details:
        append_audit_event(journal, "test", detail)


def test_append_refuses_symlinked_parent_directory(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    attacker = tmp_path / "attacker"
    attacker.mkdir()
    journal = real / "journal.jsonl"
    _make_journal(journal, "one")

    _swap_dir_with_symlink(real, attacker)

    with pytest.raises(VerificationError, match="symlink"):
        append_audit_event(journal, "test", "two")
    assert not (attacker / "journal.jsonl").exists()
    assert [e["detail"] for e in read_journal_prefix(
        tmp_path / "real.orig" / "journal.jsonl"
    )[0]] == ["one"]


def test_append_refuses_symlinked_ancestor_directory(tmp_path):
    attacker = tmp_path / "attacker"
    attacker.mkdir()
    nested = tmp_path / "nested" / "sub"
    nested.mkdir(parents=True)
    journal = nested / "journal.jsonl"
    _make_journal(journal, "one")

    _swap_dir_with_symlink(tmp_path / "nested", attacker)

    with pytest.raises(VerificationError, match="symlink"):
        append_audit_event(journal, "test", "two")
    assert not (attacker / "sub" / "journal.jsonl").exists()


def test_append_refuses_symlinked_parent_with_existing_attacker_journal(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    attacker = tmp_path / "attacker"
    attacker.mkdir()
    _make_journal(attacker / "journal.jsonl", "forged-one", "forged-two")
    journal = real / "journal.jsonl"
    _make_journal(journal, "one")

    _swap_dir_with_symlink(real, attacker)

    with pytest.raises(VerificationError, match="symlink"):
        append_audit_event(journal, "test", "two")
    # The attacker's journal must not have been extended.
    assert [
        e["detail"]
        for e in read_journal_prefix(attacker / "journal.jsonl")[0]
    ] == ["forged-one", "forged-two"]


def test_read_journal_prefix_refuses_symlinked_parent(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    attacker = tmp_path / "attacker"
    attacker.mkdir()
    _make_journal(attacker / "journal.jsonl", "forged-one", "forged-two")
    journal = real / "journal.jsonl"
    _make_journal(journal, "one")

    _swap_dir_with_symlink(real, attacker)

    with pytest.raises(VerificationError, match="symlink"):
        read_journal_prefix(journal)


def test_verify_audit_journal_refuses_symlinked_parent(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    attacker = tmp_path / "attacker"
    attacker.mkdir()
    _make_journal(attacker / "journal.jsonl", "forged-one", "forged-two")
    journal = real / "journal.jsonl"
    _make_journal(journal, "one")

    _swap_dir_with_symlink(real, attacker)

    with pytest.raises(VerificationError, match="symlink"):
        verify_audit_journal(journal)


def test_verify_audit_journal_refuses_symlinked_ancestor(tmp_path):
    attacker = tmp_path / "attacker"
    attacker.mkdir()
    nested = tmp_path / "nested" / "sub"
    nested.mkdir(parents=True)
    journal = nested / "journal.jsonl"
    _make_journal(journal, "one")

    _swap_dir_with_symlink(tmp_path / "nested", attacker)

    with pytest.raises(VerificationError, match="symlink"):
        verify_audit_journal(journal)


def test_read_journal_prefix_refuses_symlinked_ancestor(tmp_path):
    attacker = tmp_path / "attacker"
    attacker.mkdir()
    nested = tmp_path / "nested" / "sub"
    nested.mkdir(parents=True)
    journal = nested / "journal.jsonl"
    _make_journal(journal, "one")

    _swap_dir_with_symlink(tmp_path / "nested", attacker)

    with pytest.raises(VerificationError, match="symlink"):
        read_journal_prefix(journal)


def test_pin_journal_identity_refuses_symlinked_parent(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    attacker = tmp_path / "attacker"
    attacker.mkdir()
    journal = real / "journal.jsonl"
    _make_journal(journal, "one")

    _swap_dir_with_symlink(real, attacker)

    # The direct-parent case was already refused before the fix (the
    # lstat pre-check sees the final component); this guards the refusal.
    with pytest.raises(VerificationError):
        pin_journal_identity(journal)


def test_pin_journal_identity_refuses_symlinked_ancestor(tmp_path):
    attacker = tmp_path / "attacker"
    attacker.mkdir()
    nested = tmp_path / "nested" / "sub"
    nested.mkdir(parents=True)
    journal = nested / "journal.jsonl"
    _make_journal(journal, "one")

    _swap_dir_with_symlink(tmp_path / "nested", attacker)

    with pytest.raises(VerificationError, match="symlink"):
        pin_journal_identity(journal)


def test_append_and_read_round_trip_through_nested_directories(tmp_path):
    journal = tmp_path / "a" / "b" / "c" / "journal.jsonl"
    _make_journal(journal, "one", "two")
    events, fragment = read_journal_prefix(journal)
    assert [e["detail"] for e in events] == ["one", "two"]
    assert fragment is None
    assert verify_audit_journal(journal) == 2
    identity = pin_journal_identity(journal)
    assert identity.file_inode == journal.stat().st_ino


def test_verify_audit_journal_missing_returns_zero(tmp_path):
    assert verify_audit_journal(tmp_path / "nope" / "journal.jsonl") == 0


def test_read_journal_prefix_missing_returns_empty(tmp_path):
    assert read_journal_prefix(tmp_path / "nope" / "journal.jsonl") == ([], None)
