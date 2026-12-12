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

Nine of the thirteen tests fail on the pre-fix code: the append lands in
the attacker's directory (raising only afterwards, at the directory fsync)
and the read paths return the attacker's events. The other four pass
pre-fix and are guards/sanity checks, not regressions:
``test_pin_journal_identity_refuses_symlinked_parent`` (the direct-parent
case was already refused before the fix), the nested round-trip, and the
two missing-journal cases.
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


def test_append_creates_no_directories_through_symlinked_ancestor(tmp_path):
    attacker = tmp_path / "attacker"
    attacker.mkdir()
    nested = tmp_path / "nested"
    nested.mkdir()
    journal = nested / "sub" / "journal.jsonl"

    _swap_dir_with_symlink(nested, attacker)

    # The missing "sub" directory must not be created inside the
    # attacker's target before the refusal: _ensure_journal_parent
    # refuses on the symlinked ancestor instead of mkdir() following it.
    with pytest.raises(VerificationError, match="symlink"):
        append_audit_event(journal, "test", "one")

    assert not (attacker / "sub").exists()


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


# Sanity check (passes pre-fix): nested parent creation and the
# append/read/verify round trip still work through real directories.
def test_append_and_read_round_trip_through_nested_directories(tmp_path):
    journal = tmp_path / "a" / "b" / "c" / "journal.jsonl"
    _make_journal(journal, "one", "two")
    events, fragment = read_journal_prefix(journal)
    assert [e["detail"] for e in events] == ["one", "two"]
    assert fragment is None
    assert verify_audit_journal(journal) == 2
    identity = pin_journal_identity(journal)
    assert identity.file_inode == journal.stat().st_ino


# Sanity check (passes pre-fix): a genuinely missing journal still
# verifies as empty instead of being refused.
def test_verify_audit_journal_missing_returns_zero(tmp_path):
    assert verify_audit_journal(tmp_path / "nope" / "journal.jsonl") == 0


# Sanity check (passes pre-fix): a genuinely missing journal still
# reads as an empty prefix instead of being refused.
def test_read_journal_prefix_missing_returns_empty(tmp_path):
    assert read_journal_prefix(tmp_path / "nope" / "journal.jsonl") == ([], None)
