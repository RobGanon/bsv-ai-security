"""A19: the journal is read twice per checkpoint.

``Publisher.build_checkpoint`` used to read the journal once to compute
the head hash and then call ``create_anchor_payload``, which re-read the
journal from disk. An event appended between the two reads made the
payload head disagree with the computed head, aborting the checkpoint
with a spurious "internal error: payload head does not match journal"
-- in exactly the deployment the publisher targets, a journal that
grows constantly.

The fix: the publisher reads the journal once per checkpoint and hands
that snapshot to every derivation (``create_anchor_payload`` takes an
optional ``events`` snapshot). These tests fail on the unfixed code and
pass on the fixed code.
"""

import threading

import pytest

from sealrun.anchor import create_anchor_payload
from sealrun.core import VerificationError, _read_jsonl, append_audit_event
from sealrun.publisher import Publisher, PublisherConfig, PublisherError
import sealrun.publisher as publisher_mod


def _config(tmp_path):
    return PublisherConfig(
        journal=tmp_path / "audit.jsonl",
        anchor_record=tmp_path / "anchors.json",
        genesis_txid="0" * 64,
        checkpoint_interval_seconds=3600,
        broadcast_enabled=False,
    )


def _publisher(tmp_path, events=2):
    journal = tmp_path / "audit.jsonl"
    appended = [append_audit_event(journal, "test", f"event-{i}") for i in range(events)]
    return Publisher(_config(tmp_path)), journal, appended


def test_a19_concurrent_append_between_reads_does_not_abort_checkpoint(
    tmp_path, monkeypatch
):
    """An append landing between the head read and payload derivation
    must not abort the checkpoint: the payload is derived from the
    snapshot the checkpoint already read, so it covers the head as
    read and the newer event is covered by the next checkpoint."""
    pub, journal, appended = _publisher(tmp_path)
    real_create = publisher_mod.create_anchor_payload
    calls = {"n": 0}

    def appending_create_anchor_payload(*args, **kwargs):
        calls["n"] += 1
        # Simulate a concurrent writer landing between the publisher's
        # first journal read and the payload derivation's second read.
        append_audit_event(journal, "test", "concurrent-append")
        return real_create(*args, **kwargs)

    monkeypatch.setattr(
        publisher_mod, "create_anchor_payload", appending_create_anchor_payload
    )
    record = pub.build_checkpoint("scheduled")
    assert calls["n"] >= 1
    # The checkpoint covers the journal as read (2 events), not the
    # event appended mid-checkpoint.
    assert record["end_seq"] == 2
    assert record["head_hash"] == appended[-1]["event_hash"].lower()
    assert record["status"] == "pending"
    # The appended event is still in the journal; the next checkpoint
    # covers it instead of failing.
    record2 = pub.build_checkpoint("scheduled")
    assert record2["end_seq"] == 3


def test_a19_threaded_writer_never_triggers_internal_error(tmp_path):
    """A live writer appending throughout checkpoints must never
    produce the spurious 'internal error: payload head does not
    match journal'."""
    pub, journal, _ = _publisher(tmp_path)
    stop = threading.Event()
    counts = {"internal_error": 0, "other_error": 0, "ok": 0}

    def writer():
        i = 0
        while not stop.is_set():
            append_audit_event(journal, "test", f"tick-{i}")
            i += 1

    thread = threading.Thread(target=writer, daemon=True)
    thread.start()
    try:
        for _ in range(200):
            try:
                pub.build_checkpoint("scheduled")
                counts["ok"] += 1
            except PublisherError as exc:
                if "internal error: payload head does not match journal" in str(exc):
                    counts["internal_error"] += 1
                else:
                    counts["other_error"] += 1
    finally:
        stop.set()
        thread.join(timeout=5)
    assert counts["ok"] > 0, f"no checkpoint succeeded: {counts}"
    assert counts["internal_error"] == 0, counts


def test_a19_create_anchor_payload_events_matches_file_read(tmp_path):
    """Deriving from a passed snapshot gives the same payload as
    reading the journal file."""
    _, journal, _ = _publisher(tmp_path)
    events = _read_jsonl(journal)
    from_file = create_anchor_payload(journal, start_seq=1)
    from_events = create_anchor_payload(journal, start_seq=1, events=events)
    assert from_events == from_file


def test_a19_create_anchor_payload_events_ignores_later_appends(tmp_path):
    """A snapshot is a snapshot: events appended after it was read do
    not change the derived payload."""
    _, journal, appended = _publisher(tmp_path)
    events = _read_jsonl(journal)
    append_audit_event(journal, "test", "after-snapshot")
    fields = create_anchor_payload(journal, start_seq=1, events=events)
    assert fields["end_seq"] == 2
    assert fields["head_hash"] == appended[-1]["event_hash"].lower()


def test_a19_create_anchor_payload_events_tampered_fails_closed(tmp_path):
    """Supplied events are re-verified: a tampered snapshot fails
    closed exactly as a tampered journal file would."""
    _, journal, _ = _publisher(tmp_path)
    events = _read_jsonl(journal)
    events[0] = dict(events[0], event_hash="0" * 64)
    with pytest.raises(VerificationError):
        create_anchor_payload(journal, start_seq=1, events=events)
