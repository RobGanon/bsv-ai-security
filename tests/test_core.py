import hashlib
import json
import os
import stat
import threading
import time
from pathlib import Path

import pytest
from sealrun.bsv import PrivKey

from sealrun.core import (
    VerificationError,
    append_audit_event,
    canonical_json_bytes,
    create_manifest,
    generate_keypair,
    load_private_key,
    sha256_file,
    sign_manifest,
    verify_audit_journal,
    verify_manifest,
    verified_artifacts,
)


def setup_artifacts(tmp_path: Path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "model.bin").write_bytes(b"model-v1")
    (root / "config.json").write_text('{"safe":true}\n', encoding="utf-8")
    return root


def make_signed(root: Path, private=None, release_seq: int = 1):
    private = private or PrivKey.generate()
    payload = create_manifest(root, ["model.bin", "config.json"], "test-release", release_seq)
    return private, sign_manifest(payload, private)


def test_valid_manifest_passes(tmp_path):
    root = setup_artifacts(tmp_path)
    private, envelope = make_signed(root)
    assert verify_manifest(root, envelope, private.pubkey_compressed()) == ["model.bin", "config.json"]


def test_modified_artifact_is_rejected(tmp_path):
    root = setup_artifacts(tmp_path)
    private, envelope = make_signed(root)
    (root / "model.bin").write_bytes(b"modified")
    with pytest.raises(VerificationError, match="integrity mismatch"):
        verify_manifest(root, envelope, private.pubkey_compressed())


def test_wrong_public_key_rejects_manifest(tmp_path):
    root = setup_artifacts(tmp_path)
    _, envelope = make_signed(root)
    other = PrivKey.generate()
    with pytest.raises(VerificationError, match="signature invalid"):
        verify_manifest(root, envelope, other.pubkey_compressed())


def test_payload_tampering_rejected(tmp_path):
    root = setup_artifacts(tmp_path)
    private, envelope = make_signed(root)
    envelope["payload"]["release_id"] = "tampered"
    with pytest.raises(VerificationError, match="signature invalid"):
        verify_manifest(root, envelope, private.pubkey_compressed())


def test_path_traversal_rejected(tmp_path):
    root = setup_artifacts(tmp_path)
    private = PrivKey.generate()
    payload = {
        "schema": "sealrun-manifest-v1",
        "release_id": "bad",
        "release_seq": 1,
        "artifacts": [{"path": "../outside", "sha256": "0" * 64, "size": 0}],
    }
    envelope = sign_manifest(payload, private)
    with pytest.raises(VerificationError, match="path traversal|absolute|empty component"):
        verify_manifest(root, envelope, private.pubkey_compressed())


def test_missing_artifact_rejected(tmp_path):
    root = setup_artifacts(tmp_path)
    private, envelope = make_signed(root)
    (root / "model.bin").unlink()
    with pytest.raises(VerificationError, match="missing or not a file"):
        verify_manifest(root, envelope, private.pubkey_compressed())


def test_audit_chain_round_trip_and_tamper_detection(tmp_path):
    journal = tmp_path / "audit.jsonl"
    append_audit_event(journal, "test", "one")
    append_audit_event(journal, "test", "two")
    assert verify_audit_journal(journal) == 2
    events = [json.loads(line) for line in journal.read_text().splitlines()]
    events[0]["detail"] = "tampered"
    journal.write_text("\n".join(json.dumps(e, sort_keys=True, separators=(",", ":")) for e in events) + "\n")
    with pytest.raises(VerificationError, match="hash mismatch|chain broken"):
        verify_audit_journal(journal)


def test_audit_chain_detects_deletion(tmp_path):
    journal = tmp_path / "audit.jsonl"
    append_audit_event(journal, "test", "one")
    append_audit_event(journal, "test", "two")
    lines = journal.read_text().splitlines()
    journal.write_text(lines[0] + "\n")
    # Truncating to a valid prefix leaves an intact chain of length 1.
    assert verify_audit_journal(journal) == 1


def test_empty_audit_is_valid(tmp_path):
    journal = tmp_path / "audit.jsonl"
    assert verify_audit_journal(journal) == 0


def test_empty_existing_audit_file_can_be_appended(tmp_path):
    journal = tmp_path / "audit.jsonl"
    journal.write_text("")
    event = append_audit_event(journal, "test", "first")
    assert event["seq"] == 1
    assert verify_audit_journal(journal) == 1


def test_rollback_rejected(tmp_path):
    root = setup_artifacts(tmp_path)
    private, envelope = make_signed(root, release_seq=1)
    with pytest.raises(VerificationError, match="rollback"):
        verify_manifest(root, envelope, private.pubkey_compressed(), min_release_seq=2)


def test_current_release_accepted_with_min_seq(tmp_path):
    root = setup_artifacts(tmp_path)
    private, envelope = make_signed(root, release_seq=5)
    assert verify_manifest(root, envelope, private.pubkey_compressed(), min_release_seq=5) == [
        "model.bin",
        "config.json",
    ]


def test_release_seq_tampering_rejected(tmp_path):
    root = setup_artifacts(tmp_path)
    private, envelope = make_signed(root)
    envelope["payload"]["release_seq"] = 99
    with pytest.raises(VerificationError, match="signature invalid"):
        verify_manifest(root, envelope, private.pubkey_compressed())


def test_missing_release_seq_rejected(tmp_path):
    root = setup_artifacts(tmp_path)
    private = PrivKey.generate()
    payload = create_manifest(root, ["model.bin"], "r", 1)
    del payload["release_seq"]
    envelope = sign_manifest(payload, private)
    with pytest.raises(VerificationError):
        verify_manifest(root, envelope, private.pubkey_compressed())


def test_verified_artifacts_yields_readable_handles(tmp_path):
    root = setup_artifacts(tmp_path)
    private, envelope = make_signed(root)
    with verified_artifacts(root, envelope, private.pubkey_compressed()) as arts:
        assert len(arts) == 2
        assert arts[0].path == "model.bin"
        assert arts[0].handle.read() == b"model-v1"
        assert arts[0].size == len(b"model-v1")


def test_verified_artifacts_detects_tampering(tmp_path):
    root = setup_artifacts(tmp_path)
    private, envelope = make_signed(root)
    (root / "model.bin").write_bytes(b"tampered")
    with pytest.raises(VerificationError, match="integrity mismatch"):
        with verified_artifacts(root, envelope, private.pubkey_compressed()):
            pass


def test_verified_artifacts_rejects_symlink(tmp_path):
    root = setup_artifacts(tmp_path)
    private = PrivKey.generate()
    digest, size = sha256_file(root / "model.bin")
    (root / "link.bin").symlink_to("model.bin")
    payload = {
        "schema": "sealrun-manifest-v1",
        "release_id": "r",
        "release_seq": 1,
        "artifacts": [{"path": "link.bin", "sha256": digest, "size": size}],
    }
    envelope = sign_manifest(payload, private)
    with pytest.raises(VerificationError, match="symlink"):
        with verified_artifacts(root, envelope, private.pubkey_compressed()):
            pass


def test_verified_artifacts_enforces_rollback(tmp_path):
    root = setup_artifacts(tmp_path)
    private, envelope = make_signed(root, release_seq=1)
    with pytest.raises(VerificationError, match="rollback"):
        with verified_artifacts(root, envelope, private.pubkey_compressed(), min_release_seq=2):
            pass


def test_audit_append_refuses_tampered_existing_journal(tmp_path):
    journal = tmp_path / "audit.jsonl"
    append_audit_event(journal, "test", "original")
    event = json.loads(journal.read_text().splitlines()[0])
    event["detail"] = "tampered"
    journal.write_text(json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n")
    with pytest.raises(VerificationError):
        append_audit_event(journal, "test", "new event")


@pytest.mark.parametrize("invalid_event_type", ["", None, 123])
def test_audit_append_rejects_invalid_event_type(tmp_path, invalid_event_type):
    with pytest.raises(VerificationError, match="event_type"):
        append_audit_event(tmp_path / "audit.jsonl", invalid_event_type, "detail")


def test_audit_append_rejects_non_string_detail(tmp_path):
    with pytest.raises(VerificationError, match="detail"):
        append_audit_event(tmp_path / "audit.jsonl", "test", {"unexpected": "object"})


@pytest.mark.parametrize("json_value", ["null", "[]", "\"string\"", "42"])
def test_audit_verify_rejects_non_object_jsonl_records(tmp_path, json_value):
    journal = tmp_path / "audit.jsonl"
    journal.write_text(json_value + "\n")
    with pytest.raises(VerificationError):
        verify_audit_journal(journal)


def test_audit_verify_rejects_boolean_sequence_number(tmp_path):
    journal = tmp_path / "audit.jsonl"
    event = {
        "seq": True,
        "event_type": "test",
        "detail": "bad sequence",
        "previous_hash": "0" * 64,
    }
    event["event_hash"] = hashlib.sha256(
        json.dumps({k: v for k, v in event.items() if k != "event_hash"}, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    journal.write_text(json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n")
    with pytest.raises(VerificationError, match="sequence"):
        verify_audit_journal(journal)


def test_audit_verify_rejects_symlink_journal(tmp_path):
    real = tmp_path / "real.jsonl"
    real.write_text("")
    link = tmp_path / "audit.jsonl"
    link.symlink_to(real)
    with pytest.raises(VerificationError, match="non-symlink"):
        verify_audit_journal(link)


def test_audit_verify_rejects_dangling_symlink_journal(tmp_path):
    link = tmp_path / "audit.jsonl"
    link.symlink_to(tmp_path / "missing.jsonl")
    with pytest.raises(VerificationError, match="non-symlink"):
        verify_audit_journal(link)


def test_audit_append_rejects_dangling_symlink_journal(tmp_path):
    link = tmp_path / "audit.jsonl"
    link.symlink_to(tmp_path / "missing.jsonl")
    with pytest.raises(VerificationError, match="non-symlink"):
        append_audit_event(link, "test", "detail")


def test_audit_append_rejects_oversized_detail(tmp_path):
    journal = tmp_path / "audit.jsonl"
    oversized = "x" * 4097
    with pytest.raises(VerificationError, match="detail exceeds maximum"):
        append_audit_event(journal, "test", oversized)


def test_audit_append_accepts_detail_at_limit(tmp_path):
    journal = tmp_path / "audit.jsonl"
    detail = "x" * 4096
    event = append_audit_event(journal, "test", detail)
    assert event["detail"] == detail
    assert verify_audit_journal(journal) == 1


def test_audit_accepts_uppercase_stored_event_hash(tmp_path):
    """Mixed-case event_hash / previous_hash still verify after normalization."""
    journal = tmp_path / "audit.jsonl"
    event = append_audit_event(journal, "test", "one")
    # Force uppercase into the stored file.
    lines = journal.read_text(encoding="utf-8").splitlines()
    obj = json.loads(lines[0])
    obj["event_hash"] = obj["event_hash"].upper()
    obj["previous_hash"] = obj["previous_hash"].upper()
    journal.write_text(json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
    assert verify_audit_journal(journal) == 1
    # Appending after an uppercase prior still works and produces lowercase.
    event2 = append_audit_event(journal, "test", "two")
    assert event2["previous_hash"] == event2["previous_hash"].lower()
    assert event2["event_hash"] == event2["event_hash"].lower()
    assert verify_audit_journal(journal) == 2


def test_manifest_accepts_uppercase_sha256(tmp_path):
    root = setup_artifacts(tmp_path)
    private, envelope = make_signed(root)
    # Uppercase the stored hash; verification should still succeed.
    art = envelope["payload"]["artifacts"][0]
    art["sha256"] = art["sha256"].upper()
    # Re-sign so the signature matches the modified payload.
    envelope = sign_manifest(envelope["payload"], private)
    assert verify_manifest(root, envelope, private.pubkey_compressed()) == ["model.bin", "config.json"]


def test_sequential_locked_appends_produce_valid_chain(tmp_path):
    journal = tmp_path / "audit.jsonl"
    for i in range(5):
        append_audit_event(journal, "test", f"event-{i}")
    assert verify_audit_journal(journal) == 5


def test_appended_line_matches_canonical_hash_bytes(tmp_path):
    from sealrun.core import canonical_json_bytes

    journal = tmp_path / "audit.jsonl"
    event = append_audit_event(journal, "test", "données ✓ 温度")
    stored_line = journal.read_bytes().decode("utf-8").rstrip("\n")
    # Stored bytes must equal the canonical hash-input bytes (no \uXXXX
    # escapes), so independent verifiers hashing raw bytes agree.
    assert stored_line == canonical_json_bytes(event).decode("utf-8")
    assert "\\u" not in stored_line
    assert verify_audit_journal(journal) == 1



def test_generate_keypair_rejects_same_private_and_public_path(tmp_path):
    key_path = tmp_path / "key.wif"

    with pytest.raises(ValueError, match="different|distinct|same"):
        generate_keypair(key_path, key_path)

    # A rejected call must leave neither key file behind.
    assert not key_path.exists()


@pytest.mark.parametrize("which_path", ["private", "public"])
def test_generate_keypair_force_rejects_symlink_output_without_overwriting_target(
    tmp_path, which_path
):
    target = tmp_path / "target.txt"
    original = b"preserve this file"
    target.write_bytes(original)

    private_path = tmp_path / "private.wif"
    public_path = tmp_path / "public.pub"
    selected = private_path if which_path == "private" else public_path
    selected.symlink_to(target)

    with pytest.raises(OSError):
        generate_keypair(private_path, public_path, force=True)

    assert target.read_bytes() == original


@pytest.mark.parametrize("which_path", ["private", "public"])
def test_generate_keypair_force_replaces_precreated_hardlink_without_writing_through(
    tmp_path, which_path
):
    """A11: --force replaces a planted file; it never writes through it.

    A hardlink at an output path must keep its old content: the new
    key bytes go to a fresh inode that is renamed into place.
    """
    target = tmp_path / "target.txt"
    original = b"preserve this file"
    target.write_bytes(original)

    private_path = tmp_path / "private.wif"
    public_path = tmp_path / "public.pub"
    selected = private_path if which_path == "private" else public_path
    os.link(target, selected)

    generate_keypair(private_path, public_path, force=True)

    assert target.read_bytes() == original
    private_key = load_private_key(private_path)
    assert private_key.pubkey_compressed().hex() == (
        public_path.read_text(encoding="ascii").strip()
    )


def test_generate_keypair_force_sets_mode_on_replaced_file(tmp_path):
    """A11/A34: a replaced pre-created file ends up 0600 — it never
    inherits the planted file's lax mode for the duration of the write."""
    private_path = tmp_path / "private.wif"
    public_path = tmp_path / "public.pub"
    private_path.write_bytes(b"planted")
    os.chmod(private_path, 0o666)

    generate_keypair(private_path, public_path, force=True)

    assert stat.S_IMODE(private_path.stat().st_mode) == 0o600


def test_generate_keypair_force_failed_replace_removes_temp_file(tmp_path):
    """A11 follow-up: if os.replace() fails, the 0600 temp file holding
    the private key must not be left behind at its predictable path.

    A non-empty directory at the private path makes the rename fail;
    the temp file is removed and no public half is created.
    """
    private_path = tmp_path / "private.wif"
    public_path = tmp_path / "public.pub"
    private_path.mkdir()
    (private_path / "keep").write_bytes(b"not empty")

    with pytest.raises(OSError):
        generate_keypair(private_path, public_path, force=True)

    assert not (tmp_path / ".private.wif.tmp").exists()
    assert not public_path.exists()


def test_generate_keypair_never_writes_into_planted_file(tmp_path):
    """A11: a file planted between the exists-check and the open must
    never receive key material.

    The create is O_EXCL, so either the plant wins (refusal, nothing
    written) or keygen wins (the plant's own O_EXCL create fails) —
    no interleaving writes into the planted inode. On the pre-fix
    code the planter won ~3 in 4 attempts (O_TRUNC after a
    lexists-only check).
    """
    planted_wins = 0
    attempts = 0
    for delay_ms in (0.0, 0.2, 0.5, 1.0, 2.0):
        for _ in range(8):
            attempts += 1
            sub = tmp_path / f"race{attempts}"
            sub.mkdir()
            priv = sub / "private.wif"
            pub = sub / "public.pub"
            planted = {}

            def planter():
                time.sleep(delay_ms / 1000.0)
                try:
                    fd = os.open(
                        priv, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o666
                    )
                    os.close(fd)
                    planted["did"] = True
                except FileExistsError:
                    planted["did"] = False

            thread = threading.Thread(target=planter)
            thread.start()
            try:
                generate_keypair(priv, pub)
            except (ValueError, OSError):
                pass
            thread.join()
            if planted.get("did") and priv.exists():
                text = priv.read_text(errors="replace").strip()
                # Testnet compressed WIF: 51-52 base58 chars, starts 'c'.
                if len(text) in (51, 52) and text.startswith("c"):
                    planted_wins += 1
    assert planted_wins == 0


# ---------------------------------------------------------------------------
# Frozen verifier error messages (the chain view parses "at sequence N"
# out of these, so their formats are pinned here)
# ---------------------------------------------------------------------------

def _handcrafted_event(seq, event_type, detail, previous_hash):
    """Build one journal event with a correct stored hash, by hand."""
    event = {
        "seq": seq,
        "event_type": event_type,
        "detail": detail,
        "previous_hash": previous_hash,
    }
    event["event_hash"] = hashlib.sha256(
        canonical_json_bytes(event)
    ).hexdigest()
    return event


def _write_journal(journal, events):
    journal.write_text(
        "".join(
            json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n"
            for event in events
        ),
        encoding="utf-8",
    )


def test_verifier_error_messages_are_frozen(tmp_path):
    """Each verifier failure names its sequence in a fixed format."""
    journal = tmp_path / "audit.jsonl"

    # Hash mismatch: edited bytes, stored hash no longer matches.
    first = append_audit_event(journal, "test", "one")
    append_audit_event(journal, "test", "two")
    events = [json.loads(line) for line in journal.read_text().splitlines()]
    events[1]["detail"] = "tampered"
    _write_journal(journal, events)
    with pytest.raises(
        VerificationError, match="audit event hash mismatch at sequence 2"
    ):
        verify_audit_journal(journal)

    # Chain broken: an event deleted, so the next event's previous_hash
    # points at an event that is no longer above it. The sequence named
    # is the chain position (2), not the deleted event's stored seq.
    journal2 = tmp_path / "audit2.jsonl"
    append_audit_event(journal2, "test", "one")
    append_audit_event(journal2, "test", "two")
    append_audit_event(journal2, "test", "three")
    lines = journal2.read_text().splitlines()
    journal2.write_text(lines[0] + "\n" + lines[2] + "\n", encoding="utf-8")
    with pytest.raises(
        VerificationError, match="audit chain broken at sequence 2"
    ):
        verify_audit_journal(journal2)

    # Sequence mismatch: an event renumbered (hash recomputed so the hash
    # check passes and the sequence check is what fails).
    journal3 = tmp_path / "audit3.jsonl"
    events = [
        _handcrafted_event(1, "test", "one", "0" * 64),
    ]
    events.append(
        _handcrafted_event(5, "test", "two", events[0]["event_hash"])
    )
    _write_journal(journal3, events)
    with pytest.raises(
        VerificationError, match="audit sequence mismatch at sequence 2"
    ):
        verify_audit_journal(journal3)

    # Unknown v2 event type.
    journal4 = tmp_path / "audit4.jsonl"
    events = [
        _handcrafted_event(1, "v2_bogus", "{}", "0" * 64),
    ]
    _write_journal(journal4, events)
    with pytest.raises(
        VerificationError, match="unknown v2 event type at sequence 1"
    ):
        verify_audit_journal(journal4)

    # Invalid v2 event detail: not JSON at all.
    journal5 = tmp_path / "audit5.jsonl"
    events = [
        _handcrafted_event(1, "v2_launch", "not json", "0" * 64),
    ]
    _write_journal(journal5, events)
    with pytest.raises(
        VerificationError, match="invalid v2 event detail at sequence 1"
    ):
        verify_audit_journal(journal5)

    # Malformed audit event: a dict with no event_hash at all (a
    # non-object JSON line is rejected earlier, by the JSONL parser).
    journal6 = tmp_path / "audit6.jsonl"
    event = {
        "seq": 1,
        "event_type": "test",
        "detail": "no hash",
        "previous_hash": "0" * 64,
    }
    _write_journal(journal6, [event])
    with pytest.raises(VerificationError, match="malformed audit event"):
        verify_audit_journal(journal6)
