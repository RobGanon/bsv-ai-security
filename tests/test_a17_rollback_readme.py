"""Finding A17: rollback protection is off by default, README overstated it.

Repro (reviewer's PoC, re-verified against main 09798a5): a `verify`
with no `--min-release-seq` accepts an older, legitimately-signed
manifest; with `--min-release-seq 50` the same manifest is rejected.

Resolution: docs-only, per the review's own alternative ("OR state the
default explicitly in the README bullet"). Enforcement was rejected:
`verify` is stateless — it takes no journal or state path — so a
persisted high-water mark would need a new local state file in the
same trust domain as the manifest itself (an attacker who can present
an old manifest can delete or reset that file), while risking real
workflows: fresh machines, release_seq resets across release lines,
and deliberate rollbacks to a known-good older release. The strong
form of the fix already exists where a trusted store does: v2
launches require `--min-release-seq` and enforce the anchored release
checkpoint (see test_v2_rollback.py). No behaviour changes here.

These tests pin the corrected wording so the overstatement cannot
silently return, and pin the default they describe so any future
change to the default must update the README with it.
"""

from pathlib import Path

import pytest

from sealrun.bsv import PrivKey
from sealrun.core import (
    VerificationError,
    create_manifest,
    sign_manifest,
    verify_manifest,
)

README = Path(__file__).resolve().parents[1] / "README.md"


def _readme() -> str:
    return README.read_text(encoding="utf-8")


def _section(text: str, heading: str) -> str:
    start = text.index(heading)
    rest = text[start + len(heading):]
    end = rest.find("\n## ")
    return rest if end == -1 else rest[:end]


def test_why_use_this_bullet_states_rollback_is_opt_in():
    bullet = _section(_readme(), "## Why use this")
    start = bullet.index("**Rollback protection")
    end = bullet.index("- **", start + 1)
    rollback_bullet = bullet[start:end]
    assert "opt-in" in rollback_bullet.lower(), (
        "the 'Why use this' rollback bullet must say the protection is "
        "opt-in for plain verify"
    )
    assert "--min-release-seq" in rollback_bullet
    assert "v2" in rollback_bullet.lower()


def test_no_unconditional_journal_derived_rollback_claim():
    assert "journal-derived rollback protection" not in _readme(), (
        "the journal alone provides no rollback protection; the claim "
        "must name the v2 anchored checkpoint instead"
    )


def test_rollback_section_states_the_no_flag_default():
    section = _section(_readme(), "## Rollback protection")
    assert "off by default" in section
    assert "Without" in section and "--min-release-seq" in section
    assert "v2 launches" in section


def test_plain_verify_accepts_older_signed_manifest(tmp_path):
    """Pins the default the README now states: without the flag, an
    older legitimately-signed manifest verifies cleanly."""
    root = tmp_path / "root"
    root.mkdir()
    (root / "model.bin").write_bytes(b"model-v1")
    private = PrivKey.generate()
    payload = create_manifest(root, ["model.bin"], "release-1", 1)
    envelope = sign_manifest(payload, private)
    assert verify_manifest(root, envelope, private.pubkey_compressed()) == ["model.bin"]
    with pytest.raises(VerificationError, match="rollback rejected"):
        verify_manifest(
            root, envelope, private.pubkey_compressed(), min_release_seq=50
        )
