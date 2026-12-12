"""Finding A15 (Medium, anchor): aggregate `verified` survived every
failed on-chain check.

`verify_journal_against_anchor_chain` returned ``verified: True`` and
none of the apply_* helpers updated that key — each set only its own
per-check flag — so a consumer doing ``... | jq .verified`` got True
after a failed SPV inclusion / header chain / signature / binding /
BUMP / BEEF check. (The CLI exit code was already fail-closed; only
the printed aggregate lied.)

Fix: every apply_* helper folds its outcome into the aggregate
top-level ``verified`` (conjunction of the checks actually applied).
The initial ``chain_inclusion_verified: False`` on a fresh
chain-verify result still means "not yet checked", not "failed", so
a local-only verification keeps ``verified: True``.

Each test below fails on the pre-fix code (aggregate stays True) and
passes on the fixed code.
"""

import copy
import json

import pytest

from sealrun.anchor import (
    SignatureResult,
    apply_anchor_signatures,
    apply_header_chain,
    apply_payload_binding,
    create_anchor_payload,
    verify_anchor_chain,
    verify_journal_against_anchor_chain,
)
from sealrun.beef import Beef, BeefVerifier, apply_beef_inclusion
from sealrun.core import append_audit_event
from sealrun.spv import (
    BUMPVerifier,
    HeaderChainVerifier,
    SPVVerifier,
    apply_bump_inclusion,
    apply_chain_inclusion,
)
from test_header_chain import (
    CHECKPOINT_HASH,
    CHECKPOINT_HEIGHT,
    FakeHeaderFetcher,
)
from test_spv import TX1, TX2, FakeFetcher

GENESIS = "aa" * 32


def _journal_chain(tmp_path):
    """A real journal + 2 anchors (txids TX1/TX2, the SPV-fixture txids)."""
    journal = tmp_path / "audit.jsonl"
    entries = []
    prev = GENESIS
    for start, txid in ((1, TX1), (4, TX2)):
        for _ in range(3):
            append_audit_event(journal, "test", "event")
        fields = create_anchor_payload(journal, start_seq=start, prev_txid=prev)
        entries.append({"payload_hex": fields["payload_hex"], "txid": txid})
        prev = txid
    return journal, entries


def _base(tmp_path):
    journal, entries = _journal_chain(tmp_path)
    return verify_journal_against_anchor_chain(journal, entries, GENESIS)


def test_a15_local_only_result_still_verifies(tmp_path):
    # chain_inclusion_verified False here means "not yet checked", not
    # "failed": no on-chain check was applied, so the aggregate stays
    # True. The fix must not turn local-only verification into a
    # failure.
    result = _base(tmp_path)
    assert result["verified"] is True
    assert result["chain_inclusion_verified"] is False


def test_a15_failed_spv_inclusion_flips_aggregate_verified(tmp_path):
    result = apply_chain_inclusion(
        _base(tmp_path), SPVVerifier(FakeFetcher(unconfirmed={TX2}))
    )
    assert result["chain_inclusion_verified"] is False
    assert result["verified"] is False


def test_a15_failed_spv_inclusion_flips_aggregate_plain_shape(tmp_path):
    journal, entries = _journal_chain(tmp_path)
    chain = verify_anchor_chain(entries, GENESIS)
    result = apply_chain_inclusion(
        chain, SPVVerifier(FakeFetcher(unconfirmed={TX2}))
    )
    assert result["chain_inclusion_verified"] is False
    assert result["verified"] is False


def test_a15_passing_spv_inclusion_keeps_aggregate_verified(tmp_path):
    result = apply_chain_inclusion(_base(tmp_path), SPVVerifier(FakeFetcher()))
    assert result["chain_inclusion_verified"] is True
    assert result["verified"] is True


def test_a15_failed_header_chain_flips_aggregate_verified(tmp_path):
    result = apply_header_chain(
        _base(tmp_path),
        HeaderChainVerifier(
            FakeHeaderFetcher(broken_link=True),
            checkpoint_hash=CHECKPOINT_HASH,
            checkpoint_height=CHECKPOINT_HEIGHT,
        ),
    )
    assert result["header_chain_verified"] is False
    assert result["verified"] is False


def test_a15_failed_anchor_signatures_flip_aggregate_verified(tmp_path):
    class _BadSig:
        def verify_signature(self, txid):
            return SignatureResult(False, txid, reason="bad sig")

    result = apply_anchor_signatures(_base(tmp_path), _BadSig())
    assert result["anchor_signatures_verified"] is False
    assert result["verified"] is False


def test_a15_failed_payload_binding_flips_aggregate_verified(tmp_path):
    class _BadFetch:
        def fetch_tx_full(self, txid):
            raise KeyError(txid)

    result = apply_payload_binding(_base(tmp_path), _BadFetch())
    assert result["payload_binding_verified"] is False
    assert result["verified"] is False


def test_a15_failed_bump_inclusion_flips_aggregate_verified(tmp_path):
    result = apply_bump_inclusion(_base(tmp_path), BUMPVerifier(FakeFetcher()), {})
    assert result["bump_inclusion_verified"] is False
    assert result["verified"] is False


def test_a15_failed_beef_inclusion_flips_aggregate_verified(tmp_path):
    result = apply_beef_inclusion(
        _base(tmp_path), BeefVerifier(FakeFetcher()), Beef(txs=(), bumps=())
    )
    assert result["beef_inclusion_verified"] is False
    assert result["verified"] is False


def test_a15_one_failed_check_flips_aggregate_even_if_another_passes(tmp_path):
    # Passing SPV first, then a failing header chain: the aggregate
    # must stay False once any applied check has failed.
    result = apply_chain_inclusion(_base(tmp_path), SPVVerifier(FakeFetcher()))
    assert result["verified"] is True
    result = apply_header_chain(
        result,
        HeaderChainVerifier(
            FakeHeaderFetcher(broken_link=True),
            checkpoint_hash=CHECKPOINT_HASH,
            checkpoint_height=CHECKPOINT_HEIGHT,
        ),
    )
    assert result["header_chain_verified"] is False
    assert result["chain_inclusion_verified"] is True
    assert result["verified"] is False


# --- CLI: stdout JSON must agree with the exit code ------------------------


def _fake_woc(monkeypatch, *, unconfirmed):
    from test_anchor_signature import ANCHOR1_TX

    from sealrun import cli as cli_module

    class FakeWoC:
        def __init__(self, base_url=None):
            self.inner = FakeFetcher(unconfirmed=unconfirmed)

        def fetch_tx(self, txid):
            return self.inner.fetch_tx(txid)

        def fetch_block(self, height):
            return self.inner.fetch_block(height)

        def fetch_tx_full(self, txid):
            if txid.lower() == TX1.lower():
                return copy.deepcopy(ANCHOR1_TX)
            raise KeyError(txid)

    monkeypatch.setattr(cli_module, "WoCBlockFetcher", FakeWoC)
    return cli_module


def _single_anchor_file(tmp_path):
    from test_anchor_signature import ANCHOR1_TX

    script = bytes.fromhex(ANCHOR1_TX["vout"][0]["scriptPubKey"]["hex"])
    claimed = script[3:]
    path = tmp_path / "a1.json"
    path.write_text(json.dumps({"payload_hex": claimed.hex(), "txid": TX1}))
    return path


def test_a15_cli_spv_failure_prints_verified_false(tmp_path, capsys, monkeypatch):
    # The old substring assertion ('"verified": false' in out) passed
    # vacuously on unfixed code: it also matches the nested per-anchor
    # '"chain_inclusion": {"verified": false}' while the top-level
    # aggregate was still True. Parse the stdout JSON and assert the
    # TOP-LEVEL value instead. The CLI prints the JSON document first
    # and banner lines after it, so decode the leading document only.
    cli_module = _fake_woc(monkeypatch, unconfirmed={TX1})
    anchor1 = _single_anchor_file(tmp_path)
    rc = cli_module.main([
        "anchor-chain-verify", "--genesis-txid", "0" * 64,
        "--anchor", str(anchor1), "--spv",
    ])
    out = capsys.readouterr().out
    assert rc == 1  # exit code was already fail-closed
    doc, _ = json.JSONDecoder().raw_decode(out)
    assert doc["verified"] is False
    assert doc["chain_inclusion_verified"] is False


def test_a15_cli_spv_success_prints_verified_true(tmp_path, capsys, monkeypatch):
    cli_module = _fake_woc(monkeypatch, unconfirmed=set())
    anchor1 = _single_anchor_file(tmp_path)
    rc = cli_module.main([
        "anchor-chain-verify", "--genesis-txid", "0" * 64,
        "--anchor", str(anchor1), "--spv",
    ])
    out = capsys.readouterr().out
    assert rc == 0
    doc, _ = json.JSONDecoder().raw_decode(out)
    assert doc["verified"] is True
    assert doc["chain_inclusion_verified"] is True
