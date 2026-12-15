"""`sealrun anchor` CLI tests.

Drives the repeat path (``cli.main(["anchor", ...])``) against a
tmp journal + tmp signer config + tmp anchor record, with the same
fake WoC as tests/test_setup_stage11.py (installed at
``sealrun.broadcast._urllib_request`` — the ``anchor`` dispatch
passes no ``request_fn`` seam, so the fake sits at the choke point
the flow actually uses) and canned ceremony auth. No live network.
"""

import getpass
import json
import time

import pytest

import sealrun.broadcast as broadcast_module
import sealrun.cli as cli
from sealrun.core import append_audit_event, record_manifest_acceptance
from sealrun.signer_cli import load_config, totp_code
from test_setup_stage11 import (
    _FAUCET_TXID,
    _anchor_detail,
    _anchor_events,
    _make_anchor_fixtures,
    _make_fake_woc,
    _store_records,
)

_MAINNET_NOT_ENABLED = (
    "mainnet signing is not enabled in this build: the signer refuses "
    "mainnet, so no mainnet anchor can be signed yet."
)


@pytest.fixture(autouse=True)
def _anchor_command_test_environment(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "_setup_caller_identity", lambda: (1000, 1000))
    monkeypatch.setattr(
        cli,
        "_setup_journal_path_for_report",
        lambda: tmp_path / "journal.jsonl",
    )


def _run_anchor(
    tmp_path,
    monkeypatch,
    argv,
    *,
    fixtures,
    ctx=None,
    woc_mode="good",
    faucet_txid=_FAUCET_TXID,
):
    """Run ``cli.main(argv)`` with a fake WoC and canned ceremony auth.

    Returns (result, ctx). ``ctx`` carries the shared signing state
    across runs in one test (see test_setup_stage11: a code step is
    single-use, so a second signing uses the next TOTP step) and the
    recorded WoC calls.
    """
    ctx = ctx if ctx is not None else {"signings": 0, "woc_calls": []}
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        broadcast_module,
        "_urllib_request",
        _make_fake_woc(
            tmp_path,
            faucet_txid=faucet_txid,
            mode=woc_mode,
            calls=ctx["woc_calls"],
            store_path=tmp_path / "anchors.json",
        ),
    )

    def anchor_input(prompt):
        if prompt.startswith("Paste the faucet payout txid"):
            return faucet_txid
        if prompt.startswith("Which output (vout)"):
            return "0"
        if prompt == "Username: ":
            return fixtures["username"]
        if prompt == "TOTP code: ":
            config = load_config(fixtures["config_path"])
            code = totp_code(
                config["totp"]["secret"],
                time.time() + 31 * ctx["signings"],
                digits=config["totp"].get("digits", 6),
            )
            ctx["signings"] += 1
            return code
        raise AssertionError(f"unexpected anchor prompt: {prompt}")

    monkeypatch.setattr("builtins.input", anchor_input)
    monkeypatch.setattr(
        getpass, "getpass", lambda prompt: fixtures["password"]
    )
    return cli.main(argv), ctx


def _anchor_argv(tmp_path, fixtures, *extra):
    return [
        "anchor",
        "--journal",
        str(fixtures["journal"]),
        "--config",
        str(fixtures["config_path"]),
        "--anchor-record",
        str(tmp_path / "anchors.json"),
        *extra,
    ]


def _cmd_store_records(tmp_path):
    """Anchor-record store for the explicit ``--anchor-record`` path."""
    store = json.loads(
        (tmp_path / "anchors.json").read_text(encoding="utf-8")
    )
    return store["anchors"]


def test_anchor_command_first_anchor(tmp_path, monkeypatch, capsys):
    fixtures = _make_anchor_fixtures(tmp_path)

    result, ctx = _run_anchor(
        tmp_path,
        monkeypatch,
        _anchor_argv(
            tmp_path, fixtures, "--funding-txid", _FAUCET_TXID
        ),
        fixtures=fixtures,
    )

    assert result == 0
    output = capsys.readouterr().out
    assert len(_anchor_events(tmp_path)) == 1
    detail = _anchor_detail(tmp_path)
    assert detail["start_seq"] == 1
    assert detail["end_seq"] == 2
    assert detail["release_seq"] == 0
    assert detail["network"] == "testnet"
    txid = detail["txid"]
    assert detail["explorer_url"] == f"https://woc-ttn.bsvblockchain.tech/tx/{txid}"
    records = _cmd_store_records(tmp_path)
    assert len(records) == 1
    assert records[0]["status"] == "broadcast"
    assert records[0]["txid"] == txid
    assert records[0]["tx_hex"]
    assert f"Anchored: {txid}" in output
    assert f"Explorer: https://woc-ttn.bsvblockchain.tech/tx/{txid}" in output
    assert any(
        method == "POST" and url.endswith("/tx/raw")
        for method, url in ctx["woc_calls"]
    )


def test_anchor_command_repeat(tmp_path, monkeypatch, capsys):
    fixtures = _make_anchor_fixtures(tmp_path)
    ctx = {"signings": 0, "woc_calls": []}

    result, ctx = _run_anchor(
        tmp_path,
        monkeypatch,
        _anchor_argv(
            tmp_path, fixtures, "--funding-txid", _FAUCET_TXID
        ),
        fixtures=fixtures,
        ctx=ctx,
    )
    assert result == 0
    first_txid = _anchor_detail(tmp_path)["txid"]
    first_end = _anchor_detail(tmp_path)["end_seq"]

    # New journal content since the first anchor: with the journal
    # unchanged the last event is the anchor_broadcast event itself,
    # so the second run would report already-anchored (decision D2,
    # branch (b)) instead of anchoring again — a repeat needs
    # something new to anchor, as the wizard resume provides. The
    # note event below is that new content.
    append_audit_event(fixtures["journal"], "note", "more work")

    # Second run: no --funding-txid — the funding UTXO is the first
    # anchor's change output, derived from the stored tx_hex.
    result, ctx = _run_anchor(
        tmp_path,
        monkeypatch,
        _anchor_argv(tmp_path, fixtures),
        fixtures=fixtures,
        ctx=ctx,
    )

    assert result == 0
    assert len(_anchor_events(tmp_path)) == 2
    second_detail = _anchor_detail(tmp_path, index=1)
    assert second_detail["txid"] != first_txid
    assert second_detail["prev_txid"] == first_txid
    assert second_detail["start_seq"] == first_end + 1
    # The second range covers the anchor event itself (first_end + 1)
    # and the note event (first_end + 2).
    assert second_detail["end_seq"] == first_end + 2
    records = _cmd_store_records(tmp_path)
    assert len(records) == 2
    assert records[1]["txid"] == second_detail["txid"]
    assert records[1]["prev_txid"] == first_txid


def test_anchor_command_defaults_to_wizard_paths(
    tmp_path, monkeypatch, capsys
):
    # A wizard run through Stage 10 (Stage 11 stubbed by the shared
    # helper, as in the stage 8/9/10 files) leaves the wizard paths
    # in place; `sealrun anchor` with no flags must find them. The
    # wizard run uses the Stage 11 file's helper so the journal is a
    # valid hash-chained journal, not the stage 8/9/10 marker lines.
    from test_setup_stage11 import _full_responses, _run_stage11_setup

    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    # The Stage 11 helper drives the wizard, so it needs the same
    # journal-path fake the stage 11 file's autouse fixture installs.
    monkeypatch.setattr(
        cli,
        "_setup_journal_path",
        lambda child_uid, report=None, **kwargs: tmp_path / "journal.jsonl",
    )
    monkeypatch.setattr(cli, "launch", lambda *args, **kwargs: 0)
    result, _ = _run_stage11_setup(
        tmp_path,
        monkeypatch,
        _full_responses(artifact),
        run_stage11=False,
    )
    assert result == 0
    assert (tmp_path / "keys" / "signer-config.json").is_file()
    assert (tmp_path / "state" / "manifest.real.signed.json").is_file()
    assert (tmp_path / "keys" / "real-public.pub").is_file()
    assert not (tmp_path / "state" / "anchors.json").exists()

    # The wizard helper installed the fake WoC and the canned input
    # (faucet paste + ceremony auth); the bare `anchor` call reuses
    # them, and the journal path comes from the patched
    # _setup_journal_path_for_report (autouse fixture above).
    result = cli.main(["anchor"])

    assert result == 0
    output = capsys.readouterr().out
    assert len(_anchor_events(tmp_path)) == 1
    detail = _anchor_detail(tmp_path)
    assert detail["network"] == "testnet"
    records = _store_records(tmp_path)
    assert len(records) == 1
    assert records[0]["status"] == "broadcast"
    assert records[0]["txid"] == detail["txid"]
    assert f"Anchored: {detail['txid']}" in output


def test_anchor_command_mainnet_refuses(tmp_path, monkeypatch, capsys):
    fixtures = _make_anchor_fixtures(tmp_path)

    result, ctx = _run_anchor(
        tmp_path,
        monkeypatch,
        _anchor_argv(tmp_path, fixtures, "--network", "mainnet"),
        fixtures=fixtures,
    )

    assert result == 1
    assert _MAINNET_NOT_ENABLED in capsys.readouterr().err
    assert ctx["woc_calls"] == []
    assert not (tmp_path / "anchors.json").exists()
    assert _anchor_events(tmp_path) == []


def test_anchor_command_explicit_woc_base_needs_confirm(
    tmp_path, monkeypatch, capsys
):
    fixtures = _make_anchor_fixtures(tmp_path)

    # B2 reuse: a non-default endpoint decides the chain, not
    # --network, so it needs --confirm-mainnet even on testnet.
    result, ctx = _run_anchor(
        tmp_path,
        monkeypatch,
        _anchor_argv(
            tmp_path,
            fixtures,
            "--woc-base",
            "https://example.invalid",
            "--funding-txid",
            _FAUCET_TXID,
        ),
        fixtures=fixtures,
    )

    assert result == 1
    assert "--confirm-mainnet" in capsys.readouterr().err
    assert ctx["woc_calls"] == []
    assert not (tmp_path / "anchors.json").exists()

    # The same endpoint with --confirm-mainnet proceeds: the flag
    # unblocks, it does not merely reword the refusal.
    result, _ = _run_anchor(
        tmp_path,
        monkeypatch,
        _anchor_argv(
            tmp_path,
            fixtures,
            "--woc-base",
            "https://example.invalid",
            "--confirm-mainnet",
            "--funding-txid",
            _FAUCET_TXID,
        ),
        fixtures=fixtures,
    )

    assert result == 0
    assert len(_cmd_store_records(tmp_path)) == 1
    assert _cmd_store_records(tmp_path)[0]["status"] == "broadcast"


def test_anchor_command_missing_signer_config_refuses(
    tmp_path, monkeypatch, capsys
):
    fixtures = _make_anchor_fixtures(tmp_path)

    result, _ = _run_anchor(
        tmp_path,
        monkeypatch,
        [
            "anchor",
            "--journal",
            str(fixtures["journal"]),
            "--config",
            str(tmp_path / "keys" / "no-such-config.json"),
            "--anchor-record",
            str(tmp_path / "anchors.json"),
        ],
        fixtures=fixtures,
    )

    assert result == 1
    assert "Signer config not found" in capsys.readouterr().err
    assert not (tmp_path / "anchors.json").exists()


def test_anchor_command_funding_vout_without_txid_refuses(
    tmp_path, monkeypatch, capsys
):
    fixtures = _make_anchor_fixtures(tmp_path)

    result, ctx = _run_anchor(
        tmp_path,
        monkeypatch,
        _anchor_argv(tmp_path, fixtures, "--funding-vout", "3"),
        fixtures=fixtures,
    )

    assert result == 1
    assert "--funding-vout requires --funding-txid" in capsys.readouterr().err
    # Refused in the dispatch, before the flow: no network call, no
    # store file, no anchor event.
    assert ctx["woc_calls"] == []
    assert not (tmp_path / "anchors.json").exists()
    assert _anchor_events(tmp_path) == []

    # The same vout WITH its txid is accepted (pass-through).
    result, _ = _run_anchor(
        tmp_path,
        monkeypatch,
        _anchor_argv(
            tmp_path,
            fixtures,
            "--funding-txid",
            _FAUCET_TXID,
            "--funding-vout",
            "0",
        ),
        fixtures=fixtures,
    )

    assert result == 0
    assert len(_cmd_store_records(tmp_path)) == 1
    assert _cmd_store_records(tmp_path)[0]["status"] == "broadcast"


def test_anchor_command_unaccepted_journal_refuses_without_manifests(
    tmp_path, monkeypatch, capsys
):
    fixtures = _make_anchor_fixtures(tmp_path)
    record_manifest_acceptance(
        fixtures["journal"], 1, "demo-release", "ab" * 32
    )

    result, ctx = _run_anchor(
        tmp_path,
        monkeypatch,
        _anchor_argv(
            tmp_path, fixtures, "--funding-txid", _FAUCET_TXID
        ),
        fixtures=fixtures,
    )

    assert result == 1
    err = capsys.readouterr().err
    assert "manifest_accepted" in err
    assert "signed manifest" in err
    # Fail closed before any funding fetch, export, or broadcast.
    assert ctx["woc_calls"] == []
    assert not (tmp_path / "anchors.json").exists()
    assert _anchor_events(tmp_path) == []
