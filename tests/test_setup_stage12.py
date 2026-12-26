"""Stage 12 (guided anchoring flow) wizard tests.

Covers the summary screen after the first anchor: the full wizard
run through stages 8-11 + 12 with a fake WoC (no live network),
the already-anchored re-run (Stage 12 re-prints the existing txid
and appends nothing), the chain guard (Stage 12 does not run when
Stage 11 did not complete), and the direct-call guard (Stage 12
stops fail-closed without a completed Stage 11).

The driver here mirrors ``_run_stage11_setup`` in
tests/test_setup_stage11.py, except it restores the real
``cli._setup_stage12`` as well as the real ``cli._setup_stage11``
after calling the shared ``_set_stage8_responses`` helper (which
stubs both — see its docstring).
"""

import builtins
import time
from pathlib import Path

import pytest

import sealrun.broadcast as broadcast_module
import sealrun.cli as cli
from sealrun.core import append_audit_event, load_public_key
from sealrun.signer_cli import load_config, totp_code
from test_setup_stage11 import (
    _anchor_detail,
    _anchor_events,
    _full_responses,
    _journal_events,
    _make_fake_woc,
    _report_tail,
    _store_records,
    _FAUCET_TXID,
)
from test_setup_stage8 import _set_stage8_responses
from test_setup_wizard import (
    _run_elevated_launch_in_process,
    _set_environment,
    _setup_args,
)


@pytest.fixture(autouse=True)
def _stage12_test_environment(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "_setup_caller_identity", lambda: (1000, 1000))
    monkeypatch.setattr(
        cli,
        "_setup_journal_path",
        lambda child_uid, report=None, **kwargs: tmp_path / "journal.jsonl",
    )
    monkeypatch.setattr(cli, "launch", lambda *args, **kwargs: 0)


def _run_stage12_setup(
    tmp_path,
    monkeypatch,
    responses,
    *,
    ctx=None,
    woc_mode="good",
    faucet_txid=_FAUCET_TXID,
    faucet_vout=0,
    run_stage11=True,
    run_stage12=True,
):
    """Drive the wizard with explicit answers, through Stage 12.

    Returns (result, ctx). ``run_stage11=False`` leaves the shared
    helper's Stage 11 stub in place (stages 1-10 only, so Stage 12
    must not run either); ``run_stage12=False`` leaves the Stage 12
    stub in place.
    """
    ctx = ctx if ctx is not None else {"signings": 0, "woc_calls": []}
    _set_environment(monkeypatch)
    _run_elevated_launch_in_process(monkeypatch)
    monkeypatch.chdir(tmp_path)

    # The fake launches append real hash-chained audit events, so
    # Stage 11 reads a valid journal (unlike the stage 8/9/10
    # harness, whose "launch" marker lines are not journal JSON).
    launch_marks = {"n": 0}

    def marking_launch(root, envelope, public_key, command, **kwargs):
        journal = kwargs["journal"]
        journal.parent.mkdir(parents=True, exist_ok=True)
        launch_marks["n"] += 1
        append_audit_event(journal, "launch", f"launch {launch_marks['n']}")
        return 0

    monkeypatch.setattr(cli, "launch", marking_launch)
    real_stage11 = cli._setup_stage11
    real_stage12 = cli._setup_stage12
    _set_stage8_responses(monkeypatch, responses)
    if run_stage11:
        # The shared helper stubs Stage 11 (see its docstring); this
        # file tests the real one, so restore it.
        monkeypatch.setattr(cli, "_setup_stage11", real_stage11)
    if run_stage12:
        # Same for Stage 12.
        monkeypatch.setattr(cli, "_setup_stage12", real_stage12)
    monkeypatch.setattr(
        broadcast_module,
        "_urllib_request",
        _make_fake_woc(
            tmp_path,
            faucet_txid=faucet_txid,
            mode=woc_mode,
            calls=ctx["woc_calls"],
        ),
    )

    previous_input = builtins.input

    def stage12_input(prompt):
        if prompt.startswith("Paste the faucet payout txid"):
            return faucet_txid
        if prompt.startswith("Which output (vout)"):
            return str(faucet_vout)
        if prompt == "TOTP code: ":
            # The signing ceremony's code: the first signing uses the
            # current step; a later signing in the same test uses the
            # next step, because a code step is single-use (a replay
            # of the first step would be refused).
            config = load_config(Path("keys/signer-config.json"))
            code = totp_code(
                config["totp"]["secret"],
                time.time() + 31 * ctx["signings"],
                digits=config["totp"].get("digits", 6),
            )
            ctx["signings"] += 1
            return code
        return previous_input(prompt)

    monkeypatch.setattr("builtins.input", stage12_input)
    return (
        cli.main(_setup_args(tmp_path / "private.wif", tmp_path / "public.pub")),
        ctx,
    )


def test_stage12_full_wizard_run_shows_summary(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, ctx = _run_stage12_setup(
        tmp_path, monkeypatch, _full_responses(artifact)
    )

    assert result == 0
    output = capsys.readouterr().out
    assert "SealRun setup — 12 stages" in output
    assert "Stage 12 — Done, and what happens next" in output
    assert output.count("[✓] 12. Done, and what happens next") == 1
    assert "Self-check report: COMPLETE" in output

    # Summary screen: the real key ID, anchor address, network,
    # first anchor txid, explorer link, and disk paths — all read
    # from the report, never re-derived.
    key_id = cli._stage8_key_id(
        load_public_key(tmp_path / "keys" / "real-public.pub")
    )
    config = load_config(tmp_path / "keys" / "signer-config.json")
    anchor_address = config["anchor_address"]
    txid = _anchor_detail(tmp_path)["txid"]
    assert f"Real key ID: {key_id}" in output
    assert f"Anchor address: {anchor_address} (testnet)" in output
    assert f"First anchor: {txid}" in output
    assert f"Explorer: https://woc-ttn.bsvblockchain.tech/tx/{txid}" in output
    assert f"Journal: {tmp_path / 'journal.jsonl'} (end_seq 2)" in output
    assert "keys/real-private.wif" in output
    assert "keys/real-public.pub" in output
    assert "keys/signer-config.json" in output
    assert "state/manifest.real.signed.json" in output
    assert "state/anchors.json" in output

    # Ongoing rhythm: launch as usual, anchor again, re-seal on
    # change, docs pointer for the manual equivalents.
    assert "Launch through SealRun as usual" in output
    assert "sealrun anchor" in output
    assert "Re-seal when the model or config changes" in output
    assert "docs/using-sealrun.md" in output

    # Self-check report gains a Stage 12 line.
    assert "Stage 12: COMPLETE — summary shown; ongoing rhythm explained" in output

    # Stage 12 appends nothing: the journal still holds exactly the
    # two launches and the one anchor broadcast.
    assert [event["event_type"] for event in _journal_events(tmp_path)] == [
        "launch",
        "launch",
        "anchor_broadcast",
    ]
    assert len(_store_records(tmp_path)) == 1
    assert _store_records(tmp_path)[0]["txid"] == txid

    # User-facing copy says "key ID", never "fingerprint" — scoped
    # to the stage-12 summary itself: the stage-7/8 launch receipts
    # print a manifest-hash "Fingerprint:" line, a different,
    # pre-existing term.
    summary = output.split("Setup complete. Your real setup is anchored.", 1)[1]
    summary = summary.split("Self-check report:", 1)[0]
    assert "fingerprint" not in summary.lower()
    # No secrets in the self-check report (the TOTP secret is
    # legitimately on screen earlier, inside the one-time otpauth://
    # enrollment display).
    key_text = (tmp_path / "keys" / "anchor-private.wif").read_text(
        encoding="utf-8"
    ).strip()
    report = _report_tail(output)
    assert key_text not in report
    assert "stage8-test-password" not in report
    assert config["totp"]["secret"] not in report


def test_stage12_rerun_after_stage11_shows_existing_txid(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, ctx = _run_stage12_setup(
        tmp_path, monkeypatch, _full_responses(artifact)
    )
    assert result == 0
    txid = _anchor_detail(tmp_path)["txid"]
    journal_before = (tmp_path / "journal.jsonl").read_bytes()
    posts_before = sum(
        1
        for method, url in ctx["woc_calls"]
        if method == "POST" and url.endswith("/tx/raw")
    )
    capsys.readouterr()

    # A second pass over the same journal: Stage 11 maps the
    # already-anchored flow result to complete with the existing
    # txid, and Stage 12 then prints that same txid — it reads the
    # report, never a fresh broadcast.
    report = {
        "current_stage": "Stage 11 — first anchor",
        "stage8": {"journal": {"path": str(tmp_path / "journal.jsonl")}},
        "stage9": {
            "config_path": str(tmp_path / "keys" / "signer-config.json")
        },
        "stage10": {"network": "testnet"},
        "stage11": {},
        "stage12": {"status": "not run", "detail": "setup stopped before Stage 12"},
    }
    stop = lambda stage, detail, code=1: 1
    result = cli._setup_stage11(report, stop)
    assert result == 0
    assert report["stage11"]["status"] == "complete"
    assert report["stage11"]["txid"] == txid

    result = cli._setup_stage12(report, stop)
    assert result == 0
    assert report["stage12"]["status"] == "complete"
    output = capsys.readouterr().out
    assert f"First anchor: {txid}" in output
    assert "Stage 12 — Done, and what happens next" in output
    assert output.count("[✓] 12. Done, and what happens next") == 1
    assert (tmp_path / "journal.jsonl").read_bytes() == journal_before
    assert len(_anchor_events(tmp_path)) == 1
    assert len(_store_records(tmp_path)) == 1
    assert _store_records(tmp_path)[0]["txid"] == txid
    posts_after = sum(
        1
        for method, url in ctx["woc_calls"]
        if method == "POST" and url.endswith("/tx/raw")
    )
    assert posts_after == posts_before


def test_stage12_does_not_run_when_stage11_did_not_complete(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    # Stage 11 stubbed (stages 1-10 only), real Stage 12 restored:
    # the _setup_run guard must end the run before Stage 12.
    result, _ = _run_stage12_setup(
        tmp_path,
        monkeypatch,
        _full_responses(artifact),
        run_stage11=False,
        run_stage12=True,
    )

    assert result == 0
    output = capsys.readouterr().out
    assert "Stage 12 — Done, and what happens next" not in output
    assert "[>] 12." not in output
    assert "[✓] 12." not in output
    assert "Stage 12:" not in _report_tail(output)
    assert "Anchoring: NOT PERFORMED — this wizard run stops before anchoring" in output


@pytest.mark.parametrize(
    "stage11",
    [
        {"status": "stopped", "detail": "anchor flow stopped", "txid": None},
        {"status": "complete", "detail": "no txid recorded", "txid": None},
        {"status": "not run", "detail": "setup stopped before Stage 11", "txid": None},
    ],
)
def test_stage12_guard_stops_without_completed_stage11(
    tmp_path, monkeypatch, capsys, stage11
):
    report = {
        "current_stage": "Stage 11 — first anchor",
        "stage8": {"key_id": "0123456789abcdef", "journal": {"path": "journal.jsonl"}},
        "stage9": {"anchor_address": "tb1qexample", "config_path": "keys/signer-config.json"},
        "stage10": {"network": "testnet"},
        "stage11": stage11,
        "stage12": {"status": "not run", "detail": "setup stopped before Stage 12"},
    }

    result = cli._setup_stage12(report, lambda stage, detail, code=1: 1)

    assert result == 1
    assert report["stage12"]["status"] == "stopped"
    assert "Stage 11 did not complete" in report["stage12"]["detail"]
    output = capsys.readouterr().out
    # No summary is printed: no key ID, no anchor, no rhythm.
    assert "Real key ID:" not in output
    assert "Setup complete" not in output
    assert "sealrun anchor" not in output


def test_stage12_keep_safe_recap_lists_unrecoverable_items(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, ctx = _run_stage12_setup(
        tmp_path, monkeypatch, _full_responses(artifact)
    )

    assert result == 0
    output = capsys.readouterr().out
    txid = _anchor_detail(tmp_path)["txid"]
    assert "Keep safe — SealRun cannot recover these for you:" in output
    assert "Real private key file: keys/real-private.wif" in output
    assert "Signer username and password, and your authenticator entry." in output
    assert (
        f"First anchor link: https://woc-ttn.bsvblockchain.tech/tx/{txid}" in output
    )
