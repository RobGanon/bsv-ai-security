"""Stage 11 (guided anchoring flow) wizard tests.

Covers the first anchor after the Stage 10 funding check: the full
wizard run through stages 8-10 + 11 with a fake WoC (no live
network), the repeat anchor chaining off the first anchor's change
output, the already-anchored idempotency, the stale-head refusal,
the mainnet / funding-moved / fee-cap fail-closed stops, the
self-check report line, and the uncheckable-funding stop + resume.

The wizard passes no ``request_fn`` seam to the anchor flow, so the
fake WoC is installed at the choke point the flow actually uses:
``sealrun.broadcast._urllib_request``, which ``fetch_prev_output``
and ``post_raw_tx`` both fall back to. The fake answers
``GET .../tx/hash/{txid}`` (faucet payout, or a previous anchor's
change output parsed from the stored ``tx_hex``) and
``POST .../tx/raw`` (echoing the locally computed txid, as a real
WoC endpoint must for the broadcast to be accepted).

The launches are faked, but unlike the stage 8/9/10 harness — whose
marker lines are not valid journal JSON — the fake launch here
appends a real hash-chained audit event, so Stage 11 reads a valid
journal. Stage 11 is restored here (the shared
``_set_stage8_responses`` helper stubs it so the stage 8/9/10 files
keep testing stages 8/9/10; see its docstring).
"""

import builtins
import json
import time
from pathlib import Path

import pytest

import sealrun.broadcast as broadcast_module
import sealrun.cli as cli
from sealrun.anchor import create_anchor_payload
from sealrun.bsv import build_p2pkh_script_for_address, parse_tx, PrivKey
from sealrun.core import append_audit_event
from sealrun.signer_cli import init_signer, load_config, totp_code
from test_setup_stage8 import (
    _demo_responses,
    _set_stage8_responses,
    _stage8_responses,
)
from test_setup_stage9 import _resume_responses
from test_setup_wizard import (
    _run_elevated_launch_in_process,
    _set_environment,
    _setup_args,
)

_FAUCET_TXID = "11" * 32
_FAUCET_VALUE_SATS = 100_000
_MAINNET_NOT_ENABLED = (
    "mainnet signing is not enabled in this build: the signer refuses "
    "mainnet, so no mainnet anchor can be signed yet."
)
_PASSWORD = "correct horse battery staple"
_USERNAME = "alice"


@pytest.fixture(autouse=True)
def _stage11_test_environment(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "_setup_caller_identity", lambda: (1000, 1000))
    monkeypatch.setattr(
        cli,
        "_setup_journal_path",
        lambda child_uid, report=None, **kwargs: tmp_path / "journal.jsonl",
    )
    monkeypatch.setattr(cli, "launch", lambda *args, **kwargs: 0)


def _full_responses(artifact):
    """Answers for stages 1-9, through the Stage 9 enrollment proof."""
    return [*_demo_responses(artifact), *_stage8_responses()]


def _make_fake_woc(
    tmp_path,
    *,
    faucet_txid=_FAUCET_TXID,
    faucet_value_sats=_FAUCET_VALUE_SATS,
    mode="good",
    calls=None,
    store_path=None,
):
    """Fake WoC ``request_fn`` for the anchor flow.

    ``mode`` is "good" (faucet payout / previous change output pay to
    the anchor address), "wrong-script" (the funding output pays to
    another address), "tx-hash-500" (``/tx/hash`` fails), or
    "tx-hash-down" (``/tx/hash`` raises). Every request is recorded
    in ``calls`` as a (method, url) pair when given.
    """

    def _btc_decimal(sats):
        return f"{sats / 100_000_000:.8f}"

    other_address = PrivKey.generate().address("testnet")
    if store_path is None:
        store_path = tmp_path / "state" / "anchors.json"

    def fake_request(method, url, body):
        if calls is not None:
            calls.append((method, url))
        if method == "GET" and "/tx/hash/" in url:
            if mode == "tx-hash-500":
                return 500, b"error"
            if mode == "tx-hash-down":
                raise ConnectionError("WoC unreachable")
            txid = url.rsplit("/tx/hash/", 1)[1]
            if mode == "wrong-script":
                script_hex = build_p2pkh_script_for_address(
                    other_address, network="testnet"
                ).hex()
            else:
                anchor_address = load_config(
                    tmp_path / "keys" / "signer-config.json"
                )["anchor_address"]
                script_hex = build_p2pkh_script_for_address(
                    anchor_address, network="testnet"
                ).hex()
            if txid == faucet_txid:
                vouts = [
                    {
                        "value": _btc_decimal(faucet_value_sats),
                        "scriptPubKey": {"hex": script_hex},
                    }
                ]
            else:
                # Repeat anchor: the funding outpoint is the previous
                # anchor's change output, read from its stored tx_hex.
                store = json.loads(store_path.read_text(encoding="utf-8"))
                record = next(
                    (
                        item
                        for item in store["anchors"]
                        if item.get("txid") == txid
                    ),
                    None,
                )
                if record is None or not record.get("tx_hex"):
                    return 404, b"not found"
                prev_tx = parse_tx(bytes.fromhex(record["tx_hex"]))
                vouts = [
                    {
                        "value": _btc_decimal(out.value),
                        "scriptPubKey": {"hex": out.script.hex()},
                    }
                    for out in prev_tx.outputs
                ]
            return 200, json.dumps({"txid": txid, "vout": vouts}).encode()
        if method == "POST" and url.endswith("/tx/raw"):
            payload = json.loads(body.decode("utf-8"))
            txid = parse_tx(bytes.fromhex(payload["txhex"])).txid()
            return 200, json.dumps({"txid": txid}).encode()
        raise AssertionError(f"unexpected WoC request: {method} {url}")

    return fake_request


def _make_anchor_fixtures(tmp_path, *, username=_USERNAME, password=_PASSWORD):
    """Minimal journal + signer config for direct ``_run_anchor_flow`` calls.

    Used by the tests that exercise the flow without the wizard
    (fee cap, mainnet) and by tests/test_anchor_command.py.
    """
    journal = tmp_path / "journal.jsonl"
    append_audit_event(journal, "note", "first")
    append_audit_event(journal, "note", "second")
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    config_path = keys_dir / "signer-config.json"
    key_path = keys_dir / "anchor-private.wif"
    inputs = iter([username])
    init_signer(
        config_path,
        key_path,
        input_fn=lambda prompt: next(inputs),
        getpass_fn=lambda prompt: password,
        output_fn=lambda message: None,
    )
    config = load_config(config_path)
    return {
        "journal": journal,
        "config_path": config_path,
        "key_path": key_path,
        "config": config,
        "anchor_address": config["anchor_address"],
        "username": username,
        "password": password,
    }


def _run_stage11_setup(
    tmp_path,
    monkeypatch,
    responses,
    *,
    ctx=None,
    woc_mode="good",
    faucet_txid=_FAUCET_TXID,
    faucet_vout=0,
    run_stage11=True,
    advance_journal_before_broadcast=False,
):
    """Drive the wizard with explicit answers, through Stage 11.

    Returns (result, ctx). ``ctx`` carries the shared signing state
    across runs in one test (``signings`` counts the ceremonies so a
    second signing uses the next TOTP step — a code step is
    single-use) and the recorded WoC calls (``woc_calls``).
    ``run_stage11=False`` leaves the shared helper's Stage 11 stub
    in place (stages 1-10 only); ``advance_journal_before_broadcast``
    appends a journal event between export and broadcast, so the
    signed tx goes stale.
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
    _set_stage8_responses(monkeypatch, responses)
    if run_stage11:
        # The shared helper stubs Stage 11 (see its docstring); this
        # file tests the real one, so restore it.
        monkeypatch.setattr(cli, "_setup_stage11", real_stage11)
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
    if advance_journal_before_broadcast:
        original_broadcast_signed = cli.Publisher.broadcast_signed
        journal_path = tmp_path / "journal.jsonl"

        def advancing_broadcast(self, **kwargs):
            append_audit_event(
                journal_path, "note", "journal advanced after export"
            )
            return original_broadcast_signed(self, **kwargs)

        monkeypatch.setattr(
            cli.Publisher, "broadcast_signed", advancing_broadcast
        )

    previous_input = builtins.input

    def stage11_input(prompt):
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

    monkeypatch.setattr("builtins.input", stage11_input)
    return (
        cli.main(_setup_args(tmp_path / "private.wif", tmp_path / "public.pub")),
        ctx,
    )


def _journal_events(tmp_path):
    journal = tmp_path / "journal.jsonl"
    return [
        json.loads(line)
        for line in journal.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _anchor_events(tmp_path):
    return [
        event
        for event in _journal_events(tmp_path)
        if event["event_type"] == "anchor_broadcast"
    ]


def _anchor_detail(tmp_path, index=0):
    return json.loads(_anchor_events(tmp_path)[index]["detail"])


def _store_records(tmp_path):
    store = json.loads(
        (tmp_path / "state" / "anchors.json").read_text(encoding="utf-8")
    )
    return store["anchors"]


def _report_tail(output):
    """The self-check report: everything from its header onward."""
    marker = "Self-check report:"
    assert marker in output
    return output[output.index(marker):]


def test_stage11_first_anchor_completes(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, ctx = _run_stage11_setup(
        tmp_path, monkeypatch, _full_responses(artifact)
    )

    assert result == 0
    output = capsys.readouterr().out
    assert "Stage 11 — First anchor" in output
    assert "Self-check report: COMPLETE" in output
    assert "First anchor: the funding payment is the faucet payout to " in output
    events = _journal_events(tmp_path)
    assert [event["event_type"] for event in events] == [
        "launch",
        "launch",
        "anchor_broadcast",
    ]
    detail = _anchor_detail(tmp_path)
    assert detail["start_seq"] == 1
    assert detail["end_seq"] == 2
    assert detail["release_seq"] == 0
    assert detail["network"] == "testnet"
    txid = detail["txid"]
    assert len(txid) == 64 and all(c in "0123456789abcdef" for c in txid)
    assert detail["head_hash"] == events[1]["event_hash"]
    assert detail["explorer_url"] == f"https://woc-ttn.bsvblockchain.tech/tx/{txid}"
    records = _store_records(tmp_path)
    assert len(records) == 1
    assert records[0]["status"] == "broadcast"
    assert records[0]["txid"] == txid
    assert records[0]["tx_hex"]
    assert records[0]["head_hash"] == detail["head_hash"]
    assert records[0]["prev_txid"] == "0" * 64
    assert f"Anchored: {txid}" in output
    assert f"Explorer: https://woc-ttn.bsvblockchain.tech/tx/{txid}" in output
    assert f"Anchoring: ANCHORED — txid {txid}" in output
    assert "Anchor again later with `sealrun anchor`" in output
    assert any(
        method == "POST" and url.endswith("/tx/raw")
        for method, url in ctx["woc_calls"]
    )
    # No stage-11 marker file (D3): the store + journal are the record.
    assert not (tmp_path / "keys" / "stage11-anchor.json").exists()
    # No secrets in any record: the journal, the anchor store, or the
    # self-check report. (The TOTP secret is legitimately on screen
    # earlier, inside the one-time otpauth:// enrollment display.)
    config = load_config(tmp_path / "keys" / "signer-config.json")
    key_text = (tmp_path / "keys" / "anchor-private.wif").read_text(
        encoding="utf-8"
    ).strip()
    journal_text = (tmp_path / "journal.jsonl").read_text(encoding="utf-8")
    store_text = (tmp_path / "state" / "anchors.json").read_text(
        encoding="utf-8"
    )
    report = _report_tail(output)
    for text in (journal_text, store_text, report):
        assert key_text not in text
        assert "stage8-test-password" not in text
        assert config["totp"]["secret"] not in text


def test_stage11_repeat_anchor_chains(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    ctx = {"signings": 0, "woc_calls": []}

    result, ctx = _run_stage11_setup(
        tmp_path, monkeypatch, _full_responses(artifact), ctx=ctx
    )
    assert result == 0
    first_detail = _anchor_detail(tmp_path)
    first_txid = first_detail["txid"]
    first_end = first_detail["end_seq"]
    first_records = _store_records(tmp_path)
    assert len(first_records) == 1

    # Second run: resume everything; the funding UTXO is the first
    # anchor's change output (derived from the stored tx_hex — the
    # stage-10 marker is never consulted).
    result, ctx = _run_stage11_setup(
        tmp_path, monkeypatch, _resume_responses(artifact), ctx=ctx
    )

    assert result == 0
    output = capsys.readouterr().out
    assert "Self-check report: COMPLETE" in output
    assert len(_anchor_events(tmp_path)) == 2
    second_detail = _anchor_detail(tmp_path, index=1)
    second_txid = second_detail["txid"]
    assert second_txid != first_txid
    assert second_detail["prev_txid"] == first_txid
    # The next range starts after the first anchor's end_seq — the
    # anchor_broadcast event itself (event end_seq + 1) falls inside
    # it, so start_seq is previous end_seq + 1, not + 2.
    assert second_detail["start_seq"] == first_end + 1
    assert second_detail["end_seq"] == 5
    records = _store_records(tmp_path)
    assert len(records) == 2
    assert [record["status"] for record in records] == [
        "broadcast",
        "broadcast",
    ]
    assert records[1]["txid"] == second_txid
    assert records[1]["prev_txid"] == first_txid
    assert records[1]["start_seq"] == first_end + 1
    # The expectation chains against the signer audit log: the
    # recorded UTXO value is the first anchor's recorded change
    # value, at the change output's vout.
    first_tx = parse_tx(bytes.fromhex(first_records[0]["tx_hex"]))
    change_outs = [
        (index, out)
        for index, out in enumerate(first_tx.outputs)
        if not (out.script and out.script[0] == 0x6A)
    ]
    assert len(change_outs) == 1
    change_vout, change_out = change_outs[0]
    config = load_config(tmp_path / "keys" / "signer-config.json")
    assert config["expected_utxo"] == {
        "txid": first_txid,
        "vout": change_vout,
        "value": change_out.value,
    }
    audit = [
        json.loads(line)
        for line in (tmp_path / "keys" / "signer-audit.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    signed = [entry for entry in audit if entry.get("decision") == "signed"]
    assert len(signed) == 2
    assert signed[0]["change_value_sats"] == change_out.value
    assert signed[0]["txid"] == first_txid
    assert signed[1]["txid"] == second_txid


def test_stage11_already_anchored_head_is_idempotent(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, ctx = _run_stage11_setup(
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

    # Re-run the flow with the journal unchanged, via `sealrun anchor`.
    result = cli.main(
        [
            "anchor",
            "--journal",
            str(tmp_path / "journal.jsonl"),
            "--config",
            str(tmp_path / "keys" / "signer-config.json"),
            "--anchor-record",
            str(tmp_path / "state" / "anchors.json"),
        ]
    )

    assert result == 0
    output = capsys.readouterr()
    assert f"journal head already anchored as {txid}" in output.out
    assert "nothing built, nothing appended" in output.out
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


def test_stage11_forged_broadcast_record_refuses(tmp_path):
    fixtures = _make_anchor_fixtures(tmp_path)
    honest = create_anchor_payload(
        fixtures["journal"],
        start_seq=1,
        prev_txid="0" * 64,
    )
    # Payload off by one hex digit from the honest payload: a
    # plausible txid, but a payload the journal does not reproduce.
    tampered_payload = honest["payload_hex"][:-1] + (
        "0" if honest["payload_hex"][-1] != "0" else "1"
    )
    forged = [
        # Wrong txid and wrong payload: the lazy forgery.
        ("11" * 32, "00" * 84),
        # Plausible txid, tampered payload.
        ("22" * 32, tampered_payload),
        # Not even a txid, wrong payload.
        ("not-a-txid", "00" * 84),
    ]
    for forged_txid, forged_payload_hex in forged:
        record = {
            "status": "broadcast",
            "head_hash": honest["head_hash"],
            "txid": forged_txid,
            "payload_hex": forged_payload_hex,
            "start_seq": 1,
            "end_seq": 2,
            "release_seq": 0,
            "prev_txid": "0" * 64,
            "tx_hex": None,
        }
        (tmp_path / "anchors.json").write_text(
            json.dumps({"anchors": [record]}), encoding="utf-8"
        )
        calls = []

        def recording_request(method, url, body):
            calls.append((method, url))
            raise AssertionError(
                "a forged record must stop before any network call"
            )

        result = cli._run_anchor_flow(
            journal=fixtures["journal"],
            signer_config=fixtures["config_path"],
            anchor_record=tmp_path / "anchors.json",
            manifest_paths=[],
            public_key_path=None,
            network="testnet",
            fee_sats=500,
            funding_txid=_FAUCET_TXID,
            request_fn=recording_request,
        )

        assert result["status"] == "stopped"
        assert "inconsistent with the journal" in result["detail"]
        assert "already anchored" not in result["detail"]
        assert result["txid"] is None
        assert calls == []
        # Nothing was appended to the journal, and the forged record
        # was left untouched (not believed, not overwritten).
        assert _anchor_events(tmp_path) == []
        store = json.loads(
            (tmp_path / "anchors.json").read_text(encoding="utf-8")
        )
        assert store["anchors"] == [record]


def test_stage11_wizard_rerun_reports_already_anchored(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, ctx = _run_stage11_setup(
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

    # A second wizard pass over the same journal: stage 11 maps the
    # already-anchored flow result to complete with the existing txid
    # (reviewer L2 gap i — previously exercised only via `sealrun
    # anchor`, never through _setup_stage11).
    report = {
        "current_stage": "Stage 11 — first anchor",
        "stage8": {"journal": {"path": str(tmp_path / "journal.jsonl")}},
        "stage9": {
            "config_path": str(tmp_path / "keys" / "signer-config.json")
        },
        "stage10": {"network": "testnet"},
        "stage11": {},
    }
    result = cli._setup_stage11(report, lambda stage, detail, code=1: 1)

    assert result == 0
    assert report["stage11"]["status"] == "complete"
    assert report["stage11"]["txid"] == txid
    assert report["stage11"]["network"] == "testnet"
    output = capsys.readouterr().out
    assert f"journal head already anchored as {txid}" in output
    assert "nothing built, nothing appended" in output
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

    # Branch (a) with an honest record: drop the anchor_broadcast
    # event from the journal (removing the last event leaves a valid
    # hash chain), so the head is the anchored head again and the
    # store record — not the journal event — is what the flow must
    # re-derive and believe. The M1 re-derivation must still accept
    # the genuine record.
    journal_path = tmp_path / "journal.jsonl"
    journal_lines = journal_path.read_text(encoding="utf-8").splitlines()
    assert len(journal_lines) == 3
    journal_path.write_text(
        "\n".join(journal_lines[:2]) + "\n", encoding="utf-8"
    )
    report2 = {
        "current_stage": "Stage 11 — first anchor",
        "stage8": {"journal": {"path": str(journal_path)}},
        "stage9": {
            "config_path": str(tmp_path / "keys" / "signer-config.json")
        },
        "stage10": {"network": "testnet"},
        "stage11": {},
    }
    result = cli._setup_stage11(report2, lambda stage, detail, code=1: 1)

    assert result == 0
    assert report2["stage11"]["status"] == "complete"
    assert report2["stage11"]["txid"] == txid
    assert len(_store_records(tmp_path)) == 1
    assert _store_records(tmp_path)[0]["txid"] == txid


def test_stage11_dust_absorbed_fee_over_cap_refuses_before_export(tmp_path):
    fixtures = _make_anchor_fixtures(tmp_path)
    calls = []
    fake = _make_fake_woc(
        tmp_path,
        faucet_value_sats=2_500,
        mode="good",
        calls=calls,
        store_path=tmp_path / "anchors.json",
    )

    # --fee-sats 2000 with 2,500 sats of funding: the nominal fee
    # passes the cap check, but the 500-sat remainder is below dust
    # and absorbed, so the real (effective) fee is 2,500 sats.
    result = cli._run_anchor_flow(
        journal=fixtures["journal"],
        signer_config=fixtures["config_path"],
        anchor_record=tmp_path / "anchors.json",
        manifest_paths=[],
        public_key_path=None,
        network="testnet",
        fee_sats=2000,
        funding_txid=_FAUCET_TXID,
        request_fn=fake,
    )

    assert result["status"] == "stopped"
    assert "effective fee 2,500 sats" in result["detail"]
    assert "exceeds the effective anchor fee cap" in result["detail"]
    assert result["txid"] is None
    # Refused after the funding fetch but before export: no store
    # file, no expectation recorded, no broadcast attempt.
    assert not (tmp_path / "anchors.json").exists()
    config = load_config(fixtures["config_path"])
    assert config["expected_prev_txid"] is None
    assert config["expected_utxo"] is None
    assert config["expected_payload_hex"] is None
    assert any(
        method == "GET" and "/tx/hash/" in url for method, url in calls
    )
    assert not any(
        method == "POST" and url.endswith("/tx/raw")
        for method, url in calls
    )


def test_stage11_fee_line_shows_effective_fee_when_change_is_dust(tmp_path):
    fixtures = _make_anchor_fixtures(tmp_path)
    fake = _make_fake_woc(
        tmp_path,
        faucet_value_sats=1_000,
        mode="good",
        store_path=tmp_path / "anchors.json",
    )
    lines = []

    def signing_input(prompt):
        if prompt.startswith("Paste the faucet payout txid"):
            return _FAUCET_TXID
        if prompt.startswith("Which output (vout)"):
            return "0"
        if prompt == "Username: ":
            return fixtures["username"]
        if prompt == "TOTP code: ":
            config = load_config(fixtures["config_path"])
            return totp_code(
                config["totp"]["secret"],
                time.time(),
                digits=config["totp"].get("digits", 6),
            )
        raise AssertionError(f"unexpected prompt: {prompt}")

    # Funding 1,000 sats, fee 500: change 500 < dust 546, so the real
    # fee is the whole 1,000 sats — the Fee line must say so, and the
    # anchor still completes (1,000 <= cap 2,000).
    result = cli._run_anchor_flow(
        journal=fixtures["journal"],
        signer_config=fixtures["config_path"],
        anchor_record=tmp_path / "anchors.json",
        manifest_paths=[],
        public_key_path=None,
        network="testnet",
        fee_sats=500,
        funding_txid=_FAUCET_TXID,
        request_fn=fake,
        input_fn=signing_input,
        getpass_fn=lambda prompt: fixtures["password"],
        output_fn=lines.append,
    )

    assert result["status"] == "anchored"
    assert result["txid"] is not None
    assert "  Fee: 1,000 sats (cap 2,000 sats)" in lines
    assert "  Fee: 500 sats" not in lines


def test_stage11_head_advanced_after_expect_refuses_stale(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, _ = _run_stage11_setup(
        tmp_path,
        monkeypatch,
        _full_responses(artifact),
        advance_journal_before_broadcast=True,
    )

    assert result == 1
    output = capsys.readouterr()
    assert "Self-check report: STOPPED at Stage 11 — first anchor" in output.out
    assert "broadcast failed" in output.err
    assert "Anchored:" not in output.out
    # The journal advanced (the extra event is there), but no anchor
    # was claimed for it: nothing broadcast, and the anchor for the
    # current head is still pending, so re-running retries it. The
    # prepared record for the pre-advance head is superseded —
    # pre-existing publisher behaviour (build_checkpoint supersedes a
    # stale pending record when it creates the checkpoint for the
    # advanced head).
    assert [event["event_type"] for event in _journal_events(tmp_path)][
        -1
    ] == "note"
    assert _anchor_events(tmp_path) == []
    records = _store_records(tmp_path)
    assert records
    assert all(record["status"] != "broadcast" for record in records)
    assert records[-1]["status"] == "pending"


def test_stage11_mainnet_refuses(tmp_path):
    fixtures = _make_anchor_fixtures(tmp_path)
    calls = []

    def recording_request(method, url, body):
        calls.append((method, url))
        raise AssertionError("no network call may happen for mainnet")

    result = cli._run_anchor_flow(
        journal=fixtures["journal"],
        signer_config=fixtures["config_path"],
        anchor_record=tmp_path / "anchors.json",
        manifest_paths=[],
        public_key_path=None,
        network="mainnet",
        request_fn=recording_request,
    )

    assert result["status"] == "stopped"
    assert result["detail"] == _MAINNET_NOT_ENABLED
    assert result["txid"] is None
    assert calls == []
    assert not (tmp_path / "anchors.json").exists()


def test_stage11_funding_moved_refuses(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, _ = _run_stage11_setup(
        tmp_path, monkeypatch, _full_responses(artifact), woc_mode="wrong-script"
    )

    assert result == 1
    output = capsys.readouterr()
    assert "Self-check report: STOPPED at Stage 11 — first anchor" in output.out
    assert "does not pay to the anchor address" in output.err
    # No anchor, no ceremony: no record was created, no expectation
    # was recorded, and the signer audit log was never started.
    assert not (tmp_path / "state" / "anchors.json").exists()
    assert _anchor_events(tmp_path) == []
    config = load_config(tmp_path / "keys" / "signer-config.json")
    assert config["expected_prev_txid"] is None
    assert config["expected_utxo"] is None
    assert config["expected_payload_hex"] is None
    assert not (tmp_path / "keys" / "signer-audit.jsonl").exists()


def test_stage11_fee_above_signer_cap_refuses_before_export(tmp_path):
    fixtures = _make_anchor_fixtures(tmp_path)
    calls = []

    def recording_request(method, url, body):
        calls.append((method, url))
        raise AssertionError("no network call may happen above the fee cap")

    result = cli._run_anchor_flow(
        journal=fixtures["journal"],
        signer_config=fixtures["config_path"],
        anchor_record=tmp_path / "anchors.json",
        manifest_paths=[],
        public_key_path=None,
        network="testnet",
        fee_sats=2001,
        request_fn=recording_request,
    )

    assert result["status"] == "stopped"
    assert "exceeds the effective anchor fee cap" in result["detail"]
    assert "2,000" in result["detail"]
    assert result["txid"] is None
    assert calls == []
    assert not (tmp_path / "anchors.json").exists()


def test_stage11_report_line_names_txid(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, _ = _run_stage11_setup(
        tmp_path, monkeypatch, _full_responses(artifact)
    )

    assert result == 0
    output = capsys.readouterr().out
    txid = _anchor_detail(tmp_path)["txid"]
    assert "Self-check report: COMPLETE" in output
    assert f"Anchoring: ANCHORED — txid {txid} (testnet); explorer " in output
    assert f"https://woc-ttn.bsvblockchain.tech/tx/{txid}" in output
    assert f"journal {tmp_path / 'journal.jsonl'} end_seq 2" in output

    # A run stopped before Stage 11 keeps the "stops before
    # anchoring" line: the fork stop ends at the demo. It runs in its
    # own directory (with its own journal path) so it cannot touch
    # the anchored journal above.
    fork_dir = tmp_path / "fork"
    fork_dir.mkdir()
    fork_artifact = fork_dir / "artifact.txt"
    fork_artifact.write_text("demo", encoding="utf-8")
    monkeypatch.setattr(
        cli,
        "_setup_journal_path",
        lambda child_uid, report=None, **kwargs: fork_dir / "journal.jsonl",
    )
    result, _ = _run_stage11_setup(
        fork_dir, monkeypatch, [*_demo_responses(fork_artifact), "2"]
    )

    assert result == 0
    output = capsys.readouterr().out
    assert "Stage 11:" not in output
    assert (
        "Anchoring: NOT PERFORMED — this wizard run stops before "
        "anchoring; the first anchor is a separate step, see "
        "docs/guided-anchoring-flow.md"
    ) in output


def test_stage11_uncheckable_funding_stops_resumable(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    ctx = {"signings": 0, "woc_calls": []}

    # Run 1: WoC /tx/hash fails, so the funding outpoint cannot be
    # verified — stop, with nothing recorded as funded/anchored.
    result, ctx = _run_stage11_setup(
        tmp_path,
        monkeypatch,
        _full_responses(artifact),
        ctx=ctx,
        woc_mode="tx-hash-500",
    )

    assert result == 1
    output = capsys.readouterr()
    assert "Self-check report: STOPPED at Stage 11 — first anchor" in output.out
    assert "cannot verify the funding output on chain" in output.err
    assert _anchor_events(tmp_path) == []
    assert not (tmp_path / "state" / "anchors.json").exists()

    # Run 2: same run resumed with a working WoC — it anchors.
    result, ctx = _run_stage11_setup(
        tmp_path, monkeypatch, _resume_responses(artifact), ctx=ctx
    )

    assert result == 0
    output = capsys.readouterr().out
    assert "Self-check report: COMPLETE" in output
    assert len(_anchor_events(tmp_path)) == 1
    assert len(_store_records(tmp_path)) == 1
    assert _store_records(tmp_path)[0]["status"] == "broadcast"


def test_stage11_save_this_alert_names_anchor_txid_and_explorer(
    tmp_path, monkeypatch, capsys
):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, ctx = _run_stage11_setup(
        tmp_path, monkeypatch, _full_responses(artifact)
    )

    assert result == 0
    output = capsys.readouterr().out
    txid = _anchor_detail(tmp_path)["txid"]
    assert "SAVE THIS — your first anchor" in output
    assert (
        "keep this link with your setup notes: "
        f"https://woc-ttn.bsvblockchain.tech/tx/{txid}"
    ) in output
    assert "public proof your journal head is on chain" in output
