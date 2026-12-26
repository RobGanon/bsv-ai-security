"""Stage 10 (guided anchoring flow) wizard tests.

Covers the network choice and funding check after the Stage 9 signer
config: the testnet default with the TTN faucet path, the mainnet stop
(mainnet signing is not enabled in this build, so no mainnet funding
is collected), the funding wait (check-again / stop), the no-funds and
uncheckable-balance fail-closed stops, resume (funded addresses are
re-checked on resume, unfunded ones resume at the funding wait), and
the fork-stop skip. When the balance lookup does not answer, the wait
also offers an out-of-band confirmation in the Teratestnet explorer:
the stage proceeds only on the user's explicit confirmation, recorded
with its source, and a lookup failure with no confirmation still
stops. Drives cli.main(argv) in-process with canned input, like
tests/test_setup_stage8.py and tests/test_setup_stage9.py.
The chain lookup is always mocked — no live network.
"""

import builtins
import json
from pathlib import Path

import pytest

import sealrun.cli as cli
from sealrun.bsv import PrivKey
from sealrun.signer_cli import load_config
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

_FAUCET_URL = "https://faucet-ttn.bsvblockchain.tech"


@pytest.fixture(autouse=True)
def _stage10_test_environment(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "_setup_caller_identity", lambda: (1000, 1000))
    monkeypatch.setattr(
        cli,
        "_setup_journal_path",
        lambda child_uid, report=None, **kwargs: tmp_path / "journal.jsonl",
    )
    monkeypatch.setattr(cli, "launch", lambda *args, **kwargs: 0)


def _run_stage10_setup(
    tmp_path,
    monkeypatch,
    responses,
    *,
    stage10_network="1",
    stage10_balance=100_000,
    stage10_wait="s",
    stage10_confirm="MAINNET",
    stage10_oob_confirm="y",
    stage10_oob_txid="",
    balance_fn=None,
):
    """Drive the wizard with explicit answers, plus Stage 10 prompts.

    Returns (result, seen, calls). ``seen`` records the Stage 10
    prompts the run hit ("network", "confirm", "wait"); ``calls``
    records the (address, network) pairs the balance check was asked
    about. ``stage10_balance`` is sats (an int), None for an
    uncheckable balance, or a list of those in check order.
    ``balance_fn`` replaces the balance check outright.
    ``stage10_oob_confirm`` / ``stage10_oob_txid`` answer the
    out-of-band explorer confirmation prompts, offered only when the
    balance lookup does not answer.
    """
    _set_environment(monkeypatch)
    _run_elevated_launch_in_process(monkeypatch)
    monkeypatch.chdir(tmp_path)

    # The launches are faked, but they still write a marker line into
    # the journal, so the journal file exists with real content.
    def marking_launch(root, envelope, public_key, command, **kwargs):
        journal = kwargs["journal"]
        journal.parent.mkdir(parents=True, exist_ok=True)
        with journal.open("a", encoding="utf-8") as handle:
            handle.write("launch\n")
        return 0

    monkeypatch.setattr(cli, "launch", marking_launch)
    _set_stage8_responses(
        monkeypatch,
        responses,
        stage10_network=stage10_network,
        stage10_balance=(
            stage10_balance
            if not isinstance(stage10_balance, list)
            else 100_000
        ),
        stage10_wait=stage10_wait,
        stage10_confirm=stage10_confirm,
    )
    seen = {"network": [], "confirm": [], "wait": []}
    calls = []
    if isinstance(stage10_balance, list):
        queue = list(stage10_balance)
        last = {"value": queue[-1] if queue else None}

        def sequenced_balance(address, network, **kwargs):
            calls.append((address, network))
            if queue:
                last["value"] = queue.pop(0)
            return last["value"]

        monkeypatch.setattr(cli, "_stage10_address_balance", sequenced_balance)
    elif balance_fn is not None:

        def recording_balance(address, network, **kwargs):
            calls.append((address, network))
            return balance_fn(address, network)

        monkeypatch.setattr(cli, "_stage10_address_balance", recording_balance)
    else:
        previous_balance = cli._stage10_address_balance

        def recording_balance(address, network, **kwargs):
            calls.append((address, network))
            return previous_balance(address, network, **kwargs)

        monkeypatch.setattr(cli, "_stage10_address_balance", recording_balance)

    previous_input = builtins.input

    def recording_input(prompt):
        if prompt.startswith("Choose a network"):
            seen["network"].append(prompt)
        elif prompt.startswith("Type MAINNET"):
            seen["confirm"].append(prompt)
        elif prompt.startswith("Check the balance again"):
            seen["wait"].append(prompt)
        elif prompt.startswith("Did you confirm the funding in the explorer"):
            return stage10_oob_confirm
        elif prompt.startswith("Paste the funding txid"):
            return stage10_oob_txid
        return previous_input(prompt)

    monkeypatch.setattr("builtins.input", recording_input)
    return (
        cli.main(_setup_args(tmp_path / "private.wif", tmp_path / "public.pub")),
        seen,
        calls,
    )


def _full_responses(artifact):
    """Answers for stages 1-9, through the Stage 9 enrollment proof."""
    return [*_demo_responses(artifact), *_stage8_responses()]


def _anchor_address(tmp_path):
    return load_config(tmp_path / "keys" / "signer-config.json")[
        "anchor_address"
    ]


def test_stage10_testnet_funded_completes(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, seen, calls = _run_stage10_setup(
        tmp_path, monkeypatch, _full_responses(artifact)
    )

    assert result == 0
    assert seen["network"] == ["Choose a network [1/2, Enter=testnet]: "]
    assert seen["confirm"] == []
    assert seen["wait"] == []
    address = _anchor_address(tmp_path)
    assert calls == [(address, "testnet")]
    output = capsys.readouterr().out
    assert "Stage 10 — Network choice and funding" in output
    assert f"Anchor address (Teratestnet): {address}" in output
    assert _FAUCET_URL in output
    assert "Claim 100,000 Teratestnet sats" in output
    assert "Funded: 100,000 sats visible" in output
    assert "Stage 10: COMPLETE" in output
    assert (
        f"network testnet; anchor address {address}; funded: yes; "
        "balance: 100,000 sats"
    ) in output
    marker = json.loads(
        (tmp_path / "keys" / "stage10-funding.json").read_text(encoding="utf-8")
    )
    assert marker == {
        "network": "testnet",
        "anchor_address": address,
        "funding_address": address,
        "funded": True,
        "balance_sats": 100_000,
        "funding_source": "lookup",
        "funding_txid": None,
    }


def test_stage10_mainnet_stops_signing_not_enabled(
    tmp_path, monkeypatch, capsys
):
    # B6: mainnet signing is not enabled in this build — the signer
    # refuses mainnet unconditionally — so choosing mainnet stops the
    # stage with that stated, before any funding is asked for, and
    # nothing is recorded.
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, seen, calls = _run_stage10_setup(
        tmp_path,
        monkeypatch,
        _full_responses(artifact),
        stage10_network="2",
        stage10_balance=10_000,
    )

    assert result == 1
    assert len(seen["network"]) == 1
    assert seen["confirm"] == []
    assert calls == []
    output = capsys.readouterr()
    assert "mainnet signing is not enabled" in output.err
    assert "Self-check report: STOPPED at Stage 10" in output.out
    assert "Stage 10: STOPPED" in output.out
    assert "funding NOT CHECKED" in output.out
    assert "Funded:" not in output.out
    # Nothing was recorded: a later run must choose again.
    assert not (tmp_path / "keys" / "stage10-funding.json").exists()


def test_stage10_no_funds_stops_and_resumes(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    # Run 1: nothing at the address yet; stop at the funding wait.
    result, seen, calls = _run_stage10_setup(
        tmp_path,
        monkeypatch,
        _full_responses(artifact),
        stage10_balance=0,
        stage10_wait="s",
    )

    assert result == 1
    assert len(seen["network"]) == 1
    assert len(seen["wait"]) == 1
    # The lookup answered (0 sats), so the wait offers check-again /
    # stop only — there is no out-of-band option to offer when the
    # balance is known.
    assert seen["wait"] == [
        "Check the balance again, or stop here and resume later? [c/s]: "
    ]
    address = _anchor_address(tmp_path)
    assert calls == [(address, "testnet")]
    output = capsys.readouterr()
    assert "Balance at" in output.out
    assert "not funded yet (need at least 500)" in output.out
    assert "funding was not confirmed; resume by re-running setup" in output.err
    assert "Stage 10: STOPPED" in output.out
    assert "funded: no; balance: 0 sats" in output.out
    marker = json.loads(
        (tmp_path / "keys" / "stage10-funding.json").read_text(encoding="utf-8")
    )
    assert marker == {
        "network": "testnet",
        "anchor_address": address,
        "funding_address": address,
        "funded": False,
        "balance_sats": None,
        "funding_source": "lookup",
        "funding_txid": None,
    }

    # Run 2: funds claimed since; resume skips the network choice and
    # goes straight to the funding wait for the recorded network.
    result, seen, calls = _run_stage10_setup(
        tmp_path, monkeypatch, _resume_responses(artifact)
    )

    assert result == 0
    assert seen["network"] == []
    assert seen["confirm"] == []
    assert seen["wait"] == []
    assert calls == [(address, "testnet")]
    output = capsys.readouterr().out
    assert "Resuming Stage 10: testnet funding" in output
    assert "Funded: 100,000 sats visible" in output
    assert "Stage 10: COMPLETE" in output
    marker = json.loads(
        (tmp_path / "keys" / "stage10-funding.json").read_text(encoding="utf-8")
    )
    assert marker["funded"] is True
    assert marker["balance_sats"] == 100_000


def test_stage10_unknown_balance_is_not_zero(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, seen, calls = _run_stage10_setup(
        tmp_path,
        monkeypatch,
        _full_responses(artifact),
        stage10_balance=None,
        stage10_wait="s",
    )

    assert result == 1
    assert len(seen["wait"]) == 1
    # The lookup did not answer, so the wait offers the out-of-band
    # confirmation as well as check-again / stop.
    assert seen["wait"] == [
        "Check the balance again, confirm in the explorer, "
        "or stop here and resume later? [c/o/s]: "
    ]
    assert len(calls) == 1
    output = capsys.readouterr()
    assert "Could not check the balance" in output.out
    assert "does not guess" in output.out
    # B10: the failure message points at the explorer so the user can
    # confirm funding out-of-band instead of looping on a dead lookup.
    assert "woc-ttn.bsvblockchain.tech/address/" in output.out
    assert "Funded:" not in output.out
    assert "Stage 10: STOPPED" in output.out
    assert "funded: no; balance: unknown" in output.out
    marker = json.loads(
        (tmp_path / "keys" / "stage10-funding.json").read_text(encoding="utf-8")
    )
    assert marker["funded"] is False


def test_stage10_unknown_then_recheck_funds(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, seen, calls = _run_stage10_setup(
        tmp_path,
        monkeypatch,
        _full_responses(artifact),
        stage10_balance=[None, 100_000],
        stage10_wait="c",
    )

    assert result == 0
    assert len(seen["wait"]) == 1
    assert len(calls) == 2
    output = capsys.readouterr().out
    assert output.count("Could not check the balance") == 1
    assert "Funded: 100,000 sats visible" in output
    assert "Stage 10: COMPLETE" in output


def test_stage10_lookup_failure_out_of_band_confirms_with_txid(
    tmp_path, monkeypatch, capsys
):
    # The WoC-TTN address index is down (HTTP 500 on the balance
    # endpoints) while the explorer still answers: the funding wait
    # offers the out-of-band confirmation, the user confirms in the
    # explorer and pastes the funding txid, and the stage completes
    # with the source recorded — distinguishable in the record and
    # in the self-check report from a lookup confirmation.
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    txid = "ab" * 32

    result, seen, calls = _run_stage10_setup(
        tmp_path,
        monkeypatch,
        _full_responses(artifact),
        stage10_balance=None,
        stage10_wait="o",
        stage10_oob_confirm="y",
        stage10_oob_txid=txid,
    )

    assert result == 0
    assert seen["wait"] == [
        "Check the balance again, confirm in the explorer, "
        "or stop here and resume later? [c/o/s]: "
    ]
    assert len(calls) == 1
    address = _anchor_address(tmp_path)
    output = capsys.readouterr().out
    # The input() prompts themselves are not printed under the test
    # harness (input is monkeypatched); the helper's printed
    # instruction is what shows the out-of-band path ran.
    assert "Open the Teratestnet explorer link above" in output
    assert "woc-ttn.bsvblockchain.tech/address/" in output
    # The instruction names the faucet payout as the verification
    # path: the explorer's balance display is unreadable while the
    # TTN address index is down (observed 2026-12-15).
    assert "faucet payout" in output
    assert "Funded:" not in output
    assert "Stage 10: COMPLETE" in output
    assert (
        f"network testnet; anchor address {address}; "
        "funded: yes (explorer-confirmed); balance: unknown"
    ) in output
    assert (
        "testnet funding confirmed out-of-band via explorer at "
        f"{address}; funding txid {txid}"
    ) in output
    marker = json.loads(
        (tmp_path / "keys" / "stage10-funding.json").read_text(encoding="utf-8")
    )
    assert marker == {
        "network": "testnet",
        "anchor_address": address,
        "funding_address": address,
        "funded": True,
        "balance_sats": None,
        "funding_source": "explorer",
        "funding_txid": txid,
    }


def test_stage10_lookup_failure_out_of_band_confirms_without_txid(
    tmp_path, monkeypatch, capsys
):
    # The txid is optional: skipping it still completes, with no
    # txid recorded.
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, seen, calls = _run_stage10_setup(
        tmp_path,
        monkeypatch,
        _full_responses(artifact),
        stage10_balance=None,
        stage10_wait="o",
        stage10_oob_confirm="yes",
        stage10_oob_txid="",
    )

    assert result == 0
    assert len(seen["wait"]) == 1
    assert len(calls) == 1
    address = _anchor_address(tmp_path)
    output = capsys.readouterr().out
    assert "Stage 10: COMPLETE" in output
    assert "funded: yes (explorer-confirmed); balance: unknown" in output
    assert "funding txid" not in output
    marker = json.loads(
        (tmp_path / "keys" / "stage10-funding.json").read_text(encoding="utf-8")
    )
    assert marker["funded"] is True
    assert marker["funding_source"] == "explorer"
    assert marker["funding_txid"] is None
    assert marker["balance_sats"] is None


def test_stage10_lookup_failure_out_of_band_bad_txid_not_recorded(
    tmp_path, monkeypatch, capsys
):
    # A pasted value that does not look like a txid (64 hex chars)
    # is not recorded — but the explicit funding confirmation still
    # stands, so the stage completes without it.
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, _, _ = _run_stage10_setup(
        tmp_path,
        monkeypatch,
        _full_responses(artifact),
        stage10_balance=None,
        stage10_wait="o",
        stage10_oob_confirm="y",
        stage10_oob_txid="not-a-txid",
    )

    assert result == 0
    output = capsys.readouterr().out
    assert "does not look like a txid" in output
    assert "Stage 10: COMPLETE" in output
    marker = json.loads(
        (tmp_path / "keys" / "stage10-funding.json").read_text(encoding="utf-8")
    )
    assert marker["funded"] is True
    assert marker["funding_source"] == "explorer"
    assert marker["funding_txid"] is None


def test_stage10_lookup_failure_out_of_band_no_confirmation_stops(
    tmp_path, monkeypatch, capsys
):
    # Fail-closed: the lookup failed and the user did not confirm in
    # the explorer, so the stage stops — the failed lookup alone
    # never counts as funded.
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, seen, calls = _run_stage10_setup(
        tmp_path,
        monkeypatch,
        _full_responses(artifact),
        stage10_balance=None,
        stage10_wait="o",
        stage10_oob_confirm="n",
    )

    assert result == 1
    assert len(seen["wait"]) == 1
    assert len(calls) == 1
    output = capsys.readouterr()
    assert "Funding not confirmed in the explorer" in output.out
    assert "funding was not confirmed in the explorer" in output.err
    assert "Funded:" not in output.out
    assert "Stage 10: STOPPED" in output.out
    assert "funded: no; balance: unknown" in output.out
    marker = json.loads(
        (tmp_path / "keys" / "stage10-funding.json").read_text(encoding="utf-8")
    )
    assert marker["funded"] is False
    assert marker["funding_source"] == "lookup"


def test_stage10_funding_record_rejects_bad_source_and_txid(tmp_path):
    # The funding record validator refuses a record whose
    # confirmation source or txid is malformed, and accepts a
    # well-formed explorer-confirmed record (and a pre-change record
    # with neither key, which reads as a lookup confirmation).
    address = PrivKey.generate().address("testnet")
    marker = tmp_path / "stage10-funding.json"

    base = {
        "network": "testnet",
        "anchor_address": address,
        "funding_address": address,
        "funded": True,
        "balance_sats": None,
    }
    marker.write_text(json.dumps(base), encoding="utf-8")
    record = cli._stage10_funding_record(marker, address)
    assert record is not None
    assert record.get("funding_source", "lookup") == "lookup"

    marker.write_text(
        json.dumps(
            {
                **base,
                "funding_source": "explorer",
                "funding_txid": "ab" * 32,
            }
        ),
        encoding="utf-8",
    )
    record = cli._stage10_funding_record(marker, address)
    assert record is not None
    assert record["funding_source"] == "explorer"
    assert record["funding_txid"] == "ab" * 32

    marker.write_text(
        json.dumps({**base, "funding_source": "carrier-pigeon"}),
        encoding="utf-8",
    )
    assert cli._stage10_funding_record(marker, address) is None

    marker.write_text(
        json.dumps({**base, "funding_txid": 12345}),
        encoding="utf-8",
    )
    assert cli._stage10_funding_record(marker, address) is None


def test_stage10_resume_funded_rechecks_balance(tmp_path, monkeypatch, capsys):
    # B7: a funded record is a resume hint, not a verdict. Resume
    # re-checks the balance: still funded completes, spent/moved funds
    # return to the funding wait, an uncheckable balance stops.
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    result, _, _ = _run_stage10_setup(
        tmp_path, monkeypatch, _full_responses(artifact)
    )
    assert result == 0
    address = _anchor_address(tmp_path)
    marker = tmp_path / "keys" / "stage10-funding.json"
    # Each sub-case below resumes from a FUNDED record. The
    # funds-moved run rewrites the marker to funded=False on its way
    # out, so restore the funded record before each resume run —
    # otherwise the later cases would enter the ordinary funding wait
    # instead of the funded-record re-check they mean to exercise.
    funded_marker = marker.read_bytes()

    # Still funded: one re-check, completes.
    result, seen, calls = _run_stage10_setup(
        tmp_path,
        monkeypatch,
        _resume_responses(artifact),
        balance_fn=lambda address, network: 100_000,
    )
    assert result == 0
    assert seen["network"] == []
    assert seen["confirm"] == []
    assert seen["wait"] == []
    assert calls == [(address, "testnet")]
    output = capsys.readouterr().out
    assert "Anchor funding re-checked" in output
    assert "Stage 10: COMPLETE" in output
    # The resumed completion also names the manual next step (B8):
    # a resumed run is a complete run, not a silent one.
    assert "What happens next" in output

    # Funds moved since: back to the funding wait, then stop.
    marker.write_bytes(funded_marker)
    result, seen, calls = _run_stage10_setup(
        tmp_path,
        monkeypatch,
        _resume_responses(artifact),
        balance_fn=lambda address, network: 0,
        stage10_wait="s",
    )
    assert result == 1
    assert seen["network"] == []
    # Two lookups: the funded-record re-check, then the funding
    # wait's own check before it asks check-again/stop.
    assert calls == [(address, "testnet"), (address, "testnet")]
    output = capsys.readouterr()
    assert "below the 500-sat minimum" in output.out
    assert "Stage 10: STOPPED" in output.out

    # Balance uncheckable: stop, do not trust the record.
    marker.write_bytes(funded_marker)
    result, seen, calls = _run_stage10_setup(
        tmp_path,
        monkeypatch,
        _resume_responses(artifact),
        balance_fn=lambda address, network: None,
    )
    assert result == 1
    assert calls == [(address, "testnet")]
    output = capsys.readouterr()
    assert "could not be re-checked" in output.err
    # B10 on the resume path too: the dead lookup still points at
    # the explorer so the user can confirm funding out-of-band.
    assert "woc-ttn.bsvblockchain.tech/address/" in output.out
    assert "Stage 10: STOPPED" in output.out


def test_stage10_resume_refuses_legacy_mainnet_record(
    tmp_path, monkeypatch, capsys
):
    # B6 edge: a funding record written by the pre-PR build, which
    # collected mainnet funding, must not resume as mainnet now that
    # mainnet signing is not enabled — the stage stops instead of
    # completing a mainnet-funded run for a signing path that does
    # not exist.
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")
    result, _, _ = _run_stage10_setup(
        tmp_path, monkeypatch, _full_responses(artifact)
    )
    assert result == 0
    address = _anchor_address(tmp_path)
    marker = tmp_path / "keys" / "stage10-funding.json"
    marker.write_text(
        json.dumps(
            {
                "network": "mainnet",
                "anchor_address": address,
                "funding_address": cli._stage10_funding_address(
                    address, "mainnet"
                ),
                "funded": True,
                "balance_sats": 100_000,
            }
        ),
        encoding="utf-8",
    )

    result, seen, calls = _run_stage10_setup(
        tmp_path,
        monkeypatch,
        _resume_responses(artifact),
        balance_fn=lambda address, network: 100_000,
    )

    assert result == 1
    assert calls == []
    output = capsys.readouterr()
    assert "mainnet signing is not enabled" in output.err
    assert "Stage 10: STOPPED" in output.out


def test_stage10_fork_stop_skips_stage10(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, seen, calls = _run_stage10_setup(
        tmp_path, monkeypatch, [*_demo_responses(artifact), "2"]
    )

    assert result == 0
    assert seen == {"network": [], "confirm": [], "wait": []}
    assert calls == []
    output = capsys.readouterr().out
    assert "Stage 10:" not in output
    assert not (tmp_path / "keys" / "stage10-funding.json").exists()


def test_stage10_does_not_run_after_stage9_stop(tmp_path, monkeypatch, capsys):
    from test_setup_stage9 import _run_stage9_setup

    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, _ = _run_stage9_setup(
        tmp_path,
        monkeypatch,
        _full_responses(artifact),
        totp_answers="wrong",
    )

    assert result == 1
    output = capsys.readouterr().out
    assert "Stage 9: STOPPED" in output
    assert "Stage 10:" not in output
    assert not (tmp_path / "keys" / "stage10-funding.json").exists()


def test_stage10_funding_record_holds_no_secrets(tmp_path, monkeypatch):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, _, _ = _run_stage10_setup(
        tmp_path, monkeypatch, _full_responses(artifact)
    )

    assert result == 0
    config = load_config(tmp_path / "keys" / "signer-config.json")
    key_text = (tmp_path / "keys" / "anchor-private.wif").read_text(
        encoding="utf-8"
    ).strip()
    marker_text = (tmp_path / "keys" / "stage10-funding.json").read_text(
        encoding="utf-8"
    )
    assert key_text not in marker_text
    assert config["totp"]["secret"] not in marker_text
    assert "stage8-test-password" not in marker_text


def test_stage10_funding_address_derivation():
    key = PrivKey.generate()
    testnet_address = key.address("testnet")
    assert (
        cli._stage10_funding_address(testnet_address, "testnet")
        == testnet_address
    )
    assert (
        cli._stage10_funding_address(testnet_address, "mainnet")
        == key.address("mainnet")
    )
    # The mainnet form is the same key's address, not a new key.
    assert cli._stage10_funding_address(
        testnet_address, "mainnet"
    ).startswith("1")
    with pytest.raises(ValueError):
        cli._stage10_funding_address("not an address", "mainnet")
    with pytest.raises(ValueError):
        # A mainnet address cannot be re-derived as a mainnet address:
        # the derivation only ever starts from the testnet form.
        cli._stage10_funding_address(key.address("mainnet"), "mainnet")


def test_stage10_funding_record_mismatch_means_redo(tmp_path):
    marker = tmp_path / "stage10-funding.json"
    # A real testnet address: the record validator now cross-checks
    # the funding address against the anchor address (L-A2), so a
    # fake address would fail derivation and read as no record.
    address = PrivKey.generate().address("testnet")
    other_address = PrivKey.generate().address("testnet")

    marker.write_text(
        json.dumps(
            {
                "network": "testnet",
                "anchor_address": address,
                "funding_address": address,
                "funded": True,
                "balance_sats": 100_000,
            }
        ),
        encoding="utf-8",
    )
    record = cli._stage10_funding_record(marker, address)
    assert record is not None
    assert record["network"] == "testnet"
    assert record["funded"] is True
    assert cli._stage10_funding_record(marker, "other") is None

    # L-A2: a funding address that is not the expected derivation of
    # the anchor address is treated as no record at all.
    marker.write_text(
        json.dumps(
            {
                "network": "testnet",
                "anchor_address": address,
                "funding_address": other_address,
                "funded": True,
                "balance_sats": 100_000,
            }
        ),
        encoding="utf-8",
    )
    assert cli._stage10_funding_record(marker, address) is None

    marker.write_text(
        json.dumps(
            {
                "network": "regtest",
                "anchor_address": address,
                "funding_address": address,
                "funded": True,
                "balance_sats": 100_000,
            }
        ),
        encoding="utf-8",
    )
    assert cli._stage10_funding_record(marker, address) is None

    marker.write_text(
        json.dumps(
            {
                "network": "testnet",
                "anchor_address": address,
                "funding_address": address,
                "funded": "yes",
                "balance_sats": 100_000,
            }
        ),
        encoding="utf-8",
    )
    assert cli._stage10_funding_record(marker, address) is None

    marker.write_text("{not json", encoding="utf-8")
    assert cli._stage10_funding_record(marker, address) is None
    marker.unlink()
    assert cli._stage10_funding_record(marker, address) is None


def test_stage10_address_balance_sums_confirmed_and_unconfirmed():
    seen_urls = []

    def fake_request(method, url, body):
        seen_urls.append((method, url))
        if url.endswith("/confirmed/balance"):
            return 200, b"123"
        if url.endswith("/unconfirmed/balance"):
            return 200, b"456"
        raise AssertionError(f"unexpected url {url}")

    assert (
        cli._stage10_address_balance(
            "mtTestAddress", "testnet", request_fn=fake_request
        )
        == 579
    )
    assert seen_urls == [
        (
            "GET",
            "https://api.woc-ttn.bsvblockchain.tech/v1/bsv/test/address/"
            "mtTestAddress/confirmed/balance",
        ),
        (
            "GET",
            "https://api.woc-ttn.bsvblockchain.tech/v1/bsv/test/address/"
            "mtTestAddress/unconfirmed/balance",
        ),
    ]


def test_stage10_address_balance_accepts_object_shape_and_mainnet_base():
    seen_urls = []

    def fake_request(method, url, body):
        seen_urls.append(url)
        if url.endswith("/confirmed/balance"):
            return 200, b'{"confirmed": 10}'
        return 200, b'{"unconfirmed": 20}'

    assert (
        cli._stage10_address_balance(
            "1TestAddress", "mainnet", request_fn=fake_request
        )
        == 30
    )
    assert all(
        url.startswith("https://api.whatsonchain.com/v1/bsv/main/address/")
        for url in seen_urls
    )


@pytest.mark.parametrize(
    "confirmed,unconfirmed",
    [
        ((404, b"not found"), (200, b"0")),
        ((200, b"10"), (500, b"error")),
        ((200, b"not json"), (200, b"0")),
        ((200, b"-5"), (200, b"0")),
        ((200, b"true"), (200, b"0")),
        ((200, b"1.5"), (200, b"0")),
    ],
)
def test_stage10_address_balance_failures_are_unknown(confirmed, unconfirmed):
    def fake_request(method, url, body):
        if url.endswith("/confirmed/balance"):
            return confirmed
        return unconfirmed

    assert (
        cli._stage10_address_balance(
            "mtTestAddress", "testnet", request_fn=fake_request
        )
        is None
    )


def test_stage10_address_balance_request_error_is_unknown():
    def failing_request(method, url, body):
        raise ConnectionError("unreachable")

    assert (
        cli._stage10_address_balance(
            "mtTestAddress", "testnet", request_fn=failing_request
        )
        is None
    )


def test_stage10_funding_amounts_are_single_named_constants():
    # Decided by Rob, Dec 12, 2026 (open question 3, answered): the
    # suggested mainnet funding is 10,000 sats (~20 anchors). The
    # amount lives in one constant, so a future change is one edit —
    # update this test with the constant if it ever changes.
    assert cli._STAGE10_SUGGESTED_MAINNET_FUNDING_SATS == 10_000
    assert cli._STAGE10_MIN_BALANCE_SATS == 500
    assert cli._STAGE10_TTN_FAUCET_CLAIM_SATS == 100_000
    assert cli._STAGE10_TTN_FAUCET_URL == _FAUCET_URL


def test_stage10_funding_address_validates_testnet_form():
    # L-A1: the testnet path no longer returns the stage-9 address
    # verbatim; a garbage or wrong-network address stops the stage.
    key = PrivKey.generate()
    assert (
        cli._stage10_funding_address(key.address("testnet"), "testnet")
        == key.address("testnet")
    )
    with pytest.raises(ValueError):
        cli._stage10_funding_address("not an address", "testnet")
    with pytest.raises(ValueError):
        cli._stage10_funding_address(key.address("mainnet"), "testnet")


def test_stage10_completion_names_the_manual_next_step(
    tmp_path, monkeypatch, capsys
):
    # B8, as built in slice 5: the wizard continues to Stage 11 (the
    # first anchor) on this run, and `sealrun anchor` repeats it
    # later. The next-step wording names Stage 11 and both the
    # `sealrun anchor` repeat command and the manual
    # `sealrun anchor-payload` equivalent; "Stages 11–12" (the old
    # "next build slice" phrasing) no longer appears.
    # The "Anchoring: NOT PERFORMED" line is no longer asserted here:
    # Stage 11 now runs in the real wizard, so the stage-10 test does
    # not pin the anchoring report line — the stopped-before-anchoring
    # line is pinned by
    # test_setup_stage11.test_stage11_report_line_names_txid.
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, _, _ = _run_stage10_setup(
        tmp_path, monkeypatch, _full_responses(artifact)
    )

    assert result == 0
    output = capsys.readouterr().out
    assert "What happens next: the first anchor." in output
    assert "This wizard continues to Stage 11" in output
    assert "Stages 11–12" not in output
    assert "sealrun anchor" in output
    assert "sealrun anchor-payload" in output
    assert "it is not built yet" not in output


def test_stage10_faucet_txid_save_this_alert(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, _, _ = _run_stage10_setup(
        tmp_path, monkeypatch, _full_responses(artifact)
    )

    assert result == 0
    output = capsys.readouterr().out
    assert "SAVE THIS — the faucet payout txid" in output
    assert "Stage 11 will ask for it" in output


def test_stage10_funding_wait_explains_faucet_first(tmp_path, monkeypatch, capsys):
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("demo", encoding="utf-8")

    result, seen, calls = _run_stage10_setup(
        tmp_path,
        monkeypatch,
        _full_responses(artifact),
        stage10_balance=[0, 100_000],
        stage10_wait="c",
    )

    assert result == 0
    assert len(seen["wait"]) == 1
    assert len(calls) == 2
    output = capsys.readouterr().out
    assert "If you have not claimed from the faucet yet" in output
    assert "Funded: 100,000 sats visible" in output
