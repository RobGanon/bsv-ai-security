from __future__ import annotations

import argparse
import hashlib
import json
import os
import pwd
import shlex
import shutil
import stat
import subprocess
import struct
import sys
import tempfile
import time
from collections.abc import Callable
from datetime import datetime
from importlib import import_module
from importlib.metadata import PackageNotFoundError, distribution
from pathlib import Path
from urllib.parse import quote

from .anchor import (
    AnchorSignatureVerifier,
    apply_anchor_signatures,
    apply_header_chain,
    apply_payload_binding,
    create_anchor_payload,
    verify_anchor_chain,
    verify_journal_against_anchor,
    verify_journal_against_anchor_chain,
)
from .broadcast import (
    BroadcastError,
    FundingUTXO,
    WIFSigner,
    WoCBroadcaster,
    WOC_MAINNET_BASE,
    WOC_TTN_BASE,
    _urllib_request,
    fetch_prev_output,
    validate_woc_network_base,
)
from .bsv import (
    DUST_SATS,
    base58check_decode,
    base58check_encode,
    build_p2pkh_script_for_address,
    parse_tx,
    validate_network,
)
from .beef import (
    BEEF_MAGIC,
    BeefVerifier,
    apply_beef_inclusion,
    parse_beef,
    parse_beef_hex,
)
from .spv import (
    BUMPVerifier,
    DAAParams,
    HeaderChainVerifier,
    SPVVerifier,
    WoCBlockFetcher,
    apply_bump_inclusion,
    apply_chain_inclusion,
)
from .publisher import (
    Publisher,
    PublisherConfig,
    PublisherError,
)
from .publishing import (
    load_fee_cap,
    require_mainnet_confirmation,
)
from .core import (
    VerificationError,
    _no_duplicate_object,
    _read_jsonl,
    _run_event_detail,
    _validate_v2_event_detail,
    _verify_audit_events,
    append_audit_event,
    assert_journal_writer_isolation,
    canonical_json_bytes,
    create_manifest,
    generate_keypair,
    HEX_64,
    load_private_key,
    load_public_key,
    manifest_hash,
    MANIFEST_ACCEPTED_EVENT_TYPE,
    read_journal_prefix,
    record_manifest_acceptance,
    sign_manifest,
    verify_audit_journal,
    verify_audit_journal_report,
    verify_manifest,
    V2_EVENT_TYPES,
    V2_EVENT_TYPE_PREFIX,
    V2_FINISH_EVENT_TYPE,
    V2_LAUNCH_EVENT_TYPE,
    V2_LAUNCH_FAILED_EVENT_TYPE,
)
from .checkpoint_seq import validate_checkpoint_seq
from .launcher import (
    launch,
    resolve_gid,
    resolve_uid,
)
from .checkpoint_cache import bootstrap_checkpoint
from .v2_anchor import (
    VERDICT_PREFIX,
    VERDICT_TIP,
    verify_v2_anchor_chain,
)
from .proof_bundle import create_bundle, verify_bundle
from . import __version__ as _SEALRUN_VERSION


def _read_json(path: Path):
    try:
        return json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=_no_duplicate_object,
        )
    except ValueError as exc:
        raise VerificationError(f"invalid JSON in {path}: {exc}") from exc


def _read_beef(path: Path):
    """Read a BEEF envelope file: raw BEEF binary (magic ``0100BEEF``)
    or hex text. Raises VerificationError on unreadable/malformed
    input."""
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise VerificationError(f"cannot read --beef-file: {exc}") from exc
    try:
        if data[:4] == BEEF_MAGIC:
            return parse_beef(data)
        return parse_beef_hex(data.decode("ascii"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise VerificationError(f"malformed --beef-file: {exc}") from exc


def _write_text_atomic(path: Path, content: str, *, mode: int = 0o644) -> None:
    """Write ``content`` to ``path`` atomically, refusing symlinks (A35).

    CLI ``--output`` paths are operator-chosen: a trailing symlink must
    never redirect the bytes into another file, and a crash mid-write
    must never leave a half-written output behind. The bytes go to a
    fresh temp file in the same directory (created 0600 by mkstemp, then
    fchmod to ``mode`` before any byte is written) and are installed
    with os.replace(). Overwriting an existing regular file is allowed;
    a symlink at the destination is refused before and after the temp
    write, so a swap in between cannot redirect the install either.
    The mode is set explicitly: these outputs are publishable,
    non-secret JSON/text, so 0644 is the intended mode regardless of
    umask. (``_write_json_new`` keeps its own exclusive-create path for
    manifests, which must never overwrite.)
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.path.islink(path):
        raise VerificationError(f"refuses to overwrite symlink: {path}")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        try:
            os.fchmod(fd, mode)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    if os.path.islink(path):
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise VerificationError(f"refuses to overwrite symlink: {path}")
    try:
        os.replace(tmp_path, path)
    except OSError:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    # fsync the directory so the rename itself is durable.
    try:
        dir_fd = os.open(path.parent, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def _write_json(path: Path, obj):
    _write_text_atomic(
        path, json.dumps(obj, indent=2, sort_keys=True) + "\n"
    )


def _write_json_new(path: Path, obj) -> str:
    content = json.dumps(obj, indent=2, sort_keys=True) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    created = False
    try:
        with path.open("x", encoding="utf-8") as handle:
            created = True
            handle.write(content)
    except FileExistsError as exc:
        raise VerificationError(f"manifest file already exists: {path}") from exc
    except OSError as exc:
        if created:
            try:
                path.unlink()
            except OSError as cleanup_error:
                raise VerificationError(
                    f"could not write manifest {path}: {exc}; "
                    f"could not remove incomplete file: {cleanup_error}"
                ) from exc
        raise VerificationError(f"could not write manifest {path}: {exc}") from exc
    return content


def _check_setup_environment() -> tuple[bool, bool, bool, bool, bool]:
    python_ok = sys.version_info >= (3, 10)
    python_version = ".".join(str(part) for part in sys.version_info[:3])
    print(
        f"{'PASS' if python_ok else 'FAIL'}: Python >= 3.10 "
        f"(found {python_version})"
    )

    try:
        pip_result = subprocess.run(
            [sys.executable, "-m", "pip", "--version"],
            capture_output=True,
            text=True,
            check=False,
        )
        pip_available = pip_result.returncode == 0
        pip_detail = (
            pip_result.stdout.strip()
            if pip_available
            else (pip_result.stderr.strip() or pip_result.stdout.strip())
        )
    except OSError as exc:
        pip_available = False
        pip_detail = str(exc)
    print(
        f"{'PASS' if pip_available else 'FAIL'}: pip available"
        + (f" ({pip_detail})" if pip_detail else "")
    )

    try:
        distribution("sealrun")
        installed = True
        install_detail = "installed"
    except PackageNotFoundError:
        installed = False
        install_detail = "not installed"

    try:
        import_module("sealrun")
        importable = True
        import_detail = "importable"
    except ImportError as exc:
        importable = False
        import_detail = f"not importable ({exc})"

    sealrun_ok = installed and importable
    detail = f"{install_detail}, {import_detail}"
    print(
        f"{'PASS' if sealrun_ok else 'FAIL'}: "
        f"SealRun installed and importable ({detail})"
    )
    return python_ok, pip_available, installed, importable, sealrun_ok


def _confirm_setup(prompt: str) -> bool:
    try:
        response = input(prompt).strip().lower()
    except EOFError:
        return False
    return response in {"y", "yes"}


# Progress display for `sealrun setup`: a live, plain-text checklist of the
# twelve stages. Display only — it never changes what is sealed, signed,
# verified, or journaled. Plain print() lines, ASCII marks only, so the
# output survives piping, logging, copy-paste, and terminal capture.
_SETUP_PROGRESS_STAGES = (
    (1, "Environment", "Python, pip, SealRun installed"),
    (2, "Keys", "demo keypair"),
    (3, "Artifacts", "files to seal"),
    (4, "Manifest", "unsigned, awaiting signing"),
    (5, "Manual signing", "you sign in a second terminal"),
    (6, "Verification", "signature and artifact hashes"),
    (7, "First verified launch", ""),
    (8, "Real manifest key", "real keypair, re-seal, real launch"),
    (9, "Anchor identity", "signer config, TOTP enrollment"),
    (10, "Network choice and funding", "testnet faucet or mainnet funding"),
    (11, "First anchor", "ceremony approval, broadcast, explorer link"),
    (12, "Done, and what happens next", "summary, ongoing rhythm, docs pointer"),
)

# Stage 8 (guided anchoring flow): paths for the real manifest signing
# key and manifest. They deliberately differ from the demo defaults
# (keys/private.wif, keys/public.pub, state/manifest.json) so the real
# keypair and manifest never collide with — or silently replace — the
# demo ones. The demo keys are archived when Stage 8 starts, never
# promoted; the demo manifest is left untouched at state/manifest.json.
_STAGE8_PRIVATE_KEY = Path("keys/real-private.wif")
_STAGE8_PUBLIC_KEY = Path("keys/real-public.pub")
_STAGE8_MANIFEST = Path("state/manifest.real.json")
_STAGE8_SIGNED_MANIFEST = Path("state/manifest.real.signed.json")

_STAGE8_KEY_ID_LENGTH = 16  # hex chars of SHA-256(public key) shown as the key ID

# Stage 9 (guided anchoring flow): paths for the signer config and anchor
# key. They live under keys/ next to Stage 8's real keypair, but they are
# a separate pair: the signer config + anchor key belong to the anchor
# signing ceremony, not to manifest signing, and the wizard never holds
# the anchor key. The audit log path is derived by init_signer as
# signer-audit.jsonl next to the config; the TOTP single-use state file
# (totp-state.json) is created by the signer at first signing, not here.
_STAGE9_SIGNER_CONFIG = Path("keys/signer-config.json")
_STAGE9_SIGNER_KEY = Path("keys/anchor-private.wif")
# Wizard-owned record that TOTP enrollment was proven for the config at
# _STAGE9_SIGNER_CONFIG. It holds no secrets (config path, anchor
# address, a boolean) and lives outside the ceremony config, so the
# config stays byte-compatible with the manual `sealrun signer init`
# path. A missing or mismatched record only ever means the proof runs
# again; it can never skip the proof for a different config or address.
_STAGE9_ENROLLMENT_MARKER = Path("keys/signer-enrollment.json")

# Stage 10 (guided anchoring flow): network choice and funding. The
# funding record is wizard-owned and holds no secrets (network, anchor
# and funding addresses, funded flag, last seen balance), so it can
# live next to Stage 9's enrollment marker. A missing or mismatched
# record only ever means the choice/funding check runs again.
_STAGE10_FUNDING_MARKER = Path("keys/stage10-funding.json")
# TTN faucet: verified live 2026-12-13 — 100,000 sats per claim,
# spendable on receipt, no confirmations to wait for.
_STAGE10_TTN_FAUCET_URL = "https://faucet-ttn.bsvblockchain.tech"
_STAGE10_TTN_FAUCET_CLAIM_SATS = 100_000
# Suggested mainnet funding: enough for ~20 anchors at ~500 sats each.
# Decided by Rob, Dec 12, 2026 (open question 3, answered): 10,000 sats.
# A single named constant so the amount stays one edit if it changes.
_STAGE10_SUGGESTED_MAINNET_FUNDING_SATS = 10_000
# Funded means the anchor address visibly holds at least one anchor's
# worth (~500 sats). The suggested mainnet amount above is a
# suggestion, not the gate: a smaller real funding still anchors.
_STAGE10_MIN_BALANCE_SATS = 500

# Stage 11 (guided anchoring flow): the anchor-record store is the
# persistent record of anchors (txid + tx_hex + status); the journal
# `anchor_broadcast` event is the journal-side record. There is no
# stage-11 marker file (decision D3): a third copy of the same fact
# would only drift.
_STAGE11_ANCHOR_RECORD = Path("state/anchors.json")
# Fixed wizard fee: 500 sats per anchor, matching the walkthrough and
# the `sealrun anchor` default. Refused above the effective cap
# min(signer cap 2,000, load_fee_cap()) before any tx is built.
_STAGE11_FEE_SATS = 500
# The signer refuses mainnet unconditionally and no mainnet signer
# config can be created, so stage 11 / `sealrun anchor` are testnet-only.
# This is the stage-10 wording, reused verbatim so the refusal is the
# same wherever the user meets it.
_MAINNET_SIGNING_NOT_ENABLED = (
    "mainnet signing is not enabled in this build: the signer refuses "
    "mainnet, so no mainnet anchor can be signed yet."
)


def _stage8_key_id(public_key: bytes) -> str:
    """Short key ID for the Stage 8 real keypair.

    The first 16 hex characters of SHA-256 of the compressed public key.
    Shown to the user (never the word "fingerprint") and typed back as
    the backup confirmation; short enough to type, long enough (64 bits)
    to identify the key unambiguously in this flow.
    """
    return hashlib.sha256(public_key).hexdigest()[:_STAGE8_KEY_ID_LENGTH]


def _setup_progress_header() -> None:
    """Print the setup checklist once, before the first stage runs."""
    print(f"\nSealRun setup — {len(_SETUP_PROGRESS_STAGES)} stages\n")
    for number, name, detail in _SETUP_PROGRESS_STAGES:
        suffix = f" — {detail}" if detail else ""
        print(f"[ ] {number}. {name}{suffix}")


def _setup_progress_start(number: int, name: str) -> None:
    print(f"[>] {number}. {name} ...")


def _setup_progress_done(number: int, name: str, detail: str) -> None:
    print(f"[✓] {number}. {name} — {detail}")


def _setup_progress_waiting(number: int, name: str, detail: str) -> None:
    print(f"[>] {number}. {name} — waiting for you: {detail}")


def _setup_progress_failed(stage: str, detail: str) -> None:
    print(f"[✗] {stage} — {detail}", file=sys.stderr)


def _print_save_this(item: str, how: str, why: str, *, output_fn=None) -> None:
    """Print a SAVE THIS alert: what to save, how, and why it matters.

    Plain words, no jargon: the wizard must tell a user with no helper
    in chat exactly what to keep, how to keep it, and what breaks if
    they lose it. Two lines per alert. ``output_fn`` defaults to
    print; the anchor flow passes its own output function so the alert
    goes where the rest of that flow's output goes.
    """
    output = output_fn or print
    output(f"SAVE THIS — {item}: {how}")
    output(f"  Why it matters: {why}")


def _setup_manual_signing(
    manifest_path: Path,
    signed_manifest_path: Path,
    private_key_path: Path,
    *,
    heading: str = "Stage 5 — Manual manifest signing",
    progress_number: int = 5,
    progress_name: str = "Manual signing",
) -> int:
    try:
        manifest_text = manifest_path.read_text(encoding="utf-8")
        unsigned_manifest = _read_json(manifest_path)
    except (OSError, VerificationError) as exc:
        print(f"ERROR: cannot review unsigned manifest: {exc}", file=sys.stderr)
        return 1

    print(f"\n{heading}")
    print("Review the unsigned manifest. This exact payload will be signed:")
    print(manifest_text, end="" if manifest_text.endswith("\n") else "\n")
    print("Stage 5 will not run the signing command or access the private key.")

    existing_hash = None
    already_signed = False
    if os.path.lexists(signed_manifest_path):
        try:
            existing_hash = hashlib.sha256(
                signed_manifest_path.read_bytes()
            ).hexdigest()
        except OSError as exc:
            print(
                f"ERROR: cannot inspect existing signed manifest: {exc}",
                file=sys.stderr,
            )
            return 1
        try:
            existing_envelope = _read_json(signed_manifest_path)
        except (OSError, VerificationError):
            existing_envelope = None
        # A re-sign of an unchanged manifest is byte-identical
        # (signing is deterministic), so an unchanged hash alone
        # cannot tell "re-signed" from "never ran". What matters
        # is whether the existing signature already covers exactly
        # this manifest: if it does, identical bytes are a valid
        # reuse and the mandatory verification after this stage
        # still checks the signature itself. If it signs something
        # else, unchanged bytes mean the user did not re-sign.
        already_signed = (
            isinstance(existing_envelope, dict)
            and existing_envelope.get("payload") == unsigned_manifest
        )
        print(f"Existing signed manifest found: {signed_manifest_path}")
        if not _confirm_setup(
            "Allow the manual manifest-sign command to overwrite it? [y/N]: "
        ):
            print(
                "Setup stopped: existing signed manifest was not approved "
                "for overwrite.",
                file=sys.stderr,
            )
            return 1
        print(
            "The existing signed manifest must be refreshed by the manual "
            "command before it can be handed off."
        )

    command = [
        "sudo",
        "sealrun",
        "manifest-sign",
        "--manifest",
        os.fspath(manifest_path),
        "--private-key",
        os.fspath(private_key_path),
        "--output",
        os.fspath(signed_manifest_path),
    ]
    print("Run this existing SealRun command manually:")
    print(" ".join(shlex.quote(part) for part in command))
    print(
        "The signing command runs under sudo, which may ask for your "
        "fingerprint. If the fingerprint times out, sudo asks for your "
        "password instead — type it in the second terminal and let the "
        "command finish, then come back here."
    )
    _setup_progress_waiting(
        progress_number,
        progress_name,
        "run the signing command in a second terminal, then answer yes here",
    )
    if not _confirm_setup(
        "After running it successfully, continue with the signed manifest? [y/N]: "
    ):
        print(
            "Setup stopped: manual signing was refused or not confirmed. "
            "No verification, launch, or anchoring was run.",
            file=sys.stderr,
        )
        return 1

    # The signed file may be missing on the first check: the signing
    # command in the second terminal may still be waiting on sudo (a
    # timed-out fingerprint falls back to a password prompt), or it may
    # never have run. Stopping here would end the run for a fixable
    # miss, so check again instead — the wizard still never proceeds
    # without the signed file.
    signed_manifest = b""
    while True:
        problem = None
        try:
            if not signed_manifest_path.is_file():
                problem = "was not produced"
            else:
                signed_manifest = signed_manifest_path.read_bytes()
                if existing_hash is not None and (
                    hashlib.sha256(signed_manifest).hexdigest() == existing_hash
                ):
                    if already_signed:
                        # Deterministic re-signing of an unchanged manifest
                        # produces identical bytes: the existing signature already
                        # covers exactly this manifest, so there is nothing to
                        # refresh. The mandatory verification after this stage
                        # still checks the signature and artifact hashes.
                        print(
                            "Signed manifest unchanged: it already covers this "
                            "manifest, so re-signing produces identical bytes. "
                            "Continuing to verification."
                        )
                    else:
                        problem = "was not refreshed"
                elif not signed_manifest.strip():
                    problem = "is empty"
        except OSError as exc:
            print(f"ERROR: cannot read signed manifest: {exc}", file=sys.stderr)
            return 1
        if problem is None:
            break
        print(
            f"ERROR: signed manifest {problem}: {signed_manifest_path}",
            file=sys.stderr,
        )
        print(
            "Check the second terminal: did the signing command finish? "
            "If sudo asked for your fingerprint and timed out, it falls "
            "back to a password prompt — type your password there and let "
            "the command finish, then come back here."
        )
        try:
            retry = input(
                "Press Enter to check again, or type q to stop: "
            ).strip().lower()
        except EOFError:
            print(
                f"Setup stopped: signed manifest {problem}.",
                file=sys.stderr,
            )
            return 1
        if retry in {"q", "quit", "stop"}:
            print(
                f"Setup stopped: signed manifest {problem}. "
                "No verification, launch, or anchoring was run.",
                file=sys.stderr,
            )
            return 1

    print(f"Signed manifest received: {signed_manifest_path}")
    print(
        "NOT VERIFIED. Stage 6 must verify the signature and artifact hashes "
        "before any launch or anchoring. This stage does not verify, launch, "
        "or anchor."
    )
    return 0


def _setup_verify(
    signed_manifest_path: Path,
    root: Path,
    public_key_path: Path,
    status: dict | None = None,
    *,
    heading: str = "Stage 6",
) -> dict | None:
    """Mandatory manifest verification gate.

    ``status`` is the report section the outcome is recorded in
    (``report["stage6"]`` for Stage 6, the Stage 8 verification section
    for Stage 8); None records nothing. Returns the verified envelope,
    or None when verification fails — there is no continue-anyway path.
    """
    print(f"\n{heading} — Mandatory manifest verification")
    try:
        envelope = _read_json(signed_manifest_path)
        if not isinstance(envelope, dict):
            raise VerificationError("signed manifest must be a JSON object")
        artifacts = verify_manifest(
            root, envelope, load_public_key(public_key_path)
        )
    except (OSError, VerificationError, ValueError) as exc:
        if status is not None:
            status.clear()
            status.update({"status": "failed", "detail": str(exc)})
        print(
            f"ERROR: mandatory verification failed: {exc}",
            file=sys.stderr,
        )
        print(
            "Setup stopped. The signed manifest was not verified; "
            "no launch or anchoring was run.",
            file=sys.stderr,
        )
        return None

    if status is not None:
        status.clear()
        status.update(
            {"status": "verified", "artifact_count": len(artifacts)}
        )
    print(f"VERIFIED: {len(artifacts)} artifact(s): " + ", ".join(artifacts))
    return envelope


def _setup_caller_identity() -> tuple[int, int]:
    if os.geteuid() != 0:
        raise VerificationError(
            "Stage 7 requires a privileged launcher so it can drop the demo "
            "command to your unprivileged user. Start setup with sudo."
        )
    try:
        uid = int(os.environ["SUDO_UID"], 10)
        gid = int(os.environ["SUDO_GID"], 10)
    except (KeyError, ValueError) as exc:
        raise VerificationError(
            "Stage 7 requires sudo's invoking-user identity (SUDO_UID and "
            "SUDO_GID); refusing to run the demo as root."
        ) from exc
    if uid <= 0 or gid <= 0:
        raise VerificationError(
            "Stage 7 requires a non-root invoking uid and gid; refusing to "
            "run the demo as root."
        )
    return uid, gid


def _setup_launch_identity() -> tuple[int, int]:
    """Return the (uid, gid) the Stage 7 demo child should run as.

    When the wizard itself runs privileged (under sudo), the child is the
    invoking user, from SUDO_UID/SUDO_GID. When the wizard runs
    unprivileged, the child is the current user; only the Stage 7 launch
    elevates, via sudo. A root child is always refused.
    """
    if os.geteuid() == 0:
        return _setup_caller_identity()
    uid, gid = os.getuid(), os.getgid()
    if uid == 0 or gid == 0:
        raise VerificationError(
            "Stage 7 requires a non-root invoking user; refusing to run "
            "the demo as root."
        )
    return uid, gid


def _setup_user_home() -> Path:
    """Return the invoking user's home directory for ``~`` expansion.

    Under sudo $HOME is the privileged account's home, so resolve the
    invoking user from SUDO_UID instead; otherwise fall back to the
    current user's home. A missing or unusable SUDO_UID falls back the
    same way rather than failing setup.
    """
    if os.geteuid() == 0:
        sudo_uid = os.environ.get("SUDO_UID")
        if sudo_uid is not None:
            try:
                return Path(pwd.getpwuid(int(sudo_uid, 10)).pw_dir)
            except (KeyError, OSError, ValueError):
                pass
    return Path(os.path.expanduser("~"))


def _expand_user_path(path: Path) -> Path:
    """Expand a leading ``~`` in a user-supplied path to the invoking user's home.

    ``Path("~/...")`` on its own is a literal directory named ``~``; the
    shell normally expands it, but paths typed into the wizard or passed
    as ``--private-key``/``--public-key`` arrive unexpanded. ``~user``
    is left to ``os.path.expanduser``, which resolves it from the
    password database rather than $HOME.
    """
    text = os.fspath(path)
    if text == "~":
        return _setup_user_home()
    if text.startswith("~/"):
        return _setup_user_home() / text[2:]
    if text.startswith("~"):
        return Path(os.path.expanduser(text))
    return Path(text)


def _assert_root_owned_journal_directory(path: Path, role: str) -> None:
    try:
        info = path.lstat()
    except OSError as exc:
        raise VerificationError(
            f"cannot inspect isolated {role} {path}: {exc}"
        ) from exc
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != 0
        or stat.S_IMODE(info.st_mode) & 0o022
    ):
        raise VerificationError(
            f"{role} {path} is not a root-owned, non-writable directory"
        )


def _timestamped_backup_name(path: Path, now: datetime | None = None) -> Path:
    """Timestamped backup name for an existing file.

    ``journal.jsonl.2026-12-06-203015-backup``; if that name is already
    taken, ``-2``, ``-3`` ... are appended so an archive never overwrites
    an earlier backup. ``now`` is injectable so tests can force a name
    collision.
    """
    stamp = (now or datetime.now()).strftime("%Y-%m-%d-%H%M%S")
    candidate = path.with_name(f"{path.name}.{stamp}-backup")
    if not os.path.lexists(candidate):
        return candidate
    suffix = 2
    while True:
        candidate = path.with_name(f"{path.name}.{stamp}-backup-{suffix}")
        if not os.path.lexists(candidate):
            return candidate
        suffix += 1


def _journal_archive_name(journal: Path, now: datetime | None = None) -> Path:
    """Timestamped backup name for an existing journal (see
    :func:`_timestamped_backup_name`)."""
    return _timestamped_backup_name(journal, now=now)


def _archive_existing_file(
    path: Path, *, label: str, now: datetime | None = None
) -> Path:
    """Move an existing file aside to a timestamped backup.

    A rename within the same directory, so the old bytes are preserved
    untouched and the move is atomic. Only a regular file is archived;
    anything else at the path is refused, never moved. Raises
    VerificationError (fail closed) if the move cannot be done. The
    backup never overwrites an earlier one.
    """
    if path.is_symlink() or not path.is_file():
        raise VerificationError(
            f"existing {label} at {path} is not a regular file; "
            "refusing to move it aside"
        )
    backup = _timestamped_backup_name(path, now=now)
    try:
        os.rename(path, backup)
    except OSError as exc:
        raise VerificationError(
            f"cannot archive existing {label} {path} to {backup}: {exc}"
        ) from exc
    print(f"Archived the existing {label} to {backup}")
    return backup


def _archive_existing_journal(journal: Path, *, now: datetime | None = None) -> Path:
    """Move an existing journal aside to a timestamped backup.

    A rename within the same directory, so the old bytes are preserved
    untouched and the move is atomic. Only a regular file is archived;
    anything else at the journal path is refused, never moved. Raises
    VerificationError (fail closed) if the move cannot be done.
    """
    return _archive_existing_file(journal, label="journal", now=now)


def _choose_existing_journal(journal: Path, *, stage: str = "Stage 7") -> str | None:
    """Offer archive-and-continue / stop when a journal already exists.

    Returns "archive" or None (stop). The existing journal is the record
    of an earlier run; the stage needs a fresh journal for this run and
    never adds to or overwrites the old one, so the only way forward is
    to move the old journal aside (its bytes are preserved untouched in
    the backup) and start fresh. There is no continue/append choice:
    appending this run's first launch to another run's journal would mix
    two runs in one chain.
    """
    print(f"An earlier run already left a journal at {journal}.")
    print(
        f"{stage} needs a fresh journal for this run; it will not add "
        "to the old one."
    )
    print("1) Archive the old journal (kept, never deleted) and start a fresh one")
    print("q) Stop setup")
    while True:
        try:
            choice = input("Choose [1/q]: ").strip().lower()
        except EOFError:
            return None
        if choice in {"1", "archive"}:
            return "archive"
        if choice in {"q", "quit"}:
            return None
        print("Choose 1 or q.")


def _setup_journal_path(
    child_uid: int,
    report: dict | None = None,
    *,
    on_existing: Callable[[Path], str | None] | None = None,
    journal_key: str = "journal",
) -> Path:
    """Prepare the isolated Stage 7 journal path.

    When a journal already exists at that path, the default (no
    ``on_existing``) is the old behaviour: refuse, never reuse or
    overwrite it. Callers that can ask the user pass
    ``_choose_existing_journal`` as ``on_existing``: choosing "archive"
    moves the old journal aside to a timestamped backup and the fresh
    journal proceeds; choosing stop refuses exactly as the default.
    ``journal_key`` names the report section the path is recorded in.
    """
    try:
        root_home = Path(pwd.getpwuid(0).pw_dir)
    except (KeyError, OSError) as exc:
        raise VerificationError(
            f"cannot locate the privileged account's home directory: {exc}"
        ) from exc
    root_home = Path(os.path.abspath(root_home))

    ancestors = [root_home, *root_home.parents]
    for path in ancestors:
        _assert_root_owned_journal_directory(path, "journal ancestor")

    directory = root_home
    for name in (".local", "state", "sealrun"):
        directory = directory / name
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError:
            pass
        except OSError as exc:
            raise VerificationError(
                f"cannot prepare isolated journal directory {directory}: {exc}"
            ) from exc
        _assert_root_owned_journal_directory(directory, "journal directory")

    journal = directory / "journal.jsonl"
    if report is not None:
        report[journal_key]["path"] = journal
    if os.path.lexists(journal):
        if on_existing is not None and on_existing(journal) == "archive":
            _archive_existing_journal(journal)
        else:
            if report is not None:
                report["journal"]["status"] = "already existed and was refused"
            raise VerificationError(
                f"v2 journal already exists at {journal}; refusing to reuse or "
                "overwrite existing state during the first launch"
            )
    assert_journal_writer_isolation(journal, child_uid)
    return journal


def _setup_after_verification(
    verified_manifest: dict,
    *,
    root: Path,
    public_key_path: Path,
    child_uid: int,
    child_gid: int,
    report: dict | None = None,
    stage_number: int = 7,
    stage_name: str = "First verified v2 launch",
    stage_key: str = "stage7",
    journal_key: str = "journal",
    command_name: str = "demo command",
    launch_prompt: str = "Run the first verified launch now? [y/N]: ",
) -> int:
    """Run the first verified v2 launch for a stage.

    ``report`` is the dict holding the ``stage_key`` and ``journal_key``
    sections (the whole wizard report for Stage 7, the Stage 8 section
    for Stage 8). Defaults describe the Stage 7 demo launch; Stage 8
    passes its own number, name, keys, and command wording. The launch
    itself is identical: the verified envelope is handed to launch()
    in memory, mode="v2", sealed by default, against a fresh journal.
    """
    print(f"\nStage {stage_number} — {stage_name}")
    if report is not None:
        report[stage_key] = {
            "status": "not run",
            "detail": "launch approval has not been given",
        }
    print(
        f"The {command_name} will run as uid={child_uid}, gid={child_gid}; "
        "the launcher remains privileged and drops the child before exec."
    )
    if not _confirm_setup(launch_prompt):
        if report is not None:
            report[stage_key] = {
                "status": "not run",
                "detail": "first launch was not approved",
            }
        print("Setup stopped: the first launch was not approved.", file=sys.stderr)
        return 1

    journal = None
    launch_called = False
    try:
        payload = verified_manifest.get("payload")
        if not isinstance(payload, dict):
            raise VerificationError("verified manifest has no payload object")
        release_seq = validate_checkpoint_seq(payload.get("release_seq"))
        journal = _setup_journal_path(
            child_uid,
            report=report,
            on_existing=lambda path: _choose_existing_journal(
                path, stage=f"Stage {stage_number}"
            ),
            journal_key=journal_key,
        )
        if report is not None:
            report[journal_key]["path"] = journal
        public_key = load_public_key(public_key_path)
        demo_command = (
            "import os\n"
            "for name in sorted(os.environ):\n"
            "    if name.startswith('SEALRUN_ARTIFACT_'):\n"
            "        fd = int(os.environ[name].rsplit('/', 1)[1])\n"
            "        with os.fdopen(fd, 'rb') as artifact:\n"
            "            print(f'{name}: {artifact.read()!r}')\n"
        )
        launch_called = True
        result = launch(
            root,
            verified_manifest,
            public_key,
            [sys.executable, "-c", demo_command],
            min_release_seq=release_seq,
            uid=child_uid,
            gid=child_gid,
            mode="v2",
            journal=journal,
        )
    except (OSError, ValueError, VerificationError) as exc:
        detail = str(exc)
        if launch_called and journal is not None:
            detail += (
                f" (child uid={child_uid}, gid={child_gid}, journal={journal})"
            )
        if report is not None:
            report[stage_key] = {
                "status": "failed",
                "detail": detail,
            }
            if journal is not None and report[journal_key]["status"] != (
                "already existed and was refused"
            ):
                report[journal_key]["status"] = (
                    "seed status unknown after launch failure"
                    if launch_called
                    else "not seeded; launch did not run"
                )
        print(
            f"ERROR: Stage {stage_number} first launch failed: {exc}",
            file=sys.stderr,
        )
        print("Setup stopped; no continue-anyway path is available.", file=sys.stderr)
        return 1

    if result != 0:
        if report is not None:
            report[stage_key] = {
                "status": "launched",
                "uid": child_uid,
                "gid": child_gid,
                "journal": journal,
                "detail": f"{command_name} exited with status {result}",
            }
            report[journal_key]["status"] = "seeded checkpoint 0"
        print(
            f"ERROR: Stage {stage_number} {command_name} exited with status "
            f"{result}. Setup stopped.",
            file=sys.stderr,
        )
        return 1
    if report is not None:
        report[stage_key] = {
            "status": "launched",
            "uid": child_uid,
            "gid": child_gid,
            "journal": journal,
        }
        report[journal_key]["status"] = "seeded checkpoint 0"
    print(
        f"Stage {stage_number} complete: the verified artifacts were read "
        "through their descriptors."
    )
    return 0


def _setup_journal_path_for_report() -> Path | None:
    """Return the Stage 7 journal path without creating anything.

    Same derivation as _setup_journal_path (the privileged account's
    home), used only to fill the self-check report when the launch runs
    in a sudo subprocess that owns the report. Returns None when the
    privileged account's home cannot be located.
    """
    try:
        root_home = Path(pwd.getpwuid(0).pw_dir)
    except (KeyError, OSError):
        return None
    return root_home / ".local" / "state" / "sealrun" / "journal.jsonl"


def _run_privileged_setup_launch(argv: list[str]) -> subprocess.CompletedProcess:
    """Run the privileged Stage 7 launch under sudo (thin seam, mockable)."""
    return subprocess.run(argv, check=False)


def _setup_elevated_launch(
    verified_manifest: dict,
    *,
    root: Path,
    public_key_path: Path,
    child_uid: int,
    child_gid: int,
    report: dict | None = None,
    manifest_path: Path | None = None,
    stage_number: int = 7,
    stage_name: str = "First verified v2 launch",
    stage_key: str = "stage7",
    journal_key: str = "journal",
    command_name: str = "demo command",
    launch_prompt: str = "Run the first verified launch now? [y/N]: ",
) -> int:
    """Run Stage 7 under sudo; Stages 1-6 stay unprivileged.

    The privileged step is the `setup-launch` subcommand below, which
    re-verifies the manifest itself (via launch()) and launches the demo
    as the given uid/gid. This function only maps its exit status into
    the wizard report: 0 launched, 2 first launch not approved, anything
    else failed. The launch output — including the sudo prompt — goes
    straight to the terminal, so the user sees it live. Defaults
    describe the Stage 7 demo launch; Stage 8 passes its own manifest
    path, stage number/name, and report keys. ``report`` is the dict
    holding the ``stage_key`` and ``journal_key`` sections (the whole
    wizard report for Stage 7, the Stage 8 section for Stage 8).
    """
    journal = _setup_journal_path_for_report()
    if report is not None:
        report[stage_key] = {
            "status": "not run",
            "detail": "privileged launch has not run",
        }
        if journal is not None:
            report[journal_key]["path"] = journal
    if manifest_path is None:
        manifest_path = Path("state/manifest.signed.json").resolve()
    else:
        manifest_path = Path(manifest_path).resolve()
    argv = [
        "sudo",
        sys.executable,
        "-m",
        "sealrun.cli",
        "setup-launch",
        "--manifest",
        os.fspath(manifest_path),
        "--root",
        os.fspath(Path(root).resolve()),
        "--public-key",
        os.fspath(Path(public_key_path).resolve()),
        "--uid",
        str(child_uid),
        "--gid",
        str(child_gid),
        "--stage-number",
        str(stage_number),
        "--stage-name",
        stage_name,
        "--command-name",
        command_name,
        "--launch-prompt",
        launch_prompt,
    ]
    print(
        f"Stage {stage_number} needs privilege for the launch only; "
        "elevating with sudo."
    )
    print(" ".join(shlex.quote(part) for part in argv))
    try:
        completed = _run_privileged_setup_launch(argv)
    except OSError as exc:
        if report is not None:
            report[stage_key] = {
                "status": "failed",
                "detail": (
                    f"could not run sudo for the Stage {stage_number} "
                    f"launch: {exc}"
                ),
            }
        print(
            f"ERROR: Stage {stage_number} launch could not start: {exc}",
            file=sys.stderr,
        )
        return 1
    if completed.returncode == 0:
        if report is not None:
            report[stage_key] = {
                "status": "launched",
                "uid": child_uid,
                "gid": child_gid,
                "journal": journal,
            }
            report[journal_key]["status"] = "seeded checkpoint 0"
        print(
            f"Stage {stage_number} complete: the verified artifacts were "
            "read through their descriptors."
        )
        return 0
    if completed.returncode == 2:
        if report is not None:
            report[stage_key] = {
                "status": "not run",
                "detail": "first launch was not approved",
            }
        print("Setup stopped: the first launch was not approved.", file=sys.stderr)
        return 1
    if report is not None:
        report[stage_key] = {
            "status": "failed",
            "detail": (
                f"privileged Stage {stage_number} launch failed "
                f"(exit status {completed.returncode}); see the launch "
                "output above"
            ),
        }
        if journal is not None:
            report[journal_key]["status"] = "seed status unknown after launch failure"
    print(
        f"ERROR: Stage {stage_number} privileged launch failed "
        f"(exit status {completed.returncode}). Setup stopped; no "
        "continue-anyway path is available.",
        file=sys.stderr,
    )
    return 1


def _setup_launch(args) -> int:
    """Privileged Stage 7 step, invoked under sudo by `sealrun setup`.

    Re-reads the signed manifest from disk and runs the first verified
    launch as the given uid/gid. The manifest is re-verified by launch()
    itself, so this step trusts nothing the unprivileged wizard claimed.
    Exit status: 0 launched, 2 first launch not approved, 1 failed.
    """
    try:
        envelope = _read_json(args.manifest)
    except (OSError, VerificationError) as exc:
        print(f"ERROR: cannot read signed manifest: {exc}", file=sys.stderr)
        return 1
    if not isinstance(envelope, dict):
        print("ERROR: signed manifest must be a JSON object", file=sys.stderr)
        return 1
    report = {
        "stage7": {
            "status": "not run",
            "detail": "launch approval has not been given",
        },
        "journal": {"path": None, "status": "not created"},
    }
    try:
        result = _setup_after_verification(
            envelope,
            root=args.root,
            public_key_path=args.public_key,
            child_uid=args.uid,
            child_gid=args.gid,
            report=report,
            stage_number=args.stage_number,
            stage_name=args.stage_name,
            command_name=args.command_name,
            launch_prompt=args.launch_prompt,
        )
    except Exception as exc:  # noqa: BLE001 - privileged step must fail closed
        print(
            f"ERROR: Stage {args.stage_number} launch failed: {exc}",
            file=sys.stderr,
        )
        return 1
    if result == 0:
        return 0
    if report["stage7"]["status"] == "not run":
        # The launch was declined, not failed.
        return 2
    return 1


def _artifact_path_error(path: Path) -> str | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return f"path does not exist: {path}"
    except OSError as exc:
        return f"cannot inspect path {path}: {exc}"

    if stat.S_ISLNK(info.st_mode):
        return f"symbolic links are not allowed: {path}"
    if not stat.S_ISREG(info.st_mode):
        return f"path is not a regular file: {path}"
    try:
        with path.open("rb") as artifact:
            artifact.read(1)
    except OSError as exc:
        return f"file is not readable: {path} ({exc})"
    return None


def _directory_artifacts(root: Path) -> tuple[list[Path], list[str]]:
    artifacts: list[Path] = []
    errors: list[str] = []

    def visit(directory: Path) -> None:
        try:
            with os.scandir(directory) as entries:
                children = sorted(entries, key=lambda entry: entry.name)
        except OSError as exc:
            errors.append(f"cannot read directory {directory}: {exc}")
            return

        for entry in children:
            path = Path(entry.path)
            try:
                mode = entry.stat(follow_symlinks=False).st_mode
            except OSError as exc:
                errors.append(f"cannot inspect path {path}: {exc}")
                continue
            if stat.S_ISLNK(mode):
                errors.append(f"symbolic links are not allowed: {path}")
            elif stat.S_ISDIR(mode):
                visit(path)
            elif stat.S_ISREG(mode):
                error = _artifact_path_error(path)
                if error:
                    errors.append(error)
                else:
                    artifacts.append(path)
            else:
                errors.append(f"path is not a regular file: {path}")

    visit(root)
    if not artifacts and not errors:
        errors.append(f"directory contains no files: {root}")
    elif not artifacts:
        errors.append(f"directory contains no readable files: {root}")
    return artifacts, errors


def _user_artifact_paths(raw_paths: str) -> tuple[list[Path], list[str]]:
    try:
        words = shlex.split(raw_paths)
    except ValueError as exc:
        return [], [f"invalid path list: {exc}"]
    if not words:
        return [], ["no artifact paths were provided"]

    paths = [Path(os.path.abspath(_expand_user_path(word))) for word in words]
    path_info: list[tuple[Path, os.stat_result | None]] = []
    errors = []
    for path in paths:
        try:
            info = path.lstat()
        except FileNotFoundError:
            errors.append(f"path does not exist: {path}")
            path_info.append((path, None))
        except OSError as exc:
            errors.append(f"cannot inspect path {path}: {exc}")
            path_info.append((path, None))
        else:
            path_info.append((path, info))

    directories = [path for path, info in path_info
                   if info is not None and stat.S_ISDIR(info.st_mode)]
    if directories:
        if len(paths) == 1 and len(directories) == 1:
            root = directories[0]
            artifacts, directory_errors = _directory_artifacts(root)
            return artifacts, errors + directory_errors
        errors.extend(
            f"choose one directory by itself, not with other paths: {path}"
            for path in directories
        )
        return [], errors

    artifacts = []
    seen = set()
    for path, info in path_info:
        if info is None:
            continue
        if path in seen:
            errors.append(f"duplicate artifact path: {path}")
            continue
        seen.add(path)
        error = _artifact_path_error(path)
        if error:
            errors.append(error)
        else:
            artifacts.append(path)
    return artifacts, errors


def _retry_artifacts() -> bool:
    while True:
        try:
            response = input("Retry artifact selection or stop? [r/q]: ").strip().lower()
        except EOFError:
            return False
        if response in {"r", "retry"}:
            return True
        if response in {"q", "quit"}:
            return False
        print("Enter 'r' to retry or 'q' to stop.")


def _choose_artifact_source() -> str | None:
    print("\nStage 3 — Artifacts")
    print("1) Use your own directory or files")
    print("2) Use the built-in demo set")
    print("q) Stop setup")
    while True:
        try:
            choice = input("Choose an artifact source [1/2/q]: ").strip().lower()
        except EOFError:
            return None
        if choice in {"1", "2"}:
            return choice
        if choice in {"q", "quit"}:
            return None
        print("Choose 1, 2, or q.")


def _collect_user_artifacts() -> list[Path] | None:
    while True:
        try:
            raw_paths = input(
                "Enter one directory (searched recursively) or file paths "
                "(quote paths with spaces): "
            )
        except EOFError:
            return None
        artifacts, errors = _user_artifact_paths(raw_paths)
        if not errors and artifacts:
            return artifacts
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        if not _retry_artifacts():
            return None


def _create_demo_artifacts() -> tuple[Path, list[Path]] | None:
    contents = {
        "demo-model-description.txt": (
            "DEMO CONTENT ONLY\n"
            "Placeholder description; this is not a model.\n"
        ),
        "demo-run-config.txt": (
            "DEMO CONTENT ONLY\n"
            "mode=example\n"
            "temperature=0.2\n"
        ),
        "demo-sample-input.txt": (
            "DEMO CONTENT ONLY\n"
            "Sample input for the SealRun setup wizard.\n"
        ),
    }
    try:
        root = Path(tempfile.mkdtemp(prefix="sealrun-demo-artifacts-"))
    except OSError as exc:
        print(f"ERROR: cannot create demo artifact directory: {exc}", file=sys.stderr)
        return None

    print(f"Creating clearly marked demo content in: {root}")
    artifacts = []
    try:
        for name, content in contents.items():
            path = root / name
            path.write_text(content, encoding="utf-8")
            artifacts.append(path)
    except OSError as exc:
        try:
            shutil.rmtree(root)
        except OSError as cleanup_error:
            print(
                f"ERROR: could not remove incomplete demo directory {root}: "
                f"{cleanup_error}",
                file=sys.stderr,
            )
        print(f"ERROR: could not create demo artifact {path}: {exc}", file=sys.stderr)
        return None
    print("Created three DEMO CONTENT ONLY text artifacts.")
    return root, artifacts


def _setup_self_check_report(report: dict) -> None:
    outcome = report.get("outcome", {})
    if outcome.get("status") == "complete":
        print("\nSelf-check report: COMPLETE")
    elif outcome.get("status") == "stage6_complete":
        print(
            "\nSelf-check report: completed through Stage 6; Stage 7 was "
            "skipped by the on_verified test hook"
        )
    else:
        stage = outcome.get("stage", "setup")
        detail = outcome.get("detail", "setup stopped")
        print(f"\nSelf-check report: STOPPED at {stage} — {detail}")

    environment = report["environment"]
    python_status = (
        f"{environment['python_version']} "
        f"({'PASS' if environment['python_ok'] else 'FAIL'})"
        if environment["python_version"] is not None
        else "NOT CHECKED"
    )
    pip_status = (
        "PASS" if environment["pip_available"] else "FAIL"
        if environment["pip_available"] is not None
        else "NOT CHECKED"
    )
    importable = environment["sealrun_importable"]
    import_status = (
        "YES" if importable else "NO"
        if importable is not None
        else "NOT CHECKED"
    )
    print(
        f"Environment: Python {python_status}; pip {pip_status}; "
        f"SealRun importable {import_status}"
    )

    keys = report["keys"]
    public_key = keys["public_key_hex"]
    public_digest = keys["public_key_sha256"]
    public_summary = (
        f"public key {public_key}; SHA-256 {public_digest}"
        if public_key is not None and public_digest is not None
        else "public key and SHA-256 NOT CHECKED"
    )
    private_mode = (
        f"{keys['private_mode']:04o}"
        if keys["private_mode"] is not None
        else "unavailable"
    )
    print(
        f"Keys: {public_summary}; private key {keys['private_key_path']} "
        f"(mode {private_mode}); {keys['status']}"
    )

    artifacts = report["artifacts"]
    if artifacts["names"] is None:
        artifact_summary = "NOT CHECKED"
    else:
        artifact_summary = (
            f"{len(artifacts['names'])} from {artifacts['source']}: "
            + ", ".join(artifacts["names"])
        )
    print(f"Artifacts: {artifact_summary}")

    manifest = report["manifest"]
    created = "created this run" if manifest["created"] else "not created this run"
    print(
        f"Manifest: release_id={manifest['release_id']}; "
        f"release_seq={manifest['release_seq']}; path={manifest['path']} "
        f"({created})"
    )

    signing = report["signing"]
    print(
        f"Signing: signed manifest path={signing['path']}; "
        f"{signing['detail']}"
    )

    stage6 = report["stage6"]
    if stage6["status"] == "verified":
        print(
            f"Stage 6: VERIFIED with {stage6['artifact_count']} artifact(s)"
        )
    elif stage6["status"] == "failed":
        print(f"Stage 6: FAILED — {stage6['detail']}")
    else:
        print(f"Stage 6: NOT RUN — {stage6['detail']}")

    stage7 = report["stage7"]
    if stage7["status"] == "launched":
        detail = (
            f"; failure: {stage7['detail']}"
            if stage7.get("detail")
            else ""
        )
        print(
            f"Stage 7: launched with child uid={stage7['uid']}, "
            f"gid={stage7['gid']}; journal={stage7['journal']}{detail}"
        )
    else:
        print(f"Stage 7: {stage7['status'].upper()} — {stage7['detail']}")

    stage8 = report.get("stage8")
    if stage8 is not None and stage8.get("status") not in (None, "not run"):
        status = str(stage8["status"]).upper()
        detail = stage8.get("detail") or ""
        if (
            stage8.get("public_key_hex") is not None
            and stage8.get("public_key_sha256") is not None
        ):
            print(
                f"Stage 8: {status} — {detail}; real public key "
                f"{stage8['public_key_hex']}; SHA-256 "
                f"{stage8['public_key_sha256']}"
            )
        else:
            print(f"Stage 8: {status} — {detail}; real keypair NOT GENERATED")
        journal8 = stage8.get("journal") or {}
        if journal8.get("path") is not None:
            print(
                f"Stage 8 journal: {journal8['path']} — "
                f"{journal8.get('status')}"
            )
        if stage8.get("demo_keys_archived"):
            print(
                "Stage 8 demo keys archived: "
                + ", ".join(
                    str(path) for path in stage8["demo_keys_archived"]
                )
            )

    stage9 = report.get("stage9")
    if stage9 is not None and stage9.get("status") not in (None, "not run"):
        status = str(stage9["status"]).upper()
        detail = stage9.get("detail") or ""
        proven = "yes" if stage9.get("enrollment_proven") else "no"
        if stage9.get("anchor_address") is not None:
            print(
                f"Stage 9: {status} — {detail}; signer config "
                f"{stage9.get('config_path')} "
                f"({stage9.get('network')}); anchor address "
                f"{stage9['anchor_address']}; TOTP enrollment proven: {proven}"
            )
        else:
            print(f"Stage 9: {status} — {detail}; signer config NOT CREATED")

    stage10 = report.get("stage10")
    if stage10 is not None and stage10.get("status") not in (None, "not run"):
        status = str(stage10["status"]).upper()
        detail = stage10.get("detail") or ""
        funded = "yes" if stage10.get("funded") else "no"
        if stage10.get("funded") and stage10.get("funding_source") == "explorer":
            # Out-of-band confirmation: the user verified the funding
            # in the explorer because the chain lookup did not answer.
            # Say so here — it is not a lookup confirmation, and the
            # balance is unknown rather than checked.
            funded = "yes (explorer-confirmed)"
        balance = stage10.get("balance_sats")
        balance_text = (
            f"{balance:,} sats" if isinstance(balance, int) else "unknown"
        )
        if stage10.get("funding_address") is not None:
            print(
                f"Stage 10: {status} — {detail}; network "
                f"{stage10.get('network')}; anchor address "
                f"{stage10['funding_address']}; funded: {funded}; "
                f"balance: {balance_text}"
            )
        else:
            print(f"Stage 10: {status} — {detail}; funding NOT CHECKED")

    stage11 = report.get("stage11")
    if (
        stage11 is not None
        and stage11.get("status") == "complete"
        and stage11.get("txid")
    ):
        print(
            f"Anchoring: ANCHORED — txid {stage11['txid']} "
            f"({stage11.get('network')}); explorer "
            f"{stage11.get('explorer_url')}; journal "
            f"{stage11.get('journal')} end_seq {stage11.get('end_seq')}"
        )
    elif stage11 is not None and stage11.get("status") not in (
        None,
        "not run",
    ):
        print(
            "Anchoring: NOT PERFORMED — "
            f"{stage11.get('detail') or 'Stage 11 stopped'}"
        )
    else:
        print(
            "Anchoring: NOT PERFORMED — this wizard run stops before "
            "anchoring; the first anchor is a separate step, see "
            "docs/guided-anchoring-flow.md"
        )

    stage12 = report.get("stage12")
    if stage12 is not None and stage12.get("status") not in (None, "not run"):
        status = str(stage12["status"]).upper()
        detail = stage12.get("detail") or ""
        print(f"Stage 12: {status} — {detail}")

    journal = report["journal"]
    path = journal["path"] if journal["path"] is not None else "not created"
    print(f"Journal: {path} — {journal['status']}")


def _choose_existing_keys(*, kind: str = "demo") -> str | None:
    """Offer reuse / overwrite / stop when both key files already exist.

    Returns "reuse", "overwrite", or None (stop). Mirrors the Stage 3
    artifact-source prompt so the wizard asks the same way each time.
    Reuse is only offered when both halves of the pair exist; a lone key
    file cannot be reused as a pair, so that case keeps the overwrite
    confirmation below.
    """
    print("1) Reuse the existing keypair and continue")
    print(f"2) Overwrite and generate a new {kind} keypair")
    print("q) Stop setup")
    while True:
        try:
            choice = input("Choose [1/2/q]: ").strip().lower()
        except EOFError:
            return None
        if choice in {"1", "reuse"}:
            return "reuse"
        if choice in {"2", "overwrite"}:
            return "overwrite"
        if choice in {"q", "quit"}:
            return None
        print("Choose 1, 2, or q.")


def _manifest_matches_selection(manifest, root, artifacts) -> bool:
    """True if an existing manifest is exactly what this run would create.

    Re-derives the manifest from the current Stage 3 artifacts with the
    existing manifest's release_id/release_seq and compares. Any
    difference — different artifacts, changed file contents, a different
    release — means the existing manifest is stale for this run and must
    not be reused. Stage 6 would refuse it anyway, but catching it here
    keeps a stale manifest from reaching the manual signing step.
    """
    if not isinstance(manifest, dict):
        return False
    release_id = manifest.get("release_id")
    release_seq = manifest.get("release_seq")
    if not isinstance(release_id, str) or not release_id:
        return False
    if not isinstance(release_seq, int) or isinstance(release_seq, bool):
        return False
    try:
        relative_paths = [path.relative_to(root).as_posix() for path in artifacts]
        derived = create_manifest(root, relative_paths, release_id, release_seq)
    except (OSError, ValueError):
        return False
    return derived == manifest


def _choose_existing_manifest(manifest_path, manifest, reusable) -> str | None:
    """Offer reuse / regenerate / stop for an existing manifest.

    Returns "reuse", "regenerate", or None (stop). Reuse is only offered
    when the existing manifest matches the current run's artifacts; a
    stale or invalid manifest can only be regenerated or left alone, so
    a mismatched manifest never reaches the manual signing step.
    """
    if reusable:
        print(
            f"Existing manifest found: {manifest_path} "
            f"(release_id={manifest['release_id']}, "
            f"release_seq={manifest['release_seq']})"
        )
        print("1) Reuse the existing manifest and continue")
        print("2) Regenerate it from the selected artifacts")
        print("q) Stop setup")
        prompt = "Choose [1/2/q]: "
        valid = {"1": "reuse", "2": "regenerate"}
        hint = "Choose 1, 2, or q."
    else:
        if not isinstance(manifest, dict):
            reason = "it is not a valid manifest"
        else:
            reason = "it does not match the selected artifacts"
        print(
            f"Existing manifest found: {manifest_path}, but {reason}, "
            "so it cannot be reused."
        )
        print("1) Regenerate it from the selected artifacts")
        print("q) Stop setup")
        prompt = "Choose [1/q]: "
        valid = {"1": "regenerate"}
        hint = "Choose 1 or q."
    while True:
        try:
            choice = input(prompt).strip().lower()
        except EOFError:
            return None
        if choice in valid:
            return valid[choice]
        if choice in {"q", "quit"}:
            return None
        print(hint)


def _setup_stage8(
    args,
    report: dict,
    stop,
    *,
    root: Path,
    artifacts: list[Path],
    child_uid: int,
    child_gid: int,
) -> int:
    """Stage 8 — real manifest signing key (guided anchoring flow).

    Runs after the Stage 7 demo launch, only when the user chooses to
    continue at the fork. Generates a fresh real keypair on this
    machine, shows its short key ID, and asks the user to type the key
    ID back — the proof they recorded the backup (open question 2,
    answered Dec 12, 2026: forced type-it-back, not a yes/no confirm).
    It then re-seals the same artifacts under a real manifest signed
    with that key, and runs the first real verified launch. The demo keys
    are archived (never promoted, never deleted) when the stage starts
    and the demo journal is archived by the launch's journal handling;
    the demo manifest is left untouched at state/manifest.json. The real
    manifest re-seals the demo run's release identity (same release_id
    and release_seq) for the same artifacts — only the signing key
    changes. Every stop is fail-closed and resumable by re-running setup:
    the real keypair and real manifest are reused from disk on the next
    run instead of being regenerated.
    """
    report["current_stage"] = "Stage 8 — real manifest signing key"
    print("\nThat was a demo with throwaway keys. Set up your real keys now?")
    print("[1] Yes, continue")
    print("[2] Stop here (demo only)")
    print(
        "Continuing sets up a real signing key and your first anchor "
        "on testnet. Stopping leaves you with the demo only — nothing "
        "real is created."
    )
    while True:
        try:
            choice = input("Choose [1/2]: ").strip().lower()
        except EOFError:
            return 0
        if choice in {"1", "yes", "y", "continue"}:
            break
        if choice in {"2", "no", "n", "q", "quit", "stop"}:
            return 0
        print("Choose 1 or 2.")

    stage8 = report["stage8"]
    stage8["status"] = "in progress"

    def stop8(detail: str, code: int = 1) -> int:
        stage8["status"] = "stopped"
        stage8["detail"] = detail
        return stop("Stage 8 — real manifest signing key", detail, code)

    _setup_progress_start(8, "Real manifest signing key")
    print("\nStage 8 — Real manifest signing key")

    # The demo keys are discarded, never promoted: archive them (kept,
    # never deleted) before the real keypair is generated. A missing demo
    # key file has nothing to archive; anything that cannot be archived
    # stops the stage fail-closed.
    for path, label in (
        (args.private_key, "demo private key"),
        (args.public_key, "demo public key"),
    ):
        if not os.path.lexists(path):
            print(f"Demo key not found at {path}; nothing to archive.")
            continue
        try:
            backup = _archive_existing_file(path, label=label)
        except VerificationError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return stop8(str(exc))
        stage8["demo_keys_archived"].append(backup)

    # --- Real keypair (reuse / overwrite / stop, mirroring Stage 2) ---
    real_private = _STAGE8_PRIVATE_KEY
    real_public = _STAGE8_PUBLIC_KEY
    existing_paths = [
        path for path in (real_private, real_public) if os.path.lexists(path)
    ]
    reuse_keys = False
    if existing_paths:
        stage8["keys_status"] = "pre-existing"
        try:
            stage8["private_mode"] = stat.S_IMODE(real_private.stat().st_mode)
        except OSError:
            pass
        print(
            "Existing real key file(s) found: "
            + ", ".join(str(path) for path in existing_paths)
        )
        if len(existing_paths) == 2:
            choice = _choose_existing_keys(kind="real")
            if choice is None:
                print(
                    "Setup stopped: existing real key files were not changed.",
                    file=sys.stderr,
                )
                return stop8("existing real key overwrite was declined")
            if choice == "reuse":
                reuse_keys = True
            else:
                # Overwrite is approved, but the old real keypair is
                # never destroyed outright: archive it first.
                try:
                    for path, label in (
                        (real_private, "real private key"),
                        (real_public, "real public key"),
                    ):
                        _archive_existing_file(path, label=label)
                except VerificationError as exc:
                    print(f"ERROR: {exc}", file=sys.stderr)
                    return stop8(str(exc))
        elif not _confirm_setup(
            "Overwrite existing real key file(s) and generate a new real "
            "keypair? [y/N]: "
        ):
            print(
                "Setup stopped: existing real key files were not changed.",
                file=sys.stderr,
            )
            return stop8("existing real key overwrite was declined")
        else:
            try:
                for path in existing_paths:
                    label = (
                        "real private key"
                        if path == real_private
                        else "real public key"
                    )
                    _archive_existing_file(path, label=label)
            except VerificationError as exc:
                print(f"ERROR: {exc}", file=sys.stderr)
                return stop8(str(exc))

    if reuse_keys:
        try:
            public_key = load_public_key(real_public)
            private_key = load_private_key(real_private)
            if private_key.pubkey_compressed() != public_key:
                raise VerificationError(
                    "existing public and private keys do not match"
                )
            private_mode = stat.S_IMODE(real_private.stat().st_mode)
        except (OSError, ValueError) as exc:
            print(
                f"ERROR: existing real keypair could not be reused: {exc}",
                file=sys.stderr,
            )
            return stop8(
                f"existing real keypair could not be reused: {exc}"
            )
        stage8["keys_status"] = "reused"
    else:
        try:
            generate_keypair(real_private, real_public)
            stage8["keys_status"] = "newly generated"
            public_key = load_public_key(real_public)
            private_key = load_private_key(real_private)
            if private_key.pubkey_compressed() != public_key:
                raise VerificationError(
                    "generated public and private keys do not match"
                )
            private_mode = stat.S_IMODE(real_private.stat().st_mode)
        except (OSError, ValueError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return stop8(str(exc))
    stage8.update(
        {
            "private_mode": private_mode,
            "public_key_hex": public_key.hex(),
            "public_key_sha256": hashlib.sha256(public_key).hexdigest(),
        }
    )
    key_id = _stage8_key_id(public_key)
    stage8["key_id"] = key_id
    if reuse_keys:
        print(
            f"Reusing existing real keypair. Private key: {real_private} "
            f"(mode {private_mode:04o})"
        )
    else:
        print(
            f"Real keypair generated. Private key: {real_private} "
            f"(mode {private_mode:04o})"
        )
    print("Key info: secp256k1; compressed 33-byte public key; testnet WIF encoding.")
    print(
        f"Key ID: {key_id} (first {_STAGE8_KEY_ID_LENGTH} characters of "
        "SHA-256 of the public key)"
    )

    # --- Type-it-back confirmation (open question 2, answered Dec 12) ---
    # The user types the key ID back to prove they recorded the backup.
    # The private key itself is never typed back: it would sit in
    # terminal scrollback and shell history. Three attempts, then the
    # stage stops fail-closed; re-running setup resumes from the
    # already-generated real keypair.
    _print_save_this(
        f"your real private key file ({real_private}, mode {private_mode:04o})",
        "copy it somewhere safe — for example, a secure note in your "
        f"password manager — and label it \"SealRun real manifest "
        f"signing key — key ID {key_id}\"",
        "SealRun cannot recover this key, and you need it every time "
        "you re-seal after a model or config change.",
    )
    attempts_left = 3
    while True:
        try:
            typed = input("Type the key ID back to continue: ").strip().lower()
        except EOFError:
            return stop8("key ID was not typed back; backup not confirmed")
        if typed == key_id:
            break
        attempts_left -= 1
        if attempts_left == 0:
            print(
                "Setup stopped: the key ID was not typed back correctly "
                "after 3 attempts.",
                file=sys.stderr,
            )
            return stop8("key ID was not typed back correctly after 3 attempts")
        print(
            f"That does not match the key ID. {attempts_left} attempt(s) left."
        )

    # --- Artifact list: same artifacts, unless the user adjusts them ---
    print("\nThe real manifest will seal the same artifacts the demo used:")
    for artifact in artifacts:
        print(f"- {artifact}")
    if not _confirm_setup(
        "Keep the same artifacts for the real manifest? [y/N]: "
    ):
        adjusted = _collect_user_artifacts()
        if adjusted is None:
            print(
                "Setup stopped: no valid artifacts were provided.",
                file=sys.stderr,
            )
            return stop8("no valid artifacts were provided")
        print("\nArtifacts to seal:")
        for artifact in adjusted:
            print(f"- {artifact}")
        if not _confirm_setup("Continue with this artifact list? [y/N]: "):
            print(
                "Setup stopped: the artifact list was not confirmed.",
                file=sys.stderr,
            )
            return stop8("artifact list was not confirmed")
        artifacts = adjusted
        try:
            root = Path(
                os.path.commonpath(
                    [os.fspath(path.parent) for path in artifacts]
                )
            )
        except (OSError, ValueError) as exc:
            print(f"ERROR: manifest creation failed: {exc}", file=sys.stderr)
            return stop8(f"manifest creation failed: {exc}")
    stage8["artifacts"] = [artifact.name for artifact in artifacts]

    # --- Real manifest: same release identity as the demo (a re-seal) ---
    release_id = report["manifest"]["release_id"]
    release_seq = report["manifest"]["release_seq"]
    stage8["release_id"] = release_id
    stage8["release_seq"] = release_seq
    real_manifest_path = _STAGE8_MANIFEST
    real_signed_path = _STAGE8_SIGNED_MANIFEST
    manifest = None
    manifest_json = None
    reuse_manifest = False
    regenerate = False
    if os.path.lexists(real_manifest_path):
        existing_manifest = None
        try:
            existing_manifest = _read_json(real_manifest_path)
        except (OSError, VerificationError):
            existing_manifest = None
        reusable = (
            existing_manifest is not None
            and _manifest_matches_selection(
                existing_manifest, root, artifacts
            )
        )
        choice = _choose_existing_manifest(
            real_manifest_path, existing_manifest, reusable
        )
        if choice is None:
            print(
                f"Setup stopped: real manifest file already exists: "
                f"{real_manifest_path}; not reused or regenerated.",
                file=sys.stderr,
            )
            return stop8(
                f"real manifest file already exists: {real_manifest_path}"
            )
        if choice == "reuse":
            reuse_manifest = True
            manifest = existing_manifest
            manifest_json = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
            stage8["manifest_created"] = False
        else:
            regenerate = True
    if not reuse_manifest:
        try:
            relative_paths = [
                path.relative_to(root).as_posix() for path in artifacts
            ]
            manifest = create_manifest(
                root, relative_paths, release_id, release_seq
            )
            if regenerate:
                real_manifest_path.unlink()
            manifest_json = _write_json_new(real_manifest_path, manifest)
        except (OSError, ValueError) as exc:
            print(f"ERROR: real manifest creation failed: {exc}", file=sys.stderr)
            return stop8(f"real manifest creation failed: {exc}")
        stage8["manifest_created"] = True
    if reuse_manifest:
        print(f"Reusing existing real manifest: {real_manifest_path}")
    else:
        print(f"Real manifest written: {real_manifest_path}")
    print(
        "Public key for later verification (out of band; not embedded in "
        f"the signed manifest): {public_key.hex()}"
    )
    print("Unsigned real manifest contents (the exact payload Stage 8 will sign):")
    print(manifest_json, end="")

    # --- Manual signing with the real key (same flow as Stage 5) ---
    signing_result = _setup_manual_signing(
        real_manifest_path,
        real_signed_path,
        real_private,
        heading="Stage 8 — Manual signing of the real manifest",
        progress_number=8,
        progress_name="Real manifest signing key",
    )
    if signing_result != 0:
        stage8["signing_detail"] = (
            "not produced/refreshed or not confirmed; the wizard did not sign"
        )
        return stop8(
            "real manifest signing was refused or failed",
            signing_result,
        )
    stage8["signing_detail"] = (
        "produced/refreshed and confirmed this run by the manual command; "
        "the wizard did not sign"
    )

    # --- Mandatory verification (same gate as Stage 6) ---
    verified_manifest = _setup_verify(
        real_signed_path,
        root,
        real_public,
        stage8["verification"],
        heading="Stage 8",
    )
    if verified_manifest is None:
        return stop8(
            "real manifest verification failed: "
            + stage8["verification"]["detail"]
        )

    # --- First real verified launch (same pattern as Stage 7) ---
    if os.geteuid() == 0:
        launch_result = _setup_after_verification(
            verified_manifest,
            root=root,
            public_key_path=real_public,
            child_uid=child_uid,
            child_gid=child_gid,
            report=stage8,
            stage_number=8,
            stage_name="First real verified launch",
            stage_key="launch",
            journal_key="journal",
            command_name="first real launch command",
            launch_prompt="Run the first real verified launch now? [y/N]: ",
        )
    else:
        launch_result = _setup_elevated_launch(
            verified_manifest,
            root=root,
            public_key_path=real_public,
            child_uid=child_uid,
            child_gid=child_gid,
            report=stage8,
            manifest_path=real_signed_path,
            stage_number=8,
            stage_name="First real verified launch",
            stage_key="launch",
            journal_key="journal",
            command_name="first real launch command",
            launch_prompt="Run the first real verified launch now? [y/N]: ",
        )
    if launch_result != 0:
        return stop8(
            "real first launch failed: " + stage8["launch"]["detail"],
            launch_result,
        )
    _setup_progress_done(
        8,
        "Real manifest signing key",
        "real keypair ready, real manifest verified, first real launch complete",
    )
    stage8["status"] = "complete"
    stage8["detail"] = (
        "real keypair "
        + ("reused" if reuse_keys else "generated")
        + ", real manifest verified and launched"
    )
    return 0


def _stage9_otpauth_uri(username: str, secret: str, *, digits: int = 6) -> str:
    """otpauth:// URI payload for the authenticator app.

    The string an authenticator app ingests (the text form of the QR
    payload the manual ceremony shows as a secret). Terminal text only:
    no image/QR generation (stdlib only). The URI carries the TOTP
    secret, so callers print it once for enrollment and never write it
    to the report, the journal, or any log.
    """
    # ":" and "@" are valid in a URI path segment, so the conventional
    # "SealRun:alice" label stays readable; anything else (spaces,
    # slashes, ...) is percent-encoded.
    label = quote(f"SealRun:{username}", safe=":@")
    issuer = quote("SealRun", safe="")
    return (
        f"otpauth://totp/{label}?secret={secret}&issuer={issuer}"
        f"&digits={digits}&period=30"
    )


def _stage9_enrollment_proven(
    marker_path: Path, config_path: Path, anchor_address: str
) -> bool:
    """True if an earlier run already proved TOTP enrollment for this config.

    Fail-closed in the safe direction: a missing, unreadable, or
    mismatched record means the proof runs again — it never means the
    proof is skipped for a different config or address.
    """
    try:
        record = json.loads(marker_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(record, dict):
        return False
    return (
        record.get("enrollment_proven") is True
        and record.get("config") == str(config_path)
        and record.get("anchor_address") == anchor_address
    )


def _stage10_funding_address(anchor_address: str, network: str) -> str:
    """Funding address for ``network`` for the Stage 9 anchor key.

    Stage 9 records the testnet address only — no mainnet signer
    config exists in this build, so there is no mainnet address on
    file. The mainnet address for the same key is the same 20-byte
    hash with the mainnet version byte: a pure re-encoding of the
    public address, never key material. The wizard still never reads
    the anchor key file; it only re-encodes the address it already
    displays. A non-testnet address is refused rather than guessed
    at, so a corrupted Stage 9 record stops the stage fail-closed.
    """
    network = validate_network(network)
    if network == "testnet":
        # The testnet address is checked, not returned verbatim: a
        # garbage or wrong-network address must stop the stage here,
        # not be displayed and funded and fail only at signing time.
        version, payload = base58check_decode(anchor_address)
        if version != 0x6F or len(payload) != 20:
            raise ValueError(
                "anchor address is not a testnet P2PKH address"
            )
        return anchor_address
    version, payload = base58check_decode(anchor_address)
    if version != 0x6F or len(payload) != 20:
        raise ValueError(
            "anchor address is not a testnet P2PKH address; cannot "
            "derive its mainnet form"
        )
    return base58check_encode(0x00, payload)


def _stage10_address_balance(
    address: str, network: str, *, request_fn=None
) -> int | None:
    """Confirmed + unconfirmed balance in sats, or None if unknown.

    Queries the WoC confirmed/unconfirmed balance endpoints for the
    selected network, reusing broadcast's request helper — whose
    ``sealrun/1.0`` User-Agent WoC-TTN requires — and the
    network-matched WoC base, so a testnet address is never checked
    against mainnet or vice versa. Unconfirmed counts: faucet funds
    arrive spendable on receipt, so "funds visible" is confirmed +
    unconfirmed, not confirmed alone. Any failure — unreachable
    endpoint, non-200, malformed body, negative value — is None,
    never zero: an unknown balance must not be mistaken for an empty
    one. (WoC-TTN's address index has been observed failing: its
    confirmed/balance endpoint returned HTTP 500 for an address with
    no history on 2026-12-13, in line with the known-broken /unspent
    endpoints noted in broadcast.py. A lookup failure therefore stops
    the stage resumable; it never invents a balance.)
    """
    network = validate_network(network)
    base = validate_woc_network_base(
        WOC_TTN_BASE if network == "testnet" else WOC_MAINNET_BASE,
        network,
    )
    request = request_fn or _urllib_request
    total = 0
    for kind in ("confirmed", "unconfirmed"):
        url = f"{base}/address/{address}/{kind}/balance"
        try:
            status, body = request("GET", url, None)
        except Exception:  # noqa: BLE001 - a failed lookup is "unknown"
            return None
        if status != 200:
            return None
        try:
            value = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        # WoC answers these endpoints with a bare JSON number; accept
        # a {"confirmed": n} / {"unconfirmed": n} object too rather
        # than failing on the response shape.
        if isinstance(value, dict):
            value = value.get(kind)
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value < 0
        ):
            return None
        total += value
    return total


def _stage10_funding_record(marker_path: Path, anchor_address: str) -> dict | None:
    """Earlier Stage 10 funding record for this anchor address, if any.

    Fail-closed in the safe direction: a missing, unreadable,
    mismatched, or malformed record means the choice/funding check
    runs again — it never means funding is assumed for a different
    address or network.
    """
    try:
        record = json.loads(marker_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(record, dict):
        return None
    if record.get("anchor_address") != anchor_address:
        return None
    if record.get("network") not in ("testnet", "mainnet"):
        return None
    if not isinstance(record.get("funded"), bool):
        return None
    if not isinstance(record.get("funding_address"), str):
        return None
    # The confirmation source is optional — records written before it
    # existed are lookup confirmations. When present it must name a
    # real source, and a funding txid, when present, must be a string
    # (its 64-hex shape is checked where it is collected, not here:
    # this reader only refuses malformed records, it never trusts
    # the txid as proof of funding).
    if record.get("funding_source", "lookup") not in ("lookup", "explorer"):
        return None
    if record.get("funding_txid") is not None and not isinstance(
        record.get("funding_txid"), str
    ):
        return None
    # Cross-check the funding address against the anchor address: a
    # hand-edited record could pair the state with an arbitrary
    # address, and the unfunded-resume path would then check/fund
    # that address. A record that fails the derivation is treated as
    # no record at all.
    try:
        expected_funding = _stage10_funding_address(
            anchor_address, record["network"]
        )
    except ValueError:
        return None
    if record["funding_address"] != expected_funding:
        return None
    return record


def _stage10_write_funding_record(
    marker_path: Path,
    *,
    network: str,
    anchor_address: str,
    funding_address: str,
    funded: bool,
    balance_sats: int | None,
    funding_source: str = "lookup",
    funding_txid: str | None = None,
) -> None:
    """Write the wizard-owned Stage 10 funding record (no secrets).

    ``funding_source`` names how the funding was confirmed: "lookup"
    (the chain balance check answered) or "explorer" (the user
    confirmed it out-of-band in the explorer because the lookup did
    not answer). ``funding_txid`` is the funding txid the user pasted
    from the explorer, if any — informational only; Stage 11
    re-derives the funding UTXO from the chain and never trusts it.
    """
    _write_json(
        marker_path,
        {
            "network": network,
            "anchor_address": anchor_address,
            "funding_address": funding_address,
            "funded": funded,
            "balance_sats": balance_sats,
            "funding_source": funding_source,
            "funding_txid": funding_txid,
        },
    )


def _setup_stage9(report: dict, stop) -> int:
    """Stage 9 — anchor identity: signer config + TOTP enrollment proof.

    Runs after Stage 8 completes, only when the user continued at the
    fork. Creates the signer config and anchor key through the
    ceremony's own ``init_signer`` (testnet only — Stage 10 owns the
    network choice, so there is no mainnet config path in this slice),
    shows the otpauth:// enrollment payload once for the
    authenticator app (the single display of the TOTP secret — the
    bare-secret print from ``init_signer`` is suppressed here), and
    requires one code from the app as proof of enrollment before
    continuing. The proof is a stateless TOTP check:
    it never records the code or its time-step as used, so the same
    code may legitimately authorize the first signing later. The wizard
    displays the anchor address and never retains the anchor key: it
    never reads the key file, never prints the key/WIF, and never
    stores the password or TOTP secret in the report or journal.
    Resume: an existing config is reused (never regenerated or
    overwritten, never re-prompts for username/password); a proven
    enrollment is not asked again, but an unproven one still runs the
    proof. Every stop is fail-closed.
    """
    # Lazy import, like main()'s signer dispatch: the signer is the
    # ceremony's module, and the wizard only touches it from this stage.
    from .signer_cli import SignerError, init_signer, load_config, totp_verify

    report["current_stage"] = "Stage 9 — anchor identity (signer config)"
    stage9 = report["stage9"]
    stage9["status"] = "in progress"

    def stop9(detail: str, code: int = 1) -> int:
        stage9["status"] = "stopped"
        stage9["detail"] = detail
        return stop("Stage 9 — anchor identity (signer config)", detail, code)

    _setup_progress_start(9, "Anchor identity")
    print("\nStage 9 — Anchor identity (signer config)")
    print(
        "The anchor key is created inside the signing ceremony boundary. "
        "The wizard prepares the signer config; it never signs anything "
        "itself. The human approves each anchor with username, password, "
        "and an authenticator-app code at signing time."
    )
    print(
        "Stage 9 creates a testnet signer config. The network choice is "
        "Stage 10, a later slice; there is no mainnet config path here."
    )

    config_path = _STAGE9_SIGNER_CONFIG
    key_path = _STAGE9_SIGNER_KEY
    marker_path = _STAGE9_ENROLLMENT_MARKER
    stage9["config_path"] = config_path
    stage9["key_path"] = key_path
    # init_signer stores the key/log paths verbatim, and the signer
    # resolves a relative key_file against the config's directory — so
    # the wizard's relative paths ("keys/...") would resolve to
    # "keys/keys/..." at signing time. Hand init_signer absolute paths
    # so the config works with `sealrun signer sign` from any directory.
    config_abs = config_path.resolve()
    key_abs = key_path.resolve()
    try:
        config_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(f"ERROR: cannot create signer directory: {exc}", file=sys.stderr)
        return stop9(f"cannot create signer directory: {exc}")

    config = None
    if os.path.lexists(config_path):
        stage9["config_status"] = "reused"
        print(f"Existing signer config found: {config_path}")
        if not os.path.lexists(key_path):
            print(
                "ERROR: signer config exists but the anchor key file is "
                f"missing: {key_path}",
                file=sys.stderr,
            )
            return stop9(f"signer key file is missing: {key_path}")
        try:
            config = load_config(config_path)
        except SignerError as exc:
            print(
                f"ERROR: existing signer config is invalid: {exc}",
                file=sys.stderr,
            )
            return stop9(f"existing signer config is invalid: {exc}")
        # The config names its own key file: it must be the key file
        # this stage permission-checks below. A config created manually
        # (e.g. `sealrun signer init --key-file <elsewhere>`) would
        # otherwise pass stage 9 while the wizard checked an unrelated
        # file, and a config whose key target is missing would complete
        # stage 9 and fail only later at signing time.
        recorded_key = config.get("key_file")
        if not isinstance(recorded_key, str) or not recorded_key:
            print(
                "ERROR: existing signer config has no key_file.",
                file=sys.stderr,
            )
            return stop9("existing signer config has no key_file")
        recorded_key_path = Path(recorded_key)
        if not recorded_key_path.is_absolute():
            recorded_key_path = config_path.parent / recorded_key_path
        if recorded_key_path.resolve() != key_abs:
            print(
                "ERROR: existing signer config key_file "
                f"{recorded_key} does not match the wizard anchor key "
                f"file {key_path}.",
                file=sys.stderr,
            )
            return stop9(
                "existing signer config key_file does not match the "
                "wizard anchor key file"
            )
        print(
            "Reusing existing signer config. No new key was generated and "
            "no username or password was asked."
        )
    else:
        if os.path.lexists(key_path):
            print(
                "ERROR: anchor key file already exists without a signer "
                f"config: {key_path}. The wizard never deletes key "
                "material: move it aside or remove it yourself, then "
                "re-run setup.",
                file=sys.stderr,
            )
            return stop9(
                "anchor key file already exists without a signer config: "
                f"{key_path}"
            )
        print(
            "Create the signer identity: a username and password for the "
            "signing ceremony, plus an authenticator-app enrollment."
        )
        try:
            # init_signer's output includes the bare TOTP secret print;
            # the wizard must never forward it to the terminal. Do not
            # filter it by substring: a denylist the next secret-carrying
            # line could evade, and printing filtered output still hands
            # a secret-carrying value to print(). Discard every line
            # here instead and print only what the wizard needs, from
            # the returned config, below. The otpauth:// payload further
            # down is the single display of the secret.
            config = init_signer(
                config_abs, key_abs, output_fn=lambda line: None
            )
            print(
                "Next: `sealrun signer expect` to set the expected UTXO "
                "and payload."
            )
        except (SignerError, EOFError, OSError) as exc:
            print(
                f"ERROR: signer config could not be created: {exc}",
                file=sys.stderr,
            )
            return stop9(f"signer config could not be created: {exc}")
        stage9["config_status"] = "newly created"
        _print_save_this(
            "your signer username and password",
            "keep them in your password manager.",
            "every anchor approval asks for them. If you lose them, you "
            "cannot approve anchors with this signer config — you would "
            "have to start a new one.",
        )

    # The anchor key file is never read: its presence and permissions
    # are checked from metadata only. A group/world-readable or
    # symlinked key file stops the stage, the same rule the signer's
    # own private-file reader enforces when it does read the key.
    try:
        key_stat = os.lstat(key_path)
    except OSError as exc:
        print(f"ERROR: cannot inspect anchor key file: {exc}", file=sys.stderr)
        return stop9(f"cannot inspect anchor key file: {exc}")
    if not stat.S_ISREG(key_stat.st_mode) or stat.S_ISLNK(key_stat.st_mode):
        print(
            f"ERROR: anchor key file is not a regular file: {key_path}",
            file=sys.stderr,
        )
        return stop9(f"anchor key file is not a regular file: {key_path}")
    if stat.S_IMODE(key_stat.st_mode) & 0o077:
        print(
            f"ERROR: anchor key file is group- or world-readable: {key_path}",
            file=sys.stderr,
        )
        return stop9(f"anchor key file is group- or world-readable: {key_path}")

    # From here on only the address, username, and network leave this
    # function: the config dict (password hash record, TOTP secret) is
    # dropped before the stage completes and is never stored in the
    # report or journal. The TOTP secret below is a transient local
    # used only to build the enrollment payload and verify the proof.
    try:
        anchor_address = config["anchor_address"]
        username = config["username"]
        network = config["network"]
        secret = config["totp"]["secret"]
        digits = config["totp"].get("digits", 6)
    except (KeyError, TypeError, AttributeError) as exc:
        print(
            f"ERROR: signer config is missing expected fields: {exc}",
            file=sys.stderr,
        )
        return stop9("signer config is missing expected fields")
    if network != "testnet":
        print(
            f"ERROR: signer config is for network {network!r}; Stage 9 "
            "creates testnet configs only.",
            file=sys.stderr,
        )
        return stop9(f"signer config is for network {network!r}, not testnet")
    stage9.update(
        {
            "anchor_address": anchor_address,
            "username": username,
            "network": network,
        }
    )
    print(f"Anchor address ({network}): {anchor_address}")
    print(f"Signer config: {config_path}")
    print(f"Anchor key file: {key_path} (the wizard never reads it)")
    _print_save_this(
        "your anchor address",
        f"write down {anchor_address} and label it \"SealRun anchor "
        f"address ({network})\". Keep the anchor key file ({key_path}) "
        "safe — SealRun cannot recover it.",
        "this is the address you send anchor funding to, and the "
        "address change returns to.",
    )

    # --- TOTP enrollment proof ---
    if _stage9_enrollment_proven(marker_path, config_path, anchor_address):
        stage9["enrollment_proven"] = True
        print("TOTP enrollment was already proven on an earlier run.")
    else:
        if stage9["config_status"] == "newly created":
            print(
                "Add the TOTP secret to your authenticator app with the "
                "payload below (shown once — the setup does not repeat "
                "it); it carries the same secret for your app:"
            )
        else:
            print(
                "TOTP enrollment was not proven yet for this signer config. "
                "Add it to your authenticator app with this payload:"
            )
        # The otpauth URI carries the TOTP secret by design: the user
        # must see it to enroll the authenticator app — `signer init`
        # shows the bare secret, and this payload is the same secret in
        # app-ready form. It is terminal output only, never written to
        # the report, journal, or a log.
        print(_stage9_otpauth_uri(username, secret, digits=digits))
        _print_save_this(
            "the authenticator entry you just added",
            "leave it in your authenticator app — do not delete it.",
            "its codes approve every anchor. If you lose it, you cannot "
            "approve anchors with this signer config.",
        )
        print(
            "Enter one code from your authenticator app to prove the "
            "enrollment. The code is checked, never stored, and the same "
            "code may still be used for the first signing."
        )
        attempts_left = 3
        while True:
            try:
                code = input(
                    "Enter the 6-digit code from your authenticator app: "
                )
            except EOFError:
                return stop9("TOTP enrollment was not proven; no code was entered")
            if totp_verify(secret, code, time.time(), digits=digits):
                break
            attempts_left -= 1
            if attempts_left == 0:
                print(
                    "Setup stopped: the authenticator code was not accepted "
                    "after 3 attempts.",
                    file=sys.stderr,
                )
                return stop9("TOTP enrollment was not proven after 3 attempts")
            print(
                f"That code was not accepted. {attempts_left} attempt(s) left."
            )
        try:
            _write_json(
                marker_path,
                {
                    "config": str(config_path),
                    "anchor_address": anchor_address,
                    "enrollment_proven": True,
                },
            )
        except (OSError, VerificationError) as exc:
            print(
                "ERROR: the enrollment proof succeeded but could not be "
                f"recorded: {exc}",
                file=sys.stderr,
            )
            return stop9(
                "TOTP enrollment was proven but could not be recorded: "
                f"{exc}"
            )
        stage9["enrollment_proven"] = True
        print("TOTP enrollment proven.")

    # Drop the secret-bearing references before completing: nothing
    # secret survives Stage 9 in wizard memory, let alone in the
    # report or journal.
    secret = None
    config = None
    _setup_progress_done(
        9,
        "Anchor identity",
        "signer config ready, TOTP enrollment proven, "
        f"anchor address {anchor_address}",
    )
    stage9["status"] = "complete"
    stage9["detail"] = (
        "signer config "
        + stage9["config_status"]
        + ", TOTP enrollment proven"
    )
    return 0


def _stage10_explorer_url(network: str, address: str) -> str:
    """Teratestnet explorer link for an address (B10): the balance
    endpoint has been observed failing for all addresses while the
    explorer still answers, so a dead lookup points the user
    out-of-band instead of leaving them looping. The explorer's own
    balance display reads 0 for every address while the TTN address
    index is down (observed 2026-12-15) — the faucet payout txid,
    pasted at the next prompt, is the verification that counts."""
    base = (
        "https://woc-ttn.bsvblockchain.tech"
        if network == "testnet"
        else "https://whatsonchain.com"
    )
    return f"{base}/address/{address}"


def _stage10_print_next_steps() -> None:
    """Stage 10 is funded; Stage 11 (first anchor) is the next step.

    The wizard continues to Stage 11 on this run, and `sealrun anchor`
    repeats the same anchor later. Stage 12 (summary + ongoing rhythm)
    follows Stage 11. The manual equivalent — `sealrun
    anchor-payload`, then `sealrun signer expect` / `sealrun signer
    sign`, then broadcast — is documented in
    docs/guided-anchoring-flow.md. Printed on both the first-time and
    the resumed completion paths."""
    print(
        "\nWhat happens next: the first anchor. This wizard continues "
        "to Stage 11, which asks for the faucet payout txid, shows the "
        "decoded anchor tx in plain language, and hands it to the "
        "signing ceremony (username, password, and an "
        "authenticator-app code) before broadcasting — or anchor later "
        "with `sealrun anchor`. Note the faucet payout txid now: "
        "Stage 11 will ask for it. Stage 12 then summarises the "
        "setup and what happens next. The manual equivalent is "
        "`sealrun anchor-payload`, then `sealrun signer expect` / "
        "`sealrun signer sign`, then broadcast — see "
        "docs/guided-anchoring-flow.md."
    )


def _stage10_confirm_funding_out_of_band(
    marker_path: Path,
    stage10: dict,
    *,
    network: str,
    anchor_address: str,
    funding_address: str,
) -> str | None:
    """Confirm Stage 10 funding out-of-band in the explorer.

    Used only when the chain balance lookup did not answer: prints
    the Teratestnet explorer link, asks the user to verify the
    funding from the faucet payout txid — the explorer's balance
    display reads 0 for every address while the TTN address index
    is down (observed 2026-12-15), so the explorer page alone
    cannot confirm it — and proceeds only on their explicit yes.
    The funding txid is optional — pasted from the faucet claim if
    the user has it (it must look like a txid, 64 hex characters,
    or it is not recorded) — and is informational only: Stage 11
    re-derives the funding UTXO from the chain and never trusts it.

    Returns None when funding was confirmed and recorded (the caller
    proceeds), or a stop detail otherwise: no confirmation, a closed
    stdin, or a record that could not be written all stop the stage.
    A failed lookup alone never counts as funded.
    """
    print(
        "Open the Teratestnet explorer link above and check that at "
        f"least {_STAGE10_MIN_BALANCE_SATS} sats are funded at "
        f"{funding_address}. The explorer's balance display reads 0 "
        "for every address while the Teratestnet address index is "
        "down, so confirm from the faucet payout instead — the txid "
        "the faucet showed when you claimed."
    )
    try:
        confirmed = input(
            "Did you confirm the funding in the explorer? [y/n]: "
        ).strip().lower()
    except EOFError:
        return "funding was not confirmed; resume by re-running setup"
    if confirmed not in {"y", "yes"}:
        print(
            "Funding not confirmed in the explorer — the wizard does "
            "not proceed on an unconfirmed balance."
        )
        return (
            "funding was not confirmed in the explorer; "
            "resume by re-running setup"
        )
    try:
        txid = input(
            "Paste the funding txid from the explorer "
            "(Enter to skip): "
        ).strip()
    except EOFError:
        return "funding was not confirmed; resume by re-running setup"
    if txid and not HEX_64.fullmatch(txid):
        print(
            "That does not look like a txid (64 hex characters); "
            "it was not recorded."
        )
        txid = ""
    stage10.update(
        {
            "funded": True,
            "balance_sats": None,
            "funding_source": "explorer",
            "funding_txid": txid or None,
        }
    )
    try:
        _stage10_write_funding_record(
            marker_path,
            network=network,
            anchor_address=anchor_address,
            funding_address=funding_address,
            funded=True,
            balance_sats=None,
            funding_source="explorer",
            funding_txid=txid or None,
        )
    except (OSError, VerificationError) as exc:
        return f"funding was confirmed but could not be recorded: {exc}"
    return None


def _setup_stage10(report: dict, stop) -> int:
    """Stage 10 — network choice and funding (guided anchoring flow).

    Runs after Stage 9 completes. Asks which network the anchor
    lives on — Teratestnet (default, pre-selected) or mainnet. The
    funding address is the Stage 9 anchor address on Teratestnet, or the
    same key's mainnet re-encoding of it (see
    ``_stage10_funding_address``); the wizard never reads the anchor
    key. The user funds that address — Teratestnet via the TTN faucet
    link, mainnet from their own wallet — and the wizard checks the
    balance (confirmed + unconfirmed; faucet funds are spendable on
    receipt) and waits in a check-again/stop loop until at least one
    anchor's worth is visible. No funds, no proceed; an uncheckable
    balance is unknown, never zero. When the balance lookup does not
    answer, the wait also offers an out-of-band confirmation: the
    user verifies the funding in the Teratestnet explorer and the
    stage proceeds only on their explicit confirmation, recorded as
    such in ``keys/stage10-funding.json``. Every stop is fail-closed and
    resumable by re-running setup: the choice and funded state are
    recorded in ``keys/stage10-funding.json``, so an unfunded address
    resumes at the funding wait for the recorded network. A funded
    address is re-checked on resume — the record is a hint, not a
    verdict: an uncheckable balance stops, and a balance below one
    anchor's worth returns to the funding wait. Mainnet funding is
    NOT collected in this build: the signer refuses mainnet
    unconditionally and no mainnet signer config can be created, so
    choosing mainnet stops here with that stated instead of taking
    real BSV for a signing path that does not exist. (When mainnet
    signing lands, mainnet confirmation is required again at signing
    time via the guards ``SEALRUN_BSV_MAINNET_CONFIRM`` +
    ``--confirm-mainnet`` — the publish path enforces both.)
    """
    report["current_stage"] = "Stage 10 — network choice and funding"
    stage10 = report["stage10"]
    stage10["status"] = "in progress"

    def stop10(detail: str, code: int = 1) -> int:
        stage10["status"] = "stopped"
        stage10["detail"] = detail
        return stop("Stage 10 — network choice and funding", detail, code)

    _setup_progress_start(10, "Network choice and funding")
    print("\nStage 10 — Network choice and funding")

    anchor_address = report["stage9"].get("anchor_address")
    if not anchor_address:
        return stop10(
            "Stage 9 anchor address is missing; cannot fund an unknown address"
        )
    stage10["anchor_address"] = anchor_address

    marker_path = _STAGE10_FUNDING_MARKER
    record = _stage10_funding_record(marker_path, anchor_address)
    if record is not None and record.get("network") == "mainnet":
        # A record written before the mainnet stop landed (B6): the
        # old build collected mainnet funding, this one does not.
        # Refuse to resume it as mainnet rather than completing a
        # mainnet-funded stage for a signing path that does not exist.
        return stop10(
            "this run resumes a mainnet funding record, but mainnet "
            "signing is not enabled in this build: the signer refuses "
            "mainnet, so no mainnet anchor can be signed yet. Remove "
            f"{marker_path} and re-run setup to start over on testnet."
        )
    if record is not None and record["funded"] is True:
        # Funded on an earlier run: re-check the balance. The record
        # is unsigned JSON and the funds may have moved since, so it
        # is a resume hint, not a verdict — and stage 11 re-derives
        # the funding UTXO from the chain instead of trusting this
        # record. An uncheckable balance stops; a balance below one
        # anchor's worth returns to the funding wait.
        balance = _stage10_address_balance(
            record["funding_address"], record["network"]
        )
        if balance is None:
            print(
                "Check the address in the Teratestnet explorer — "
                "its balance display is unreadable while the "
                "address index is down, so confirm from the faucet "
                "payout txid: "
                f"{_stage10_explorer_url(record['network'], record['funding_address'])}"
            )
            return stop10(
                "funded address could not be re-checked: the chain "
                "lookup did not answer. The funds may or may not still "
                "be there — the wizard does not trust the earlier "
                "record alone."
            )
        if balance >= _STAGE10_MIN_BALANCE_SATS:
            stage10.update(
                {
                    "network": record["network"],
                    "funding_address": record["funding_address"],
                    "funded": True,
                    "balance_sats": balance,
                }
            )
            print(
                "Anchor funding re-checked: "
                f"{record['network']}, {record['funding_address']}, "
                f"{balance:,} sats visible."
            )
            try:
                _stage10_write_funding_record(
                    marker_path,
                    network=record["network"],
                    anchor_address=anchor_address,
                    funding_address=record["funding_address"],
                    funded=True,
                    balance_sats=balance,
                )
            except (OSError, VerificationError) as exc:
                return stop10(
                    "funding was confirmed but could not be recorded: "
                    f"{exc}"
                )
            _setup_progress_done(
                10,
                "Network choice and funding",
                f"{record['network']} anchor address funded: "
                f"{balance:,} sats",
            )
            stage10["status"] = "complete"
            stage10["detail"] = (
                f"{record['network']} funding re-checked on this run: "
                f"{balance:,} sats at {record['funding_address']}"
            )
            _stage10_print_next_steps()
            return 0
        # Funds moved or spent since the record was written: fall
        # through to the funding wait for the recorded network.
        network = record["network"]
        funding_address = record["funding_address"]
        print(
            f"Balance at {funding_address} is now {balance:,} sats — "
            f"below the {_STAGE10_MIN_BALANCE_SATS}-sat minimum, so the "
            "earlier funded record no longer holds. Funding again for "
            f"{network}."
        )
    elif record is not None and record["funded"] is False:
        # Resuming an unfunded run: the network choice (and, for
        # mainnet, the confirmation screen) already happened, so go
        # straight to the funding wait for the recorded network.
        network = record["network"]
        funding_address = record["funding_address"]
        print(
            f"Resuming Stage 10: {network} funding for "
            f"{funding_address} was not confirmed yet. To choose a "
            "different network, remove "
            f"{marker_path} and re-run setup."
        )
    else:
        print(
            "Which network should the anchor live on? Teratestnet is "
            "the default: free test coins, nothing real at stake."
        )
        print("[1] Teratestnet (default)")
        print("[2] Mainnet (real BSV — needs an explicit confirmation)")
        while True:
            try:
                choice = input(
                    "Choose a network [1/2, Enter=testnet]: "
                ).strip().lower()
            except EOFError:
                return stop10("no network was chosen")
            if choice in {"", "1", "testnet", "test"}:
                network = "testnet"
                break
            if choice in {"2", "mainnet", "main"}:
                network = "mainnet"
                break
            print("Choose 1 or 2 (Enter for testnet).")
        try:
            funding_address = _stage10_funding_address(anchor_address, network)
        except ValueError as exc:
            return stop10(
                f"anchor address cannot be used on {network}: {exc}"
            )

        if network == "mainnet":
            # Mainnet signing is not enabled in this build: the signer
            # refuses mainnet unconditionally and no mainnet signer
            # config can be created. Collecting mainnet funding now
            # would park real BSV in an address with no in-tool spend
            # path, so the stage stops here instead — before any
            # funding is asked for — and nothing is recorded.
            return stop10(
                "mainnet signing is not enabled in this build: the "
                "signer refuses mainnet, so no mainnet anchor can be "
                "signed yet. Fund nothing on mainnet from this wizard "
                "until the mainnet signing step lands; testnet is the "
                "available path."
            )

    stage10.update(
        {
            "network": network,
            "funding_address": funding_address,
            "funded": False,
            "balance_sats": None,
        }
    )
    try:
        _stage10_write_funding_record(
            marker_path,
            network=network,
            anchor_address=anchor_address,
            funding_address=funding_address,
            funded=False,
            balance_sats=None,
        )
    except (OSError, VerificationError) as exc:
        return stop10(f"funding record could not be written: {exc}")

    if network == "testnet":
        print(f"\nAnchor address (Teratestnet): {funding_address}")
        print(
            "Claim "
            f"{_STAGE10_TTN_FAUCET_CLAIM_SATS:,} Teratestnet sats for "
            "this address in your browser:"
        )
        print(f"  {_STAGE10_TTN_FAUCET_URL}")
        print(
            "The faucet pays out on Teratestnet, spendable on receipt "
            "— no confirmations to wait for."
        )
        _print_save_this(
            "the faucet payout txid",
            "when the faucet shows it, copy it somewhere you can find "
            "it — Stage 11 will ask for it.",
            "it is the only way the wizard finds your funding on chain.",
        )
    else:
        print(f"\nAnchor address (mainnet): {funding_address}")
        print(
            "Send at least the suggested "
            f"{_STAGE10_SUGGESTED_MAINNET_FUNDING_SATS:,} sats from your "
            "own wallet to that address."
        )
    print(
        "The wizard checks the balance and continues once at least "
        f"{_STAGE10_MIN_BALANCE_SATS} sats are visible at that address."
    )

    # Funding wait: check, then check-again or stop. No funds, no
    # proceed; an uncheckable balance is unknown, never funded. When
    # the lookup does not answer, the wait also offers an out-of-band
    # confirmation in the Teratestnet explorer — the stage proceeds
    # only on the user's explicit confirmation there, recorded as
    # such; a failed lookup alone never counts as funded.
    while True:
        balance = _stage10_address_balance(funding_address, network)
        lookup_failed = balance is None
        if lookup_failed:
            print(
                "Could not check the balance: the chain lookup did not "
                "answer. The funds may or may not be there — the wizard "
                "does not guess."
            )
            # The WoC-TTN balance endpoint has been observed failing
            # for all addresses (HTTP 500), and the explorer's own
            # balance display reads 0 for every address while the
            # index is down — so the link points the user at the
            # explorer for the txid, and the faucet payout txid is
            # the verification that counts.
            print(
                "Check the address in the Teratestnet explorer — "
                "its balance display is unreadable while the "
                "address index is down, so confirm from the faucet "
                "payout txid: "
                f"{_stage10_explorer_url(network, funding_address)}"
            )
            stage10["balance_sats"] = None
        elif balance >= _STAGE10_MIN_BALANCE_SATS:
            print(
                f"Funded: {balance:,} sats visible at {funding_address} "
                f"({network})."
            )
            stage10.update({"funded": True, "balance_sats": balance})
            try:
                _stage10_write_funding_record(
                    marker_path,
                    network=network,
                    anchor_address=anchor_address,
                    funding_address=funding_address,
                    funded=True,
                    balance_sats=balance,
                )
            except (OSError, VerificationError) as exc:
                return stop10(
                    "funding was confirmed but could not be recorded: "
                    f"{exc}"
                )
            break
        else:
            print(
                f"Balance at {funding_address}: {balance:,} sats — not "
                f"funded yet (need at least {_STAGE10_MIN_BALANCE_SATS})."
            )
            stage10["balance_sats"] = balance
        if network == "testnet":
            print(
                "If you have not claimed from the faucet yet, do that in "
                "your browser first — then choose c to check again."
            )
        if lookup_failed:
            prompt = (
                "Check the balance again, confirm in the explorer, "
                "or stop here and resume later? [c/o/s]: "
            )
        else:
            prompt = (
                "Check the balance again, or stop here and resume "
                "later? [c/s]: "
            )
        try:
            answer = input(prompt).strip().lower()
        except EOFError:
            return stop10(
                "funding was not confirmed; resume by re-running setup"
            )
        if answer in {"c", "check", "retry", "r"}:
            continue
        if lookup_failed and answer in {"o", "out-of-band", "explorer"}:
            stop_detail = _stage10_confirm_funding_out_of_band(
                marker_path,
                stage10,
                network=network,
                anchor_address=anchor_address,
                funding_address=funding_address,
            )
            if stop_detail is None:
                break
            return stop10(stop_detail)
        if answer in {"s", "stop", "q", "quit"}:
            return stop10(
                "funding was not confirmed; resume by re-running setup"
            )
        if lookup_failed:
            print(
                "Enter 'c' to check again, 'o' to confirm in the "
                "explorer, or 's' to stop."
            )
        else:
            print("Enter 'c' to check again or 's' to stop.")

    if stage10.get("funding_source") == "explorer":
        funded_summary = (
            f"{network} anchor address funded "
            "(confirmed in the Teratestnet explorer)"
        )
        detail = (
            f"{network} funding confirmed out-of-band via explorer "
            f"at {funding_address}"
        )
        if stage10.get("funding_txid"):
            detail += f"; funding txid {stage10['funding_txid']}"
    else:
        funded_summary = (
            f"{network} anchor address funded: "
            f"{stage10['balance_sats']:,} sats"
        )
        detail = (
            f"{network} funding confirmed: "
            f"{stage10['balance_sats']:,} sats at {funding_address}"
        )
    _setup_progress_done(
        10,
        "Network choice and funding",
        funded_summary,
    )
    stage10["status"] = "complete"
    stage10["detail"] = detail
    # Stage 11 (first anchor) runs next in this wizard; `sealrun
    # anchor` repeats it later. Point at it instead of leaving the
    # user at "funded" with nowhere to go.
    _stage10_print_next_steps()
    return 0


def _stage11_explorer_url(txid: str) -> str:
    """Teratestnet explorer link for an anchor tx (decision D4).
    Testnet only: the anchor flow never builds a mainnet tx, so the
    Teratestnet explorer is the only correct link here."""
    return f"https://woc-ttn.bsvblockchain.tech/tx/{txid}"


def _run_anchor_flow(
    *,
    journal,
    signer_config,
    anchor_record,
    manifest_paths,
    public_key_path,
    network,
    fee_sats: int = 500,
    anchor_label: str = "your first anchor",
    funding_txid: str | None = None,
    funding_vout: int = 0,
    woc_base: str | None = None,
    request_fn=None,
    input_fn=None,
    getpass_fn=None,
    output_fn=None,
) -> dict:
    """Shared stage-11 / `sealrun anchor` flow (slice 5).

    Prepare the unsigned anchor tx for the current journal head,
    show it in plain language, record the expectation with the
    ceremony, hand the tx to the ceremony for approval
    (username/password + TOTP, bound to the exact tx hash), broadcast
    the signed tx, and record the txid in the journal
    (`anchor_broadcast` event) and in the anchor-record store.

    The funding UTXO is re-derived from the chain, never from the
    stage-10 marker (`keys/stage10-funding.json` is never read here):
    a previous broadcast record's stored `tx_hex` yields its change
    output (repeat anchor), and the first anchor spends the faucet
    payout outpoint the user pastes (decision D1), verified on chain
    with `fetch_prev_output` in both cases. The value used downstream
    is always the chain-fetched value, never a user-typed one.

    Returns {"status": "anchored" | "already_anchored" | "stopped",
    "txid", "head_hash", "start_seq", "end_seq", "release_seq",
    "network", "explorer_url", "detail"}. "stopped" is fail-closed and
    resumable: nothing was signed or broadcast, or the broadcast
    failed with the record left pending. Testnet only: mainnet stops
    before any tx is built.
    """
    # Lazy import, like stage 9's: the signer is the ceremony's
    # module, and this flow only touches it from here.
    from .signer_cli import SignerError, load_config, set_expectation, sign_flow

    output = output_fn or print
    ask = input_fn or input
    journal_path = Path(journal)
    anchor_record_path = Path(anchor_record)

    def stopped(detail: str, **fields) -> dict:
        result = {
            "status": "stopped",
            "txid": None,
            "head_hash": None,
            "start_seq": None,
            "end_seq": None,
            "release_seq": None,
            "network": network,
            "explorer_url": None,
            "detail": detail,
        }
        result.update(fields)
        return result

    # Network: testnet only. Mainnet stops before any tx is built,
    # with the stage-10 wording.
    if network == "mainnet":
        return stopped(_MAINNET_SIGNING_NOT_ENABLED)
    if network != "testnet":
        return stopped(
            f"unknown network {network!r}: stage 11 anchors on testnet only"
        )

    # Fee: refuse above the effective cap before export. The signer
    # cap (2,000 sats) binds first in practice; SEALRUN_BSV_MAX_FEE_SAT
    # can lower the effective cap below it (decision D6).
    try:
        effective_cap = min(2000, load_fee_cap())
    except Exception as exc:  # noqa: BLE001 - a broken cap config stops the flow
        return stopped(f"cannot determine the fee cap: {exc}")
    if (
        not isinstance(fee_sats, int)
        or isinstance(fee_sats, bool)
        or fee_sats < 0
    ):
        return stopped(f"fee must be a non-negative integer, got {fee_sats!r}")
    if fee_sats > effective_cap:
        return stopped(
            f"fee {fee_sats:,} sats exceeds the effective anchor fee cap "
            f"of {effective_cap:,} sats (signer cap 2,000 sats; "
            "SEALRUN_BSV_MAX_FEE_SAT can lower it further)"
        )

    # Journal: read + hash-chain-verify. The head hash and the last
    # event drive the idempotency checks below.
    try:
        events = _read_jsonl(journal_path)
        _verify_audit_events(events)
    except FileNotFoundError:
        return stopped(f"journal not found: {journal_path}")
    except (OSError, VerificationError) as exc:
        return stopped(f"journal cannot be read or verified: {exc}")
    if not events:
        return stopped(f"journal is empty: {journal_path}")
    head_hash = str(events[-1]["event_hash"]).lower()
    last_event = events[-1]
    has_acceptance = any(
        isinstance(event, dict)
        and event.get("event_type") == MANIFEST_ACCEPTED_EVENT_TYPE
        for event in events
    )

    # Signer config: load it; the config is testnet-only by
    # construction, but check rather than assume.
    try:
        config = load_config(signer_config)
    except (OSError, SignerError, ValueError) as exc:
        return stopped(f"signer config cannot be loaded: {exc}")
    if config.get("network") == "mainnet":
        return stopped(_MAINNET_SIGNING_NOT_ENABLED)
    if config.get("network") != "testnet":
        return stopped(
            "signer config network is not testnet: "
            f"{config.get('network')!r}"
        )
    anchor_address = config.get("anchor_address")
    if not isinstance(anchor_address, str) or not anchor_address:
        return stopped("signer config has no anchor address")

    # Anchor-record store: read it (missing file = no anchor yet).
    # The store is the source of truth for the anchor itself.
    store_anchors: list[dict] = []
    if anchor_record_path.exists():
        try:
            store = _read_json(anchor_record_path)
        except (OSError, VerificationError) as exc:
            return stopped(f"anchor record store is unreadable: {exc}")
        if not isinstance(store, dict) or not isinstance(
            store.get("anchors"), list
        ):
            return stopped(
                "anchor record store is corrupt: expected a JSON object "
                f"with an anchors list: {anchor_record_path}"
            )
        store_anchors = [
            record for record in store["anchors"] if isinstance(record, dict)
        ]
    broadcast_records = [
        record
        for record in store_anchors
        if record.get("status") == "broadcast"
    ]
    latest_broadcast = broadcast_records[-1] if broadcast_records else None

    # Manifests / public key (acceptance binding, anchor.py §2.2).
    # Resolved here, before the idempotency check below: branch (a)
    # re-derives the stored record's payload with them, so an
    # acceptance in the journal is bound the same way for a stored
    # record as for a fresh anchor. The pair goes together; a missing
    # file fails closed only when the journal holds an acceptance that
    # needs binding (decision D8) — a pure wizard journal has none,
    # so absent defaults are simply not supplied. Explicitly-passed
    # paths are checked for existence by the `sealrun anchor`
    # dispatch before this call.
    manifest_list = list(manifest_paths) if manifest_paths else []
    if bool(manifest_list) != bool(public_key_path):
        return stopped(
            "--manifest and --public-key go together: supply the signed "
            "manifest envelopes and the manifest-signing public key, or "
            "neither"
        )
    missing = [
        str(path) for path in manifest_list if not Path(path).is_file()
    ]
    if public_key_path is not None and not Path(public_key_path).is_file():
        missing.append(str(public_key_path))
    if missing and has_acceptance:
        return stopped(
            "journal contains a manifest_accepted event, but the signed "
            "manifest / public key needed to check its binding "
            f"is missing: {', '.join(missing)}. Re-supply them with "
            "--manifest and --public-key."
        )
    manifests = None
    public_key = None
    existing_manifests = [
        path for path in manifest_list if Path(path).is_file()
    ]
    if (
        existing_manifests
        and public_key_path is not None
        and Path(public_key_path).is_file()
    ):
        try:
            manifests = [_read_json(Path(path)) for path in existing_manifests]
            public_key = load_public_key(Path(public_key_path))
        except (OSError, VerificationError) as exc:
            return stopped(
                f"signed manifest / public key cannot be loaded: {exc}"
            )

    # Idempotency (decision D2). (a) A broadcast record for this head
    # hash: the head is already anchored. (b) The journal's last event
    # is the anchor_broadcast event for the latest broadcast record
    # (same txid, same end_seq) with nothing after it: the head has
    # advanced past the anchor only by the anchor event itself.
    # Either way: report the existing txid, build nothing, append
    # nothing.
    for record in broadcast_records:
        record_head = record.get("head_hash")
        if isinstance(record_head, str) and record_head.lower() == head_hash:
            # A stored record is only believed after it has been
            # re-derived from the journal (the A1 rule
            # Publisher.build_checkpoint enforces): the store is a
            # local file the threat model treats as attacker-writable,
            # so a record claiming this head is already broadcast
            # must reproduce the journal-derived payload before the
            # flow acts on it. Its txid must be 64-hex, and the
            # payload re-derived for the record's own
            # (start_seq, end_seq, prev_txid) — against the
            # already-read journal snapshot, with the manifests /
            # public key resolved above so acceptances are bound —
            # must equal the record's payload_hex. A record that
            # fails any of that stops fail-closed ("store
            # inconsistent with the journal"); it is never reported
            # as anchored.
            txid = record.get("txid")
            if not isinstance(txid, str) or not HEX_64.fullmatch(txid):
                return stopped(
                    "anchor record store is inconsistent with the "
                    "journal: the stored broadcast record for the "
                    "current head has no usable txid; refusing to "
                    "report the head as anchored"
                )
            record_start = record.get("start_seq")
            record_end = record.get("end_seq")
            record_prev = record.get("prev_txid")
            record_payload = record.get("payload_hex")
            if (
                not isinstance(record_start, int)
                or isinstance(record_start, bool)
                or not isinstance(record_end, int)
                or isinstance(record_end, bool)
                or not isinstance(record_prev, str)
                or not HEX_64.fullmatch(record_prev)
                or not isinstance(record_payload, str)
            ):
                return stopped(
                    "anchor record store is inconsistent with the "
                    "journal: the stored broadcast record for the "
                    "current head is malformed; refusing to report "
                    "the head as anchored"
                )
            try:
                rederived = create_anchor_payload(
                    journal_path,
                    start_seq=record_start,
                    prev_txid=record_prev,
                    manifests=manifests,
                    public_key=public_key,
                    end_seq=record_end,
                    events=events,
                )["payload_hex"]
            except (VerificationError, ValueError, TypeError) as exc:
                return stopped(
                    "anchor record store is inconsistent with the "
                    "journal: the stored broadcast record for the "
                    "current head cannot be re-derived from the "
                    f"journal ({exc}); refusing to report the head "
                    "as anchored"
                )
            if rederived != record_payload:
                return stopped(
                    "anchor record store is inconsistent with the "
                    "journal: the stored broadcast record for the "
                    "current head does not match the payload derived "
                    "from the journal; refusing to report the head "
                    "as anchored"
                )
            detail = (
                f"journal head already anchored as {txid}; nothing "
                "built, nothing appended"
            )
            output(detail)
            return {
                "status": "already_anchored",
                "txid": txid,
                "head_hash": head_hash,
                "start_seq": record.get("start_seq"),
                "end_seq": record.get("end_seq"),
                "release_seq": record.get("release_seq"),
                "network": "testnet",
                "explorer_url": (
                    _stage11_explorer_url(txid)
                    if isinstance(txid, str)
                    else None
                ),
                "detail": detail,
            }
    if latest_broadcast is not None and last_event.get("event_type") == (
        "anchor_broadcast"
    ):
        try:
            last_detail = json.loads(last_event.get("detail") or "")
        except ValueError:
            last_detail = None
        if (
            isinstance(last_detail, dict)
            and last_detail.get("txid") == latest_broadcast.get("txid")
            and last_detail.get("end_seq") == latest_broadcast.get("end_seq")
        ):
            txid = latest_broadcast.get("txid")
            # Same bar as branch (a): a txid that is not 64-hex is
            # not a txid, so the head is not reported as anchored.
            if not isinstance(txid, str) or not HEX_64.fullmatch(txid):
                return stopped(
                    "anchor record store is inconsistent with the "
                    "journal: the latest broadcast record has no "
                    "usable txid; refusing to report the head as "
                    "anchored"
                )
            detail = (
                f"journal head already anchored as {txid}; nothing "
                "built, nothing appended"
            )
            output(detail)
            return {
                "status": "already_anchored",
                "txid": txid,
                "head_hash": latest_broadcast.get("head_hash"),
                "start_seq": latest_broadcast.get("start_seq"),
                "end_seq": latest_broadcast.get("end_seq"),
                "release_seq": latest_broadcast.get("release_seq"),
                "network": "testnet",
                "explorer_url": (
                    _stage11_explorer_url(txid)
                    if isinstance(txid, str)
                    else None
                ),
                "detail": detail,
            }

    # Funding UTXO, re-derived from the chain. Precedence: an
    # explicitly supplied outpoint wins; else the previous broadcast
    # record's change output (repeat anchor); else the faucet payout
    # outpoint the user pastes (first anchor, decision D1).
    if funding_txid is not None:
        if not isinstance(funding_txid, str) or not HEX_64.fullmatch(
            funding_txid.strip()
        ):
            return stopped(
                f"funding txid must be 64 hexadecimal characters, got "
                f"{funding_txid!r}"
            )
        if (
            not isinstance(funding_vout, int)
            or isinstance(funding_vout, bool)
            or not 0 <= funding_vout <= 0xFFFFFFFF
        ):
            return stopped(f"funding vout must be a uint32, got {funding_vout!r}")
        funding_txid_resolved = funding_txid.strip().lower()
        funding_vout_resolved = funding_vout
    elif latest_broadcast is not None:
        prev_tx_hex = latest_broadcast.get("tx_hex")
        prev_txid = latest_broadcast.get("txid")
        if not isinstance(prev_tx_hex, str) or not prev_tx_hex:
            return stopped(
                "previous anchor record has no stored tx_hex, so the "
                "funding UTXO (its change output) cannot be derived; "
                "re-run with an explicit --funding-txid"
            )
        if not isinstance(prev_txid, str) or not HEX_64.fullmatch(prev_txid):
            return stopped(
                "previous anchor record has no usable txid; re-run with "
                "an explicit --funding-txid"
            )
        try:
            prev_tx = parse_tx(bytes.fromhex(prev_tx_hex))
        except ValueError as exc:
            return stopped(
                f"previous anchor tx_hex does not parse: {exc}; re-run "
                "with an explicit --funding-txid"
            )
        change_outs = [
            (index, out)
            for index, out in enumerate(prev_tx.outputs)
            if not (out.script and out.script[0] == 0x6A)
        ]
        if len(change_outs) != 1:
            return stopped(
                "previous anchor tx has "
                f"{len(change_outs)} non-OP_RETURN outputs, expected "
                "exactly one change output; re-run with an explicit "
                "--funding-txid"
            )
        funding_txid_resolved = prev_txid.lower()
        funding_vout_resolved = change_outs[0][0]
    else:
        # First anchor: the funding outpoint is the faucet payout, and
        # its txid is known only to the faucet response / the user.
        # Ask for it; the value is re-fetched from the chain below,
        # never taken from the user.
        output(
            "First anchor: the funding payment is the faucet payout to "
            f"{anchor_address}."
        )
        try:
            pasted = (
                ask(
                    "Paste the faucet payout txid (the txid the faucet "
                    "showed when you claimed): "
                )
                or ""
            ).strip().lower()
        except EOFError:
            return stopped("no faucet payout txid was pasted")
        if not pasted:
            return stopped(
                "no faucet payout txid was pasted; stage 10 told you to "
                "note it — claim again or find it in the faucet response "
                "and re-run"
            )
        if not HEX_64.fullmatch(pasted):
            return stopped(
                "faucet payout txid must be 64 hexadecimal characters"
            )
        try:
            vout_answer = (
                ask(
                    "Which output (vout) of that payout paid the anchor "
                    "address? [Enter=0]: "
                )
                or ""
            ).strip()
        except EOFError:
            return stopped("no funding vout was given")
        if vout_answer == "":
            funding_vout_resolved = 0
        else:
            try:
                funding_vout_resolved = int(vout_answer, 10)
            except ValueError:
                return stopped(
                    f"funding vout must be an integer, got {vout_answer!r}"
                )
            if not 0 <= funding_vout_resolved <= 0xFFFFFFFF:
                return stopped(
                    f"funding vout must be a uint32, got {vout_answer!r}"
                )
        funding_txid_resolved = pasted

    # Verify the outpoint on chain: the fetched script must pay to the
    # anchor address, and the fetched value is the value used
    # downstream. Any fetch failure stops, resumable; never invent a
    # value. (Spent-ness cannot be checked here: WoC-TTN's unspent
    # index is broken, so a spent outpoint is caught at broadcast,
    # when the network refuses the double-spend.)
    woc = woc_base or WOC_TTN_BASE
    try:
        script_hex, funding_value = fetch_prev_output(
            woc,
            funding_txid_resolved,
            funding_vout_resolved,
            request_fn,
        )
    except BroadcastError as exc:
        return stopped(
            "cannot verify the funding output on chain: "
            f"{exc}. Nothing was built; check the outpoint and re-run."
        )
    try:
        expected_script = build_p2pkh_script_for_address(
            anchor_address, network="testnet"
        )
        fetched_script = bytes.fromhex(script_hex)
    except (ValueError, TypeError) as exc:
        return stopped(f"funding output script cannot be checked: {exc}")
    if fetched_script != expected_script:
        return stopped(
            "funding output "
            f"{funding_txid_resolved}:{funding_vout_resolved} does not "
            "pay to the anchor address "
            f"{anchor_address}; the funding outpoint must be the "
            "previous anchor's change output, or the faucet payout to "
            "that address"
        )
    if funding_value < fee_sats:
        return stopped(
            f"funding output holds {funding_value:,} sats, less than "
            f"the {fee_sats:,}-sat fee; fund the anchor address and "
            "re-run"
        )
    # Effective fee: change below the dust limit is absorbed into the
    # fee (bsv.build_anchor_unsigned), so in the one-output case the
    # real fee is the whole funding value, not fee_sats. The cap
    # check must use the real fee: with --fee-sats 2000 and funding
    # of 2,000-2,545 sats the real fee is up to 2,545 sats, which
    # the nominal check above lets through. Refuse before export.
    effective_fee = (
        funding_value if funding_value - fee_sats < DUST_SATS else fee_sats
    )
    if effective_fee > effective_cap:
        return stopped(
            f"effective fee {effective_fee:,} sats exceeds the effective "
            f"anchor fee cap of {effective_cap:,} sats (signer cap 2,000 "
            "sats; SEALRUN_BSV_MAX_FEE_SAT can lower it further): the "
            f"funding output holds {funding_value:,} sats and the "
            f"{fee_sats:,}-sat fee leaves change below the "
            f"{DUST_SATS:,}-sat dust limit, so the remainder is absorbed "
            "into the fee"
        )
    one_output = funding_value < fee_sats + DUST_SATS
    if one_output:
        output(
            "WARNING: the funding output covers the fee but leaves no "
            "change output (the remainder is below the 546-sat dust "
            "limit), so this anchor is a one-output tx. The next "
            "anchor will need fresh funding — there is no change "
            "output to spend."
        )

    # Build the unsigned tx. export_unsigned runs build_checkpoint
    # (payload = current journal head, chain position from the record
    # store) and re-fetches the funding output itself.
    try:
        publisher = Publisher(
            PublisherConfig(
                journal=journal_path,
                anchor_record=anchor_record_path,
                manifests=tuple(manifests) if manifests is not None else (),
                public_key=public_key,
            )
        )
        exported = publisher.export_unsigned(
            funding_txid=funding_txid_resolved,
            funding_vout=funding_vout_resolved,
            change_address=anchor_address,
            fee_sats=fee_sats,
            woc_base=woc,
            network="testnet",
            request_fn=request_fn,
        )
    except (PublisherError, VerificationError) as exc:
        return stopped(f"cannot prepare the unsigned anchor tx: {exc}")
    payload = exported["payload"]
    payload_hex = payload["payload_hex"]
    unsigned_hex = exported["unsigned_hex"]
    unsigned_txid = exported["unsigned_txid"]
    if exported["funding_value"] != funding_value:
        return stopped(
            "funding output value changed between the chain check and "
            "the export "
            f"({funding_value:,} vs {exported['funding_value']:,} sats); "
            "nothing was signed — re-run"
        )

    # Plain-language decoded-tx display, before the ceremony. This is
    # the wizard's display, not the signer's format_review (that runs
    # at signing time, inside sign_flow).
    change_sats = funding_value - fee_sats
    if change_sats >= DUST_SATS:
        change_text = (
            f"{change_sats:,} sats back to the anchor address "
            f"{anchor_address} (change)"
        )
    else:
        change_text = (
            "no change output — the remainder is below dust and is "
            "absorbed into the fee"
        )
    output("\nAnchor transaction (unsigned — nothing is approved yet):")
    output(f"  Anchoring journal head: {payload['head_hash']}")
    output(
        "  Sequence range: "
        f"{payload['start_seq']}..{payload['end_seq']} "
        f"(release sequence {payload['release_seq']})"
    )
    output(f"  Previous anchor: {payload['prev_txid']}")
    output(
        "  Funding: "
        f"{funding_txid_resolved}:{funding_vout_resolved} "
        f"({funding_value:,} sats, verified on chain)"
    )
    output(f"  Change: {change_text}")
    output(f"  Fee: {effective_fee:,} sats (cap {effective_cap:,} sats)")
    output("  Network: testnet")
    output(
        "  Unsigned txid (cross-check against the signer display): "
        f"{unsigned_txid}"
    )

    # Record the expectation with the chain-fetched value, then hand
    # off to the ceremony with the recorded expectation only — never
    # an override, so sign_flow checks against what was recorded here
    # (expected_source == "recorded", no override banner).
    try:
        set_expectation(
            signer_config,
            prev_txid=payload["prev_txid"],
            utxo_txid=funding_txid_resolved,
            utxo_vout=funding_vout_resolved,
            utxo_value=funding_value,
            expected_payload_hex=payload_hex,
        )
    except SignerError as exc:
        return stopped(
            f"signer refused the expectation: {exc}. Nothing was "
            "signed; the recorded expectation stays in place — re-run "
            "to try again."
        )
    try:
        signed_hex = sign_flow(
            signer_config,
            unsigned_hex,
            input_fn=input_fn,
            getpass_fn=getpass_fn,
            output_fn=output,
            network="testnet",
        )
    except SignerError as exc:
        return stopped(
            f"signing stopped: {exc}. Nothing was broadcast; the "
            "recorded expectation stays in place — re-run to try again."
        )
    except (EOFError, KeyboardInterrupt):
        return stopped(
            "signing stopped: no approval was given. Nothing was "
            "broadcast; the recorded expectation stays in place — "
            "re-run to try again."
        )

    # Broadcast the signed tx. broadcast_signed rebuilds the expected
    # unsigned tx fresh, so a journal that advanced after the export
    # refuses the stale signed tx here instead of broadcasting it.
    try:
        record = publisher.broadcast_signed(
            signed_hex=signed_hex,
            funding_txid=funding_txid_resolved,
            funding_vout=funding_vout_resolved,
            change_address=anchor_address,
            fee_sats=fee_sats,
            woc_base=woc,
            network="testnet",
            request_fn=request_fn,
        )
    except (PublisherError, VerificationError) as exc:
        return stopped(
            f"broadcast failed: {exc}. The anchor record stays pending "
            "— re-run to retry."
        )
    txid = record.get("txid")
    if not isinstance(txid, str) or not HEX_64.fullmatch(txid):
        return stopped(
            "broadcast returned no usable txid; the anchor record "
            f"store is {anchor_record_path}"
        )
    explorer_url = _stage11_explorer_url(txid)
    detail_obj = {
        "txid": txid,
        "head_hash": payload["head_hash"],
        "start_seq": payload["start_seq"],
        "end_seq": payload["end_seq"],
        "release_seq": payload["release_seq"],
        "prev_txid": payload["prev_txid"],
        "network": "testnet",
        "explorer_url": explorer_url,
    }
    # Record the txid in the journal AFTER broadcast only — a failed
    # broadcast must never leave a journal event claiming an anchor.
    journal_warning = None
    try:
        append_audit_event(
            journal_path,
            "anchor_broadcast",
            json.dumps(detail_obj, sort_keys=True),
        )
    except (OSError, VerificationError) as exc:
        journal_warning = (
            "WARNING: the anchor broadcast, but the journal event "
            f"could not be recorded ({exc}). The txid is recorded in "
            f"the anchor record store ({anchor_record_path}); "
            "re-running `sealrun anchor` will report this anchor as "
            "already anchored."
        )
        output(journal_warning)
    output(f"\nAnchored: {txid}")
    output(f"Explorer: {explorer_url}")
    output(f"Journal: {journal_path} (end_seq {payload['end_seq']})")
    _print_save_this(
        anchor_label,
        f"keep this link with your setup notes: {explorer_url} "
        f"(txid {txid}).",
        "this is the public proof your journal head is on chain.",
        output_fn=output,
    )
    detail = (
        f"anchored txid {txid} (testnet); explorer {explorer_url}; "
        f"journal {journal_path} end_seq {payload['end_seq']}"
    )
    if journal_warning is not None:
        detail += "; journal event could not be recorded (see warning)"
    return {
        "status": "anchored",
        "txid": txid,
        "head_hash": payload["head_hash"],
        "start_seq": payload["start_seq"],
        "end_seq": payload["end_seq"],
        "release_seq": payload["release_seq"],
        "network": "testnet",
        "explorer_url": explorer_url,
        "detail": detail,
    }


def _setup_stage11(report: dict, stop) -> int:
    """Stage 11 — first anchor (guided anchoring flow).

    Runs after Stage 10 completes. Resolves the wizard inputs from
    the report (journal from Stage 8, signer config from Stage 9,
    network from Stage 10), runs the shared anchor flow, and records
    the result in ``report["stage11"]`` for the self-check report.
    Every stop is fail-closed and resumable by re-running setup.
    """
    report["current_stage"] = "Stage 11 — first anchor"
    stage11 = report["stage11"]
    stage11["status"] = "in progress"

    def stop11(detail: str, code: int = 1) -> int:
        stage11["status"] = "stopped"
        stage11["detail"] = detail
        return stop("Stage 11 — first anchor", detail, code)

    _setup_progress_start(11, "First anchor")
    print("\nStage 11 — First anchor")
    journal8 = report["stage8"].get("journal") or {}
    journal = journal8.get("path") or _setup_journal_path_for_report()
    config_path = report["stage9"].get("config_path") or _STAGE9_SIGNER_CONFIG
    network = report["stage10"].get("network")
    if journal is None:
        return stop11("no journal path is recorded; cannot anchor without a journal")
    if network is None:
        return stop11("Stage 10 network is missing; cannot anchor without a network")
    result = _run_anchor_flow(
        journal=journal,
        signer_config=config_path,
        anchor_record=_STAGE11_ANCHOR_RECORD,
        manifest_paths=[_STAGE8_SIGNED_MANIFEST],
        public_key_path=_STAGE8_PUBLIC_KEY,
        network=network,
        fee_sats=_STAGE11_FEE_SATS,
    )
    if result["status"] == "stopped":
        return stop11(result["detail"])
    # Belt and braces on the M1 fix: stage 11 must never be marked
    # complete with a txid that is not a real 64-hex txid (a forged
    # record used to reach here as `txid: None`).
    if not isinstance(result["txid"], str) or not HEX_64.fullmatch(
        result["txid"]
    ):
        return stop11(
            "anchor flow reported success without a usable txid; "
            "stage 11 was not marked complete"
        )
    stage11.update(
        {
            "status": "complete",
            "detail": result["detail"],
            "network": result["network"],
            "txid": result["txid"],
            "head_hash": result["head_hash"],
            "start_seq": result["start_seq"],
            "end_seq": result["end_seq"],
            "release_seq": result["release_seq"],
            "explorer_url": result["explorer_url"],
            "journal": str(journal),
        }
    )
    _setup_progress_done(
        11,
        "First anchor",
        f"anchored {result['txid']} ({result['network']})",
    )
    print("Anchor again later with `sealrun anchor` — same ceremony, same checks.")
    return 0


def _setup_stage12(report: dict, stop) -> int:
    """Stage 12 — done, and what happens next (guided anchoring flow).

    Runs after Stage 11 completes. Display-only: reads the real key
    ID (Stage 8), anchor address and network (Stages 9/10), and first
    anchor txid and explorer link (Stage 11) from the report and
    prints the summary screen plus the ongoing rhythm. No ceremony,
    no network calls, no new state, no change to stages 8-11. It asks
    the user nothing.
    """
    report["current_stage"] = "Stage 12 — Done, and what happens next"
    stage12 = report["stage12"]
    stage12["status"] = "in progress"

    def stop12(detail: str, code: int = 1) -> int:
        stage12["status"] = "stopped"
        stage12["detail"] = detail
        return stop("Stage 12 — Done, and what happens next", detail, code)

    _setup_progress_start(12, "Done, and what happens next")
    print("\nStage 12 — Done, and what happens next")
    # Guard: stage 12 must never print a summary with a missing txid.
    # (Reachable only if called directly / wired wrongly — _setup_run
    # only calls it after stage 11 is complete.)
    stage11 = report.get("stage11") or {}
    if stage11.get("status") != "complete" or not stage11.get("txid"):
        return stop12("Stage 11 did not complete; nothing to summarise")
    stage8 = report.get("stage8") or {}
    stage9 = report.get("stage9") or {}
    stage10 = report.get("stage10") or {}
    key_id = stage8.get("key_id") or "not recorded"
    anchor_address = (
        stage9.get("anchor_address") or stage10.get("funding_address")
    )
    network = stage11.get("network") or stage10.get("network")
    journal8 = stage8.get("journal") or {}
    journal_path = stage11.get("journal") or journal8.get("path")
    private_mode = stage8.get("private_mode")
    private_mode_text = (
        f"{private_mode:04o}" if isinstance(private_mode, int) else "unknown"
    )
    print("\nSetup complete. Your real setup is anchored.")
    print(f"\nReal key ID: {key_id}")
    print(f"  Private key: {_STAGE8_PRIVATE_KEY} (mode {private_mode_text})")
    print(f"  Public key: {_STAGE8_PUBLIC_KEY}")
    print(f"  Signed manifest: {_STAGE8_SIGNED_MANIFEST}")
    print(f"Anchor address: {anchor_address or 'not recorded'} ({network})")
    print(f"  Signer config: {_STAGE9_SIGNER_CONFIG}")
    print(f"First anchor: {stage11['txid']}")
    print(f"  Explorer: {stage11.get('explorer_url')}")
    print(f"  Journal: {journal_path} (end_seq {stage11.get('end_seq')})")
    print("Where things live:")
    print(
        f"  Keys: {_STAGE8_PRIVATE_KEY}, {_STAGE8_PUBLIC_KEY}, "
        f"{_STAGE9_SIGNER_CONFIG}"
    )
    print(
        f"  State: {_STAGE8_SIGNED_MANIFEST}, {_STAGE11_ANCHOR_RECORD}"
    )
    print(f"  Journal: {journal_path}")
    print("\nWhat happens next:")
    print("- Launch through SealRun as usual; the journal keeps recording.")
    print(
        "- Anchor again whenever you want the journal head pinned "
        "with `sealrun anchor`."
    )
    print(
        "- Re-seal when the model or config changes, then anchor the "
        "new head."
    )
    print(
        "- Manual equivalents of everything the wizard just did: "
        "docs/using-sealrun.md"
    )
    print("\nKeep safe — SealRun cannot recover these for you:")
    print(f"- Real private key file: {_STAGE8_PRIVATE_KEY}")
    print("- Signer username and password, and your authenticator entry.")
    print(f"- First anchor link: {stage11.get('explorer_url')}")
    stage12["status"] = "complete"
    stage12["detail"] = "summary shown; ongoing rhythm explained"
    _setup_progress_done(
        12,
        "Done, and what happens next",
        "setup complete, first anchor on chain",
    )
    return 0


def _setup_run(args, report, *, on_verified: Callable[[dict], int] | None = None) -> int:
    # A `~/...` key path arrives unexpanded: argparse's `type=Path` does
    # not expand `~`, so without this the wizard would treat it as a
    # literal directory named `~` under the working directory.
    args.private_key = _expand_user_path(args.private_key)
    args.public_key = _expand_user_path(args.public_key)

    def stop(stage: str, detail: str, code: int = 1) -> int:
        report["stop"] = {"stage": stage, "detail": detail}
        _setup_progress_failed(stage, detail)
        return code

    report["current_stage"] = "Stage 1 — environment"
    _setup_progress_header()
    _setup_progress_start(1, "Environment")
    (
        python_ok,
        pip_available,
        installed,
        importable,
        sealrun_ok,
    ) = _check_setup_environment()
    report["environment"] = {
        "python_version": ".".join(str(part) for part in sys.version_info[:3]),
        "python_ok": python_ok,
        "pip_available": pip_available,
        "sealrun_importable": importable,
    }
    if not installed:
        print(
            "Recommended install command (run from the repository root): "
            "pip install -e ."
        )
    if not python_ok:
        print(
            "Setup stopped: SealRun requires Python 3.10 or newer.",
            file=sys.stderr,
        )
        return stop("Stage 1 — environment", "Python 3.10 or newer is required")
    if not pip_available:
        print(
            "Setup stopped: pip is unavailable for this Python interpreter.",
            file=sys.stderr,
        )
        return stop("Stage 1 — environment", "pip is unavailable")

    if not sealrun_ok:
        if installed:
            print(
                "Setup stopped: SealRun is installed but could not be imported. "
                "Fix the installation before continuing.",
                file=sys.stderr,
            )
            return stop(
                "Stage 1 — environment",
                "SealRun is installed but could not be imported",
            )
        if not _confirm_setup("Install SealRun now with pip? [y/N]: "):
            print("Setup stopped: SealRun installation was not approved.", file=sys.stderr)
            return stop("Stage 1 — environment", "SealRun installation was not approved")

        print("Installing SealRun with the current Python interpreter...")
        try:
            result = subprocess.run(
                [sys.executable, "-m", "pip", "install", "-e", "."],
                cwd=Path(__file__).resolve().parent.parent,
                check=False,
            )
        except OSError as exc:
            print(f"FAIL: SealRun installation ({exc})", file=sys.stderr)
            return stop("Stage 1 — environment", f"SealRun installation failed: {exc}")
        if result.returncode != 0:
            print(
                f"FAIL: SealRun installation (pip exited with status {result.returncode})",
                file=sys.stderr,
            )
            return stop(
                "Stage 1 — environment",
                f"pip exited with status {result.returncode}",
            )

        (
            python_ok,
            pip_available,
            _,
            importable,
            sealrun_ok,
        ) = _check_setup_environment()
        report["environment"] = {
            "python_version": ".".join(str(part) for part in sys.version_info[:3]),
            "python_ok": python_ok,
            "pip_available": pip_available,
            "sealrun_importable": importable,
        }
        if not python_ok or not pip_available or not sealrun_ok:
            print(
                "Setup stopped: the required environment checks did not pass "
                "after installation.",
                file=sys.stderr,
            )
            return stop(
                "Stage 1 — environment",
                "required environment checks did not pass after installation",
            )

    _setup_progress_done(
        1,
        "Environment",
        f"Python {report['environment']['python_version']}, pip available, "
        "SealRun importable",
    )
    report["current_stage"] = "Stage 2 — keys"
    _setup_progress_start(2, "Keys")
    print()
    print(
        "WARNING: These are DEMONSTRATION keys. Production keys stay offline "
        "or in an HSM and outside this workflow."
    )
    existing_paths = [
        path for path in (args.private_key, args.public_key) if os.path.lexists(path)
    ]
    force = False
    reuse_keys = False
    if existing_paths:
        report["keys"]["status"] = "pre-existing"
        try:
            report["keys"]["private_mode"] = stat.S_IMODE(
                args.private_key.stat().st_mode
            )
        except OSError:
            pass
        print("Existing key file(s) found: " + ", ".join(str(path) for path in existing_paths))
        if len(existing_paths) == 2:
            # Both halves of the pair exist, so the keypair can be reused.
            choice = _choose_existing_keys()
            if choice is None:
                print("Setup stopped: existing key files were not changed.", file=sys.stderr)
                return stop("Stage 2 — keys", "existing key overwrite was declined")
            if choice == "reuse":
                reuse_keys = True
            else:
                force = True
        elif not _confirm_setup("Overwrite existing key file(s) and generate a new demo keypair? [y/N]: "):
            print("Setup stopped: existing key files were not changed.", file=sys.stderr)
            return stop("Stage 2 — keys", "existing key overwrite was declined")
        else:
            force = True

    if reuse_keys:
        try:
            public_key = load_public_key(args.public_key)
            private_key = load_private_key(args.private_key)
            if private_key.pubkey_compressed() != public_key:
                raise VerificationError("existing public and private keys do not match")
            private_mode = stat.S_IMODE(args.private_key.stat().st_mode)
        except (OSError, ValueError) as exc:
            print(
                f"ERROR: existing keypair could not be reused: {exc}",
                file=sys.stderr,
            )
            return stop(
                "Stage 2 — keys",
                f"existing keypair could not be reused: {exc}",
            )
        report["keys"]["status"] = "reused"
    else:
        try:
            generate_keypair(args.private_key, args.public_key, force=force)
            report["keys"]["status"] = "newly generated"
            public_key = load_public_key(args.public_key)
            private_key = load_private_key(args.private_key)
            if private_key.pubkey_compressed() != public_key:
                raise VerificationError("generated public and private keys do not match")
            private_mode = stat.S_IMODE(args.private_key.stat().st_mode)
        except (OSError, ValueError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return stop("Stage 2 — keys", str(exc))
    report["keys"].update(
        {
            "private_mode": private_mode,
            "public_key_hex": public_key.hex(),
            "public_key_sha256": hashlib.sha256(public_key).hexdigest(),
        }
    )

    if reuse_keys:
        print(
            f"Reusing existing keypair. Private key: {args.private_key} "
            f"(mode {private_mode:04o})"
        )
    else:
        print(
            f"Demo keypair generated. Private key: {args.private_key} "
            f"(mode {private_mode:04o})"
        )
    print(f"Public key: {public_key.hex()}")
    print("Key info: secp256k1; compressed 33-byte public key; testnet WIF encoding.")
    print(f"Public key SHA-256: {hashlib.sha256(public_key).hexdigest()}")
    _setup_progress_done(
        2,
        "Keys",
        "existing keypair reused" if reuse_keys else "demo keypair generated",
    )

    report["current_stage"] = "Stage 3 — artifacts"
    _setup_progress_start(3, "Artifacts")
    artifact_source = _choose_artifact_source()
    if artifact_source is None:
        print("Setup stopped: no artifact source was selected.", file=sys.stderr)
        return stop("Stage 3 — artifacts", "no artifact source was selected")

    demo_root = None
    if artifact_source == "1":
        artifacts = _collect_user_artifacts()
        if artifacts is None:
            print("Setup stopped: no valid artifacts were provided.", file=sys.stderr)
            return stop("Stage 3 — artifacts", "no valid artifacts were provided")
        artifact_source_name = "user-provided"
    else:
        demo_artifacts = _create_demo_artifacts()
        if demo_artifacts is None:
            return stop("Stage 3 — artifacts", "demo artifacts could not be created")
        demo_root, artifacts = demo_artifacts
        artifact_source_name = "wizard demo"
    report["artifacts"] = {
        "source": artifact_source_name,
        "names": [artifact.name for artifact in artifacts],
    }

    print("\nArtifacts to seal:")
    for artifact in artifacts:
        print(f"- {artifact}")
    if not _confirm_setup("Continue with this artifact list? [y/N]: "):
        print("Setup stopped: the artifact list was not confirmed.", file=sys.stderr)
        if demo_root is not None:
            try:
                shutil.rmtree(demo_root)
            except OSError as exc:
                print(
                    f"ERROR: could not remove unconfirmed demo directory "
                    f"{demo_root}: {exc}",
                    file=sys.stderr,
                )
        return stop("Stage 3 — artifacts", "artifact list was not confirmed")

    print(f"Stage 3 complete: {len(artifacts)} artifact(s) confirmed.")
    _setup_progress_done(3, "Artifacts", f"{len(artifacts)} artifact(s) confirmed")
    if demo_root is not None:
        print(f"Demo artifacts remain in: {demo_root}")

    report["current_stage"] = "Stage 4 — manifest"
    _setup_progress_start(4, "Manifest")
    manifest_path = Path("state/manifest.json")
    report["manifest"]["path"] = manifest_path
    try:
        root = Path(os.path.commonpath([os.fspath(path.parent) for path in artifacts]))
        relative_paths = [path.relative_to(root).as_posix() for path in artifacts]
    except (OSError, ValueError) as exc:
        print(f"ERROR: manifest creation failed: {exc}", file=sys.stderr)
        return stop("Stage 4 — manifest", f"manifest creation failed: {exc}")

    manifest = None
    manifest_json = None
    reuse_manifest = False
    regenerate = False
    if os.path.lexists(manifest_path):
        existing_manifest = None
        try:
            existing_manifest = _read_json(manifest_path)
        except (OSError, VerificationError):
            existing_manifest = None
        reusable = (
            existing_manifest is not None
            and _manifest_matches_selection(existing_manifest, root, artifacts)
        )
        choice = _choose_existing_manifest(
            manifest_path, existing_manifest, reusable
        )
        if choice is None:
            print(
                f"Setup stopped: manifest file already exists: {manifest_path}; "
                "not reused or regenerated.",
                file=sys.stderr,
            )
            return stop(
                "Stage 4 — manifest",
                f"manifest file already exists: {manifest_path}",
            )
        if choice == "reuse":
            reuse_manifest = True
            manifest = existing_manifest
            manifest_json = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
            report["manifest"]["release_id"] = manifest["release_id"]
            report["manifest"]["release_seq"] = manifest["release_seq"]
            report["manifest"]["created"] = False
        else:
            regenerate = True

    if not reuse_manifest:
        try:
            release_id = input("Release ID [local-dev-release]: ").strip()
            release_id = release_id or "local-dev-release"
            report["manifest"]["release_id"] = release_id
            release_seq_text = input("Release sequence (required integer): ").strip()
        except EOFError:
            print("Setup stopped: release details were not provided.", file=sys.stderr)
            return stop("Stage 4 — manifest", "release details were not provided")
        try:
            release_seq = int(release_seq_text)
            report["manifest"]["release_seq"] = release_seq
        except ValueError:
            print("ERROR: release sequence must be an integer.", file=sys.stderr)
            return stop("Stage 4 — manifest", "release sequence must be an integer")

        try:
            manifest = create_manifest(root, relative_paths, release_id, release_seq)
            if regenerate:
                # The user explicitly chose regenerate, so replacing the
                # old file is approved. Build the new manifest first so a
                # creation failure leaves the old one intact.
                manifest_path.unlink()
            manifest_json = _write_json_new(manifest_path, manifest)
        except (OSError, ValueError) as exc:
            print(f"ERROR: manifest creation failed: {exc}", file=sys.stderr)
            return stop("Stage 4 — manifest", f"manifest creation failed: {exc}")
        report["manifest"]["created"] = True

    if reuse_manifest:
        print(f"Reusing existing manifest: {manifest_path}")
    else:
        print(f"Unsigned manifest written: {manifest_path}")
    print(
        "Public key for later verification (out of band; not embedded in "
        f"the signed manifest): {public_key.hex()}"
    )
    print("Unsigned manifest contents (the exact payload Stage 5 will sign):")
    print(manifest_json, end="")
    print("Stage 4 complete. The manifest is unsigned; signing was not run.")
    _setup_progress_done(
        4,
        "Manifest",
        "existing manifest reused" if reuse_manifest else "unsigned manifest written",
    )
    signed_manifest_path = Path("state/manifest.signed.json")
    report["signing"]["path"] = signed_manifest_path
    report["current_stage"] = "Stage 5 — manual signing"
    _setup_progress_start(5, "Manual signing")
    signing_result = _setup_manual_signing(
        manifest_path,
        signed_manifest_path,
        args.private_key,
    )
    if signing_result != 0:
        report["signing"]["detail"] = (
            "not produced/refreshed or not confirmed; the wizard did not sign"
        )
        return stop(
            "Stage 5 — manual signing",
            "manual signing was refused or failed",
            signing_result,
        )
    report["signing"]["detail"] = (
        "produced/refreshed and confirmed this run by the manual command; "
        "the wizard did not sign"
    )
    _setup_progress_done(5, "Manual signing", "signed manifest received")

    report["current_stage"] = "Stage 6 — verification"
    _setup_progress_start(6, "Verification")
    verified_manifest = _setup_verify(
        signed_manifest_path,
        root,
        args.public_key,
        report["stage6"],
    )
    if verified_manifest is None:
        return stop(
            "Stage 6 — verification",
            report["stage6"]["detail"],
        )
    _setup_progress_done(
        6,
        "Verification",
        f"{report['stage6']['artifact_count']} artifact(s) verified",
    )
    if on_verified is not None:
        report["stage7"] = {
            "status": "not run",
            "detail": "skipped by the on_verified test hook",
        }
        report["current_stage"] = "on_verified test hook"
        result = on_verified(verified_manifest)
        if result != 0:
            return stop(
                "on_verified test hook",
                f"returned status {result}",
                result,
            )
        report["outcome"] = {"status": "stage6_complete"}
        return result
    report["current_stage"] = "Stage 7 — launch"
    _setup_progress_start(7, "First verified launch")
    try:
        child_uid, child_gid = _setup_launch_identity()
    except VerificationError as exc:
        return stop("Stage 7 — launch", str(exc))
    if os.geteuid() == 0:
        result = _setup_after_verification(
            verified_manifest,
            root=root,
            public_key_path=args.public_key,
            child_uid=child_uid,
            child_gid=child_gid,
            report=report,
        )
    else:
        result = _setup_elevated_launch(
            verified_manifest,
            root=root,
            public_key_path=args.public_key,
            child_uid=child_uid,
            child_gid=child_gid,
            report=report,
        )
    if result != 0:
        return stop(
            "Stage 7 — launch",
            report["stage7"]["detail"],
            result,
        )
    _setup_progress_done(
        7, "First verified launch", "verified artifacts read through their descriptors"
    )
    stage8_result = _setup_stage8(
        args,
        report,
        stop,
        root=root,
        artifacts=artifacts,
        child_uid=child_uid,
        child_gid=child_gid,
    )
    if stage8_result != 0:
        return stage8_result
    if report["stage8"]["status"] != "complete":
        # The user stopped at the fork: demo only. Stage 9 does not run.
        return 0
    stage9_result = _setup_stage9(report, stop)
    if stage9_result != 0:
        return stage9_result
    if report["stage9"]["status"] != "complete":
        # Stage 9 did not complete: Stage 10 does not run.
        return 0
    stage10_result = _setup_stage10(report, stop)
    if stage10_result != 0:
        return stage10_result
    if report["stage10"]["status"] != "complete":
        # Stage 10 did not complete: Stage 11 does not run.
        return 0
    stage11_result = _setup_stage11(report, stop)
    if stage11_result != 0:
        return stage11_result
    if report["stage11"]["status"] != "complete":
        # Stage 11 did not complete: Stage 12 does not run.
        return 0
    return _setup_stage12(report, stop)


def _setup(
    args, *, on_verified: Callable[[dict], int] | None = None
) -> int:
    report = {
        "outcome": {},
        "current_stage": "setup",
        "stop": None,
        "environment": {
            "python_version": None,
            "python_ok": None,
            "pip_available": None,
            "sealrun_importable": None,
        },
        "keys": {
            "private_key_path": args.private_key,
            "private_mode": None,
            "public_key_hex": None,
            "public_key_sha256": None,
            "status": "not generated",
        },
        "artifacts": {"source": None, "names": None},
        "manifest": {
            "release_id": "not set",
            "release_seq": "not set",
            "path": Path("state/manifest.json"),
            "created": False,
        },
        "signing": {
            "path": Path("state/manifest.signed.json"),
            "detail": "not run; the wizard does not sign",
        },
        "stage6": {"status": "not run", "detail": "setup stopped before Stage 6"},
        "stage7": {"status": "not run", "detail": "setup stopped before Stage 7"},
        "stage8": {
            "status": "not run",
            "detail": "setup stopped before Stage 8",
            "private_key_path": _STAGE8_PRIVATE_KEY,
            "public_key_path": _STAGE8_PUBLIC_KEY,
            "private_mode": None,
            "public_key_hex": None,
            "public_key_sha256": None,
            "key_id": None,
            "keys_status": "not generated",
            "artifacts": None,
            "manifest_path": _STAGE8_MANIFEST,
            "signed_manifest_path": _STAGE8_SIGNED_MANIFEST,
            "release_id": "not set",
            "release_seq": "not set",
            "manifest_created": False,
            "signing_detail": "not run; the wizard does not sign",
            "verification": {
                "status": "not run",
                "detail": "setup stopped before Stage 8",
            },
            "launch": {
                "status": "not run",
                "detail": "setup stopped before Stage 8",
            },
            "journal": {"path": None, "status": "not created"},
            "demo_keys_archived": [],
        },
        "stage9": {
            "status": "not run",
            "detail": "setup stopped before Stage 9",
            "config_path": _STAGE9_SIGNER_CONFIG,
            "key_path": _STAGE9_SIGNER_KEY,
            "config_status": "not created",
            "username": None,
            "network": None,
            "anchor_address": None,
            "enrollment_proven": False,
        },
        "stage10": {
            "status": "not run",
            "detail": "setup stopped before Stage 10",
            "network": None,
            "anchor_address": None,
            "funding_address": None,
            "funded": False,
            "balance_sats": None,
        },
        "stage11": {
            "status": "not run",
            "detail": "setup stopped before Stage 11",
            "network": None,
            "txid": None,
            "head_hash": None,
            "start_seq": None,
            "end_seq": None,
            "release_seq": None,
            "explorer_url": None,
            "journal": None,
        },
        "stage12": {
            "status": "not run",
            "detail": "setup stopped before Stage 12",
        },
        "journal": {"path": None, "status": "not created"},
    }
    try:
        result = _setup_run(args, report, on_verified=on_verified)
    except KeyboardInterrupt:
        report["outcome"] = {
            "status": "stopped",
            "stage": report["current_stage"],
            "detail": "interrupted",
        }
        raise
    except Exception as exc:
        detail = str(exc) or type(exc).__name__
        if (
            report["current_stage"] == "Stage 6 — verification"
            and report["stage6"]["status"] == "not run"
        ):
            report["stage6"] = {"status": "failed", "detail": detail}
        elif (
            report["current_stage"] == "Stage 7 — launch"
            and report["stage7"]["status"] == "not run"
        ):
            report["stage7"] = {"status": "failed", "detail": detail}
            if (
                report["journal"]["path"] is not None
                and report["journal"]["status"] != "already existed and was refused"
            ):
                report["journal"]["status"] = (
                    "seed status not verified after an unexpected launch failure"
                )
        elif report["current_stage"] == "Stage 8 — real manifest signing key":
            if report["stage8"]["status"] == "in progress":
                report["stage8"]["status"] = "stopped"
                report["stage8"]["detail"] = detail
        elif report["current_stage"] == "Stage 9 — anchor identity (signer config)":
            if report["stage9"]["status"] == "in progress":
                report["stage9"]["status"] = "stopped"
                report["stage9"]["detail"] = detail
        elif report["current_stage"] == "Stage 10 — network choice and funding":
            if report["stage10"]["status"] == "in progress":
                report["stage10"]["status"] = "stopped"
                report["stage10"]["detail"] = detail
        elif report["current_stage"] == "Stage 11 — first anchor":
            if report["stage11"]["status"] == "in progress":
                report["stage11"]["status"] = "stopped"
                report["stage11"]["detail"] = detail
        elif report["current_stage"] == "Stage 12 — Done, and what happens next":
            if report["stage12"]["status"] == "in progress":
                report["stage12"]["status"] = "stopped"
                report["stage12"]["detail"] = detail
        elif report["current_stage"] == "Stage 5 — manual signing":
            report["signing"]["detail"] = (
                f"failed ({detail}); the wizard did not sign"
            )
        report["outcome"] = {
            "status": "stopped",
            "stage": report["current_stage"],
            "detail": detail,
        }
        raise
    else:
        if result == 0 and report["outcome"].get("status") != "stage6_complete":
            report["outcome"] = {"status": "complete"}
        elif result != 0:
            stop = report["stop"] or {
                "stage": report["current_stage"],
                "detail": f"setup returned status {result}",
            }
            report["outcome"] = {
                "status": "stopped",
                "stage": stop["stage"],
                "detail": stop["detail"],
            }
        return result
    finally:
        _setup_self_check_report(report)


# ---------------------------------------------------------------------------
# Journal chain view (terminal visual #3)
# ---------------------------------------------------------------------------
# Display only: prints the hash chain `audit-verify` just verified, one
# event per two lines, so a reader can see each link instead of taking
# "AUDIT OK" on trust. It never changes what is sealed, signed, verified,
# or journaled, and it never re-validates acceptance bindings or classifies
# run states. The authoritative pass/fail always comes from
# `_verify_audit_events` in core.py; the helper below only locates the
# break for display when that check has already failed, checking the same
# facts in the verifier's own per-event order and reusing core's v2 detail
# validator, so the view can never disagree with `audit-verify` about
# whether the chain is intact.

_CHAIN_VIEW_WINDOW = 5  # events shown at each end of a long journal


def _one_line(value: str) -> str:
    """Collapse a display string to one line (newlines become spaces)."""
    return value.replace("\r", " ").replace("\n", " ")


def _trunc_display(value: str, limit: int) -> str:
    """Truncate a display string, marking the cut with ``...``."""
    return value if len(value) <= limit else value[:limit] + "..."


def _trunc_hash(value) -> str:
    """Truncate a hash for display: first 12 hex chars + ``...``."""
    if not isinstance(value, str):
        return "?"
    return _trunc_display(value, 12)


def _chain_event_summary(event: dict) -> str:
    """Return one event's summary line (the part after ``[✓] seq N``)."""
    event_type = event.get("event_type")
    if not isinstance(event_type, str):
        return "?"
    if event_type == MANIFEST_ACCEPTED_EVENT_TYPE:
        try:
            detail = json.loads(
                event.get("detail") or "",
                object_pairs_hook=_no_duplicate_object,
            )
        except ValueError:
            return "manifest_accepted"
        if not isinstance(detail, dict):
            return "manifest_accepted"
        return (
            "manifest_accepted  release "
            f"{detail.get('release_id', '?')} "
            f"(seq {detail.get('release_seq', '?')})  "
            f"manifest {_trunc_hash(detail.get('manifest_hash'))}"
        )
    if event_type in V2_EVENT_TYPES:
        try:
            detail = _run_event_detail(event)
        except VerificationError:
            # The detail does not parse: show the type, never a guess.
            return event_type
        run = _trunc_display(str(detail.get("run_id", "?")), 8)
        if event_type == V2_LAUNCH_EVENT_TYPE:
            executable = detail.get("executable", "?")
            if not isinstance(executable, str):
                executable = "?"
            count = detail.get("artifact_count", "?")
            return (
                f"v2_launch  run {run}  "
                f"{_trunc_display(_one_line(executable), 40)}  "
                f"{count} artifact(s)  "
                f"manifest {_trunc_hash(detail.get('manifest_hash'))}"
            )
        if event_type == V2_FINISH_EVENT_TYPE:
            parts = [f"v2_finish  run {run}"]
            exit_code = detail.get("exit_code")
            if isinstance(exit_code, int) and not isinstance(exit_code, bool):
                if exit_code < 0:
                    parts.append(f"terminated by signal {-exit_code}")
                else:
                    parts.append(f"exit {exit_code}")
            else:
                parts.append("exit ?")
            duration_ms = detail.get("duration_ms")
            if isinstance(duration_ms, int) and not isinstance(duration_ms, bool):
                parts.append(f"{duration_ms / 1000:.2f}s")
            signal = detail.get("launcher_signal")
            if signal == 1:
                parts.append("launcher got SIGHUP")
            elif signal == 2:
                parts.append("launcher got SIGINT")
            elif signal == 15:
                parts.append("launcher got SIGTERM")
            elif signal:
                parts.append(f"launcher got signal {signal}")
            if detail.get("escalated"):
                parts.append("escalated")
            return "  ".join(parts)
        if event_type == V2_LAUNCH_FAILED_EVENT_TYPE:
            stage = detail.get("stage", "?")
            reason = detail.get("reason", "")
            text = f"v2_launch_failed  run {run}  stage {stage}"
            if isinstance(reason, str) and reason:
                text += f": {_trunc_display(_one_line(reason), 60)}"
            return text
        return event_type
    # Legacy free-form event: show the detail as recorded, never interpreted.
    detail = event.get("detail")
    text = detail if isinstance(detail, str) else "?"
    return f"{event_type}  {_trunc_display(_one_line(text), 60)}"


def _sequence_in_message(message: str) -> int | None:
    """Extract the sequence from a verifier error like ``... at sequence N``."""
    marker = "at sequence "
    at = message.rfind(marker)
    if at < 0:
        return None
    digits = ""
    for char in message[at + len(marker):]:
        if char.isdigit():
            digits += char
        else:
            break
    return int(digits) if digits else None


def _gloss_for_message(message: str) -> str:
    """Plain-language gloss for a verifier failure, shown on the break line."""
    if message.startswith("audit event hash mismatch"):
        return "(stored hash does not match the recomputed hash)"
    if message.startswith("audit chain broken"):
        return "(previous hash does not match the hash of the event above it)"
    if message.startswith("audit sequence mismatch"):
        return "(sequence number is not the expected sequence)"
    if message.startswith("unknown v2 event type"):
        return "(unknown v2 event type)"
    if message.startswith(("malformed v2 event detail", "invalid v2 event detail")):
        return "(event detail is invalid)"
    if message.startswith("malformed audit event"):
        return "(event is malformed)"
    return "(event does not verify)"


def _locate_chain_break(events, message):
    """Locate the first event where the chain breaks, for display only.

    Returns ``(index, gloss)`` or ``None``. The walk checks the same facts
    the verifier checks, in the verifier's own per-event order (stored
    hash, previous hash, sequence, then the v2 type/detail checks, reusing
    core's own detail validator), so a journal with two independent faults
    is still located at the first one the verifier would raise on. The
    verifier's error message is only a fallback: if the walk somehow finds
    nothing, the sequence named in the message is used instead.
    """
    previous = "0" * 64
    expected_seq = 1
    for index, event in enumerate(events):
        if not isinstance(event, dict) or "event_hash" not in event:
            return index, "(event is malformed)"
        event_hash = event["event_hash"]
        if not isinstance(event_hash, str) or not HEX_64.fullmatch(event_hash):
            return index, "(event hash is malformed)"
        body = {k: v for k, v in event.items() if k != "event_hash"}
        try:
            actual = hashlib.sha256(canonical_json_bytes(body)).hexdigest()
        except (TypeError, ValueError):
            return index, "(event is malformed)"
        if actual != event_hash.lower():
            return index, "(stored hash does not match the recomputed hash)"
        prev = event.get("previous_hash")
        if (
            not isinstance(prev, str)
            or not HEX_64.fullmatch(prev)
            or prev.lower() != previous
        ):
            return index, "(previous hash does not match the hash of the event above it)"
        seq = event.get("seq")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq != expected_seq:
            return index, (
                "(recorded seq "
                f"{seq if isinstance(seq, int) and not isinstance(seq, bool) else '?'} "
                f"is not the expected sequence {expected_seq})"
            )
        event_type = event.get("event_type")
        if isinstance(event_type, str) and event_type.startswith(V2_EVENT_TYPE_PREFIX):
            if event_type not in V2_EVENT_TYPES:
                return index, "(unknown v2 event type)"
            try:
                detail = _run_event_detail(event)
            except VerificationError:
                return index, "(event detail is invalid)"
            try:
                _validate_v2_event_detail(event_type, detail)
            except VerificationError:
                return index, "(event detail does not satisfy the v2 schema)"
        previous = event_hash.lower()
        expected_seq += 1
    seq = _sequence_in_message(message)
    if seq is not None and 1 <= seq <= len(events):
        return seq - 1, _gloss_for_message(message)
    return None


def _chain_display_indices(count, show_all, break_index):
    """Indices to display: all of a short journal, else first/last 5.

    A broken chain is never windowed away: if the break falls inside the
    omitted middle, the window expands to include the breaking event plus
    the verified event before it and the ``[?]`` event after it.
    """
    if count <= 2 * _CHAIN_VIEW_WINDOW or show_all:
        return list(range(count))
    shown = set(range(_CHAIN_VIEW_WINDOW))
    shown.update(range(count - _CHAIN_VIEW_WINDOW, count))
    if break_index is not None and _CHAIN_VIEW_WINDOW <= break_index < count - _CHAIN_VIEW_WINDOW:
        for offset in (-1, 0, 1):
            index = break_index + offset
            if 0 <= index < count:
                shown.add(index)
    return sorted(shown)


def _print_chain_event(event, index, break_index, break_gloss):
    """Print one event: a summary line plus its ``hash``/``prev`` line."""
    if break_index is None or index < break_index:
        mark = "✓"
    elif index == break_index:
        mark = "✗"
    else:
        mark = "?"
    # The sequence shown is the chain position (index + 1): it is what the
    # verifier means by "at sequence N", and it always agrees with the
    # "Chain BROKEN at seq N" header. A recorded seq that disagrees is
    # itself the break, and its value is in the break gloss, not the number.
    seq = index + 1
    genesis = " (genesis)" if index == 0 else ""
    summary = _chain_event_summary(event) if isinstance(event, dict) else "?"
    print(f"[{mark}] seq {seq}{genesis}  {summary}", flush=True)
    event_hash = event.get("event_hash") if isinstance(event, dict) else None
    prev_hash = event.get("previous_hash") if isinstance(event, dict) else None
    hash_line = f"        hash {_trunc_hash(event_hash)}  prev {_trunc_hash(prev_hash)}"
    if index == break_index and break_gloss:
        hash_line += f"  {break_gloss}"
    print(hash_line, flush=True)


def _print_journal_chain(journal, *, show_all=False, summary_printed=False):
    """Print the per-event hash chain view for ``audit-verify --show-chain``.

    The helper re-reads the journal prefix and verifies it itself, so the
    view shows exactly the prefix it verified. On a broken chain it draws
    the break; the caller re-raises the verification error afterwards, so
    the ``ERROR:`` line and exit 1 stand.
    """
    events, fragment = read_journal_prefix(journal)
    error_message = None
    break_index = None
    break_gloss = None
    if events:
        try:
            _verify_audit_events(events)
        except VerificationError as exc:
            error_message = str(exc)
            located = _locate_chain_break(events, error_message)
            if located is not None:
                break_index, break_gloss = located
    count = len(events)
    print(f"SealRun journal chain — {journal}", flush=True)
    if not events:
        print("Journal is empty: no events recorded.", flush=True)
        sys.stdout.flush()
        return
    head = _trunc_hash(events[-1].get("event_hash"))
    plural = "s" if count != 1 else ""
    if break_index is None:
        print(
            f"Chain intact: {count} event{plural}, head {head}, "
            "each hash verified against the previous one.",
            flush=True,
        )
        print(
            "(hashes truncated to 12 chars; full values are in the journal file)",
            flush=True,
        )
    else:
        break_seq = break_index + 1
        print(f"Chain BROKEN at seq {break_seq}: {error_message}.", flush=True)
    print(flush=True)
    shown = _chain_display_indices(count, show_all, break_index)
    previous_shown = None
    for index in shown:
        if previous_shown is not None and index > previous_shown + 1:
            omitted = index - previous_shown - 1
            print("  |", flush=True)
            if break_index is None:
                print(
                    f"  ...  {omitted} event(s) omitted — verified, "
                    "not shown (use --all)",
                    flush=True,
                )
            else:
                print(
                    f"  ...  {omitted} event(s) omitted — not shown (use --all)",
                    flush=True,
                )
            print("  |", flush=True)
        elif previous_shown is not None:
            print("  |", flush=True)
        _print_chain_event(events[index], index, break_index, break_gloss)
        previous_shown = index
    if fragment and not summary_printed:
        print(
            "TORN TAIL: "
            f"{len(fragment)} byte(s) after the last complete "
            "event (reported, not repaired)",
            flush=True,
        )
    print(flush=True)
    if break_index is None:
        print(
            f"Chain intact: {count} event{plural} verified. "
            "This shows the recorded events link\n"
            "together with matching hashes. It does NOT prove the journal is\n"
            "complete — an older internally-valid copy of this journal would also\n"
            "verify — or that any event is anchored.",
            flush=True,
        )
    else:
        break_seq = break_index + 1
        print(
            f"Chain BROKEN at seq {break_seq}. Events after seq {break_seq} "
            "were not verified — a\n"
            "broken link says nothing about what follows it. The journal file\n"
            "was not changed by this command.",
            flush=True,
        )
    sys.stdout.flush()


def _require_mainnet_confirmation_for_endpoint(args) -> None:
    """Require --confirm-mainnet for an explicit non-default --woc-base.

    Anchor transactions are network-agnostic: the only thing binding a
    broadcast to a network is the endpoint it is POSTed to. An explicit
    ``--woc-base`` that differs from the selected network's built-in
    default is therefore a mainnet spend waiting to happen (a mainnet
    endpoint under ``--network testnet``), even though the built-in
    opposite-network URL is already refused by
    :func:`validate_woc_network_base`. The built-in default itself —
    explicit or implied — needs no extra confirmation beyond the
    network's own gate.
    """
    if args.woc_base is None:
        return
    default = WOC_MAINNET_BASE if args.network == "mainnet" else WOC_TTN_BASE
    normalized = validate_woc_network_base(args.woc_base, args.network)
    if normalized != default and not args.confirm_mainnet:
        raise PublisherError(
            "explicit --woc-base "
            f"{args.woc_base!r} differs from the built-in default for "
            f"network {args.network!r}: the endpoint decides which chain "
            "an anchor lands on, so pass --confirm-mainnet to confirm "
            "this endpoint"
        )


def main(argv=None):
    parser = argparse.ArgumentParser(prog="sealrun", description="Local AI artifact trust core")
    parser.add_argument("--version", action="version", version=f"sealrun {_SEALRUN_VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser(
        "setup", help="check the environment and create a demo keypair"
    )
    p.add_argument("--private-key", type=Path, default=Path("keys/private.wif"))
    p.add_argument("--public-key", type=Path, default=Path("keys/public.pub"))

    p = sub.add_parser(
        "setup-launch",
        help="run the wizard Stage 7 first verified launch (internal: "
        "invoked under sudo by 'sealrun setup' when it runs unprivileged)",
    )
    p.add_argument("--manifest", required=True, type=Path)
    p.add_argument("--root", required=True, type=Path)
    p.add_argument("--public-key", required=True, type=Path)
    p.add_argument("--uid", required=True, type=int)
    p.add_argument("--gid", required=True, type=int)
    p.add_argument("--stage-number", type=int, default=7,
                   help="stage number shown in the launch headings "
                   "(internal: 7 for the demo launch, 8 for the real-key launch)")
    p.add_argument("--stage-name", default="First verified v2 launch",
                   help="stage name shown in the launch heading (internal)")
    p.add_argument("--command-name", default="demo command",
                   help="how the launch command is described (internal)")
    p.add_argument("--launch-prompt", default="Run the first verified launch now? [y/N]: ",
                   help="confirmation prompt before the launch (internal)")

    p = sub.add_parser("keygen", help="generate a development secp256k1 keypair")
    p.add_argument("--private-key", required=True, type=Path)
    p.add_argument("--public-key", required=True, type=Path)
    p.add_argument("--force", action="store_true", help="overwrite existing key files")

    p = sub.add_parser("manifest-create", help="create an unsigned manifest payload")
    p.add_argument("--root", required=True, type=Path)
    p.add_argument("--artifact", action="append", required=True)
    p.add_argument("--release-id", default="local-dev-release")
    p.add_argument("--release-seq", required=True, type=int,
                   help="monotonic release sequence number; verifiers can reject older releases")
    p.add_argument("--output", required=True, type=Path)

    p = sub.add_parser("manifest-sign", help="sign a manifest payload")
    p.add_argument("--manifest", required=True, type=Path)
    p.add_argument("--private-key", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path)

    p = sub.add_parser("verify", help="verify signature and artifact hashes")
    p.add_argument("--root", required=True, type=Path)
    p.add_argument("--manifest", required=True, type=Path)
    p.add_argument("--public-key", required=True, type=Path)
    p.add_argument("--min-release-seq", type=int, default=None,
                   help="reject manifests older than this release sequence (rollback protection)")

    p = sub.add_parser(
        "launch",
        help="verify a manifest, then run a command against the verified "
             "artifact handles (closes the verify-to-launch window)",
    )
    p.add_argument("--root", required=True, type=Path)
    p.add_argument("--manifest", required=True, type=Path)
    p.add_argument("--public-key", required=True, type=Path)
    p.add_argument("--min-release-seq", type=int, default=None,
                   help="reject manifests older than this release sequence (rollback protection); "
                        "required in v2 mode")
    p.add_argument("--checkpoint-cache", type=Path, default=None,
                   help="v2 only: append-only anchored release checkpoint cache; "
                        "omit only for a first launch before any nonce-bearing "
                        "v2 event; required for a seeded journal")
    p.add_argument("--cache-key", type=Path, default=None,
                   help="v2 only: deployment key file that authenticates the "
                        "checkpoint cache records (default: <cache-dir>/cache.key)")
    p.add_argument("--mode", choices=("v1", "v2"), default="v1",
                   help="launch mode (default: v1, unchanged); v2 is the "
                        "explicit per-launch opt-in that writes strict journal events")
    p.add_argument("--journal", type=Path, default=None,
                   help="v2 journal path (required with --mode v2; invalid in v1, "
                        "which writes no journal record)")
    p.add_argument("--require-v2", action="store_true",
                   help="refuse to launch unless --mode v2 is used (a v2-only "
                        "deployment refuses a v1 invocation at invocation time)")
    p.add_argument("--seal", dest="seal", action="store_true", default=True,
                   help="copy each artifact into a sealed memfd before exec, so the "
                        "child reads a frozen snapshot (costs a copy of every artifact in RAM); "
                        "this is the default")
    p.add_argument("--no-seal", dest="seal", action="store_false",
                   help="do NOT seal artifacts: pass the verified descriptors directly, "
                        "so a writer with access to the artifact files can change the bytes "
                        "the child reads after verification; prints a warning at launch time")
    p.add_argument("--executable-binding", choices=("record-only", "verified"),
                   default="record-only",
                   help="executable binding (default: record-only). 'verified' "
                        "runs a Linux ELF manifest artifact via execveat(AT_EMPTY_PATH) "
                        "and records that artifact; it requires --mode v2")
    p.add_argument("--executable-artifact", default=None,
                   help="manifest artifact path to execute in verified mode when "
                        "argv[0] does not match an artifact path exactly")
    p.add_argument("--uid", default=None,
                   help="drop to this user (name or numeric id) before exec (needs privilege)")
    p.add_argument("--gid", default=None,
                   help="drop to this group (name or numeric id) before exec (needs privilege)")
    p.add_argument("command_argv", nargs=argparse.REMAINDER, metavar="CMD [ARGS...]",
                   help="command to run; separate it from options with '--'")

    p = sub.add_parser("audit-append", help="append a local audit event")
    p.add_argument("--journal", required=True, type=Path)
    p.add_argument("--event-type", required=True)
    p.add_argument("--detail", required=True)

    p = sub.add_parser("audit-verify", help="verify the local audit hash chain")
    p.add_argument("--journal", required=True, type=Path)
    p.add_argument("--show-chain", action="store_true",
                   help="also print the per-event hash chain view after the summary")
    p.add_argument("--all", action="store_true",
                   help="with --show-chain, show every event instead of the "
                        "first-5/last-5 window; without --show-chain it does nothing")

    p = sub.add_parser(
        "audit-manifest-accepted",
        help="record an operator's adoption of a release (journal-derived anchor checkpoint)",
    )
    p.add_argument("--journal", required=True, type=Path)
    p.add_argument("--release-seq", required=True, type=int,
                   help="release sequence being adopted; anchored release_seq is derived from these events")
    p.add_argument("--release-id", required=True,
                   help="release identifier being adopted")
    p.add_argument("--manifest", type=Path, default=None,
                   help="path to the signed manifest envelope JSON being adopted; "
                   "the acceptance is bound to this manifest's hash")
    p.add_argument("--manifest-hash", default=None,
                   help="manifest hash (64 hex) to cross-check --manifest against; "
                   "it cannot be used on its own, because an unverifiable binding "
                   "would poison the journal permanently")
    p.add_argument("--public-key", type=Path, default=None,
                   help="trusted manifest-signing public key (compressed hex); "
                   "required with --manifest, so the manifest signature is verified "
                   "before the acceptance is recorded")

    p = sub.add_parser("anchor-payload", help="prepare unsigned BSV anchor payload bytes (no broadcast)")
    p.add_argument("--journal", required=True, type=Path)
    p.add_argument("--start-seq", required=True, type=int)
    p.add_argument("--prev-txid", default="0" * 64)
    p.add_argument("--manifest", action="append", type=Path, default=None,
                   help="signed manifest envelope JSON to check acceptances against; "
                   "repeatable; required when the journal contains acceptances")
    p.add_argument("--public-key", type=Path, default=None,
                   help="trusted manifest-signing public key (compressed hex); "
                   "required with --manifest when the journal contains acceptances")
    p.add_argument("--output", required=True, type=Path)

    p = sub.add_parser("anchor-verify", help="verify a journal against saved anchor payload bytes")
    p.add_argument("--journal", required=True, type=Path)
    p.add_argument("--payload", required=True, type=Path,
                   help="JSON file produced by anchor-payload")
    p.add_argument("--manifest", action="append", type=Path, default=None,
                   help="signed manifest envelope JSON to re-check acceptance binding with; "
                   "repeatable; requires --public-key")
    p.add_argument("--public-key", type=Path, default=None,
                   help="trusted manifest-signing public key (compressed hex) for binding re-verification")

    p = sub.add_parser(
        "anchor-chain-verify",
        help="verify anchor-chain continuity from a trusted genesis txid (issue #8)",
    )
    p.add_argument("--genesis-txid", required=True,
                   help="trusted genesis anchor txid from operator-pinned config; "
                   "never inferred from the anchors being checked")
    p.add_argument("--anchor", action="append", type=Path, default=None,
                   help="JSON file with payload_hex + txid for one anchor; "
                   "repeatable, in chain order")
    p.add_argument("--anchor-record", type=Path, default=None,
                   help="publisher anchor-record JSON; its broadcast records "
                   "are chain-checked (pending/superseded drafts are not chain members)")
    p.add_argument("--v2", action="store_true",
                   help="require the full anchor-only acceptance predicate "
                   "(payload binding + anchor signature + exactly one of "
                   "--spv/--bump-file/--beef-file + header chain to a pinned "
                   "checkpoint) and print the two named verdicts. No signed "
                   "pins are used.")
    p.add_argument("--journal", type=Path, default=None,
                   help="if given, also verify the journal against every anchor "
                   "in the chain (head hash + binding re-derivation)")
    p.add_argument("--manifest", action="append", type=Path, default=None,
                   help="signed manifest envelope JSON for binding re-verification; "
                   "repeatable; requires --public-key")
    p.add_argument("--public-key", type=Path, default=None,
                   help="trusted manifest-signing public key (compressed hex) for binding re-verification")
    p.add_argument("--spv", action="store_true",
                   help="also verify each anchor tx is really inside its "
                   "claimed block (Merkle root recomputation + header hash "
                   "+ proof-of-work) via the --woc-base endpoint")
    p.add_argument("--bump-file", type=Path, default=None,
                   help="JSON file mapping txid -> BUMP (BRC-74 JSON form); "
                   "if given, verify each anchor tx's inclusion from its "
                   "compact proof, fetching only the block header via "
                   "--woc-base. Proofs are operator-supplied: no public "
                   "WhatsOnChain endpoint serves BUMPs (404 on TTN and "
                   "mainnet, checked 2026-10-17).")
    p.add_argument("--beef-file", type=Path, default=None,
                   help="BEEF envelope file (BRC-62 binary, or hex text); "
                   "if given, verify each anchor tx's inclusion from the "
                   "envelope's BUMPs + ancestry, fetching only block "
                   "headers via --woc-base. Envelopes are "
                   "operator-supplied: no public WhatsOnChain endpoint "
                   "serves BEEF (404 on TTN and mainnet, checked "
                   "2026-10-17).")
    p.add_argument("--anchor-sig", action="store_true",
                   help="also verify each anchor tx's single input is "
                   "signed by the trusted anchor pubkey (requires "
                   "--anchor-pubkey)")
    p.add_argument("--anchor-pubkey", default=None,
                   help="trusted anchor compressed pubkey hex (66 chars, "
                   "02/03 prefix); required with --anchor-sig")
    p.add_argument("--header-chain", action="store_true",
                   help="also verify each anchor tx's block chains back "
                   "to a pinned checkpoint header (requires "
                   "--checkpoint-hash + --checkpoint-height)")
    p.add_argument("--checkpoint-hash", default=None,
                   help="trusted checkpoint block hash (64 hex chars), "
                   "pinned out-of-band like the genesis txid; required "
                   "with --header-chain")
    p.add_argument("--checkpoint-height", type=int, default=None,
                   help="height of the trusted checkpoint header; "
                   "required with --header-chain")
    p.add_argument("--daa", choices=["mainnet"], default=None,
                   help="with --header-chain: also validate the "
                   "difficulty schedule of every block above the "
                   "checkpoint against the named network's cash-DAA "
                   "parameters (Finding B). Only 'mainnet' has a "
                   "confirmed parameter set; other chains keep "
                   "linkage + proof-of-work + the checkpoint-anchored "
                   "target ceiling (Finding A12).")
    p.add_argument("--woc-base", default=WOC_TTN_BASE,
                   help="WhatsOnChain base URL for --spv / --anchor-sig "
                   "chain data (default: Teratestnet)")

    p = sub.add_parser(
        "anchor",
        help="anchor the current journal head: prepare the unsigned tx, "
             "approve it in the signing ceremony, broadcast, record the "
             "txid (testnet only)",
    )
    p.add_argument("--journal", type=Path, default=None,
                   help="journal to anchor (default: the wizard journal path)")
    p.add_argument("--config", type=Path, default=None,
                   help="signer config (default: keys/signer-config.json)")
    p.add_argument("--anchor-record", type=Path, default=None,
                   help="anchor-record store (default: state/anchors.json)")
    p.add_argument("--manifest", action="append", type=Path, default=None,
                   help="signed manifest envelope JSON to check acceptances against; "
                   "repeatable; defaults to the Stage 8 signed manifest; "
                   "required with --public-key when the journal contains acceptances")
    p.add_argument("--public-key", type=Path, default=None,
                   help="trusted manifest-signing public key (compressed hex); "
                   "defaults to the Stage 8 real public key; required with "
                   "--manifest when the journal contains acceptances")
    p.add_argument("--network", choices=["testnet", "mainnet"], default="testnet",
                   help="network to anchor on (default: testnet; mainnet is "
                   "refused: mainnet signing is not enabled in this build)")
    p.add_argument("--confirm-mainnet", action="store_true",
                   help="required with a non-default --woc-base (the endpoint "
                   "decides which chain an anchor lands on)")
    p.add_argument("--woc-base", default=None,
                   help="WhatsOnChain base URL for the funding-output fetch "
                   "and broadcast (default: Teratestnet)")
    p.add_argument("--funding-txid", default=None,
                   help="txid of the funding UTXO to spend (default: the "
                   "previous anchor's change output, or the faucet payout "
                   "txid you paste when asked, for the first anchor)")
    p.add_argument("--funding-vout", type=int, default=None,
                   help="vout of the funding UTXO (default 0; requires "
                   "--funding-txid)")
    p.add_argument("--fee-sats", type=int, default=500,
                   help="miner fee in satoshis (default 500; refused above "
                   "the effective cap)")

    p = sub.add_parser(
        "bootstrap",
        aliases=("checkpoint-bootstrap",),
        help="deployment-time: verify the anchor chain online and record "
             "its release_seq in the isolated checkpoint cache",
    )
    p.add_argument("--journal", required=True, type=Path)
    p.add_argument("--checkpoint-cache", required=True, type=Path,
                   help="append-only checkpoint cache to write (its directory "
                        "must already satisfy the §5.7 isolation rules)")
    p.add_argument("--cache-key", type=Path, default=None,
                   help="deployment key file that authenticates the cache "
                        "records (default: <cache-dir>/cache.key; generated "
                        "on first bootstrap)")
    p.add_argument("--genesis-txid", required=True,
                   help="trusted genesis anchor txid from operator-pinned "
                        "config; never inferred from the anchors being checked")
    p.add_argument("--anchor", action="append", type=Path, default=None,
                   help="JSON file with payload_hex + txid for one anchor; "
                        "repeatable, in chain order")
    p.add_argument("--anchor-record", type=Path, default=None,
                   help="publisher anchor-record JSON; its broadcast records "
                        "are chain-checked")
    p.add_argument("--manifest", action="append", type=Path, default=None,
                   help="signed manifest envelope JSON for binding "
                        "re-verification; repeatable; required when the "
                        "anchored prefix contains acceptances")
    p.add_argument("--public-key", type=Path, default=None,
                   help="trusted manifest-signing public key; required with "
                        "--manifest when the anchored prefix contains "
                        "acceptances")
    p.add_argument("--spv", action="store_true",
                   help="verify each anchor tx is inside its claimed block "
                        "via the --woc-base endpoint (exactly one inclusion "
                        "source is required)")
    p.add_argument("--bump-file", type=Path, default=None,
                   help="JSON file mapping txid -> BUMP (exactly one "
                        "inclusion source is required)")
    p.add_argument("--beef-file", type=Path, default=None,
                   help="BEEF envelope file (exactly one inclusion source is "
                        "required; ancestry-only BEEF does not count)")
    p.add_argument("--anchor-sig", action="store_true",
                   help="accepted for parity with anchor-chain-verify; "
                        "bootstrap always verifies the anchor signature")
    p.add_argument("--anchor-pubkey", default=None,
                   help="trusted anchor compressed pubkey hex (66 chars, "
                        "02/03 prefix); required")
    p.add_argument("--header-chain", action="store_true",
                   help="accepted for parity with anchor-chain-verify; "
                        "bootstrap always verifies the header chain")
    p.add_argument("--checkpoint-hash", default=None,
                   help="trusted checkpoint block hash (64 hex chars); "
                        "required")
    p.add_argument("--checkpoint-height", type=int, default=None,
                   help="height of the trusted checkpoint header; required")
    p.add_argument("--daa", choices=["mainnet"], default=None,
                   help="also validate the difficulty schedule above the "
                        "checkpoint against mainnet cash-DAA parameters")
    p.add_argument("--woc-base", default=WOC_TTN_BASE,
                   help="WhatsOnChain base URL (default: Teratestnet)")
    p.add_argument("--uid", "--child-uid", dest="uid", default=None,
                   help="uid the launcher will drop the child to; required so "
                        "the cache can be checked against the §5.7 isolation "
                        "rules (a name or numeric id)")

    p = sub.add_parser(
        "publish",
        help="publisher: anchor checkpoints on release acceptance + on schedule "
        "(dry-run by default: prepares payloads, never broadcasts)",
    )
    p.add_argument("--journal", required=True, type=Path)
    p.add_argument("--anchor-record", required=True, type=Path,
                   help="JSON file persisting emitted anchors (payload + txid slot + status)")
    p.add_argument("--genesis-txid", default="0" * 64,
                   help="out-of-band genesis anchor txid; zeros mean no genesis anchor yet")
    p.add_argument("--interval-seconds", type=int, default=3600,
                   help="scheduled checkpoint interval (default 3600)")
    p.add_argument("--mode", choices=["once", "on-release", "loop"], default="once",
                   help="once: one scheduler tick; on-release: anchor immediately; "
                   "loop: repeat ticks until interrupted or --max-iterations")
    p.add_argument("--max-iterations", type=int, default=None,
                   help="cap loop iterations (test / operator safety)")
    p.add_argument("--broadcast", action="store_true",
                   help="opt-in broadcast: build, sign, and send the anchor "
                   "transaction via WoC. Requires ANCHOR_WIF (WIF for the "
                   "selected --network) in the environment plus "
                   "--funding-txid/--funding-vout. Mainnet also requires "
                   "--confirm-mainnet.")
    p.add_argument("--network", choices=["testnet", "mainnet"], default="testnet",
                   help="network to anchor on (default: testnet). The "
                   "ANCHOR_WIF version byte must match this network.")
    p.add_argument("--confirm-mainnet", action="store_true",
                   help="required with --network mainnet --broadcast: "
                   "mainnet spends real funds and must never happen "
                   "by default or accident")
    p.add_argument("--woc-base", default=None,
                   help="WhatsOnChain base URL for broadcast + prev-tx fetch "
                   "(default: Teratestnet for testnet, WoC mainnet for "
                   "mainnet; an explicit --woc-base overrides)")
    p.add_argument("--funding-txid", default=None,
                   help="txid of the funding UTXO to spend (required with --broadcast)")
    p.add_argument("--funding-vout", type=int, default=0,
                   help="vout of the funding UTXO (default 0)")
    p.add_argument("--fee-sats", type=int, default=500,
                   help="miner fee in satoshis (default 500)")
    p.add_argument("--manifest", action="append", type=Path, default=None,
                   help="signed manifest envelope JSON to check acceptances against; "
                   "repeatable; required when the journal contains acceptances")
    p.add_argument("--manifest-dir", type=Path, default=None,
                   help="directory of signed manifest envelope JSON files, "
                   "re-read at every checkpoint (for long-running publishers)")
    p.add_argument("--public-key", type=Path, default=None,
                   help="trusted manifest-signing public key (compressed hex); "
                   "required with --manifest when the journal contains acceptances")
    p.add_argument("--export-unsigned", type=Path, default=None,
                   help="offline-signing ceremony: build the unsigned anchor "
                   "tx for the current head, write its hex to this file, and "
                   "stop. Never signs, never broadcasts. Requires "
                   "--funding-txid/--funding-vout + --change-address. "
                   "Refuses mainnet and refuses when ANCHOR_WIF is set.")
    p.add_argument("--broadcast-signed", type=Path, default=None,
                   help="offline-signing ceremony: read a human-signed tx "
                   "hex from this file, verify it against a freshly "
                   "rebuilt unsigned tx, then broadcast it. Requires "
                   "--funding-txid/--funding-vout + --change-address. "
                   "Refuses mainnet and refuses when ANCHOR_WIF is set.")
    p.add_argument("--change-address", default=None,
                   help="anchor address receiving change (required with "
                   "--export-unsigned / --broadcast-signed)")

    p = sub.add_parser("proof-bundle-create", help="pack a verified run into a portable proof bundle")
    p.add_argument("--manifest", required=True, type=Path)
    p.add_argument("--public-key", required=True, type=Path)
    p.add_argument("--root", required=True, type=Path)
    p.add_argument("--journal", type=Path, default=None)
    p.add_argument("--anchor", type=Path, default=None,
                   help="JSON file produced by anchor-payload")
    p.add_argument("--output", required=True, type=Path)

    p = sub.add_parser("proof-bundle-verify", help="re-verify a portable proof bundle offline")
    p.add_argument("--bundle", required=True, type=Path)

    p = sub.add_parser(
        "signer",
        help="offline anchor-transaction signer: human-side signing ceremony "
             "(init / expect / sign; testnet only)",
    )
    p.add_argument("signer_argv", nargs=argparse.REMAINDER,
                   metavar="SIGNER-CMD [ARGS...]",
                   help="signer subcommand; separate it from options with '--'")

    args = parser.parse_args(argv)
    try:
        if args.command == "setup":
            return _setup(args)
        elif args.command == "setup-launch":
            return _setup_launch(args)
        elif args.command == "keygen":
            generate_keypair(args.private_key, args.public_key, force=args.force)
            print("Development keypair generated. Protect the private key.")
        elif args.command == "manifest-create":
            payload = create_manifest(args.root, args.artifact, args.release_id,
                                      args.release_seq)
            _write_json(args.output, payload)
            print(f"Unsigned manifest written: {args.output}")
        elif args.command == "manifest-sign":
            payload = _read_json(args.manifest)
            envelope = sign_manifest(payload, load_private_key(args.private_key))
            _write_json(args.output, envelope)
            print(f"Signed manifest written: {args.output}")
        elif args.command == "verify":
            envelope = _read_json(args.manifest)
            artifacts = verify_manifest(args.root, envelope, load_public_key(args.public_key),
                                        min_release_seq=args.min_release_seq)
            print(f"VERIFIED: {len(artifacts)} artifact(s): " + ", ".join(artifacts))
        elif args.command == "launch":
            envelope = _read_json(args.manifest)
            return launch(
                args.root,
                envelope,
                load_public_key(args.public_key),
                args.command_argv,
                min_release_seq=args.min_release_seq,
                checkpoint_cache=args.checkpoint_cache,
                cache_key=args.cache_key,
                seal=args.seal,
                uid=resolve_uid(args.uid),
                gid=resolve_gid(args.gid),
                mode=args.mode,
                journal=args.journal,
                require_v2=args.require_v2,
                executable_binding=args.executable_binding,
                executable_artifact=args.executable_artifact,
            )
        elif args.command == "audit-append":
            if args.event_type == MANIFEST_ACCEPTED_EVENT_TYPE:
                raise VerificationError(
                    "audit-append cannot record manifest_accepted events; "
                    "use audit-manifest-accepted with --manifest and "
                    "--public-key so the acceptance is verified before "
                    "it is recorded"
                )
            event = append_audit_event(args.journal, args.event_type, args.detail)
            print(f"Audit event appended: seq={event['seq']} hash={event['event_hash']}")
        elif args.command == "audit-verify":
            try:
                report = verify_audit_journal_report(args.journal)
            except VerificationError:
                if args.show_chain:
                    # The view is a diagnostic for the failure: draw the
                    # break, then re-raise so the ERROR line and exit 1
                    # stand. A failure to draw the view must not mask the
                    # verification error itself.
                    try:
                        _print_journal_chain(
                            args.journal, show_all=args.all,
                            summary_printed=False,
                        )
                    except Exception as exc:
                        print(
                            f"NOTE: journal chain view unavailable: {exc}",
                            file=sys.stderr,
                        )
                raise
            if report["events"] == 0:
                # Vacuous verification: nothing was checked. This is an
                # error at the CLI layer, not in the library functions,
                # whose vacuous-True semantics are unchanged (A23) — the
                # same split as anchor-chain-verify's "no anchors to
                # verify" guard. A missing or empty journal previously
                # printed "AUDIT OK: 0 event(s)" and exited 0. A journal
                # holding only an incomplete trailing fragment is the
                # same case: no complete event was verified.
                if args.show_chain:
                    # The view is a diagnostic for the empty journal:
                    # draw it, then fail, so the ERROR line and exit 1
                    # stand. A failure to draw the view must not mask
                    # the vacuous-verification error itself.
                    try:
                        _print_journal_chain(
                            args.journal, show_all=args.all,
                            summary_printed=False,
                        )
                    except Exception as exc:
                        print(
                            f"NOTE: journal chain view unavailable: {exc}",
                            file=sys.stderr,
                        )
                if report["fragment_bytes"]:
                    print(
                        "ERROR: no complete audit events to verify: "
                        "journal holds only an incomplete trailing "
                        f"fragment ({report['fragment_bytes']} byte(s))",
                        file=sys.stderr,
                    )
                else:
                    print(
                        "ERROR: no audit events to verify: journal is "
                        "missing or empty",
                        file=sys.stderr,
                    )
                return 1
            print(f"AUDIT OK: {report['events']} event(s)")
            if report["fragment_bytes"]:
                print(
                    "TORN TAIL: "
                    f"{report['fragment_bytes']} byte(s) after the last complete "
                    "event (reported, not repaired)"
                )
            for entry in report["channel_lists"]:
                if entry["present"]:
                    kind = "inline" if entry["inline"] else "detached"
                    print(
                        f"CHANNEL LIST OK: run {entry['run_id']} "
                        f"({len(entry['records'])} channel(s), {kind})"
                    )
                else:
                    print(
                        f"CHANNEL LIST MISSING: run {entry['run_id']} "
                        f"({entry['reason']}; the map is not reconstructable "
                        "from the committed hash)"
                    )
            if args.show_chain:
                _print_journal_chain(
                    args.journal, show_all=args.all, summary_printed=True
                )
        elif args.command == "audit-manifest-accepted":
            # An acceptance is bound to exactly one signed manifest, and
            # that binding is checked HERE, at record time. An acceptance
            # that cannot be checked against a trusted key is refused:
            # the journal is append-only and hash-chained, so an
            # acceptance bound to a manifest that can never verify
            # (a wrong hash, or a manifest with a bad signature) would
            # poison the journal permanently, while `audit-verify` kept
            # reporting it as healthy.
            if args.manifest is None:
                raise VerificationError(
                    "audit-manifest-accepted requires --manifest (the signed "
                    "manifest envelope) and --public-key (the trusted "
                    "manifest-signing key) so the acceptance can be verified "
                    "before it is recorded; --manifest-hash alone cannot be "
                    "verified and is refused"
                )
            if args.public_key is None:
                raise VerificationError(
                    "audit-manifest-accepted requires --public-key to verify "
                    "the manifest signature before recording"
                )
            manifest_obj = _read_json(args.manifest)
            bound_hash = manifest_hash(manifest_obj)
            if args.manifest_hash is not None:
                if bound_hash != args.manifest_hash.lower():
                    raise VerificationError(
                        "--manifest and --manifest-hash disagree on the manifest hash"
                    )
            from .core import _load_verified_payload
            pubkey = load_public_key(args.public_key)
            payload = _load_verified_payload(manifest_obj, pubkey)
            # Enforce release identity consistency at record time too
            if payload.get("release_id") != args.release_id:
                raise VerificationError(
                    "release_id does not match the manifest"
                )
            if payload.get("release_seq") != args.release_seq:
                raise VerificationError(
                    "release_seq does not match the manifest"
                )
            event = record_manifest_acceptance(
                args.journal, args.release_seq, args.release_id, bound_hash
            )
            print(f"Manifest acceptance recorded: seq={event['seq']} hash={event['event_hash']}")
        elif args.command == "anchor-payload":
            manifests = None
            public_key = None
            if args.manifest is not None or args.public_key is not None:
                if args.manifest is None or args.public_key is None:
                    raise VerificationError(
                        "anchor-payload requires --manifest and --public-key together "
                        "to check acceptance binding"
                    )
                manifests = [_read_json(path) for path in args.manifest]
                public_key = load_public_key(args.public_key)
            fields = create_anchor_payload(
                args.journal,
                start_seq=args.start_seq,
                prev_txid=args.prev_txid,
                manifests=manifests,
                public_key=public_key,
            )
            _write_json(args.output, fields)
            print(f"Unsigned anchor payload prepared: {args.output}")
            print("NOT BROADCAST: this file is not proof of an on-chain transaction.")
        elif args.command == "anchor-verify":
            fields = _read_json(args.payload)
            payload_hex = fields.get("payload_hex") if isinstance(fields, dict) else None
            if not isinstance(payload_hex, str):
                raise VerificationError("payload JSON must contain a payload_hex string")
            try:
                payload_bytes = bytes.fromhex(payload_hex)
            except ValueError as exc:
                raise VerificationError("payload_hex is not valid hexadecimal") from exc
            manifests = None
            public_key = None
            if args.manifest is not None or args.public_key is not None:
                if args.manifest is None or args.public_key is None:
                    raise VerificationError(
                        "anchor-verify requires --manifest and --public-key together "
                        "to re-check acceptance binding"
                    )
                manifests = [_read_json(path) for path in args.manifest]
                public_key = load_public_key(args.public_key)
            result = verify_journal_against_anchor(
                args.journal, payload_bytes, manifests, public_key
            )
            print(json.dumps(result, indent=2, sort_keys=True))
            print("LOCAL CHECK ONLY: BSV transaction inclusion has not been verified.")
            if args.manifest is None and args.public_key is None:
                # The release_seq was still checked: without manifests
                # the derivation fails closed on any acceptance in
                # range, so verified: True here means the anchored
                # range holds no acceptance. Only the binding against
                # signed manifests was not re-checked.
                print(
                    "WARNING: acceptance binding was NOT re-checked against "
                    "signed manifests: re-run with --manifest and "
                    "--public-key to verify the binding. This check "
                    "confirmed the anchored range holds no acceptance."
                )
        elif args.command == "anchor":
            # Repeat path for stage 11: same flow, same gates, driven
            # by flags instead of the wizard report. Wizard defaults
            # refuse with "run `sealrun setup` first" when they do not
            # exist (decision D5); explicit flags override. A missing
            # anchor-record store is fine — the first anchor creates
            # it — and missing manifest defaults are fine unless the
            # journal holds an acceptance (the flow fails closed then,
            # naming the files).
            journal = args.journal
            journal_is_default = journal is None
            if journal is None:
                journal = _setup_journal_path_for_report()
            if journal is None or not Path(journal).is_file():
                if journal_is_default:
                    print(
                        "No wizard journal found — run `sealrun setup` "
                        "first.",
                        file=sys.stderr,
                    )
                else:
                    print(f"Journal not found: {args.journal}", file=sys.stderr)
                return 1
            config = args.config or _STAGE9_SIGNER_CONFIG
            if not Path(config).is_file():
                if args.config is None:
                    print(
                        "No signer config found at "
                        f"{_STAGE9_SIGNER_CONFIG} — run `sealrun setup` "
                        "first.",
                        file=sys.stderr,
                    )
                else:
                    print(f"Signer config not found: {args.config}", file=sys.stderr)
                return 1
            manifest_paths = args.manifest
            if manifest_paths is None:
                manifest_paths = [_STAGE8_SIGNED_MANIFEST]
            else:
                for path in manifest_paths:
                    if not Path(path).is_file():
                        print(f"Manifest not found: {path}", file=sys.stderr)
                        return 1
            public_key = args.public_key
            if public_key is None:
                public_key = _STAGE8_PUBLIC_KEY
            elif not Path(public_key).is_file():
                print(f"Public key not found: {args.public_key}", file=sys.stderr)
                return 1
            # A vout on its own is meaningless — it names an output
            # of a txid that was never given — so refuse it rather
            # than silently ignoring it (the repeat path derives the
            # vout from the previous anchor's change output, and the
            # first-anchor path asks for it).
            if args.funding_txid is None and args.funding_vout is not None:
                print(
                    "--funding-vout requires --funding-txid: a vout "
                    "without its txid is ignored by nothing and used "
                    "by nothing — supply the funding txid it belongs "
                    "to, or omit --funding-vout.",
                    file=sys.stderr,
                )
                return 1
            # A non-default endpoint decides the chain, not the
            # --network flag: reuse the publish path's guard (B2).
            _require_mainnet_confirmation_for_endpoint(args)
            result = _run_anchor_flow(
                journal=journal,
                signer_config=config,
                anchor_record=args.anchor_record or _STAGE11_ANCHOR_RECORD,
                manifest_paths=manifest_paths,
                public_key_path=public_key,
                network=args.network,
                anchor_label="this anchor",
                fee_sats=args.fee_sats,
                funding_txid=args.funding_txid,
                funding_vout=(
                    args.funding_vout if args.funding_vout is not None else 0
                ),
                woc_base=args.woc_base or WOC_TTN_BASE,
            )
            if result["status"] == "stopped":
                print(f"ERROR: {result['detail']}", file=sys.stderr)
                return 1
            return 0
        elif args.command == "anchor-chain-verify":
            anchors: list[dict] = []
            for path in args.anchor or []:
                entry = _read_json(path)
                if (
                    not isinstance(entry, dict)
                    or not isinstance(entry.get("payload_hex"), str)
                    or not isinstance(entry.get("txid"), str)
                ):
                    raise VerificationError(
                        "anchor JSON must contain payload_hex and txid"
                    )
                anchors.append(
                    {"payload_hex": entry["payload_hex"], "txid": entry["txid"]}
                )
            if args.anchor_record is not None:
                store = _read_json(args.anchor_record)
                records = store.get("anchors") if isinstance(store, dict) else None
                if not isinstance(records, list):
                    raise VerificationError(
                        "anchor-record JSON must contain an anchors list"
                    )
                for record in records:
                    if isinstance(record, dict) and record.get("status") == "broadcast":
                        anchors.append(
                            {
                                "payload_hex": record["payload_hex"],
                                "txid": record["txid"],
                            }
                        )
            if args.v2:
                # Anchor-only acceptance: no signed pin, no pin_seq, no
                # pin store. Every authenticator is required; omission is
                # a refusal, not a weaker acceptance.
                if args.journal is None:
                    raise VerificationError(
                        "--v2 requires --journal to verify the anchored "
                        "journal prefix and identity"
                    )
                if not args.anchor_sig:
                    raise VerificationError(
                        "--v2 requires --anchor-sig and --anchor-pubkey: "
                        "the anchor transaction signature is part of the "
                        "acceptance predicate"
                    )
                pubkey = args.anchor_pubkey or ""
                if (
                    len(pubkey) != 66
                    or pubkey[:2] not in ("02", "03")
                    or not all(c in "0123456789abcdefABCDEF" for c in pubkey)
                ):
                    raise VerificationError(
                        "--anchor-sig requires --anchor-pubkey as 66-char "
                        "compressed pubkey hex (02/03 prefix)"
                    )
                inclusion_sources = (
                    bool(args.spv)
                    + (args.bump_file is not None)
                    + (args.beef_file is not None)
                )
                if inclusion_sources != 1:
                    raise VerificationError(
                        "--v2 requires exactly one inclusion source: --spv, "
                        "--bump-file, or --beef-file (ancestry-only BEEF "
                        "does not count as inclusion)"
                    )
                if not args.header_chain:
                    raise VerificationError(
                        "--v2 requires --header-chain with a pinned "
                        "--checkpoint-hash and --checkpoint-height"
                    )
                checkpoint_hash = args.checkpoint_hash or ""
                if (
                    len(checkpoint_hash) != 64
                    or not all(
                        c in "0123456789abcdefABCDEF" for c in checkpoint_hash
                    )
                    or args.checkpoint_height is None
                    or args.checkpoint_height < 0
                ):
                    raise VerificationError(
                        "--header-chain requires --checkpoint-hash as "
                        "64-char block hash hex and --checkpoint-height "
                        "as a non-negative integer"
                    )
                manifests = None
                public_key = None
                if args.manifest is not None or args.public_key is not None:
                    if args.manifest is None or args.public_key is None:
                        raise VerificationError(
                            "anchor-chain-verify requires --manifest and "
                            "--public-key together to re-check acceptance binding"
                        )
                    manifests = [_read_json(path) for path in args.manifest]
                    public_key = load_public_key(args.public_key)
                fetcher = WoCBlockFetcher(base_url=args.woc_base)
                bumps = None
                beef = None
                if args.spv:
                    inclusion = "spv"
                    inclusion_verifier = SPVVerifier(fetcher)
                elif args.bump_file is not None:
                    inclusion = "bump"
                    bumps = _read_json(args.bump_file)
                    if not isinstance(bumps, dict):
                        raise VerificationError(
                            "--bump-file JSON must map txid -> BUMP"
                        )
                    inclusion_verifier = BUMPVerifier(fetcher)
                else:
                    inclusion = "beef"
                    beef = _read_beef(args.beef_file)
                    inclusion_verifier = BeefVerifier(fetcher)
                result = verify_v2_anchor_chain(
                    args.journal,
                    anchors,
                    args.genesis_txid,
                    payload_fetcher=fetcher,
                    signature_verifier=AnchorSignatureVerifier(fetcher, pubkey),
                    inclusion=inclusion,
                    inclusion_verifier=inclusion_verifier,
                    header_verifier=HeaderChainVerifier(
                        fetcher,
                        checkpoint_hash=checkpoint_hash,
                        checkpoint_height=args.checkpoint_height,
                        daa=DAAParams.mainnet() if args.daa else None,
                    ),
                    bumps=bumps,
                    beef=beef,
                    manifests=manifests,
                    public_key=public_key,
                )
                print(json.dumps(result, indent=2, sort_keys=True))
                acceptance = result["acceptance"]
                print(
                    f"{VERDICT_PREFIX}: "
                    f"{'yes' if acceptance['prefix_matches_anchor'] else 'no'}"
                )
                print(
                    f"{VERDICT_TIP}: "
                    f"{'yes' if acceptance['tip_inside_anchor'] else 'no'}"
                )
                print(
                    "freshness: unavailable (no tip service; a shorter "
                    "anchor set is not detected)"
                )
                if acceptance["authenticated_prefix_end"] is not None:
                    print(
                        "authenticated prefix end (seq): "
                        f"{acceptance['authenticated_prefix_end']}"
                    )
                for reason in acceptance["reasons"]:
                    print(f"  WITHHELD: {reason}")
                if not acceptance["accepted"]:
                    print(
                        "ANCHOR AUTHENTICATION WITHHELD: the full anchor-only "
                        "acceptance predicate did not hold."
                    )
                    return 1
                return 0
            if args.journal is not None:
                manifests = None
                public_key = None
                if args.manifest is not None or args.public_key is not None:
                    if args.manifest is None or args.public_key is None:
                        raise VerificationError(
                            "anchor-chain-verify requires --manifest and "
                            "--public-key together to re-check acceptance binding"
                        )
                    manifests = [_read_json(path) for path in args.manifest]
                    public_key = load_public_key(args.public_key)
                result = verify_journal_against_anchor_chain(
                    args.journal, anchors, args.genesis_txid, manifests, public_key
                )
            else:
                result = verify_anchor_chain(anchors, args.genesis_txid)
            anchor_count = result.get("anchor_count")
            if anchor_count is None:
                anchor_count = result.get("chain", {}).get("anchor_count")
            if anchor_count == 0:
                # Vacuous verification: nothing was checked. This is an
                # error at the CLI layer, not in the library functions,
                # whose vacuous-True semantics are unchanged.
                print("ERROR: no anchors to verify", file=sys.stderr)
                return 1
            # Payload binding: whenever any on-chain check is requested,
            # the claimed payload must equal the OP_RETURN output of the
            # fetched on-chain tx. Without this, a forged payload paired
            # with a real txid would pass every other check (they all
            # look only at the txid). Skipped for local-only runs, where
            # no on-chain claim is made.
            on_chain = (
                args.spv
                or args.bump_file is not None
                or args.beef_file is not None
                or args.anchor_sig
                or args.header_chain
            )
            if on_chain:
                result = apply_payload_binding(
                    result,
                    WoCBlockFetcher(base_url=args.woc_base),
                )
            if args.spv:
                result = apply_chain_inclusion(
                    result,
                    SPVVerifier(WoCBlockFetcher(base_url=args.woc_base)),
                )
            if args.bump_file is not None:
                bumps = _read_json(args.bump_file)
                if not isinstance(bumps, dict):
                    raise VerificationError(
                        "--bump-file JSON must map txid -> BUMP"
                    )
                result = apply_bump_inclusion(
                    result,
                    BUMPVerifier(WoCBlockFetcher(base_url=args.woc_base)),
                    bumps,
                )
            if args.beef_file is not None:
                result = apply_beef_inclusion(
                    result,
                    BeefVerifier(WoCBlockFetcher(base_url=args.woc_base)),
                    _read_beef(args.beef_file),
                )
            if args.anchor_sig:
                pubkey = args.anchor_pubkey or ""
                if (
                    len(pubkey) != 66
                    or pubkey[:2] not in ("02", "03")
                    or not all(c in "0123456789abcdefABCDEF" for c in pubkey)
                ):
                    raise VerificationError(
                        "--anchor-sig requires --anchor-pubkey as 66-char "
                        "compressed pubkey hex (02/03 prefix)"
                    )
                result = apply_anchor_signatures(
                    result,
                    AnchorSignatureVerifier(
                        WoCBlockFetcher(base_url=args.woc_base), pubkey
                    ),
                )
            if args.daa and not args.header_chain:
                raise VerificationError("--daa requires --header-chain")
            if args.header_chain:
                checkpoint_hash = args.checkpoint_hash or ""
                if (
                    len(checkpoint_hash) != 64
                    or not all(c in "0123456789abcdefABCDEF" for c in checkpoint_hash)
                    or args.checkpoint_height is None
                    or args.checkpoint_height < 0
                ):
                    raise VerificationError(
                        "--header-chain requires --checkpoint-hash as "
                        "64-char block hash hex and --checkpoint-height "
                        "as a non-negative integer"
                    )
                result = apply_header_chain(
                    result,
                    HeaderChainVerifier(
                        WoCBlockFetcher(base_url=args.woc_base),
                        checkpoint_hash=checkpoint_hash,
                        checkpoint_height=args.checkpoint_height,
                        daa=DAAParams.mainnet() if args.daa else None,
                    ),
                )
            print(json.dumps(result, indent=2, sort_keys=True))
            # Binding did not run for local-only verification; when it
            # ran, its VERIFIED banners below must not print on failure.
            binding_ok = result.get("payload_binding_verified", True)
            if "payload_binding_verified" in result and not binding_ok:
                print(
                    "PAYLOAD BINDING CHECK FAILED: see per-anchor reasons."
                )
            tail = result.get("unanchored_events")
            if tail is not None and tail > 0:
                print(
                    f"{tail} journal event(s) after the last anchor "
                    "are not yet anchored"
                )
            if args.spv and binding_ok and result.get("chain_inclusion_verified"):
                count = result.get("anchor_count") or (
                    result.get("chain", {}).get("anchor_count")
                )
                print(
                    f"CHAIN INCLUSION VERIFIED: {count} anchor(s) proven "
                    "inside their claimed blocks."
                )
            if args.bump_file is not None:
                count = result.get("anchor_count") or (
                    result.get("chain", {}).get("anchor_count")
                )
                if binding_ok and result.get("bump_inclusion_verified"):
                    print(
                        f"BUMP INCLUSION VERIFIED: {count} anchor(s) proven "
                        "inside their claimed blocks from compact proofs."
                    )
                elif not result.get("bump_inclusion_verified"):
                    print(
                        "BUMP INCLUSION CHECK FAILED: see per-anchor reasons."
                    )
            if args.beef_file is not None:
                count = result.get("anchor_count") or (
                    result.get("chain", {}).get("anchor_count")
                )
                if binding_ok and result.get("beef_inclusion_verified"):
                    print(
                        f"BEEF INCLUSION VERIFIED: {count} anchor(s) proven "
                        "inside their claimed blocks from the envelope."
                    )
                elif not result.get("beef_inclusion_verified"):
                    print(
                        "BEEF INCLUSION CHECK FAILED: see per-anchor reasons."
                    )
                    # Report ancestry separately, never as inclusion:
                    # an unmined anchor verified by ancestry only is
                    # not proven inside a claimed block.
                    _anchors = result.get("chain", {}).get("anchors", []) or result.get(
                        "anchors", []
                    )
                    for _summary in _anchors:
                        _inc = _summary.get("beef_inclusion", {})
                        if _inc.get("status") == "ancestry":
                            print(
                                "BEEF ANCESTRY (not block inclusion): "
                                f"{_summary.get('txid')} verified by ancestry only."
                            )
            if not (
                (args.spv and result.get("chain_inclusion_verified"))
                or result.get("bump_inclusion_verified")
                or result.get("beef_inclusion_verified")
            ):
                print("LOCAL CHECK ONLY: BSV transaction inclusion has not been verified.")
            if args.anchor_sig:
                count = result.get("anchor_count") or (
                    result.get("chain", {}).get("anchor_count")
                )
                if binding_ok and result.get("anchor_signatures_verified"):
                    print(
                        f"ANCHOR SIGNATURES VERIFIED: {count} anchor(s) "
                        "signed by the trusted anchor key."
                    )
                elif not result.get("anchor_signatures_verified"):
                    print(
                        "ANCHOR SIGNATURE CHECK FAILED: see per-anchor reasons."
                    )
            if args.header_chain:
                count = result.get("anchor_count") or (
                    result.get("chain", {}).get("anchor_count")
                )
                if binding_ok and result.get("header_chain_verified"):
                    print(
                        f"HEADER CHAIN VERIFIED: {count} anchor(s) chained "
                        "back to the pinned checkpoint."
                    )
                elif not result.get("header_chain_verified"):
                    print(
                        "HEADER CHAIN CHECK FAILED: see per-anchor reasons."
                    )
            if args.journal is not None and args.manifest is None and args.public_key is None:
                print(
                    "WARNING: acceptance binding was NOT re-checked: "
                    "re-run with --manifest and --public-key to re-derive "
                    "binding from the signed manifests."
                )
            # A failed check must fail the process: automation keyed on
            # the exit code must not read a FAILED line as success.
            chain_result = result.get("chain", result)
            failed = not chain_result.get("verified")
            # A15: the aggregate top-level `verified` is the conjunction
            # of every check actually applied (each apply_* helper folds
            # its outcome into it), so a failed on-chain check fails
            # the process here even if a future check is not listed
            # in the per-flag lines below. Exit code unchanged for all
            # checks listed there: they already fail closed.
            failed = failed or not result.get("verified", True)
            if "payload_binding_verified" in result:
                failed = failed or not result.get("payload_binding_verified")
            if args.spv:
                failed = failed or not result.get("chain_inclusion_verified")
            if args.bump_file is not None:
                failed = failed or not result.get("bump_inclusion_verified")
            if args.beef_file is not None:
                failed = failed or not result.get("beef_inclusion_verified")
            if args.anchor_sig:
                failed = failed or not result.get("anchor_signatures_verified")
            if args.header_chain:
                failed = failed or not result.get("header_chain_verified")
            if failed:
                return 1
        elif args.command in ("bootstrap", "checkpoint-bootstrap"):
            anchors: list[dict] = []
            for path in args.anchor or []:
                entry = _read_json(path)
                if (
                    not isinstance(entry, dict)
                    or not isinstance(entry.get("payload_hex"), str)
                    or not isinstance(entry.get("txid"), str)
                ):
                    raise VerificationError(
                        "anchor JSON must contain payload_hex and txid"
                    )
                anchors.append(
                    {"payload_hex": entry["payload_hex"], "txid": entry["txid"]}
                )
            if args.anchor_record is not None:
                store = _read_json(args.anchor_record)
                records = store.get("anchors") if isinstance(store, dict) else None
                if not isinstance(records, list):
                    raise VerificationError(
                        "anchor-record JSON must contain an anchors list"
                    )
                for record in records:
                    if isinstance(record, dict) and record.get("status") == "broadcast":
                        anchors.append(
                            {
                                "payload_hex": record["payload_hex"],
                                "txid": record["txid"],
                            }
                        )
            if not anchors:
                raise VerificationError(
                    "bootstrap requires at least one --anchor or a broadcast "
                    "record in --anchor-record"
                )
            inclusion_sources = (
                bool(args.spv)
                + (args.bump_file is not None)
                + (args.beef_file is not None)
            )
            if inclusion_sources != 1:
                raise VerificationError(
                    "bootstrap requires exactly one inclusion source: --spv, "
                    "--bump-file, or --beef-file (ancestry-only BEEF does not "
                    "count as inclusion)"
                )
            pubkey = args.anchor_pubkey or ""
            if (
                len(pubkey) != 66
                or pubkey[:2] not in ("02", "03")
                or not all(c in "0123456789abcdefABCDEF" for c in pubkey)
            ):
                raise VerificationError(
                    "bootstrap requires --anchor-pubkey as 66-char "
                    "compressed pubkey hex (02/03 prefix)"
                )
            checkpoint_hash = args.checkpoint_hash or ""
            if (
                len(checkpoint_hash) != 64
                or not all(
                    c in "0123456789abcdefABCDEF" for c in checkpoint_hash
                )
                or args.checkpoint_height is None
                or args.checkpoint_height < 0
            ):
                raise VerificationError(
                    "bootstrap requires --checkpoint-hash as 64-char block "
                    "hash hex and --checkpoint-height as a non-negative integer"
                )
            if (args.manifest is None) != (args.public_key is None):
                raise VerificationError(
                    "bootstrap requires --manifest and --public-key together "
                    "to re-check acceptance binding"
                )
            manifests = None
            public_key = None
            if args.manifest is not None:
                manifests = [_read_json(path) for path in args.manifest]
                public_key = load_public_key(args.public_key)
            child_uid = resolve_uid(args.uid)
            if child_uid is None:
                raise VerificationError(
                    "bootstrap requires --uid (or --child-uid): the cache must "
                    "be isolated from the uid the launcher will drop to"
                )
            fetcher = WoCBlockFetcher(base_url=args.woc_base)
            bumps = None
            beef = None
            if args.spv:
                inclusion = "spv"
                inclusion_verifier = SPVVerifier(fetcher)
            elif args.bump_file is not None:
                inclusion = "bump"
                bumps = _read_json(args.bump_file)
                if not isinstance(bumps, dict):
                    raise VerificationError(
                        "--bump-file JSON must map txid -> BUMP"
                    )
                inclusion_verifier = BUMPVerifier(fetcher)
            else:
                inclusion = "beef"
                beef = _read_beef(args.beef_file)
                inclusion_verifier = BeefVerifier(fetcher)
            result = bootstrap_checkpoint(
                args.journal,
                args.checkpoint_cache,
                anchors,
                args.genesis_txid,
                payload_fetcher=fetcher,
                signature_verifier=AnchorSignatureVerifier(fetcher, pubkey),
                inclusion=inclusion,
                inclusion_verifier=inclusion_verifier,
                header_verifier=HeaderChainVerifier(
                    fetcher,
                    checkpoint_hash=checkpoint_hash,
                    checkpoint_height=args.checkpoint_height,
                    daa=DAAParams.mainnet() if args.daa else None,
                ),
                bumps=bumps,
                beef=beef,
                manifests=manifests,
                public_key=public_key,
                child_uid=child_uid,
                cache_key=args.cache_key,
            )
            record = result["checkpoint"]
            print(json.dumps(result, indent=2, sort_keys=True))
            print(
                "CHECKPOINT BOOTSTRAPPED: release_seq="
                f"{record['release_seq']} anchor_end_seq="
                f"{record['anchor_end_seq']} checkpoint_seq="
                f"{record['checkpoint_seq']}"
            )
            print(
                "Offline launches now read only this cache; no network call "
                "is made at launch time."
            )
        elif args.command == "proof-bundle-create":
            try:
                summary = create_bundle(
                    args.manifest, args.public_key, args.root, args.output,
                    journal_path=args.journal, anchor_path=args.anchor,
                )
            except VerificationError as exc:
                print(f"ERROR: proof bundle not created: {exc}", file=sys.stderr)
                return 1
            print(f"Proof bundle written: {args.output}")
            print(f"  artifacts: {len(summary['artifacts'])}")
            if summary["journal_events"] is not None:
                print(f"  journal events: {summary['journal_events']}")
            print(f"  anchor verified: {summary['anchor_verified']}")
        elif args.command == "proof-bundle-verify":
            try:
                summary = verify_bundle(args.bundle)
            except VerificationError as exc:
                print(f"BUNDLE VERIFICATION FAILED: {exc}", file=sys.stderr)
                return 1
            print(f"BUNDLE VERIFIED: {len(summary['artifacts'])} artifact(s): "
                  + ", ".join(summary["artifacts"]))
            if summary["journal_events"] is not None:
                print(f"  journal events: {summary['journal_events']} (hash chain intact)")
            else:
                print("  journal: absent")
            if summary["anchor_verified"]:
                print("  anchor: journal head matches anchor payload")
            else:
                print("  anchor: absent")
            print("  This proves: these artifact bytes match this signed manifest; "
                  "the journal, if present, is an intact hash chain; the journal "
                  "head, if an anchor is present, matches the anchor payload.")
            print("  This does NOT prove: the artifacts are safe, correct, or true; "
                  "the signer is trustworthy; the run did anything beyond producing "
                  "these files; or that any anchor transaction is included on-chain.")
        elif args.command == "signer":
            from .signer_cli import main as signer_main

            return signer_main(args.signer_argv)
        elif args.command == "publish":
            manifests = None
            public_key = None
            has_manifests = args.manifest is not None or args.manifest_dir is not None
            if has_manifests or args.public_key is not None:
                if not has_manifests or args.public_key is None:
                    raise VerificationError(
                        "publish requires --manifest and/or --manifest-dir "
                        "together with --public-key to check acceptance binding"
                    )
                manifests = [_read_json(path) for path in args.manifest or []]
                public_key = load_public_key(args.public_key)
            if args.export_unsigned is not None or args.broadcast_signed is not None:
                # One-shot offline-signing modes. They never combine
                # with each other, with --broadcast, or with a
                # non-once --mode; they never touch signing material.
                if (
                    args.export_unsigned is not None
                    and args.broadcast_signed is not None
                ):
                    raise PublisherError(
                        "--export-unsigned and --broadcast-signed cannot "
                        "be combined: export first, sign, then broadcast"
                    )
                if args.broadcast:
                    raise PublisherError(
                        "--export-unsigned / --broadcast-signed cannot be "
                        "combined with --broadcast: the ceremony never "
                        "signs and broadcasts in one motion"
                    )
                if args.mode != "once":
                    raise PublisherError(
                        "--export-unsigned / --broadcast-signed are "
                        "one-shot modes; --mode must be 'once'"
                    )
                if args.network != "testnet":
                    raise PublisherError(
                        "--export-unsigned / --broadcast-signed refuse "
                        "mainnet: the offline-signing flow is testnet-only "
                        "until a witnessed mainnet-key step exists"
                    )
                # A non-built-in endpoint decides the chain, not the
                # --network flag: a mainnet --woc-base under testnet
                # would broadcast real funds with no mainnet gate.
                _require_mainnet_confirmation_for_endpoint(args)
                if os.environ.get("ANCHOR_WIF"):
                    raise PublisherError(
                        "--export-unsigned / --broadcast-signed refuse "
                        "when ANCHOR_WIF is set: the builder side of the "
                        "ceremony must never hold signing material"
                    )
                if not args.funding_txid or not args.change_address:
                    raise PublisherError(
                        "--export-unsigned / --broadcast-signed require "
                        "--funding-txid and --change-address"
                    )
                woc_base = args.woc_base or WOC_TTN_BASE
                config = PublisherConfig(
                    journal=args.journal,
                    anchor_record=args.anchor_record,
                    genesis_txid=args.genesis_txid,
                    checkpoint_interval_seconds=args.interval_seconds,
                    broadcast_enabled=False,
                    manifests=tuple(manifests) if manifests is not None else (),
                    public_key=public_key,
                    manifests_dir=args.manifest_dir,
                )
                publisher = Publisher(config)
                if args.export_unsigned is not None:
                    result = publisher.export_unsigned(
                        funding_txid=args.funding_txid,
                        funding_vout=args.funding_vout,
                        change_address=args.change_address,
                        fee_sats=args.fee_sats,
                        woc_base=woc_base,
                        network=args.network,
                    )
                    _write_text_atomic(
                        args.export_unsigned, result["unsigned_hex"] + "\n"
                    )
                    print(json.dumps({
                        "action": "exported-unsigned",
                        "unsigned_file": str(args.export_unsigned),
                        "unsigned_txid": result["unsigned_txid"],
                        "payload": result["payload"],
                        "fee_sats": result["fee_sats"],
                        "change_address": result["change_address"],
                        "funding_txid": result["funding_txid"],
                        "funding_vout": result["funding_vout"],
                        "funding_value": result["funding_value"],
                        "network": result["network"],
                        "record": result["record"],
                    }, indent=2, sort_keys=True))
                    print(
                        "Cross-check the unsigned_txid + payload above "
                        "against the signer display before approving."
                    )
                else:
                    # Fee cap, before any network call: broadcast-signed
                    # spends real (testnet) funds from an already-signed
                    # tx, so a typo'd --fee-sats is capped here just as
                    # on the direct --broadcast path. Export-unsigned
                    # spends nothing and is not capped; the fee is
                    # enforced at signing (ceremony cap) and here.
                    fee_cap = load_fee_cap()
                    if args.fee_sats > fee_cap:
                        raise PublisherError(
                            f"--fee-sats {args.fee_sats} exceeds the maximum "
                            f"broadcast fee of {fee_cap:,} sats "
                            "(SEALRUN_BSV_MAX_FEE_SAT)"
                        )
                    signed_hex = args.broadcast_signed.read_text(
                        encoding="utf-8"
                    ).strip()
                    record = publisher.broadcast_signed(
                        signed_hex=signed_hex,
                        funding_txid=args.funding_txid,
                        funding_vout=args.funding_vout,
                        change_address=args.change_address,
                        fee_sats=args.fee_sats,
                        woc_base=woc_base,
                        network=args.network,
                    )
                    print(json.dumps(
                        {"action": "broadcast-signed", "record": record},
                        indent=2, sort_keys=True,
                    ))
                return 0
            if args.broadcast:
                anchor_wif = os.environ.get("ANCHOR_WIF")
                if not anchor_wif:
                    raise PublisherError(
                        "broadcast requested but ANCHOR_WIF is not set: "
                        "the anchor signing key comes from the environment, "
                        "never from config or the command line"
                    )
                if not args.funding_txid:
                    raise PublisherError(
                        "broadcast requested but --funding-txid is not set: "
                        "the funding UTXO must be named explicitly (WoC-TTN's "
                        "unspent index is broken, so discovery by address is "
                        "unavailable)"
                    )
                if args.network == "mainnet" and not args.confirm_mainnet:
                    raise PublisherError(
                        "mainnet broadcast requires --confirm-mainnet: "
                        "mainnet spends real funds and must never happen "
                        "by default or accident"
                    )
                if args.network == "mainnet":
                    # Second guard, alongside the flag: the env literal
                    # SEALRUN_BSV_MAINNET_CONFIRM. The documented
                    # two-guard system is enforced here, not just in
                    # the publishing-config loader nothing calls.
                    require_mainnet_confirmation()
                # A non-built-in endpoint decides the chain, not the
                # --network flag: a mainnet --woc-base under testnet
                # would broadcast real funds with no mainnet gate.
                _require_mainnet_confirmation_for_endpoint(args)
                # Fee cap, before any network call: a typo'd --fee-sats
                # must not burn funds with no backstop. The cap is
                # SEALRUN_BSV_MAX_FEE_SAT (default 10,000 sats).
                fee_cap = load_fee_cap()
                if args.fee_sats > fee_cap:
                    raise PublisherError(
                        f"--fee-sats {args.fee_sats} exceeds the maximum "
                        f"broadcast fee of {fee_cap:,} sats "
                        "(SEALRUN_BSV_MAX_FEE_SAT)"
                    )
                woc_base = args.woc_base or (
                    WOC_MAINNET_BASE if args.network == "mainnet" else WOC_TTN_BASE
                )
                broadcaster = WoCBroadcaster(
                    base_url=woc_base,
                    network=args.network,
                    signer=WIFSigner.from_wif(anchor_wif, network=args.network),
                    fee_sats=args.fee_sats,
                    fee_cap_sats=fee_cap,
                    funding=FundingUTXO(
                        txid=args.funding_txid,
                        vout=args.funding_vout,
                        value=0,  # replaced by the fetched prev-tx value
                        script_hex="",  # replaced by the fetched prev-tx script
                    ),
                )
                broadcast_enabled = True
            else:
                broadcaster = None
                broadcast_enabled = False
            config = PublisherConfig(
                journal=args.journal,
                anchor_record=args.anchor_record,
                genesis_txid=args.genesis_txid,
                checkpoint_interval_seconds=args.interval_seconds,
                broadcast_enabled=broadcast_enabled,
                manifests=tuple(manifests) if manifests is not None else (),
                public_key=public_key,
                manifests_dir=args.manifest_dir,
            )
            publisher = Publisher(config, broadcaster=broadcaster)
            if args.mode == "on-release":
                record = publisher.on_release_accepted()
                print(json.dumps({"action": "anchored", "reason": "release",
                                  "record": record}, indent=2, sort_keys=True))
                if args.broadcast and record.get("broadcast_error"):
                    print(f"ERROR: broadcast failed: {record.get('broadcast_error')}", file=sys.stderr)
                    return 1
                if args.broadcast and record.get("status") != "broadcast":
                    print("ERROR: broadcast did not complete", file=sys.stderr)
                    return 1
            elif args.mode == "loop":
                try:
                    decisions = publisher.run_loop(max_iterations=args.max_iterations)
                except KeyboardInterrupt:
                    print("Publisher loop interrupted by operator.")
                    return 0
                print(json.dumps(decisions, indent=2, sort_keys=True))
                if args.broadcast:
                    for d in decisions:
                        rec = d.get("record") if isinstance(d, dict) else None
                        if isinstance(rec, dict) and (rec.get("broadcast_error") or (rec.get("status") not in ("broadcast",) and d.get("action") == "anchored" and rec.get("status") == "pending")):
                            print("ERROR: broadcast failed or pending after broadcast attempt", file=sys.stderr)
                            return 1
            else:
                decision = publisher.run_once()
                print(json.dumps(decision, indent=2, sort_keys=True))
                if args.broadcast:
                    rec = decision.get("record") if isinstance(decision, dict) else None
                    if isinstance(rec, dict):
                        if rec.get("broadcast_error"):
                            print(f"ERROR: broadcast failed: {rec.get('broadcast_error')}", file=sys.stderr)
                            return 1
                        if rec.get("status") == "pending" and decision.get("action") == "anchored":
                            print("ERROR: broadcast did not complete", file=sys.stderr)
                            return 1
            if not args.broadcast:
                print("DRY RUN: broadcast disabled — payloads prepared, nothing broadcast.")
    except (OSError, ValueError, KeyError, TypeError, struct.error,
            IndexError, AttributeError, OverflowError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
