"""Offline anchor-transaction signer (human-side signing ceremony).

Implements the anchor signing ceremony: the builder (AI / publisher)
prepares an unsigned anchor transaction; this signer — running on the
human's side, outside the builder's reach — independently decodes the
transaction from raw bytes, enforces the ceremony's hard rules, shows
the decoded transaction for human review, requires username + password
+ TOTP authentication for this one transaction only, binds the
approval to the exact hash of the unsigned transaction, and signs.

Authentication is single-use: the TOTP time-step of an accepted code
is persisted (in ``totp-state.json`` next to the config) and the same
code is refused afterwards, so an observed code authorizes exactly one
signature. The persisted step is authenticated (N1): the state file
carries an HMAC-SHA256 over the step, keyed by a key derived from the
TOTP secret, so a write-only attacker who can rewrite the file but
cannot read the config cannot forge a lower step and re-enable a
consumed code. A state file with a missing or bad MAC fails closed.
Deleting the file still resets the counter — that residual is
documented in ``docs/signer-cli.md`` (it needs only write access to
the signer directory, which is already the trust boundary for that
directory).
The check-and-consume sequence is guarded by an exclusive
lock, so concurrent ceremonies cannot both consume the same code.

Failed authentication is rate-limited (A26): consecutive failures are
counted in ``auth-failures.json`` next to the config, and from the
5th consecutive failure on, each further failure sleeps a progressive
backoff delay (doubling, capped at 5 minutes) before the CLI returns.
There is no lockout window, so a correct attempt always succeeds
immediately no matter how high the counter has grown — the delay is
paid only after a failure, never before a success. The counter resets
to 0 on success. The counter is a rate limit, not an authentication
factor: anyone with write access to the signer directory can reset
it, which is out of scope (that access already suffices to replace
the config/key outright); it slows sequential guessing, nothing more.

The username check does not short-circuit (A27): the username is
compared with ``hmac.compare_digest`` and the password is always
verified with the full PBKDF2, whatever the username was, so a
wrong username costs the same as a wrong password and timing cannot
say which factor failed.

The audit log is hash-chained, authenticated, and locked (A28):
every entry links to its predecessor's chain value, carries a
SHA-256 chain hash over its contents and an HMAC-SHA256 under a key
derived from the TOTP secret, and appends hold an exclusive lock
and re-verify the existing chain first. ``sealrun signer verify-log``
replays the chain; a tampered, forged, or truncated log fails
verification, and a tampered log fails the ceremony rather than
being silently extended. Logs written before chaining are accepted
as a legacy prefix, bound into the chain by the first chained entry.

Stdlib only. No network access anywhere in this module: the signer
never fetches anything and never broadcasts; the builder broadcasts
the signed transaction separately.

Key storage honesty: the anchor key file and the config file (which
holds the TOTP secret) are protected by 0600 file permissions, and
the password gates *use* of the key (verified against a PBKDF2 hash).
The standard library has no vetted symmetric cipher, so this module
deliberately does NOT hand-roll encryption for the key at rest —
at-rest protection relies on OS permissions plus full-disk encryption
on the signer's device. A vetted-library encryption layer (e.g. an
OS keyring or an age/sops-style envelope) is a future upgrade; until
then, do not place the key file or config on a shared, cloud-synced,
or multi-user machine.

Mainnet: signing is refused unconditionally in this build. There is
no mainnet key config, and creating one is a separate witnessed step
that happens only after the TTN proof passes and the mainnet gate is
addressed on its own terms.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import getpass
import hashlib
import hmac
import json
import os
import secrets
import stat
import struct
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

try:
    import fcntl
except ImportError:  # pragma: no cover - non-Unix platforms
    fcntl = None  # type: ignore[assignment]

from .anchor import decode_anchor_payload
from .bsv import (
    MAX_SATS,
    SIGHASH_ALL_FORKID,
    PrivKey,
    Tx,
    build_p2pkh_script_for_address,
    parse_tx,
    sign_digest,
    sighash_forkid,
    validate_network,
)
from .core import VerificationError

PBKDF2_ITERATIONS = 600_000
PBKDF2_SALT_BYTES = 16
PBKDF2_KEY_BYTES = 32
TOTP_STEP_SECONDS = 30
TOTP_WINDOW_STEPS = 1
TOTP_DEFAULT_DIGITS = 6
DEFAULT_FEE_CAP_SATS = 2000
CONFIG_VERSION = 1
# Name of the single-use TOTP state file, resolved next to the config.
TOTP_STATE_FILENAME = "totp-state.json"
# Sentinel meaning "no code has been consumed yet".
NO_TOTP_STEP_USED = -1
# Name of the failed-attempt counter file, resolved next to the config.
AUTH_FAILURES_FILENAME = "auth-failures.json"
# Failed-attempt backoff (A26): the first AUTH_BACKOFF_THRESHOLD - 1
# consecutive failures are free; from the threshold on, each further
# failure sleeps backoff_delay_for_failures(count) seconds before the
# CLI returns. The delay doubles per failure and is capped, so a
# single failed invocation never hangs longer than the cap.
AUTH_BACKOFF_THRESHOLD = 5
AUTH_BACKOFF_INITIAL_DELAY_SECONDS = 30
AUTH_BACKOFF_MAX_DELAY_SECONDS = 300


_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


class SignerError(Exception):
    """Any signer failure: config, authentication, or usage error."""


class Refusal(SignerError):
    """A hard-rule refusal. The transaction must not be signed.

    ``rule`` names the failed check so refusals are auditable; it is
    also recorded in the JSONL audit log.
    """

    def __init__(self, rule: str, detail: str) -> None:
        self.rule = rule
        self.detail = detail
        super().__init__(f"{rule}: {detail}")


# --- TOTP (RFC 6238, HMAC-SHA1) --------------------------------------------


def _hotp(secret: bytes, counter: int, digits: int) -> str:
    msg = struct.pack(">Q", counter)
    digest = hmac.new(secret, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = (
        ((digest[offset] & 0x7F) << 24)
        | ((digest[offset + 1] & 0xFF) << 16)
        | ((digest[offset + 2] & 0xFF) << 8)
        | (digest[offset + 3] & 0xFF)
    )
    return str(binary % (10**digits)).zfill(digits)


def totp_code(secret_b32: str, timestamp: float, *, digits: int = TOTP_DEFAULT_DIGITS,
              step: int = TOTP_STEP_SECONDS) -> str:
    """Compute the TOTP code for ``timestamp`` (seconds since epoch)."""
    if isinstance(digits, bool) or not 1 <= digits <= 10:
        raise SignerError("TOTP digits must be between 1 and 10")
    try:
        secret = base64.b32decode(secret_b32, casefold=True)
    except (binascii.Error, ValueError) as exc:
        raise SignerError("TOTP secret is not valid base32") from exc
    return _hotp(secret, int(timestamp) // step, digits)


def totp_matching_step(secret_b32: str, code: str, timestamp: float, *,
                       digits: int = TOTP_DEFAULT_DIGITS,
                       window: int = TOTP_WINDOW_STEPS,
                       step: int = TOTP_STEP_SECONDS) -> int | None:
    """Return the HOTP time-step a code matches, or None.

    Accepts +-``window`` steps of clock skew (the same tolerance as
    :func:`totp_verify`) and returns the integer counter
    ``int(timestamp) // step`` of the matching step — the value a
    single-use check persists so the same code can never be replayed.
    Fails closed (None) on malformed input or a bad secret.
    """
    code = code.strip()
    # isascii() first: str.isdigit() accepts Unicode digits (e.g. the
    # Arabic-Indic '١٢٣٤٥٦'), and hmac.compare_digest cannot compare
    # non-ASCII str -- it raises TypeError. A TOTP code is ASCII
    # digits; anything else is malformed input and must fail closed.
    if not code.isascii() or not code.isdigit() or len(code) != digits:
        return None
    now_step = int(timestamp) // step
    try:
        for delta in range(-window, window + 1):
            candidate = now_step + delta
            expected = totp_code(
                secret_b32, candidate * step, digits=digits, step=step
            )
            if hmac.compare_digest(expected, code):
                return candidate
    except (SignerError, TypeError, ValueError):
        # A malformed code, a bad secret, or a comparison the platform
        # refuses (compare_digest raises TypeError on non-ASCII str) is
        # a failed authentication, never an exception: the caller's
        # "fail closed" contract is that this function returns None.
        return None
    return None


def totp_verify(secret_b32: str, code: str, timestamp: float, *,
                digits: int = TOTP_DEFAULT_DIGITS,
                window: int = TOTP_WINDOW_STEPS,
                step: int = TOTP_STEP_SECONDS) -> bool:
    """Verify a TOTP code, accepting +-``window`` steps of clock skew.

    Fails closed (False) on malformed input or a bad secret.

    Note: this is a *stateless* check and does NOT enforce single use.
    Callers that gate a privileged action must use
    :func:`totp_matching_step` together with the persisted last-used
    step (see :func:`_authenticate`) so one code authorizes exactly
    one action.
    """
    return totp_matching_step(
        secret_b32, code, timestamp, digits=digits, window=window, step=step
    ) is not None


# --- password hashing (PBKDF2-HMAC-SHA256) ----------------------------------


def hash_password(password: str, *, salt: bytes | None = None,
                  iterations: int = PBKDF2_ITERATIONS) -> dict[str, Any]:
    """Hash a password for storage. The record holds no password bytes."""
    if salt is None:
        salt = secrets.token_bytes(PBKDF2_SALT_BYTES)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations, dklen=PBKDF2_KEY_BYTES
    )
    return {"salt": salt.hex(), "hash": digest.hex(), "iterations": iterations}


def verify_password(password: str, record: dict[str, Any]) -> bool:
    """Constant-time password check against a :func:`hash_password` record."""
    try:
        salt = bytes.fromhex(record["salt"])
        expected = bytes.fromhex(record["hash"])
        iterations = int(record["iterations"])
    except (KeyError, TypeError, ValueError):
        return False
    if iterations < 1:
        return False
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations, dklen=PBKDF2_KEY_BYTES
    )
    return hmac.compare_digest(digest, expected)


# --- private files ----------------------------------------------------------


def _read_private_text(path: Path, what: str, *, encoding: str = "utf-8") -> str:
    """Read a private file through a single descriptor.

    Opens once with O_NOFOLLOW, checks permissions with fstat() on that
    descriptor, and reads from the same descriptor — the bytes read are
    the bytes whose permissions were checked, with no stat-then-read
    window for a path swap or symlink substitution between check and
    use. Refuses non-regular files and group/world-readable files.
    """
    flags = os.O_RDONLY | _O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise SignerError(f"cannot read {what}: {path}") from exc
    try:
        mode = os.fstat(fd).st_mode
    except OSError as exc:
        os.close(fd)
        raise SignerError(f"cannot stat {what}: {path}") from exc
    if not stat.S_ISREG(mode):
        os.close(fd)
        raise SignerError(f"{what} is not a regular file: {path}")
    if mode & 0o077:
        os.close(fd)
        raise SignerError(f"{what} must not be group- or world-readable: {path}")
    try:
        with os.fdopen(fd, "rb") as handle:
            raw = handle.read()
    except OSError as exc:
        raise SignerError(f"cannot read {what}: {path}") from exc
    try:
        return raw.decode(encoding)
    except UnicodeDecodeError as exc:
        raise SignerError(f"cannot read {what}: {path}") from exc


def _write_private_text(path: Path, text: str, *, exclusive: bool = False) -> None:
    """Write a 0600 file, optionally refusing any existing destination.

    exclusive=True creates the destination with O_EXCL: an
    attacker-pre-created file is refused atomically, never truncated
    (A11). exclusive=False (rewriting an existing config, as
    set_expectation does) writes a fresh 0600 temp file in the same
    directory and renames it into place, so the bytes never pass
    through a pre-existing inode — a hardlink at the destination
    keeps its old content instead of receiving the new secrets
    (A11). The mode is set with fchmod() on the descriptor before
    any byte is written.
    """
    if exclusive:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW
        try:
            fd = os.open(path, flags, 0o600)
        except OSError as exc:
            raise SignerError(f"cannot write {path}") from exc
        try:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(text)
                f.flush()
                os.fsync(f.fileno())
        except OSError as exc:
            try:
                os.unlink(path)
            except OSError:
                pass
            raise SignerError(f"cannot write {path}") from exc
        return
    tmp_path = path.with_name(f".{path.name}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW
    try:
        fd = os.open(tmp_path, flags, 0o600)
    except FileExistsError:
        # Stale temp file from a crashed run: remove and recreate. The
        # create is O_EXCL either way, so this never writes through a
        # pre-existing inode.
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        try:
            fd = os.open(tmp_path, flags, 0o600)
        except OSError as exc:
            raise SignerError(f"cannot write {path}") from exc
    except OSError as exc:
        raise SignerError(f"cannot write {path}") from exc
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
    except OSError as exc:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise SignerError(f"cannot write {path}") from exc
    try:
        os.replace(tmp_path, path)
    except OSError as exc:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise SignerError(f"cannot write {path}") from exc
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


def _write_private_json(
    path: Path, obj: dict[str, Any], *, exclusive: bool = False
) -> None:
    _write_private_text(
        path, json.dumps(obj, indent=2, sort_keys=True) + "\n",
        exclusive=exclusive,
    )


def _resolve(maybe_relative: str, config_dir: Path) -> Path:
    p = Path(maybe_relative)
    return p if p.is_absolute() else config_dir / p


# --- config -----------------------------------------------------------------


def _require_hex64(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise SignerError(f"{field} must be a 64-character hex string")
    value = value.lower()
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise SignerError(f"{field} must be a 64-character hex string") from exc
    if len(raw) != 32:
        raise SignerError(f"{field} must be a 64-character hex string")
    return value


def load_config(path: str | Path) -> dict[str, Any]:
    """Load and validate a signer config. Refuses a group/world-readable file."""
    path = Path(path)
    text = _read_private_text(path, "signer config")
    try:
        config = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SignerError(f"cannot read signer config: {path}") from exc
    if not isinstance(config, dict):
        raise SignerError("signer config must be a JSON object")
    for key in ("version", "network", "username", "anchor_address", "key_file",
                "log_file", "fee_cap_sats", "password", "totp"):
        if key not in config:
            raise SignerError(f"signer config is missing {key!r}")
    if config["version"] != CONFIG_VERSION:
        raise SignerError(f"unsupported signer config version: {config['version']!r}")
    try:
        config["network"] = validate_network(config["network"])
    except ValueError as exc:
        raise SignerError(f"invalid network in signer config: {exc}") from exc
    if not isinstance(config["username"], str) or not config["username"]:
        raise SignerError("signer config username must be a non-empty string")
    if not isinstance(config["anchor_address"], str) or not config["anchor_address"]:
        raise SignerError("signer config anchor_address must be a non-empty string")
    if not isinstance(config["fee_cap_sats"], int) or isinstance(config["fee_cap_sats"], bool) \
            or config["fee_cap_sats"] < 0:
        raise SignerError("signer config fee_cap_sats must be a non-negative integer")
    if not isinstance(config["password"], dict):
        raise SignerError("signer config password record must be an object")
    totp = config["totp"]
    if not isinstance(totp, dict) or "secret" not in totp:
        raise SignerError("signer config totp must be an object with a secret")
    digits = totp.get("digits", TOTP_DEFAULT_DIGITS)
    if not isinstance(digits, int) or isinstance(digits, bool) or not 1 <= digits <= 10:
        raise SignerError("signer config totp digits must be between 1 and 10")
    if config.get("expected_prev_txid") is not None:
        config["expected_prev_txid"] = _require_hex64(
            config["expected_prev_txid"], "expected_prev_txid")
    utxo = config.get("expected_utxo")
    if utxo is not None:
        if not isinstance(utxo, dict):
            raise SignerError("signer config expected_utxo must be an object")
        utxo["txid"] = _require_hex64(utxo.get("txid"), "expected_utxo.txid")
        if not isinstance(utxo.get("vout"), int) or isinstance(utxo.get("vout"), bool) \
                or not 0 <= utxo["vout"] <= 0xFFFFFFFF:
            raise SignerError("signer config expected_utxo.vout must be a uint32")
        if not isinstance(utxo.get("value"), int) or isinstance(utxo.get("value"), bool) \
                or utxo["value"] < 0:
            raise SignerError("signer config expected_utxo.value must be a non-negative integer")
    payload_hex = config.get("expected_payload_hex")
    if payload_hex is not None:
        try:
            bytes.fromhex(payload_hex)
        except ValueError as exc:
            raise SignerError("signer config expected_payload_hex must be hex") from exc
    return config


def load_signer_key(config: dict[str, Any], config_dir: Path) -> PrivKey:
    """Load the anchor key: perms-checked, WIF version matches network,
    and the derived address must equal the configured anchor address."""
    key_path = _resolve(config["key_file"], config_dir)
    wif = _read_private_text(key_path, "signer key file", encoding="ascii").strip()
    try:
        key = PrivKey.from_wif(wif, config["network"])
    except ValueError as exc:
        raise SignerError(
            f"signer key is not valid WIF for network {config['network']!r}"
        ) from exc
    if key.address(config["network"]) != config["anchor_address"]:
        raise SignerError("signer key does not match the configured anchor address")
    return key


# --- audit log --------------------------------------------------------------
#
# A28: the signer audit log is hash-chained, authenticated, and locked —
# as strong as the journal it anchors, not weaker. Every entry carries
# ``prev`` (the previous entry's chain value), ``chain`` (SHA-256 over
# ``prev`` + the entry body) and ``mac`` (HMAC-SHA256 over the chain
# under a key derived from the TOTP secret, domain-separated from the
# TOTP-state MAC). Appends hold an exclusive lock on the log and
# re-verify the existing chain before extending it, so a tampered log
# fails the ceremony instead of silently accumulating entries on top
# of a forgery, and two concurrent ceremonies cannot both extend the
# same head. ``verify_signer_audit_log`` replays the whole chain; see
# ``sealrun signer verify-log``.
#
# Logs written before chaining are still accepted: their entries are
# legacy (no ``prev``/``chain``/``mac``) and the first chained entry
# binds them by hashing all preceding bytes into its ``prev``, so a
# legacy byte edited after the upgrade still breaks the chain. A
# legacy entry appearing *after* a chained one is refused — the
# legacy prefix is a prefix, not a suffix.


# Domain labels for the audit-log chain (A28). The genesis value is
# the chain head of a fresh log; the legacy-prefix label is hashed
# together with the raw bytes of a pre-chaining log.
AUDIT_LOG_GENESIS = "sealrun/signer-audit-log/v1:genesis"
AUDIT_LOG_LEGACY_PREFIX = "sealrun/signer-audit-log/v1:legacy-prefix:"
AUDIT_LOG_MAC_LABEL = b"sealrun/signer-audit-log-mac/v1"


def _audit_log_genesis() -> str:
    """Chain head of a fresh (empty) audit log."""
    return hashlib.sha256(AUDIT_LOG_GENESIS.encode("ascii")).hexdigest()


def _audit_log_mac_key(secret_b32: str) -> bytes:
    """Derive the audit-log MAC key from the TOTP secret (A28).

    Same shape as the TOTP-state MAC key (N1) but a different domain
    label, so an audit-log MAC is not also a valid TOTP-state MAC
    and vice versa. A forger who cannot read the config (which holds
    the secret) cannot derive this key and therefore cannot produce
    a valid MAC for any entry.
    """
    try:
        secret = base64.b32decode(secret_b32, casefold=True)
    except (binascii.Error, ValueError) as exc:
        raise SignerError("TOTP secret is not valid base32") from exc
    return hmac.new(secret, AUDIT_LOG_MAC_LABEL, hashlib.sha256).digest()


def _audit_log_chain(prev: str, body: dict[str, Any]) -> str:
    """SHA-256 (hex) chaining one entry body to its predecessor.

    The digest covers ``prev`` plus every field of the entry body
    (``ts``, ``decision``, ``reason``, ``txid``, ...), canonically
    encoded, so editing any field — or reordering entries — breaks
    the chain. ``prev``/``chain``/``mac`` themselves are excluded:
    they are the chain, not the body.
    """
    payload = {"prev": prev, **body}
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _audit_log_mac(secret_b32: str, chain: str) -> str:
    """HMAC-SHA256 (hex) over a chain value, for one audit entry.

    The message is the chain hex only; the key already carries the
    domain label (see :func:`_audit_log_mac_key`). Compared with
    :func:`hmac.compare_digest` on read.
    """
    key = _audit_log_mac_key(secret_b32)
    return hmac.new(key, chain.encode("ascii"), hashlib.sha256).hexdigest()


@contextmanager
def _audit_log_lock(log_path: Path) -> Iterator[None]:
    """Hold an exclusive lock over the audit log file (A28).

    Same pattern as :func:`_totp_state_lock`: an ``O_NOFOLLOW``
    lock file next to the log, ``flock``-held for the read-verify-
    append sequence, so two concurrent ceremonies cannot both read
    the same head and fork the chain. This lock is never held while
    acquiring the TOTP state lock, and the TOTP state lock is never
    acquired while this one is held, so no lock ordering cycle
    exists (``_authenticate`` logs a replay while holding the TOTP
    lock; the failure counter takes the TOTP lock only outside any
    audit-log hold).
    """
    lock_path = log_path.with_name(log_path.name + ".lock")
    if fcntl is None:  # pragma: no cover - non-Unix platforms
        raise SignerError(
            "cannot lock the signer audit log: this platform has no "
            "file locking, so concurrent appends could fork the chain; "
            "refusing to sign"
        )
    flags = os.O_RDWR | os.O_CREAT | _O_NOFOLLOW
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        raise SignerError(
            f"cannot open signer audit log lock: {lock_path}"
        ) from exc
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError as exc:
            raise SignerError(
                f"cannot lock signer audit log: {lock_path}"
            ) from exc
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def _read_log_bytes(log_path: Path) -> bytes:
    """Read the audit log's raw bytes through a single descriptor.

    O_NOFOLLOW + fstat regular-file check, like
    :func:`_read_private_text`, but no permission refusal and no
    UTF-8 decode: verification must be able to inspect a damaged
    or loosely-permissioned log and report on its contents rather
    than refusing to look at it. A damaged log is reported by the
    verifier, not hidden by a read error.
    """
    flags = os.O_RDONLY | _O_NOFOLLOW
    try:
        fd = os.open(log_path, flags)
    except OSError as exc:
        raise SignerError(f"cannot read signer audit log: {log_path}") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise SignerError(f"signer audit log is not a regular file: {log_path}")
        with os.fdopen(fd, "rb") as handle:
            return handle.read()
    except SignerError:
        raise
    except OSError as exc:
        raise SignerError(f"cannot read signer audit log: {log_path}") from exc


def _verify_audit_log_bytes(raw: bytes, secret_b32: str) -> dict[str, Any]:
    """Verify a whole audit log's bytes. Pure function over ``raw``.

    Returns ``{"verified", "entries", "legacy_entries",
    "chained_entries", "first_bad_index", "reason", "head_chain"}``.
    ``head_chain`` is the chain value the *next* entry must link
    from: the last entry's chain, the legacy-prefix binding when
    the log is legacy-only, or the genesis value for an empty log.
    Never raises on bad log bytes — a bad log is a ``verified:
    False`` verdict, not an exception. (A bad TOTP secret raises
    :class:`SignerError` from the MAC-key derivation; callers turn
    that into a failed verdict.)
    """
    result: dict[str, Any] = {
        "verified": True,
        "entries": 0,
        "legacy_entries": 0,
        "chained_entries": 0,
        "first_bad_index": None,
        "reason": "",
        "head_chain": _audit_log_genesis(),
    }

    def fail(index: int | None, reason: str) -> dict[str, Any]:
        return {**result, "verified": False,
                "first_bad_index": index, "reason": reason}

    if not raw:
        return fail(None, "audit log is empty")
    if not raw.endswith(b"\n"):
        return fail(None, "audit log does not end with a newline "
                          "(last entry is truncated or damaged)")
    lines = raw.split(b"\n")
    # The split leaves one trailing empty element for the final
    # newline; any other blank line is damage, not an entry.
    if lines and lines[-1] == b"":
        lines.pop()
    for index, line in enumerate(lines):
        if not line.strip():
            return fail(index, f"entry {index} is blank")
    prev: str | None = None
    for index, line in enumerate(lines):
        try:
            entry = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return fail(index, f"entry {index} is not valid JSON")
        if not isinstance(entry, dict):
            return fail(index, f"entry {index} is not a JSON object")
        result["entries"] += 1
        chain = entry.get("chain")
        mac = entry.get("mac")
        entry_prev = entry.get("prev")
        if chain is None or mac is None or entry_prev is None:
            if prev is not None:
                return fail(index, f"entry {index} is unchained but "
                                   "follows chained entries")
            result["legacy_entries"] += 1
            # The legacy prefix is bound when the first chained
            # entry arrives; until then the head is the hash of all
            # legacy bytes so far.
            prefix = b"\n".join(lines[:index + 1]) + b"\n"
            result["head_chain"] = hashlib.sha256(
                AUDIT_LOG_LEGACY_PREFIX.encode("ascii") + prefix
            ).hexdigest()
            continue
        if prev is None:
            if result["legacy_entries"] == 0:
                expected_prev = _audit_log_genesis()
            else:
                prefix = b"\n".join(lines[:index]) + b"\n"
                expected_prev = hashlib.sha256(
                    AUDIT_LOG_LEGACY_PREFIX.encode("ascii") + prefix
                ).hexdigest()
        else:
            expected_prev = prev
        if not isinstance(entry_prev, str) \
                or not hmac.compare_digest(entry_prev, expected_prev):
            return fail(index, f"entry {index} does not link to the "
                               "previous entry (prev mismatch)")
        body = {k: v for k, v in entry.items()
                if k not in ("prev", "chain", "mac")}
        expected_chain = _audit_log_chain(entry_prev, body)
        if not isinstance(chain, str) \
                or not hmac.compare_digest(chain, expected_chain):
            return fail(index, f"entry {index} chain hash does not "
                               "match its contents (entry edited)")
        expected_mac = _audit_log_mac(secret_b32, chain)
        if not isinstance(mac, str) \
                or not hmac.compare_digest(mac, expected_mac):
            return fail(index, f"entry {index} MAC does not match "
                               "(entry forged, or wrong TOTP secret)")
        prev = chain
        result["head_chain"] = chain
        result["chained_entries"] += 1
    return result


def verify_signer_audit_log(config_path: str | Path,
                            log_path: str | Path | None = None) -> dict[str, Any]:
    """Verify a signer audit log's hash chain and MACs (A28).

    Loads the config (for the TOTP secret the MAC key derives from)
    and replays the log: every chained entry must link to its
    predecessor, its chain hash must match its contents, and its MAC
    must match under the signer's key. Legacy (pre-chaining) entries
    are counted, not rejected — the first chained entry binds them
    by hashing all preceding bytes — but a log that is *only* legacy
    entries has no tamper-evidence of its own, which the verdict
    reports via ``legacy_entries`` / ``chained_entries``.

    Returns the verdict dict (see :func:`_verify_audit_log_bytes`);
    never raises for a bad log. A missing log file is a failed
    verdict, not a vacuous pass.
    """
    config_path = Path(config_path)
    config = load_config(config_path)
    config_dir = config_path.parent
    path = Path(log_path) if log_path is not None else _resolve(
        config.get("log_file", "signer-audit.jsonl"), config_dir)
    if not os.path.lexists(path):
        return {"verified": False, "entries": 0, "legacy_entries": 0,
                "chained_entries": 0, "first_bad_index": None,
                "reason": f"audit log does not exist: {path}",
                "head_chain": _audit_log_genesis()}
    try:
        raw = _read_log_bytes(path)
    except SignerError as exc:
        return {"verified": False, "entries": 0, "legacy_entries": 0,
                "chained_entries": 0, "first_bad_index": None,
                "reason": str(exc), "head_chain": _audit_log_genesis()}
    try:
        return _verify_audit_log_bytes(raw, config["totp"]["secret"])
    except SignerError as exc:
        return {"verified": False, "entries": 0, "legacy_entries": 0,
                "chained_entries": 0, "first_bad_index": None,
                "reason": str(exc), "head_chain": _audit_log_genesis()}


def _append_log(config: dict[str, Any], config_dir: Path, entry: dict[str, Any]) -> None:
    """Append one JSONL audit entry, hash-chained and authenticated (A28).

    The entry is linked to the previous entry's chain value and
    carries its own chain hash and MAC (see the section header). The
    append holds an exclusive lock on the log and re-verifies the
    existing chain before extending it: a tampered log fails the
    operation instead of silently accumulating entries on top of a
    forgery. A failed audit write fails the operation: a signed
    transaction must not go unrecorded.
    """
    log_path = _resolve(config.get("log_file", "signer-audit.jsonl"), config_dir)
    record = {"ts": datetime.now(timezone.utc).isoformat(), **entry}
    secret_b32 = config["totp"]["secret"]
    with _audit_log_lock(log_path):
        if os.path.lexists(log_path):
            raw = _read_log_bytes(log_path)
            if raw:
                verdict = _verify_audit_log_bytes(raw, secret_b32)
                if not verdict["verified"]:
                    where = (f"entry {verdict['first_bad_index']}"
                             if verdict["first_bad_index"] is not None
                             else "log")
                    raise SignerError(
                        "signer audit log failed verification "
                        f"({where}: {verdict['reason']}); refusing to "
                        "sign onto a tampered log — run "
                        "`sealrun signer verify-log` to locate the break"
                    )
                prev = verdict["head_chain"]
            else:
                prev = _audit_log_genesis()
        else:
            prev = _audit_log_genesis()
        chain = _audit_log_chain(prev, record)
        mac = _audit_log_mac(secret_b32, chain)
        full = {"prev": prev, "chain": chain, "mac": mac, **record}
        line = json.dumps(full, sort_keys=True) + "\n"
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_NOFOLLOW
        try:
            fd = os.open(log_path, flags, 0o600)
        except OSError as exc:
            raise SignerError(f"cannot open signer audit log: {log_path}") from exc
        try:
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(line)
        except OSError as exc:
            raise SignerError(f"cannot write signer audit log: {log_path}") from exc


# --- TOTP single-use state ---------------------------------------------------
#
# A TOTP code is valid for a whole 30-second step (and the +-1 step
# skew window), so a stateless check lets one observed code authorize
# an unbounded number of signatures. The signer therefore persists the
# HOTP time-step of the last consumed code and refuses any code whose
# matched step is not strictly newer. The state lives in a small file
# next to the config, written atomically and guarded by an exclusive
# lock so two concurrent ceremonies cannot both consume the same step.
# The file is authenticated (N1): it carries an HMAC-SHA256 over the
# step, keyed by a key derived from the TOTP secret, so a write-only
# attacker cannot forge a lower step. Deleting the file still resets
# the counter (documented residual, see docs/signer-cli.md).


def _totp_state_path(config_dir: Path) -> Path:
    return config_dir / TOTP_STATE_FILENAME


@contextmanager
def _totp_state_lock(config_dir: Path) -> Iterator[None]:
    """Hold an exclusive lock over the TOTP state file.

    The lock is advisory and process-local, but it is what makes the
    check-and-consume sequence atomic between two signer invocations
    sharing one state file: the second one blocks here, then reads
    the state the first one already advanced.
    """
    lock_path = config_dir / (TOTP_STATE_FILENAME + ".lock")
    if fcntl is None:  # pragma: no cover - non-Unix platforms
        raise SignerError(
            "cannot lock the TOTP single-use state: this platform has no "
            "file locking, so single use cannot be guaranteed; refusing to sign"
        )
    flags = os.O_RDWR | os.O_CREAT | _O_NOFOLLOW
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        raise SignerError(
            f"cannot open TOTP state lock: {lock_path}"
        ) from exc
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError as exc:
            raise SignerError(
                f"cannot lock TOTP state: {lock_path}"
            ) from exc
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def _totp_state_mac_key(secret_b32: str) -> bytes:
    """Derive the TOTP-state MAC key from the TOTP secret (N1).

    The key is HMAC-SHA256 over a fixed domain label, keyed by the
    decoded TOTP secret — never the raw secret itself, so the state
    MAC is domain-separated from the HOTP/TOTP codes (which use the
    raw secret with HMAC-SHA1 over an 8-byte counter). A forger who
    cannot read the config (which holds the secret) cannot derive
    this key and therefore cannot produce a valid MAC for any step.
    """
    try:
        secret = base64.b32decode(secret_b32, casefold=True)
    except (binascii.Error, ValueError) as exc:
        raise SignerError("TOTP secret is not valid base32") from exc
    return hmac.new(
        secret, b"sealrun/totp-state-mac/v1", hashlib.sha256
    ).digest()


def _totp_state_mac(secret_b32: str, step: int) -> str:
    """HMAC-SHA256 (hex) over the consumed step, for ``totp-state.json``.

    The message is the decimal step only; the key already carries the
    domain label (see :func:`_totp_state_mac_key`). Compared with
    :func:`hmac.compare_digest` on read.
    """
    key = _totp_state_mac_key(secret_b32)
    return hmac.new(
        key, str(step).encode("ascii"), hashlib.sha256
    ).hexdigest()


def _read_last_used_step(config_dir: Path, secret_b32: str) -> int:
    """Return the last consumed TOTP time-step, or ``NO_TOTP_STEP_USED``.

    A missing state file means no code has been consumed yet. A
    malformed or unreadable state file is a fail-closed condition:
    it could mean a consumed code would be accepted again, so the
    signer refuses rather than guessing.

    The state is authenticated (N1): the file must carry a ``mac``
    field holding the HMAC-SHA256 of the stored step under a key
    derived from the TOTP secret. A file with a missing or bad MAC
    is refused — a missing MAC means the file was written by a
    signer from before state authentication (or was tampered with);
    a bad MAC means the step was forged. Neither is silently
    trusted: the signer never re-authenticates an unauthenticated
    step on the operator's behalf, because a pre-forged file would
    then pass. The operator re-establishes state by deleting
    ``totp-state.json`` and signing again with a fresh code — a
    deliberate, visible act, not a silent reset (see the deletion
    residual in ``docs/signer-cli.md``).
    """
    state_path = _totp_state_path(config_dir)
    # lexists, not exists: a *broken symlink* must not read as
    # "no state yet" (that would silently reset single-use
    # protection). It is read below, where O_NOFOLLOW refuses it
    # and the signer fails closed.
    if not os.path.lexists(state_path):
        return NO_TOTP_STEP_USED
    try:
        text = _read_private_text(state_path, "TOTP state file")
    except SignerError as exc:
        raise SignerError(
            "cannot read the TOTP single-use state; refusing to sign because "
            "a previously used code might be accepted again "
            f"({exc})"
        ) from exc
    try:
        state = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SignerError(
            "TOTP single-use state is corrupt; refusing to sign because a "
            "previously used code might be accepted again"
        ) from exc
    if not isinstance(state, dict):
        raise SignerError(
            "TOTP single-use state is malformed; refusing to sign because a "
            "previously used code might be accepted again"
        )
    last = state.get("last_used_step")
    if not isinstance(last, int) or isinstance(last, bool) or last < NO_TOTP_STEP_USED:
        raise SignerError(
            "TOTP single-use state is malformed; refusing to sign because a "
            "previously used code might be accepted again"
        )
    mac = state.get("mac")
    if mac is None:
        # Pre-fix state file (written before N1 authenticated the
        # state) or a stripped one: fail closed, do not migrate.
        # Silently trusting the stored step would let a pre-forged
        # file through; the operator re-establishes state explicitly.
        raise SignerError(
            "TOTP single-use state has no authentication tag: it was "
            "written by a signer from before state authentication, or "
            "the tag was stripped; refusing to sign because a "
            "previously used code might be accepted again. Delete "
            "totp-state.json (next to the config) and sign again with "
            "a fresh code to re-establish the state — only do this "
            "when no code is currently in flight, since deleting the "
            "file resets single-use protection"
        )
    if not isinstance(mac, str):
        raise SignerError(
            "TOTP single-use state is malformed; refusing to sign because a "
            "previously used code might be accepted again"
        )
    expected_mac = _totp_state_mac(secret_b32, last)
    if not hmac.compare_digest(mac, expected_mac):
        raise SignerError(
            "TOTP single-use state failed authentication (bad MAC); "
            "refusing to sign because a previously used code might be "
            "accepted again. The file may have been forged — do not "
            "delete it to work around this without investigating why "
            "its contents changed"
        )
    return last


def _write_last_used_step(config_dir: Path, step: int, secret_b32: str) -> None:
    """Persist the consumed TOTP time-step atomically.

    The file holds the step plus its MAC (HMAC-SHA256 over the step
    under a key derived from the TOTP secret, N1), so a later read
    can tell a signer-written step from a forged one.

    Written to a temporary file in the same directory, fsynced, then
    renamed into place: a crash can leave the old state or the new
    state, never a half-written one. The rename is atomic, so a
    reader never sees a truncated file.
    """
    state_path = _totp_state_path(config_dir)
    payload = json.dumps(
        {"last_used_step": step, "mac": _totp_state_mac(secret_b32, step)},
        indent=2, sort_keys=True,
    ) + "\n"
    tmp_path = state_path.with_name(f".{TOTP_STATE_FILENAME}.tmp")
    # O_EXCL: never write through a pre-created file (it could be
    # someone else's inode). A stale temp file left behind by a
    # crashed run is removed and recreated.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW
    try:
        fd = os.open(tmp_path, flags, 0o600)
    except FileExistsError:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        try:
            fd = os.open(tmp_path, flags, 0o600)
        except OSError as exc:
            raise SignerError(
                f"cannot write TOTP single-use state: {tmp_path}"
            ) from exc
    except OSError as exc:
        raise SignerError(
            f"cannot write TOTP single-use state: {tmp_path}"
        ) from exc
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            # fchmod on the descriptor: the mode is set on the inode
            # being written, so a path swap cannot redirect it.
            try:
                os.fchmod(handle.fileno(), 0o600)
            except OSError:
                pass
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        raise SignerError(
            f"cannot write TOTP single-use state: {tmp_path}"
        ) from exc
    try:
        os.replace(tmp_path, state_path)
    except OSError as exc:
        raise SignerError(
            f"cannot install TOTP single-use state: {state_path}"
        ) from exc
    # fsync the directory so the rename itself is durable.
    try:
        dir_fd = os.open(config_dir, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


# --- Failed-attempt backoff (A26) -------------------------------------------
#
# Password and TOTP comparisons are already constant-time, but nothing
# limited how fast a local caller could guess: _authenticate could be
# invoked an unbounded number of times with no cost per guess. The
# counter below makes each guess after the first few cost a growing
# sleep. It is deliberately NOT a lockout window: there is no state
# that refuses a correct authentication, so the backoff can never
# become permanent and a typo after many attacker failures costs at
# most the capped delay (paid after that one failure, not before a
# later success).


def backoff_delay_for_failures(consecutive_failures: int) -> int:
    """Seconds to sleep after a failed authentication (A26).

    Zero below AUTH_BACKOFF_THRESHOLD; from the threshold on, the
    delay doubles per failure (30, 60, 120, 240, ...) and is capped
    at AUTH_BACKOFF_MAX_DELAY_SECONDS. The exponent is clamped before
    the power so a corrupt/huge counter value cannot make the
    computation itself hang: 30 * 2**4 already exceeds the cap, so
    any larger exponent caps to the same value.
    """
    if consecutive_failures < AUTH_BACKOFF_THRESHOLD:
        return 0
    shift = min(consecutive_failures - AUTH_BACKOFF_THRESHOLD, 4)
    delay = AUTH_BACKOFF_INITIAL_DELAY_SECONDS * (2 ** shift)
    return min(delay, AUTH_BACKOFF_MAX_DELAY_SECONDS)


def _auth_failures_path(config_dir: Path) -> Path:
    return config_dir / AUTH_FAILURES_FILENAME


def _read_failure_count(config_dir: Path) -> int:
    """Return the consecutive-failure count, or 0.

    Missing, unreadable, or corrupt counter file reads as 0. That is
    deliberate and safe: the counter is a rate limit, not an
    authentication factor — resetting it grants nothing (the factors
    are still checked) and denies nothing (a correct attempt still
    succeeds). A corrupt counter therefore cannot brick the ceremony;
    the next failure overwrites it with a valid count (self-healing).
    Threat-model bound, same as the TOTP state file: anyone with
    write access to the signer directory can delete or rewrite this
    file and reset the counter. That attacker is out of scope, since
    write access to the signer directory already suffices to replace
    the config/key and bypass the ceremony entirely. The counter
    slows sequential guessing; it does not stop a local attacker who
    already owns the signer directory.
    """
    path = _auth_failures_path(config_dir)
    if not os.path.lexists(path):
        return 0
    try:
        text = _read_private_text(path, "auth failure counter")
    except SignerError:
        return 0
    try:
        state = json.loads(text)
    except json.JSONDecodeError:
        return 0
    if not isinstance(state, dict):
        return 0
    count = state.get("consecutive_failures")
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        return 0
    return count


def _write_failure_count(config_dir: Path, count: int) -> None:
    """Persist the consecutive-failure count atomically, 0600.

    Same pattern as _write_last_used_step (temp file, fsync, rename):
    a crash leaves the old count or the new count, never a truncated
    file. A write failure raises SignerError — the signer directory
    must already be writable for signing (TOTP state + audit log),
    so a counter write failure does not newly brick a working setup.
    """
    state_path = _auth_failures_path(config_dir)
    payload = json.dumps({"consecutive_failures": count}, indent=2, sort_keys=True) + "\n"
    tmp_path = state_path.with_name(f".{AUTH_FAILURES_FILENAME}.tmp")
    # O_EXCL: never write through a pre-created file (it could be
    # someone else's inode). A stale temp file left behind by a
    # crashed run is removed and recreated.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW
    try:
        fd = os.open(tmp_path, flags, 0o600)
    except FileExistsError:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        try:
            fd = os.open(tmp_path, flags, 0o600)
        except OSError as exc:
            raise SignerError(
                f"cannot write auth failure counter: {tmp_path}"
            ) from exc
    except OSError as exc:
        raise SignerError(
            f"cannot write auth failure counter: {tmp_path}"
        ) from exc
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            # fchmod on the descriptor: the mode is set on the inode
            # being written, so a path swap cannot redirect it.
            try:
                os.fchmod(handle.fileno(), 0o600)
            except OSError:
                pass
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        raise SignerError(
            f"cannot write auth failure counter: {tmp_path}"
        ) from exc
    try:
        os.replace(tmp_path, state_path)
    except OSError as exc:
        raise SignerError(
            f"cannot install auth failure counter: {state_path}"
        ) from exc
    # fsync the directory so the rename itself is durable.
    try:
        dir_fd = os.open(config_dir, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def _record_auth_failure(config_dir: Path) -> int:
    """Increment the consecutive-failure count and return the new count.

    Serialized by _totp_state_lock — the signer directory's state lock,
    shared with the TOTP state so concurrent invocations cannot lose
    increments. Must not be called while that lock is already held
    (flock on a second descriptor in the same process would deadlock
    on itself); callers inside the TOTP lock set a flag and call this
    after the lock releases.
    """
    with _totp_state_lock(config_dir):
        count = _read_failure_count(config_dir) + 1
        _write_failure_count(config_dir, count)
    return count


def _reset_auth_failures(config_dir: Path) -> None:
    """Reset the consecutive-failure count to 0 after a success.

    No-op (and no file created) when the count is already 0, so a
    successful authentication from a clean state touches no state.
    """
    with _totp_state_lock(config_dir):
        if _read_failure_count(config_dir) != 0:
            _write_failure_count(config_dir, 0)


def _fail_auth(config_dir: Path,
               sleep_fn: Callable[[float], None] | None) -> bool:
    """Record one failure, sleep the backoff delay if any, return False.

    The sleep happens after the counter is persisted and outside any
    lock, so a sleeping failure does not block other invocations on
    the state lock (each guessing invocation pays its own delay).
    ``sleep_fn`` is a test seam (production passes None, i.e. time.sleep).
    """
    count = _record_auth_failure(config_dir)
    delay = backoff_delay_for_failures(count)
    if delay > 0:
        (sleep_fn or time.sleep)(delay)
    return False


# --- transaction decoding (uses the existing Tx parser) --------------------


def _extract_op_return_push(script: bytes) -> bytes:
    """Extract the payload from one OP_RETURN script. Fails closed."""
    if len(script) < 2 or script[0] != 0x6A:
        raise Refusal("payload_format", "OP_RETURN output is malformed")
    op = script[1]
    if op <= 75:
        length, header = op, 2
    elif op == 0x4C:
        if len(script) < 3:
            raise Refusal("payload_format", "OP_RETURN PUSHDATA1 is truncated")
        length, header = script[2], 3
    elif op == 0x4D:
        if len(script) < 4:
            raise Refusal("payload_format", "OP_RETURN PUSHDATA2 is truncated")
        length = struct.unpack("<H", script[2:4])[0]
        header = 4
    else:
        raise Refusal("payload_format", f"OP_RETURN uses unsupported push opcode {op:#x}")
    if len(script) != header + length:
        raise Refusal("payload_format", "OP_RETURN push length does not match the output script")
    return bytes(script[header:])


def decode_op_return(tx: Tx) -> bytes:
    """Return the tx's single OP_RETURN payload. Zero or multiple fail closed."""
    payloads = [
        _extract_op_return_push(out.script)
        for out in tx.outputs
        if out.script and out.script[0] == 0x6A
    ]
    if not payloads:
        raise Refusal("payload_format", "tx has no OP_RETURN output")
    if len(payloads) > 1:
        raise Refusal(
            "payload_format",
            f"tx has {len(payloads)} OP_RETURN outputs, expected exactly one",
        )
    return payloads[0]


def _refuse_mainnet(config: dict[str, Any]) -> None:
    if config["network"] == "mainnet":
        raise SignerError(
            "mainnet signing is not enabled in this build: mainnet key "
            "creation is a separate witnessed step, and no mainnet key "
            "config exists"
        )


def check_hard_rules(tx: Tx, config: dict[str, Any],
                     expected_payload_hex: str | None) -> dict[str, Any]:
    """Enforce every ceremony hard rule on the decoded transaction.

    Runs BEFORE any human approval is possible: a violation is refused
    here, without prompting for credentials. Returns the decoded info
    the review display needs. Raises Refusal on any violation.
    """
    _refuse_mainnet(config)
    if len(tx.inputs) != 1:
        raise Refusal(
            "inputs",
            f"anchor tx must have exactly 1 input, got {len(tx.inputs)}",
        )
    txin = tx.inputs[0]
    if txin.script_sig:
        raise Refusal(
            "unsigned",
            "input already carries a script_sig; refusing to sign a pre-signed tx",
        )
    if not 1 <= len(tx.outputs) <= 2:
        raise Refusal(
            "outputs",
            f"anchor tx must have 1-2 outputs (OP_RETURN + optional change), "
            f"got {len(tx.outputs)}",
        )
    payload_bytes = decode_op_return(tx)
    try:
        payload = decode_anchor_payload(payload_bytes)
    except VerificationError as exc:
        raise Refusal("payload_format", str(exc)) from exc
    if expected_payload_hex is None:
        expected_payload_hex = config.get("expected_payload_hex")
    if not expected_payload_hex:
        raise Refusal(
            "expected_payload",
            "no expected payload supplied: pass --expected-payload or set it "
            "with `sealrun signer expect`",
        )
    try:
        expected_bytes = bytes.fromhex(expected_payload_hex)
    except ValueError as exc:
        raise Refusal("expected_payload", "expected payload is not hex") from exc
    if not hmac.compare_digest(payload_bytes, expected_bytes):
        raise Refusal(
            "payload_match",
            "OP_RETURN payload does not match the expected payload",
        )
    expected_prev = config.get("expected_prev_txid")
    if not expected_prev or payload["prev_txid"] != expected_prev.lower():
        raise Refusal(
            "prev_txid",
            "payload prev_txid does not match the expected previous anchor",
        )
    utxo = config.get("expected_utxo")
    if not isinstance(utxo, dict):
        raise Refusal(
            "utxo",
            "config has no expected UTXO: set it with `sealrun signer expect`",
        )
    if txin.prev_txid.lower() != utxo["txid"].lower() or txin.prev_index != utxo["vout"]:
        raise Refusal(
            "utxo",
            "input does not spend the expected UTXO "
            f"({utxo['txid']}:{utxo['vout']})",
        )
    anchor_script = build_p2pkh_script_for_address(
        config["anchor_address"], config["network"]
    )
    total_out = 0
    for out in tx.outputs:
        if not 0 <= out.value <= MAX_SATS:
            raise Refusal(
                "output_value",
                f"output value {out.value} is outside 0..{MAX_SATS} sats",
            )
        total_out += out.value
        if total_out > MAX_SATS:
            raise Refusal(
                "output_value",
                "aggregate output value exceeds the consensus maximum",
            )
        if out.script and out.script[0] == 0x6A:
            if out.value != 0:
                raise Refusal(
                    "change_address",
                    "OP_RETURN output must carry no spendable value",
                )
            continue
        if out.script != anchor_script:
            raise Refusal(
                "change_address",
                "a non-data output does not pay to the anchor address",
            )
    fee = utxo["value"] - total_out
    if fee < 0:
        raise Refusal("fee", f"outputs exceed the input value by {-fee} sats")
    if fee > config["fee_cap_sats"]:
        raise Refusal(
            "fee_cap",
            f"fee {fee} sats exceeds the cap of {config['fee_cap_sats']} sats",
        )
    return {
        "payload": payload,
        "payload_bytes": payload_bytes,
        "fee": fee,
        "input_value": utxo["value"],
        "unsigned_txid": tx.txid(),
    }


def _same_payload(a: str | None, b: str | None) -> bool:
    """True when two payload hex strings name the same bytes.

    Hex comparison is byte-wise (so ``AB..`` and ``ab..`` match); a
    malformed value falls back to a case-insensitive string compare
    rather than raising.
    """
    if a is None or b is None:
        return a is b
    try:
        return hmac.compare_digest(bytes.fromhex(a), bytes.fromhex(b))
    except ValueError:
        return a.lower() == b.lower()


def format_review(tx: Tx, info: dict[str, Any], config: dict[str, Any], *,
                  expected_source: str = "recorded",
                  recorded_payload_hex: str | None = None,
                  override_payload_hex: str | None = None) -> str:
    """Human review display, built from the signer's own decode.

    ``expected_source`` names where the payload this signing is checked
    against came from: ``"recorded"`` (the expectation recorded with
    `signer expect`, or a command-line payload identical to it),
    ``"override"`` (a command-line ``--expected-payload`` that differs
    from the recorded expectation), or ``"command_line"`` (a
    command-line payload with no recorded expectation at all). The two
    non-recorded cases print a loud banner first (A22): without it the
    display is formatted identically to a legitimate signing and the
    operator cannot tell the recorded out-of-band check was bypassed.
    """
    payload = info["payload"]
    anchor_script = build_p2pkh_script_for_address(
        config["anchor_address"], config["network"]
    )
    lines = []
    if expected_source == "override":
        lines += [
            "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
            "!!! WARNING: --expected-payload OVERRIDES the recorded "
            "expectation !!!",
            "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
            "This signing is checked against a command-line payload, NOT",
            "the payload recorded with `sealrun signer expect`. The",
            "recorded out-of-band check is bypassed for this signing:",
            "verify this payload out-of-band before approving.",
            f"  recorded expectation: {recorded_payload_hex}",
            f"  command-line payload: {override_payload_hex}",
        ]
    elif expected_source == "command_line":
        lines += [
            "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
            "!!! WARNING: no expectation was recorded with `signer "
            "expect` !!!",
            "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
            "This signing is checked against a command-line payload only.",
            "There is no recorded out-of-band expectation to compare it",
            "against: verify this payload out-of-band before approving.",
        ]
    lines += [
        "=== Anchor transaction for review ===",
        f"Network: {config['network']}",
        f"Unsigned tx hash: {info['unsigned_txid']}",
        "Inputs:",
        f"  {tx.inputs[0].prev_txid}:{tx.inputs[0].prev_index}  "
        f"({info['input_value']} sats)",
        "Outputs:",
    ]
    for out in tx.outputs:
        if out.script and out.script[0] == 0x6A:
            lines.append(f"  OP_RETURN (data): {out.value} sats")
        elif out.script == anchor_script:
            lines.append(f"  {out.value} sats -> {config['anchor_address']} (change)")
        else:
            lines.append(f"  {out.value} sats -> {out.script.hex()} (UNEXPECTED)")
    lines.append(f"Fee: {info['fee']} sats (cap {config['fee_cap_sats']} sats)")
    lines.append("Decoded payload:")
    lines.append(f"  head hash: {payload['head_hash']}")
    lines.append(f"  sequence range: {payload['start_seq']}..{payload['end_seq']}")
    lines.append(f"  release sequence: {payload['release_seq']}")
    lines.append(f"  previous anchor txid: {payload['prev_txid']}")
    return "\n".join(lines)


# --- signing ----------------------------------------------------------------


def _push_data(data: bytes) -> bytes:
    """Encode one script push (direct push only; signature pushes fit)."""
    if len(data) > 75:
        raise SignerError(f"push of {len(data)} bytes is not supported")
    return bytes([len(data)]) + data


def sign_approved_tx(tx: Tx, approved_txid: str, config: dict[str, Any],
                     privkey: PrivKey,
                     expected_payload_hex: str | None = None) -> Tx:
    """Sign a tx whose approval is bound to ``approved_txid``.

    Re-hashes and re-verifies the hard rules immediately before signing;
    any byte change since display voids the approval.
    """
    _refuse_mainnet(config)
    if tx.txid() != approved_txid:
        raise Refusal(
            "approval_binding",
            "transaction changed after approval; the approval is void",
        )
    if expected_payload_hex is None:
        expected_payload_hex = config.get("expected_payload_hex")
    check_hard_rules(tx, config, expected_payload_hex)
    utxo = config["expected_utxo"]
    prev_script = build_p2pkh_script_for_address(
        config["anchor_address"], config["network"]
    )
    digest = sighash_forkid(tx, 0, prev_script, utxo["value"])
    der = sign_digest(privkey, digest)
    pubkey = privkey.pubkey_compressed()
    tx.inputs[0].script_sig = (
        _push_data(der + bytes([SIGHASH_ALL_FORKID])) + _push_data(pubkey)
    )
    return tx


def _authenticate(config: dict[str, Any], *, input_fn: Callable[[str], str],
                  getpass_fn: Callable[[str], str],
                  time_fn: Callable[[], float],
                  sleep_fn: Callable[[float], None] | None = None,
                  config_dir: Path | None = None) -> bool:
    """Username + password + TOTP for this one transaction only.

    Returns False without saying which factor failed.

    The TOTP factor is **single-use**: the time-step of an accepted
    code is persisted and any code from that step (or an older one)
    is refused afterwards, so an observed code authorizes exactly one
    signature. The step is consumed *before* the key is loaded and
    the transaction is signed — a code that was accepted is never
    accepted again, even if the ceremony fails afterwards.

    Failed attempts are **counted** (A26): any return of False — any
    factor, including a TOTP replay — increments the consecutive-
    failure counter in ``auth-failures.json`` next to the config,
    and from the 5th consecutive failure on, the call sleeps the
    progressive backoff delay (doubling, capped at 5 minutes) before
    returning. A success resets the counter to 0. There is no lockout
    window: a correct attempt always succeeds immediately, however
    high the counter has grown. Errors (corrupt TOTP state, I/O)
    raise instead of returning False and do not increment the
    counter. ``sleep_fn`` is a test seam (None means time.sleep);
    ``config_dir`` is where the single-use state lives; it defaults
    to the current directory.

    The username and password are **always both checked** (A27):
    the username with ``hmac.compare_digest`` and the password with
    the full PBKDF2, whatever the username was, so a wrong username
    costs the same as a wrong password and timing cannot say which
    factor failed.
    """
    username = input_fn("Username: ")
    password = getpass_fn("Password: ")
    code = input_fn("TOTP code: ")
    if config_dir is None:
        config_dir = Path.cwd()
    # A27: never short-circuit on the username. A wrong username used
    # to return before the 600k-iteration PBKDF2 ran, so a wrong
    # username answered in microseconds and a wrong password after the
    # full KDF — a timing oracle that said which factor failed,
    # contradicting the "does not say which factor failed" contract.
    # Both factors are now always checked: the username with
    # hmac.compare_digest (constant time, over UTF-8 bytes so a
    # non-ASCII username cannot raise — compare_digest on str rejects
    # non-ASCII) and the password with the full PBKDF2, whatever the
    # username was. The two failure paths therefore cost the same.
    username_ok = hmac.compare_digest(
        username.encode("utf-8"), config["username"].encode("utf-8")
    )
    password_ok = verify_password(password, config["password"])
    if not (username_ok and password_ok):
        return _fail_auth(config_dir, sleep_fn)
    totp = config["totp"]
    # Hold the lock across read-check-consume so two concurrent
    # ceremonies cannot both consume the same time-step. The failure
    # counter is updated AFTER the lock releases (via _fail_auth,
    # which takes the lock itself) — never nested, or flock would
    # deadlock on itself.
    with _totp_state_lock(config_dir):
        matched_step = totp_matching_step(
            totp["secret"], code, time_fn(),
            digits=totp.get("digits", TOTP_DEFAULT_DIGITS),
        )
        if matched_step is None:
            failed = True
        else:
            last_used = _read_last_used_step(config_dir, totp["secret"])
            if matched_step <= last_used:
                # A code from this step (or an earlier one) was already
                # used. Refuse: one code authorizes exactly one signature.
                # Recorded distinctly: a replay attempt is worth seeing in
                # the audit log, unlike the other factor failures whose
                # cause is deliberately not disclosed.
                try:
                    _append_log(config, config_dir, {
                        "decision": "auth_failure",
                        "reason": "TOTP code replay refused (code already used)",
                    })
                except SignerError:
                    pass  # the refusal stands even if the audit write fails
                failed = True
            else:
                # Burn the step before anything is signed.
                _write_last_used_step(config_dir, matched_step, totp["secret"])
                failed = False
    if failed:
        return _fail_auth(config_dir, sleep_fn)
    _reset_auth_failures(config_dir)
    return True


def sign_flow(config_path: str | Path, tx_hex: str, *,
              expected_payload_hex: str | None = None,
              input_fn: Callable[[str], str] | None = None,
              getpass_fn: Callable[[str], str] | None = None,
              output_fn: Callable[[str], None] | None = None,
              time_fn: Callable[[], float] | None = None,
              sleep_fn: Callable[[float], None] | None = None,
              network: str | None = None) -> str:
    """Run one signing ceremony. Returns the signed tx hex.

    Raises Refusal (hard-rule violation, incl. approval binding) or
    SignerError (config / authentication / usage failure). Every
    request, refusal, authentication failure, and signature is
    recorded in the JSONL audit log.
    """
    input_fn = input_fn or input
    getpass_fn = getpass_fn or getpass.getpass
    output_fn = output_fn or print
    time_fn = time_fn or time.time
    config_path = Path(config_path)
    config = load_config(config_path)
    config_dir = config_path.parent
    if network is not None and network != config["network"]:
        raise SignerError(
            f"--network {network!r} does not match the signer config network "
            f"{config['network']!r}"
        )
    txid: str | None = None
    try:
        try:
            tx = parse_tx(bytes.fromhex(tx_hex))
            txid = tx.txid()
        except ValueError as exc:
            raise Refusal("parse", f"cannot parse unsigned tx: {exc}") from exc
        expected = expected_payload_hex or config.get("expected_payload_hex")
        info = check_hard_rules(tx, config, expected)
    except Refusal as refusal:
        try:
            _append_log(config, config_dir, {
                "decision": "refusal", "rule": refusal.rule,
                "reason": refusal.detail, "txid": txid,
            })
        except SignerError:
            pass  # the refusal stands even if the audit log write fails
        raise
    # Where did the payload this signing is checked against come from?
    # A command-line --expected-payload that differs from the recorded
    # expectation bypasses the operator's out-of-band check (A22): the
    # recorded value is ignored and the check passes against the
    # builder-supplied payload. Name the source so the review display
    # can banner it and the audit log can record it.
    recorded = config.get("expected_payload_hex")
    if expected_payload_hex is None or _same_payload(expected_payload_hex, recorded):
        expected_source = "recorded"
    elif recorded is None:
        expected_source = "command_line"
    else:
        expected_source = "override"
    if expected_source == "override":
        _append_log(config, config_dir, {
            "decision": "expectation_overridden",
            "txid": info["unsigned_txid"],
            "recorded_payload_hex": recorded,
            "override_payload_hex": expected,
            "reason": "signing checked against a command-line payload, "
                      "not the recorded expectation",
        })
    _append_log(config, config_dir, {
        "decision": "request", "txid": info["unsigned_txid"],
        "reason": "signing requested",
        "expected_payload_source": expected_source,
        "expected_payload_hex": expected,
    })
    output_fn(format_review(tx, info, config, expected_source=expected_source,
                            recorded_payload_hex=recorded,
                            override_payload_hex=expected))
    if not _authenticate(config, input_fn=input_fn, getpass_fn=getpass_fn,
                         time_fn=time_fn, config_dir=config_dir,
                         sleep_fn=sleep_fn):
        _append_log(config, config_dir, {
            "decision": "auth_failure", "txid": info["unsigned_txid"],
            "reason": "authentication failed",
        })
        raise SignerError("authentication failed")
    privkey = load_signer_key(config, config_dir)
    signed = sign_approved_tx(tx, info["unsigned_txid"], config, privkey,
                              expected_payload_hex=expected)
    signed_hex = signed.serialize().hex()
    # Record the change output of the signed anchor, not just its txid:
    # the next `signer expect` chains against it (the new recorded
    # UTXO value must equal this change value when the UTXO is the
    # previous anchor's output), so a deflated recorded value can no
    # longer understate the real fee past the cap. The change output
    # is the single non-OP_RETURN output; a one-output anchor (no
    # change) records None.
    change_value_sats = None
    for out in signed.outputs:
        if out.script and out.script[0] == 0x6A:
            continue
        change_value_sats = out.value
        break
    _append_log(config, config_dir, {
        "decision": "signed", "txid": signed.txid(),
        "unsigned_txid": info["unsigned_txid"], "reason": "signed after approval",
        "expected_payload_source": expected_source,
        "change_value_sats": change_value_sats,
        "fee_sats": info["fee"],
    })
    output_fn(f"SIGNED_TX_HEX={signed_hex}")
    output_fn(f"Signed txid: {signed.txid()}")
    return signed_hex


def run_sign(config_path: str | Path, tx_hex: str, *,
             expected_payload_hex: str | None = None,
             input_fn: Callable[[str], str] | None = None,
             getpass_fn: Callable[[str], str] | None = None,
             output_fn: Callable[[str], None] | None = None,
             time_fn: Callable[[], float] | None = None,
             sleep_fn: Callable[[float], None] | None = None,
             network: str | None = None) -> int:
    """CLI wrapper around :func:`sign_flow`: exit code, never a traceback."""
    output_fn = output_fn or print

    def error_fn(msg: str) -> None:
        print(msg, file=sys.stderr)

    try:
        sign_flow(config_path, tx_hex, expected_payload_hex=expected_payload_hex,
                  input_fn=input_fn, getpass_fn=getpass_fn, output_fn=output_fn,
                  time_fn=time_fn, sleep_fn=sleep_fn, network=network)
        return 0
    except (Refusal, SignerError) as exc:
        error_fn(f"signer: refused: {exc}")
        return 1


# --- setup commands ---------------------------------------------------------


def init_signer(config_path: str | Path, key_path: str | Path, *,
                input_fn: Callable[[str], str] | None = None,
                getpass_fn: Callable[[str], str] | None = None,
                output_fn: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Create a fresh testnet signer: generate the key, set the password,
    print the TOTP secret once for the authenticator app. Refuses to
    overwrite existing files and refuses mainnet (no mainnet config
    exists in this build).

    Returns the created config dict, so a programmatic caller (the
    setup wizard's Stage 9) can build the otpauth:// enrollment
    payload and verify the enrollment proof without re-reading the
    config or duplicating this creation logic. The returned dict holds
    the TOTP secret and the password hash record: callers must not
    persist it outside the signer boundary, print it, or store it in
    a report, journal, or log.
    """
    input_fn = input_fn or input
    getpass_fn = getpass_fn or getpass.getpass
    output_fn = output_fn or print
    config_path = Path(config_path)
    key_path = Path(key_path)
    if config_path.resolve() == key_path.resolve():
        raise SignerError("signer config and key file paths must be different")
    if config_path.exists():
        raise SignerError(f"signer config already exists: {config_path}")
    if key_path.exists():
        raise SignerError(f"key file already exists: {key_path}")
    username = input_fn("Username: ")
    if not username:
        raise SignerError("username must not be empty")
    password = getpass_fn("New password: ")
    if not password:
        raise SignerError("password must not be empty")
    if getpass_fn("Confirm password: ") != password:
        raise SignerError("passwords do not match")
    key = PrivKey.generate()
    _write_private_text(key_path, key.wif("testnet") + "\n", exclusive=True)
    totp_secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii")
    config = {
        "version": CONFIG_VERSION,
        "network": "testnet",
        "username": username,
        "anchor_address": key.address("testnet"),
        "key_file": str(key_path),
        # Bare filename, resolved against the config's directory by
        # _resolve: storing config_path.parent / name here would
        # double-prefix when the config was created with a relative
        # path (config dir "state" + stored "state/signer-audit.jsonl"
        # = "state/state/signer-audit.jsonl"), and every log append
        # would fail to open it.
        "log_file": "signer-audit.jsonl",
        "fee_cap_sats": DEFAULT_FEE_CAP_SATS,
        "expected_prev_txid": None,
        "expected_utxo": None,
        "expected_payload_hex": None,
        "password": hash_password(password),
        "totp": {"secret": totp_secret, "digits": TOTP_DEFAULT_DIGITS},
    }
    _write_private_json(config_path, config, exclusive=True)
    output_fn(f"Anchor address (testnet): {config['anchor_address']}")
    output_fn(
        "TOTP secret (shown once, 32 characters — add it to your "
        "authenticator app now): "
        f"{totp_secret}"
    )
    output_fn("Next: `sealrun signer expect` to set the expected UTXO and payload.")
    return config


def _audit_log_present(config: dict[str, Any], config_dir: Path) -> bool:
    """True when the signer audit log file exists and is non-empty."""
    log_path = _resolve(config.get("log_file", "signer-audit.jsonl"), config_dir)
    if not os.path.lexists(log_path):
        return False
    try:
        return os.path.getsize(log_path) > 0
    except OSError:
        return False


def _last_signed_anchor(config: dict[str, Any], config_dir: Path) -> dict[str, Any] | None:
    """Last ``signed`` entry in the signer audit log, if any.

    Reads the log's raw bytes, verifies its hash chain and MACs with
    :func:`_verify_audit_log_bytes`, and returns the last entry whose
    ``decision`` is ``"signed"`` (its ``txid`` and, when recorded,
    ``change_value_sats``). A missing or empty log is genesis: no
    anchor has been signed yet, so there is nothing to chain against
    and ``None`` is returned. A log that fails verification raises
    :class:`SignerError` — a new expectation must not be recorded on
    top of a tampered log.

    Entries signed before the change value was recorded carry no
    ``change_value_sats``: the caller still chains on the txid and
    skips the value check for those entries. Entries from before the
    audit log gained its hash chain (legacy prefix) are likewise
    accepted as chain anchors: they are unauthenticated on their own,
    but the first chained entry's ``prev`` hash binds the whole legacy
    prefix, so editing one afterwards breaks verification from that
    entry on. A log that is entirely legacy has no such anchor yet;
    that is bounded by the config's own trust perimeter — the log and
    the config live in the same directory, so anyone able to forge a
    legacy entry can edit the expectation in the config directly.
    """
    log_path = _resolve(config.get("log_file", "signer-audit.jsonl"), config_dir)
    if not os.path.lexists(log_path):
        return None
    raw = _read_log_bytes(log_path)
    if not raw:
        return None
    verdict = _verify_audit_log_bytes(raw, config["totp"]["secret"])
    if not verdict["verified"]:
        where = (f"entry {verdict['first_bad_index']}"
                 if verdict["first_bad_index"] is not None else "log")
        raise SignerError(
            "signer audit log failed verification "
            f"({where}: {verdict['reason']}); refusing to record a new "
            "expectation onto a tampered log — run "
            "`sealrun signer verify-log` to locate the break"
        )
    last: dict[str, Any] | None = None
    for line in raw.decode("utf-8").splitlines():
        if not line.strip():
            continue
        entry = json.loads(line)
        if isinstance(entry, dict) and entry.get("decision") == "signed":
            last = entry
    if last is None:
        return None
    return {
        "txid": last.get("txid"),
        "change_value_sats": last.get("change_value_sats"),
    }


def set_expectation(config_path: str | Path, *, prev_txid: str, utxo_txid: str,
                    utxo_vout: int, utxo_value: int,
                    expected_payload_hex: str | None = None) -> None:
    """Record what the NEXT anchor must spend and anchor.

    The expected payload is the full 84-byte anchor payload hex the
    human verified out-of-band (e.g. against the journal head); the
    signer compares the tx's OP_RETURN bytes to it exactly.

    The expectation is chained to the last signed anchor in the audit
    log: the new ``prev_txid`` must equal the last signed anchor's
    txid, and when the new UTXO spends that anchor, its recorded value
    must equal the anchor's recorded change value. The fee cap is
    computed from the recorded UTXO value, so without this chain a
    deflated recorded value would understate the real fee past the
    cap. The first expectation for a fresh signer (no signed anchor
    yet) has nothing to chain against and still relies on the human's
    out-of-band value check. A payload whose embedded ``prev_txid``
    disagrees with ``--prev-txid`` is refused here, at record time,
    instead of failing later at signing. Every change is appended to
    the audit log as an ``expectation_changed`` entry (old vs new
    values) before the config is written; a failed audit write fails
    the command. If the log is missing or empty while an expectation
    was already recorded, the chain state before this point is unknown
    — a deleted log must not silently reset the chain to genesis — so
    a ``chain_reset`` entry naming the old expectation is appended
    first, as the fresh log's opening entry, so any later auditor sees
    that history was lost here. (Detection, not prevention: the log
    and the config live in the same directory, so anyone able to
    delete the log can edit the config directly.)
    """
    config_path = Path(config_path)
    config = load_config(config_path)
    config_dir = config_path.parent
    prev_txid = _require_hex64(prev_txid, "prev_txid")
    utxo_txid = _require_hex64(utxo_txid, "utxo_txid")
    if not isinstance(utxo_vout, int) or isinstance(utxo_vout, bool) \
            or not 0 <= utxo_vout <= 0xFFFFFFFF:
        raise SignerError("utxo_vout must be a uint32")
    if not isinstance(utxo_value, int) or isinstance(utxo_value, bool) \
            or utxo_value < 0:
        raise SignerError("utxo_value must be a non-negative integer")
    new_payload_hex = None
    if expected_payload_hex is not None:
        try:
            raw = bytes.fromhex(expected_payload_hex)
        except ValueError as exc:
            raise SignerError("expected payload is not hex") from exc
        try:
            payload_fields = decode_anchor_payload(raw)
        except VerificationError as exc:
            raise SignerError(f"expected payload is not a valid anchor payload: {exc}") from exc
        new_payload_hex = expected_payload_hex.lower()
        # The payload carries its own prev_txid; it must agree with
        # the --prev-txid recorded alongside it, or every subsequent
        # signing is refused with a prev_txid mismatch.
        if payload_fields["prev_txid"] != prev_txid:
            raise SignerError(
                "expected payload prev_txid "
                f"{payload_fields['prev_txid']} does not match --prev-txid "
                f"{prev_txid}"
            )
    # Chain the new expectation to the last signed anchor: the chain
    # position (rule 4) is otherwise enforced only against values the
    # human recorded, which is exactly the surface a deflated UTXO
    # value attacks.
    last = _last_signed_anchor(config, config_dir)
    if last is not None and isinstance(last.get("txid"), str):
        if prev_txid != last["txid"].lower():
            raise SignerError(
                "prev_txid must equal the last signed anchor's txid "
                f"{last['txid']}: the anchor chain continues from the "
                "anchor just signed, not from a re-pointed predecessor"
            )
        if utxo_txid == last["txid"].lower():
            change = last.get("change_value_sats")
            if isinstance(change, int) and not isinstance(change, bool):
                if utxo_value != change:
                    raise SignerError(
                        f"utxo_value {utxo_value} does not match the "
                        f"previous anchor's change output ({change} sats): "
                        "the funding UTXO is the previous anchor's change, "
                        "so its value is already on record"
                    )
    old_expectation = {
        "prev_txid": config.get("expected_prev_txid"),
        "utxo": config.get("expected_utxo"),
        "payload_hex": config.get("expected_payload_hex"),
    }
    if last is None and old_expectation["prev_txid"] is not None \
            and not _audit_log_present(config, config_dir):
        # The log is missing or empty while an expectation was already
        # recorded: either the log was deleted, or the config was
        # hand-built. Either way the chain state before this point is
        # unknown, and silently treating it as genesis would let a
        # deleted log reset the chain without a trace. Record the
        # reset as the fresh log's opening entry, before the
        # expectation change, so any later auditor sees it.
        _append_log(config, config_dir, {
            "decision": "chain_reset",
            "reason": "audit log was missing or empty while an "
                      "expectation was already recorded; chain state "
                      "before this point is unknown",
            "old_prev_txid": old_expectation["prev_txid"],
        })
    new_expectation = {
        "prev_txid": prev_txid,
        "utxo": {"txid": utxo_txid, "vout": utxo_vout, "value": utxo_value},
        # The effective payload: the supplied replacement, or the
        # retained existing one when --expected-payload is omitted.
        # Recording None here while the config keeps the old payload
        # would leave an audit record that does not describe the
        # resulting expectation.
        "payload_hex": (
            new_payload_hex
            if new_payload_hex is not None
            else config.get("expected_payload_hex")
        ),
    }
    _append_log(config, config_dir, {
        "decision": "expectation_changed",
        "reason": "recorded expectation updated",
        "old": old_expectation,
        "new": new_expectation,
    })
    config["expected_prev_txid"] = prev_txid
    config["expected_utxo"] = {
        "txid": utxo_txid,
        "vout": utxo_vout,
        "value": utxo_value,
    }
    if new_payload_hex is not None:
        config["expected_payload_hex"] = new_payload_hex
    _write_private_json(config_path, config)


# --- CLI --------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    """Entry point: ``sealrun signer <init|expect|sign|verify-log> ...``."""
    parser = argparse.ArgumentParser(
        prog="sealrun signer",
        description="Offline anchor-transaction signer (human-side signing ceremony).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="create a fresh testnet signer config + key")
    p.add_argument("--config", required=True, type=Path)
    p.add_argument("--key-file", required=True, type=Path)

    p = sub.add_parser("expect", help="record the expected UTXO / payload for the next anchor")
    p.add_argument("--config", required=True, type=Path)
    p.add_argument("--prev-txid", required=True)
    p.add_argument("--utxo-txid", required=True)
    p.add_argument("--utxo-vout", required=True, type=int)
    p.add_argument("--utxo-value", required=True, type=int)
    p.add_argument("--expected-payload", default=None)

    p = sub.add_parser("sign", help="review, authenticate, and sign one unsigned anchor tx")
    p.add_argument("--config", required=True, type=Path)
    p.add_argument("--tx", default=None, help="unsigned tx hex")
    p.add_argument("--tx-file", default=None, type=Path,
                   help="file holding the unsigned tx hex (alternative to --tx)")
    p.add_argument("--expected-payload", default=None,
                   help="expected 84-byte anchor payload hex (overrides "
                   "the recorded expectation; requires --override-expected)")
    p.add_argument("--override-expected", action="store_true",
                   help="acknowledge that --expected-payload overrides "
                   "the expectation recorded with `signer expect` for "
                   "this one signing")
    p.add_argument("--network", default=None, choices=["testnet", "mainnet"],
                   help="must match the config network; mainnet is refused")

    p = sub.add_parser("verify-log", help="verify the signer audit log's hash chain")
    p.add_argument("--config", required=True, type=Path)
    p.add_argument("--log-file", default=None, type=Path,
                   help="audit log to verify (default: the config's log_file)")

    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            init_signer(args.config, args.key_file)
            return 0
        if args.command == "verify-log":
            verdict = verify_signer_audit_log(args.config, args.log_file)
            print(json.dumps(verdict, sort_keys=True))
            return 0 if verdict["verified"] else 1
        if args.command == "expect":
            set_expectation(
                args.config, prev_txid=args.prev_txid, utxo_txid=args.utxo_txid,
                utxo_vout=args.utxo_vout, utxo_value=args.utxo_value,
                expected_payload_hex=args.expected_payload,
            )
            return 0
        if args.command == "sign":
            if args.expected_payload is not None and not args.override_expected:
                print("signer: --expected-payload overrides the recorded "
                      "expectation; pass --override-expected to "
                      "acknowledge the override", file=sys.stderr)
                return 1
            if bool(args.tx) == bool(args.tx_file):
                print("signer: exactly one of --tx or --tx-file is required",
                      file=sys.stderr)
                return 1
            if args.tx_file is not None:
                try:
                    tx_hex = args.tx_file.read_text(encoding="ascii").strip()
                except (OSError, UnicodeDecodeError) as exc:
                    print(f"signer: cannot read tx file: {exc}", file=sys.stderr)
                    return 1
            else:
                tx_hex = args.tx
            return run_sign(args.config, tx_hex,
                            expected_payload_hex=args.expected_payload,
                            network=args.network)
    except (Refusal, SignerError) as exc:
        print(f"signer: refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
