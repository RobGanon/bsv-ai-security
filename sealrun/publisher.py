"""Phase 2 publisher: anchor checkpoints on release acceptance + on schedule.

The publisher turns the anchoring design (``docs/anchoring-protocol.md``)
into running code, with one hard boundary: **broadcast is disabled by
default**. By default the publisher *prepares* anchor payloads and
records them locally. Nothing is signed, spent, or sent to any network
unless the operator explicitly enables broadcast *and* supplies a
broadcaster (see :class:`NullBroadcaster` and :func:`Publisher.__init__`).
The real broadcaster implementation is
:class:`sealrun.broadcast.WoCBroadcaster` (build + sign + send via
WhatsOnChain); the CLI wires it up under ``publish --broadcast``.

What the publisher does
-----------------------
- **Anchor-on-release**: when a new ``manifest_accepted`` event lands in
  the journal, :meth:`Publisher.on_release_accepted` builds the anchor
  for that checkpoint immediately.
- **Scheduled checkpoints**: :meth:`Publisher.run_once` builds an anchor
  for the current journal head when the configured interval has elapsed
  since the last anchor, even when no release landed — closing the
  unanchored-tail window between releases.
- **Anchor record**: emitted anchors are persisted (payload + txid slot +
  status, plus the broadcast transaction bytes ``tx_hex`` when the
  broadcaster provides them) in a JSON record store, so a later run
  resumes from the last anchor instead of re-anchoring the same range.
  A broadcast record without ``tx_hex`` can never be extended: its
  txid cannot be proved from the store, so a new anchor chaining to
  it is refused (the already-anchored record itself is still
  returned for its own head). Two anchors never
  silently cover the same range: a checkpoint for a head that is already
  anchored returns the existing record. All store mutations run under
  an inter-process lock (``<store>.lock``, flock, reentrant) across the
  whole load-modify-save flow, so concurrent publishers cannot lose
  updates or emit duplicate anchors for one head.

Chaining model (honest about what is / is not on-chain)
------------------------------------------------------
``prev_txid`` in a payload must be the previous anchor *transaction* id,
so a new anchor chains to the last **broadcast** anchor (the last record
with a txid). A merely *prepared* (never broadcast) anchor has no txid
and therefore anchors nothing on-chain: when the head advances past it,
the new anchor still chains to the last broadcast anchor (or the genesis
txid) and covers the full range from there, and the stale prepared
record is marked ``superseded``. Prepared payloads are drafts until a
broadcast gives them a txid; they are never presented as on-chain proof.

Fail-closed rules
-----------------
The publisher refuses to anchor when the journal fails verification,
when acceptance binding fails (acceptances present but no verified
manifests / trusted public key), when the journal is missing or
malformed, or when the configured genesis txid disagrees with the
genesis the record store was created with. It never anchors a
checkpoint it cannot verify locally.

Explicitly out of scope (documented, not faked)
----------------------------------------------
- Blockchain proof verification (Merkle-proof / header-chain /
  confirmation): a broadcast anchor's inclusion is ``confirmed-unknown``
  until an SPV verifier lands. The record store never claims
  ``confirmed``.
- Anchor-chain continuity enforcement (issue #8) for the *record
  store*: on every load, the broadcast records must form one
  continuous, fork-free chain from the store's genesis
  (``anchor.verify_anchor_chain``). A tampered store — edited
  ``prev_txid``, a forked record, a gap — refuses every publisher
  operation, so the publisher can never build a new anchor on top of
  a broken chain. On-chain confirmation of those anchors is still
  unverified (see above).
- Transaction construction / signing / real broadcast: implemented in
  :mod:`sealrun.bsv` (stdlib-only secp256k1 + tx build/sign) and
  :mod:`sealrun.broadcast` (:class:`WoCBroadcaster` via WhatsOnChain).
  First live anchor on Teratestnet 2026-10-16 (txid
  ``4111b7cf…2bf029``). The ``publish --broadcast`` CLI path wires it up;
  broadcast stays opt-in and fail-closed without ``ANCHOR_WIF`` +
  funding.
"""
from __future__ import annotations

import contextlib
import functools
import json
import math
import os
import secrets
import stat
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .anchor import (
    ZERO_TXID,
    create_anchor_payload,
    decode_anchor_payload,
    verify_anchor_chain,
)
from .broadcast import (
    BroadcastError,
    FundingUTXO,
    fetch_prev_output,
    post_raw_tx,
    validate_woc_network_base,
)
from .bsv import (
    SIGHASH_ALL_FORKID,
    Tx,
    TxIn,
    build_op_return_script,
    build_p2pkh_script,
    build_p2pkh_script_for_address,
    parse_tx,
    sighash_forkid,
    validate_network,
    verify_sig,
)
from .core import (
    HEX_64,
    VerificationError,
    _fsync_directory,
    _no_duplicate_object,
    _open_parent_dir_fd,
    _read_jsonl,
    _verify_audit_events,
)

MANIFEST_ACCEPTED_EVENT_TYPE = "manifest_accepted"

RECORD_STATUSES = ("pending", "broadcast", "superseded")

# O_NOFOLLOW makes open(2) fail on a trailing symlink instead of following
# it. It is Unix-only; where unavailable the value is 0 (a no-op flag),
# matching sealrun.core.
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)

# Bounds for the publisher read paths (A29/A30). The record store and the
# manifests directory are attacker-writable in the threat model, so
# reads of them must be bounded: an unbounded read lets a planted file
# (or a symlink to an endless device) exhaust memory on the publisher's
# critical path. The caps are generous against legitimate use — a store
# record is ~1 KiB, so 16 MiB holds ~16,000 anchors, and a signed
# manifest envelope is a list of artifact hashes, so 4 MiB per envelope
# and 16 MiB / 4096 files per directory leave ample headroom — while
# keeping any single read far below memory exhaustion.
MAX_ANCHOR_STORE_BYTES = 16 * 1024 * 1024
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_MANIFEST_TOTAL_BYTES = 16 * 1024 * 1024
MAX_MANIFEST_FILES = 4096

try:
    import fcntl
except ImportError:  # non-POSIX platforms have no flock
    fcntl = None  # type: ignore[assignment]

# Sensible default: anchor at least hourly even with no new release.
DEFAULT_CHECKPOINT_INTERVAL_SECONDS = 3600

# Flow-level lock for the record store: one lock file next to the store,
# ``<store>.lock``. Holders are keyed by (store path, thread) so the lock
# is reentrant for run_once -> build_checkpoint nesting and for two
# Publisher instances in one thread, while threads in one process and
# separate processes serialize on flock.
_STORE_LOCK_GUARD = threading.Lock()
_STORE_LOCK_HOLDERS: dict[tuple[str, int], list] = {}


class PublisherError(VerificationError):
    """Raised when the publisher refuses to anchor or its state is unsafe."""


@dataclass(frozen=True)
class PublisherConfig:
    """Configuration for one publisher run.

    ``broadcast_enabled`` defaults to False: with it off, the publisher
    prepares payloads and records them but never calls a broadcaster.
    ``genesis_txid`` is the out-of-band genesis anchor txid; the zero
    txid means "no genesis anchor yet" (the first broadcast anchor uses
    it as its ``prev_txid``). ``manifests`` / ``public_key`` are the
    signed manifest envelopes and trusted manifest-signing key used to
    check acceptance binding; they are required whenever the journal
    contains an acceptance (enforced by anchor creation, fail-closed).
    ``manifests_dir`` is re-read at every checkpoint: a long-running
    publisher must be able to check acceptances that land after startup,
    so the operator drops newly signed manifest envelopes into this
    directory and the publisher picks them up. Within one checkpoint the
    directory is read at most once (A30): the envelopes are cached for
    the duration of the locked operation, so a re-derivation step never
    re-reads the directory from disk while the store lock is held.
    ``manifests`` is a fixed snapshot taken at construction; ``manifests_dir`` is the live source.
    ``lock_timeout_seconds`` bounds how long a publisher waits for the
    record-store lock before failing closed.
    """

    journal: Path
    anchor_record: Path
    genesis_txid: str = ZERO_TXID
    checkpoint_interval_seconds: int = DEFAULT_CHECKPOINT_INTERVAL_SECONDS
    broadcast_enabled: bool = False
    manifests: tuple[dict, ...] = ()
    public_key: Any = None
    manifests_dir: Path | None = None
    lock_timeout_seconds: float = 30.0

    def __post_init__(self) -> None:
        if not isinstance(self.genesis_txid, str) or not HEX_64.fullmatch(
            self.genesis_txid
        ):
            raise PublisherError("genesis_txid must be 64 hexadecimal characters")
        if (
            not isinstance(self.checkpoint_interval_seconds, int)
            or isinstance(self.checkpoint_interval_seconds, bool)
            or self.checkpoint_interval_seconds <= 0
        ):
            raise PublisherError("checkpoint_interval_seconds must be a positive integer")
        if (
            not isinstance(self.lock_timeout_seconds, (int, float))
            or isinstance(self.lock_timeout_seconds, bool)
            or not math.isfinite(self.lock_timeout_seconds)
            or self.lock_timeout_seconds <= 0
        ):
            raise PublisherError("lock_timeout_seconds must be a positive number")


class NullBroadcaster:
    """A broadcaster that always refuses.

    Used when broadcast is enabled but no real broadcaster was supplied:
    construction fails closed instead of silently dropping the anchor.
    """

    def broadcast(self, payload_hex: str) -> str:
        raise PublisherError(
            "no broadcaster configured: broadcast is disabled. Supply a "
            "broadcaster explicitly to enable broadcast."
        )


def _parse_anchor_script_sig(script_sig: bytes) -> tuple[bytes, bytes]:
    """Split an anchor input script_sig into (DER signature, pubkey).

    The script_sig must be exactly ``push(DER || sighash-byte) +
    push(pubkey)`` with single-byte push opcodes — anchor signatures
    (~71-72 bytes + 1 hashtype byte) and compressed pubkeys (33 bytes)
    both fit. The sighash byte must be SIGHASH_ALL | SIGHASH_FORKID
    and the pubkey 33-byte compressed. Anything else is refused: the
    publisher only ever broadcasts anchor transactions in exactly
    this shape.
    """
    if len(script_sig) < 2:
        raise PublisherError("anchor script_sig is too short")
    first_len = script_sig[0]
    if first_len <= 1 or 1 + first_len > len(script_sig):
        raise PublisherError("anchor script_sig has a malformed first push")
    sig_plus = script_sig[1:1 + first_len]
    rest = script_sig[1 + first_len:]
    if len(rest) < 2 or rest[0] != len(rest) - 1:
        raise PublisherError("anchor script_sig has a malformed pubkey push")
    pubkey = rest[1:]
    if len(pubkey) != 33 or pubkey[0] not in (0x02, 0x03):
        raise PublisherError(
            "anchor script_sig pubkey must be 33-byte compressed"
        )
    der, sighash_byte = sig_plus[:-1], sig_plus[-1]
    if sighash_byte != SIGHASH_ALL_FORKID:
        raise PublisherError(
            f"anchor sighash byte 0x{sighash_byte:02x} is not "
            f"SIGHASH_ALL|FORKID (0x{SIGHASH_ALL_FORKID:02x})"
        )
    if not der:
        raise PublisherError("anchor script_sig carries an empty signature")
    return der, pubkey


def _check_txid(value: Any, field: str) -> str:
    if not isinstance(value, str) or not HEX_64.fullmatch(value):
        raise PublisherError(f"{field} must be 64 hexadecimal characters")
    return value.lower()


def _verify_tx_binding(record: dict) -> None:
    """Bind a broadcast record's txid to its stored transaction bytes.

    Called only when the record carries ``tx_hex``. The stored bytes
    must parse as a transaction, their recomputed txid must equal the
    record's txid, and their first output must be the OP_RETURN script
    carrying exactly the record's anchor payload. Txid recomputation
    alone would still accept a real but unrelated transaction stored
    with its own correct txid, so the payload check is not optional.
    Any failure raises PublisherError: a record whose bytes do not
    prove its own txid is never trusted as a chain predecessor.
    """
    tx_hex = record.get("tx_hex")
    if not isinstance(tx_hex, str) or not tx_hex:
        raise PublisherError(
            "anchor record store is inconsistent: broadcast record "
            "carries a malformed tx_hex"
        )
    try:
        raw = bytes.fromhex(tx_hex)
    except ValueError as exc:
        raise PublisherError(
            "anchor record store is inconsistent: broadcast record "
            "tx_hex is not valid hex"
        ) from exc
    try:
        tx = parse_tx(raw)
    except Exception as exc:  # noqa: BLE001 - any parse failure is a binding failure
        raise PublisherError(
            "anchor record store is inconsistent: broadcast record "
            "tx_hex does not parse as a transaction"
        ) from exc
    if tx.txid() != (record.get("txid") or "").lower():
        raise PublisherError(
            "anchor record store is inconsistent: broadcast record "
            "txid does not match its stored transaction"
        )
    if tx.serialize().hex() != tx_hex.lower():
        raise PublisherError(
            "anchor record store is inconsistent: stored transaction "
            "is not canonically serialized"
        )
    try:
        payload = bytes.fromhex(record["payload_hex"])
    except ValueError as exc:
        raise PublisherError(
            "anchor record store is inconsistent: broadcast record "
            "payload_hex is not valid hex"
        ) from exc
    if (
        len(tx.inputs) != 1
        or not 1 <= len(tx.outputs) <= 2
        or not tx.outputs
        or tx.outputs[0].script != build_op_return_script(payload)
    ):
        raise PublisherError(
            "anchor record store is inconsistent: stored transaction "
            "does not carry the record's anchor payload"
        )


def _validate_record(record: Any) -> dict:
    """Validate one anchor record from the store; fail closed on corruption."""
    if not isinstance(record, dict):
        raise PublisherError("anchor record store is corrupt: record is not an object")
    required = {
        "payload_hex": str,
        "head_hash": str,
        "start_seq": int,
        "end_seq": int,
        "release_seq": int,
        "prev_txid": str,
        "status": str,
        "txid": (str, type(None)),
        "reason": str,
        "created_at": (int, float),
    }
    for key, types in required.items():
        if key not in record or not isinstance(record[key], types):
            raise PublisherError(
                f"anchor record store is corrupt: record missing/invalid {key!r}"
            )
    if record["status"] not in RECORD_STATUSES:
        raise PublisherError(
            f"anchor record store is corrupt: unknown status {record['status']!r}"
        )
    # tx_hex is optional: records written before it existed (legacy
    # broadcast records) have no such key and remain readable. When
    # present it must be a hex string or None; binding is checked in
    # _verify_broadcast_chain, and a tx_hex-less broadcast record can
    # never be used as a chain predecessor (see build_checkpoint).
    if "tx_hex" in record and not isinstance(record["tx_hex"], (str, type(None))):
        raise PublisherError(
            "anchor record store is corrupt: tx_hex must be a string or null"
        )
    created_at = record["created_at"]
    if isinstance(created_at, bool) or (
        isinstance(created_at, float) and not math.isfinite(created_at)
    ):
        raise PublisherError(
            "anchor record store is corrupt: created_at must be a finite number"
        )
    # bool is a subclass of int, so True == 1 would otherwise pass both
    # the isinstance check above and the payload cross-check below.
    for field in ("start_seq", "end_seq", "release_seq"):
        if isinstance(record[field], bool):
            raise PublisherError(
                f"anchor record store is corrupt: {field} must be an integer, "
                "not a bool"
            )
    try:
        fields = decode_anchor_payload(bytes.fromhex(record["payload_hex"]))
    except (ValueError, VerificationError) as exc:
        raise PublisherError(
            "anchor record store is corrupt: payload_hex is not a valid anchor payload"
        ) from exc
    for key in ("head_hash", "start_seq", "end_seq", "release_seq", "prev_txid"):
        if record[key] != fields[key]:
            raise PublisherError(
                "anchor record store is corrupt: record disagrees with its payload"
            )
    _check_txid(record["prev_txid"], "prev_txid")
    if record["txid"] is not None:
        _check_txid(record["txid"], "txid")
    return dict(record)


def _read_bounded_file(path: Path, *, max_bytes: int, what: str) -> bytes:
    """Read ``path`` as a regular file without following any symlink.

    The parent directory is opened component-wise (``O_NOFOLLOW`` at
    every component, see :func:`sealrun.core._open_parent_dir_fd`) and
    the file itself is opened with ``O_NOFOLLOW`` and confirmed by
    fstat to be a regular file, so neither a symlinked file nor a
    symlinked parent/ancestor can substitute different bytes (A29/A30:
    the store read path used to be a plain ``read_text`` while the
    write path was already hardened). The open is non-blocking so a
    FIFO swapped in cannot block it; non-blocking mode is cleared once
    the descriptor is confirmed to be a regular file.

    Reads in bounded chunks and refuses content over ``max_bytes``.
    The cap is enforced on bytes actually read, not on the fstat size:
    an endless device such as ``/dev/zero`` reports size 0, so a
    size check alone would not stop it from growing memory until
    ``MemoryError``. Any failure raises :class:`PublisherError`
    (fail closed).
    """
    try:
        parent_fd, name = _open_parent_dir_fd(path)
    except FileNotFoundError as exc:
        raise PublisherError(f"cannot read {what}: {path} (missing)") from exc
    except VerificationError as exc:
        raise PublisherError(
            f"cannot open {what} {path} without following symlinks: {exc}"
        ) from exc
    try:
        try:
            fd = os.open(
                name,
                os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK,
                dir_fd=parent_fd,
            )
        except FileNotFoundError as exc:
            raise PublisherError(
                f"cannot read {what}: {path} (missing)"
            ) from exc
        except OSError as exc:
            raise PublisherError(
                f"cannot open {what} {path} without following symlinks: {exc}"
            ) from exc
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise PublisherError(f"{what} is not a regular file: {path}")
            if fcntl is not None and _O_NONBLOCK:
                try:
                    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
                    fcntl.fcntl(fd, fcntl.F_SETFL, flags & ~_O_NONBLOCK)
                except OSError as exc:
                    raise PublisherError(
                        f"cannot read {what}: {path}: {exc}"
                    ) from exc
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, 1 << 16)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise PublisherError(
                        f"{what} exceeds maximum of {max_bytes} bytes: {path}"
                    )
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)


def _locked(method):
    """Serialize a Publisher operation across the record-store flow.

    Holds the inter-process store lock for the whole operation —
    load, decide, save, and (when enabled) broadcast — so two
    publishers can never interleave load-modify-save and lose updates
    or emit duplicate anchors for one head. Reentrant for nested calls
    (``run_once`` -> ``build_checkpoint``) via the holders table. The
    lock is held across broadcast deliberately: anchoring is a
    serialized operation, and a second publisher must not build on a
    store snapshot taken before the first one's broadcast lands.
    """

    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._locked_store():
            return method(self, *args, **kwargs)

    return wrapper


class Publisher:
    """Build and record anchor checkpoints for a journal.

    ``broadcaster`` must expose ``broadcast(payload_hex) -> txid``. It is
    only consulted when ``broadcast_enabled`` is set; with broadcast off
    it is never called. When broadcast is on and no broadcaster was
    supplied, construction raises :class:`PublisherError`.
    """

    def __init__(
        self,
        config: PublisherConfig,
        broadcaster: Any = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.config = config
        if config.broadcast_enabled and broadcaster is None:
            raise PublisherError(
                "broadcast_enabled requires an explicit broadcaster; "
                "no broadcaster was supplied, refusing to run"
            )
        self.broadcaster = broadcaster
        self._clock = clock or time.time
        # Depth of the inter-process store lock held by this thread, and
        # the per-operation manifests cache (A30). The cache is only
        # populated while the lock is held and is cleared when the
        # outermost lock releases, so a later checkpoint re-reads the
        # live manifests directory while steps inside one checkpoint
        # share a single read.
        self._locked_store_depth = 0
        self._manifests_cache: list[dict] | None = None
        self._manifests_cache_ready = False

    # -- record-store lock ----------------------------------------------

    @contextlib.contextmanager
    def _locked_store(self):
        """Hold the inter-process record-store lock for one operation.

        The lock file is ``<store>.lock`` next to the store. Same-thread
        re-entry (``run_once`` -> ``build_checkpoint``, or two Publisher
        instances in one thread) just deepens a counter; threads and
        processes serialize on flock. The fd is closed on release, so a
        dead holder's lock vanishes with it — a stale lock file on disk
        is inert. Fail-closed throughout: no fcntl, a symlink at the
        lock path, a non-regular lock file, or a timeout all raise
        :class:`PublisherError` instead of proceeding unsynchronized.
        """
        if fcntl is None:
            raise PublisherError(
                "anchor record store locking requires fcntl (POSIX); "
                "refusing to run without mutual exclusion"
            )
        key = (
            os.path.abspath(os.fspath(self.config.anchor_record)),
            threading.get_ident(),
        )
        with _STORE_LOCK_GUARD:
            holder = _STORE_LOCK_HOLDERS.get(key)
            if holder is not None:
                holder[0] += 1
                self._locked_store_depth += 1
                try:
                    yield
                finally:
                    holder[0] -= 1
                    self._locked_store_depth -= 1
                return
        fd = self._acquire_store_lock()
        with _STORE_LOCK_GUARD:
            _STORE_LOCK_HOLDERS[key] = [1, fd]
            self._locked_store_depth += 1
            self._manifests_cache_ready = False
        try:
            yield
        finally:
            with _STORE_LOCK_GUARD:
                _STORE_LOCK_HOLDERS.pop(key, None)
                self._locked_store_depth -= 1
                self._manifests_cache_ready = False
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd)

    def _acquire_store_lock(self) -> int:
        """Open + flock the lock file; return the fd on success.

        Polls ``LOCK_EX | LOCK_NB`` until ``lock_timeout_seconds`` so a
        stuck holder fails closed instead of hanging the caller
        forever. O_NOFOLLOW refuses a trailing symlink at open time;
        the fd is re-checked as regular after the lock lands.
        """
        assert fcntl is not None
        lock_path = self.config.anchor_record.parent / (
            self.config.anchor_record.name + ".lock"
        )
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(
                lock_path, os.O_RDWR | os.O_CREAT | _O_NOFOLLOW, 0o644
            )
        except OSError as exc:
            raise PublisherError(
                "anchor record store lock file must be a regular "
                "non-symlink file"
            ) from exc
        try:
            deadline = time.monotonic() + self.config.lock_timeout_seconds
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise PublisherError(
                            "timed out waiting for the anchor record "
                            "store lock; another publisher may be holding it"
                        )
                    time.sleep(0.05)
                except OSError as exc:
                    raise PublisherError(
                        f"could not lock the anchor record store: {exc}"
                    ) from exc
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise PublisherError(
                    "anchor record store lock file must be a regular "
                    "non-symlink file"
                )
            return fd
        except BaseException:
            os.close(fd)
            raise

    # -- record store -------------------------------------------------

    def _load_store(self) -> dict:
        path = self.config.anchor_record
        if not path.exists():
            return {"genesis_txid": self.config.genesis_txid.lower(), "anchors": []}
        # Bounded, no-follow read (A29): the store is attacker-writable
        # in the threat model, so a plain read_text here used to follow
        # a planted symlink and load an unbounded file into memory,
        # while the write path was already hardened with O_NOFOLLOW.
        data = _read_bounded_file(
            path, max_bytes=MAX_ANCHOR_STORE_BYTES, what="anchor record store"
        )
        try:
            store = json.loads(data)
        except (OSError, ValueError) as exc:
            raise PublisherError(
                f"anchor record store is unreadable: {path}"
            ) from exc
        if not isinstance(store, dict):
            raise PublisherError("anchor record store is corrupt: not a JSON object")
        genesis = store.get("genesis_txid")
        if not isinstance(genesis, str) or not HEX_64.fullmatch(genesis):
            raise PublisherError(
                "anchor record store is corrupt: genesis_txid missing or invalid"
            )
        if genesis.lower() != self.config.genesis_txid.lower():
            raise PublisherError(
                "genesis mismatch: record store was created with a different "
                "genesis txid than the configured one; refusing to anchor"
            )
        anchors = store.get("anchors")
        if not isinstance(anchors, list):
            raise PublisherError("anchor record store is corrupt: anchors is not a list")
        validated = [_validate_record(record) for record in anchors]
        # Continuity (issue #8): broadcast records must form one
        # continuous, fork-free chain from the store's genesis. A
        # tampered store refuses every operation, so the publisher can
        # never build a new anchor on top of a broken chain. Pending /
        # superseded records are drafts, not chain members, and are not
        # checked here.
        broadcast = [r for r in validated if r["status"] == "broadcast"]
        if broadcast:
            try:
                verify_anchor_chain(broadcast, genesis.lower())
            except VerificationError as exc:
                raise PublisherError(
                    f"anchor record store chain is broken: {exc}"
                ) from exc
        return {
            "genesis_txid": genesis.lower(),
            "anchors": validated,
        }

    def _save_store(self, store: dict) -> None:
        path = self.config.anchor_record
        path.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(store, indent=2, sort_keys=True) + "\n"
        # Unique tmp per save, in the same directory so os.replace stays
        # atomic on one filesystem. A shared, predictable tmp path is
        # unsafe two ways: concurrent writers race on it (one thread's
        # replace removes the tmp out from under another's, crashing
        # the save and losing updates), and a planted symlink at the
        # predictable path redirects store bytes into its target.
        # A random suffix makes the tmp unpredictable and unshared; a
        # symlink planted at any legacy predictable tmp path is simply
        # never followed. O_NOFOLLOW refuses a trailing symlink at open
        # time as defense in depth.
        tmp = path.parent / (
            f"{path.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
        )
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _O_NOFOLLOW
        try:
            fd = os.open(tmp, flags, 0o666)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(text)
                    # Flush + fsync before the rename (A18): without
                    # this the new bytes may still sit in the page
                    # cache when the process dies, and the rename
                    # would install a store that never reaches disk —
                    # losing e.g. a broadcast txid and leaving the
                    # record "pending", so the next tick re-broadcasts
                    # against a spent UTXO. A failed fsync refuses
                    # the save instead of installing an unsynced store.
                    try:
                        f.flush()
                        os.fsync(f.fileno())
                    except OSError as exc:
                        raise PublisherError(
                            f"cannot fsync anchor record store: {tmp}"
                        ) from exc
            except BaseException:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
            os.replace(tmp, path)
            # fsync the parent directory so the rename itself is
            # durable: without it a crash can drop the directory entry
            # naming the new store and the save with it.
            try:
                _fsync_directory(path.parent)
            except VerificationError as exc:
                raise PublisherError(
                    "cannot fsync anchor record store directory: "
                    f"{path.parent}"
                ) from exc
        except BaseException:
            # Best-effort cleanup of our own tmp; never mask the
            # original error (e.g. an interrupted save).
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    # -- journal ------------------------------------------------------

    def _load_manifests(self) -> list[dict] | None:
        """Current manifest envelopes: snapshot + live directory, if any.

        Returns None when no envelopes are available (anchor creation
        then fails closed if the journal contains any acceptance).
        A missing directory contributes zero envelopes — the operator
        may create it when the first release ships; the binding check
        still fails closed the moment an acceptance needs checking. A
        path that exists but is not a directory is a misconfiguration
        and raises.

        Every envelope is read through :func:`_read_bounded_file`
        (A30): a symlinked file, a symlinked directory, a FIFO, or an
        over-large file is refused instead of followed or read
        unbounded — a symlink to ``/dev/zero`` used to hang the
        publisher (or grow memory until ``MemoryError``) while the
        store lock was held. The directory is read at most once per
        locked operation: the envelopes are cached until the outermost
        store lock releases, so the re-derivation steps inside one
        checkpoint share a single read while later checkpoints still
        see newly dropped envelopes.
        """
        if self._manifests_cache_ready:
            cached = self._manifests_cache
            return list(cached) if cached is not None else None
        envelopes = list(self.config.manifests)
        if self.config.manifests_dir is not None:
            directory = self.config.manifests_dir
            if directory.is_symlink():
                raise PublisherError(
                    "manifests_dir is a symlink; refusing to follow it: "
                    f"{directory}"
                )
            if directory.exists() and not directory.is_dir():
                raise PublisherError(
                    f"manifests_dir is not a directory: {directory}"
                )
            if directory.is_dir():
                entries = sorted(directory.glob("*.json"))
                if len(entries) > MAX_MANIFEST_FILES:
                    raise PublisherError(
                        f"manifests_dir holds {len(entries)} manifest "
                        f"files, over the maximum of {MAX_MANIFEST_FILES}: "
                        f"{directory}"
                    )
                total_bytes = 0
                for path in entries:
                    data = _read_bounded_file(
                        path,
                        max_bytes=MAX_MANIFEST_BYTES,
                        what="manifest envelope",
                    )
                    total_bytes += len(data)
                    if total_bytes > MAX_MANIFEST_TOTAL_BYTES:
                        raise PublisherError(
                            "manifest envelopes exceed maximum of "
                            f"{MAX_MANIFEST_TOTAL_BYTES} bytes in total: "
                            f"{directory}"
                        )
                    try:
                        envelope = json.loads(
                            data,
                            object_pairs_hook=_no_duplicate_object,
                        )
                    except (OSError, ValueError) as exc:
                        raise PublisherError(
                            f"cannot read manifest envelope: {path}"
                        ) from exc
                    if not isinstance(envelope, dict):
                        raise PublisherError(
                            f"manifest envelope is not a JSON object: {path}"
                        )
                    envelopes.append(envelope)
        result = envelopes or None
        if self._locked_store_depth > 0:
            self._manifests_cache = list(result) if result is not None else None
            self._manifests_cache_ready = True
        return result

    def _read_verified_events(self) -> list[dict]:
        """Read and verify the journal; any failure raises (fail-closed)."""
        try:
            events = _read_jsonl(self.config.journal)
        except (OSError, VerificationError) as exc:
            raise PublisherError(f"cannot read journal: {exc}") from exc
        try:
            _verify_audit_events(events)
        except VerificationError as exc:
            raise PublisherError(f"journal verification failed: {exc}") from exc
        return events

    @staticmethod
    def _last_broadcast(anchors: list[dict]) -> dict | None:
        for record in reversed(anchors):
            if record["status"] == "broadcast":
                return record
        return None

    @staticmethod
    def _latest_prepared(anchors: list[dict]) -> dict | None:
        for record in reversed(anchors):
            if record["status"] == "pending":
                return record
        return None

    def _rederive_payload(
        self, anchors: list[dict], index: int, events: list[dict] | None = None
    ) -> str | None:
        """Re-derive the anchor payload the record at ``index`` claims.

        Returns the journal-derived payload hex, or None when it cannot
        be derived. A None result means "not confirmable", not "error":
        the caller treats an unconfirmable record as tampered.

        ``events`` is the caller's already-read journal snapshot; when
        given it is passed to :func:`create_anchor_payload` so the
        re-derivation reads the same snapshot as the rest of the
        checkpoint instead of re-reading the journal from disk (A19:
        a concurrent append between the two reads used to make the
        derived head disagree with the head the caller computed).

        The chain position comes from the broadcast record that precedes
        ``anchors[index]``: an anchor for a head was built with
        ``start_seq = previous_broadcast.end_seq + 1`` and
        ``prev_txid = previous_broadcast.txid`` (or the genesis txid for
        the first anchor). The derivation is historical: it runs to the
        record's own ``end_seq``, so records for older heads re-derive
        exactly, not just the current head's record. Re-deriving from the journal and the manifest
        set is what makes a stored record verifiable — a record that was
        edited or injected into the store cannot reproduce the
        journal-derived payload, because the derived ``release_seq`` and
        head hash come from the journal and the verified manifests, not
        from the record.
        """
        previous: dict | None = None
        for earlier in reversed(anchors[:index]):
            if earlier["status"] == "broadcast":
                previous = earlier
                break
        if previous is not None:
            start_seq = previous["end_seq"] + 1
            prev_txid = previous["txid"]
            if prev_txid is None:
                return None
        else:
            start_seq = 1
            prev_txid = self.config.genesis_txid.lower()
        end_seq = anchors[index].get("end_seq")
        if not isinstance(end_seq, int) or isinstance(end_seq, bool):
            return None
        try:
            fields = create_anchor_payload(
                self.config.journal,
                start_seq=start_seq,
                prev_txid=prev_txid,
                manifests=self._load_manifests(),
                public_key=self.config.public_key,
                end_seq=end_seq,
                events=events,
            )
        except VerificationError:
            return None
        return fields["payload_hex"]

    def _verify_broadcast_chain(
        self, anchors: list[dict], events: list[dict] | None = None
    ) -> None:
        """Re-derive every broadcast record from the journal, in order.

        ``events`` is the caller's already-read journal snapshot; when
        given it is passed to :func:`create_anchor_payload` so the
        chain verification reads the same snapshot as the rest of the
        checkpoint instead of re-reading the journal from disk (A19).

        The record store is attacker-writable in the threat model, so
        no stored record is believed on its own fields — least of all
        the record the next anchor will chain to. Each broadcast
        record must (a) continue the chain exactly where the previous
        verified record ended (its ``start_seq`` / ``prev_txid`` must
        equal the running base), and (b) reproduce, byte for byte,
        the payload the journal derives for its claimed range. The
        first record bases on the configured genesis txid. Any
        failure raises PublisherError: quietly skipping a bad record
        would still leave it as the predecessor of every later
        anchor.

        This closes the A1 residual: the chain predecessor used to
        be picked from the store unverified, so an injected
        broadcast record for an older head became the next anchor's
        ``prev_txid``. Pending and superseded records are not chain
        links and are skipped here; the dedupe path separately
        re-derives the current head's record before acting on it.
        """
        start_seq = 1
        prev_txid = self.config.genesis_txid.lower()
        manifests = self._load_manifests()
        for record in anchors:
            if record.get("status") != "broadcast":
                continue
            end_seq = record.get("end_seq")
            txid = record.get("txid")
            if (
                record.get("start_seq") != start_seq
                or (record.get("prev_txid") or "").lower() != prev_txid
                or not isinstance(end_seq, int)
                or isinstance(end_seq, bool)
                or not isinstance(txid, str)
                or len(txid) != 64
                or not all(c in "0123456789abcdefABCDEF" for c in txid)
            ):
                raise PublisherError(
                    "anchor record store is inconsistent with the "
                    "journal: a broadcast record does not continue "
                    "the verified chain; refusing to anchor on top "
                    "of it"
                )
            try:
                fields = create_anchor_payload(
                    self.config.journal,
                    start_seq=start_seq,
                    prev_txid=prev_txid,
                    manifests=manifests,
                    public_key=self.config.public_key,
                    end_seq=end_seq,
                    events=events,
                )
            except VerificationError as exc:
                raise PublisherError(
                    "anchor record store is inconsistent with the "
                    f"journal: cannot re-derive the broadcast record "
                    f"ending at sequence {end_seq}: {exc}"
                ) from exc
            if fields["payload_hex"] != record.get("payload_hex"):
                raise PublisherError(
                    "anchor record store is inconsistent with the "
                    f"journal: the broadcast record ending at "
                    f"sequence {end_seq} does not match the payload "
                    "derived from the journal; refusing to anchor "
                    "on top of it"
                )
            # Tip-txid binding (Option A): when the record carries its
            # transaction bytes, the txid must be proved by those bytes
            # (recomputed txid + OP_RETURN payload), not merely trusted
            # as a 64-hex string. A record without tx_hex is a legacy
            # record: it stays readable here, but build_checkpoint
            # refuses to use it as a chain predecessor.
            if record.get("tx_hex") is not None:
                try:
                    _verify_tx_binding(record)
                except PublisherError as exc:
                    raise PublisherError(
                        "anchor record store is inconsistent with the "
                        f"journal: the broadcast record ending at "
                        f"sequence {end_seq} does not match its stored "
                        f"transaction: {exc}"
                    ) from exc
            start_seq = end_seq + 1
            prev_txid = txid.lower()

    # -- checkpoint construction ---------------------------------------

    def _broadcast_record(self, store: dict, record: dict) -> dict:
        """Attempt broadcast for a pending record; on failure it stays pending.

        When the broadcaster provides ``broadcast_with_tx``, the
        returned transaction bytes are stored with the record
        (``tx_hex``) so later runs can bind the txid to the transaction.
        A broadcaster with only the txid-only ``broadcast`` shape
        produces a record with ``tx_hex`` None: that record remains
        readable, but it can never be used as a chain predecessor
        (see build_checkpoint) — a txid string alone proves nothing
        about the transaction behind it.
        """
        assert self.broadcaster is not None
        broadcast_with_tx = getattr(self.broadcaster, "broadcast_with_tx", None)
        if callable(broadcast_with_tx):
            result = broadcast_with_tx(record["payload_hex"])
            if (
                not isinstance(result, tuple)
                or len(result) != 2
                or not isinstance(result[0], str)
                or not isinstance(result[1], str)
                or not result[1]
            ):
                raise PublisherError(
                    "broadcaster returned a malformed tx result: "
                    "expected (txid, tx_hex)"
                )
            txid = _check_txid(result[0], "broadcast txid")
            record["tx_hex"] = result[1]
        else:
            txid = _check_txid(
                self.broadcaster.broadcast(record["payload_hex"]), "broadcast txid"
            )
            record["tx_hex"] = None
        record["txid"] = txid
        record["status"] = "broadcast"
        self._save_store(store)
        return dict(record)

    @_locked
    def build_checkpoint(self, reason: str, *, raise_on_broadcast_failure: bool = True) -> dict:
        """Build (and, if enabled, broadcast) the anchor for the current head.

        Returns the anchor record. If the current head is already anchored
        (a pending or broadcast record with the same head hash), returns
        the existing record without emitting a duplicate; when broadcast
        is enabled and the existing record is still pending, the broadcast
        is retried for that same record.

        Broadcast failure: the record is already saved as ``pending``,
        so with ``raise_on_broadcast_failure=False`` (used by the
        scheduler) the pending record is returned with a transient
        ``broadcast_error`` field instead of raising — anchoring is
        best-effort per the protocol doc §8, and the next tick retries
        the same record. With ``True`` (explicit operator calls) the
        broadcast error propagates.
        """
        if reason not in ("release", "scheduled"):
            raise PublisherError(f"unknown checkpoint reason: {reason!r}")
        store = self._load_store()
        anchors: list[dict] = store["anchors"]
        events = self._read_verified_events()
        if not events:
            raise PublisherError("cannot anchor an empty journal")
        head_hash = events[-1]["event_hash"].lower()

        # The stored broadcast chain is verified against the journal
        # before anything in the store is acted on (dedupe or chain
        # predecessor): see _verify_broadcast_chain. Every derivation
        # in this checkpoint reuses the single snapshot read above
        # (``events``) instead of re-reading the journal: a concurrent
        # append used to make the re-derived head disagree with the
        # head computed here and abort with a spurious "internal
        # error" (A19).
        self._verify_broadcast_chain(anchors, events)

        # Dedupe: same head already anchored -> return it, never duplicate.
        #
        # A stored record is only believed after it has been re-derived
        # from the journal. The store is a local file that the threat
        # model treats as attacker-writable (a local administrator can
        # rewrite it), so a record that claims "this head is already
        # broadcast as txid X" must reproduce the journal-derived
        # payload before the publisher acts on it. A record that does
        # not is refused outright. It is not merely skipped: the stored
        # record would still be the chain predecessor of every anchor
        # built after it, so quietly building on top of a record the
        # journal contradicts is how a forged release_seq becomes a
        # durable rollback claim.
        for index in range(len(anchors) - 1, -1, -1):
            record = anchors[index]
            if record["head_hash"] != head_hash:
                continue
            if record["status"] not in ("pending", "broadcast"):
                continue
            rederived = self._rederive_payload(anchors, index, events)
            if rederived != record.get("payload_hex"):
                raise PublisherError(
                    "anchor record store is inconsistent with the journal: the "
                    f"stored {record['status']} record for head "
                    f"{head_hash[:16]} does not match the payload derived "
                    "from the journal; refusing to anchor on top of it"
                )
            if record["status"] == "pending" and self.config.broadcast_enabled:
                return self._broadcast_or_report(
                    store, record, raise_on_broadcast_failure
                )
            return dict(record)

        last_broadcast = self._last_broadcast(anchors)
        if last_broadcast is not None and not last_broadcast.get("tx_hex"):
            # Tip-txid rule (Option A): a broadcast record without its
            # transaction bytes cannot prove its txid, so it may never
            # be extended — not even a legacy record. This refusal sits
            # AFTER the dedupe loop above on purpose: returning the
            # already-anchored record for the current head does not
            # extend the tip, so it stays intact. A new anchor, which
            # would chain to this tip, is refused outright instead of
            # starting a silently unverifiable chain segment.
            raise PublisherError(
                "anchor record store is inconsistent: last broadcast "
                "record has no stored transaction bytes; refusing to "
                "anchor on top of an unverifiable tip"
            )
        if last_broadcast is not None:
            start_seq = last_broadcast["end_seq"] + 1
            prev_txid = last_broadcast["txid"]
            assert prev_txid is not None  # broadcast records always carry a txid
        else:
            start_seq = 1
            prev_txid = self.config.genesis_txid.lower()

        # create_anchor_payload derives from the single journal
        # snapshot read above (``events``) and enforces acceptance
        # binding (fail-closed). start_seq > end_seq (journal
        # truncated below the last broadcast anchor) raises there.
        # The head check below is now provably consistent — payload
        # and head come from the same snapshot — but it stays as a
        # guard against a future refactor reintroducing a second
        # read: a genuinely inconsistent store still fails closed.
        try:
            fields = create_anchor_payload(
                self.config.journal,
                start_seq=start_seq,
                prev_txid=prev_txid,
                manifests=self._load_manifests(),
                public_key=self.config.public_key,
                events=events,
            )
        except VerificationError as exc:
            raise PublisherError(f"anchor creation refused: {exc}") from exc
        if fields["head_hash"] != head_hash:  # pragma: no cover - defensive
            raise PublisherError("internal error: payload head does not match journal")

        # A stale prepared record for an older head is superseded: nothing
        # was ever broadcast for it, so the new anchor covers the full
        # range from the last broadcast anchor and chains to it.
        for record in anchors:
            if record["status"] == "pending":
                record["status"] = "superseded"

        record = {
            "payload_hex": fields["payload_hex"],
            "head_hash": fields["head_hash"],
            "start_seq": fields["start_seq"],
            "end_seq": fields["end_seq"],
            "release_seq": fields["release_seq"],
            "prev_txid": fields["prev_txid"],
            "status": "pending",
            "txid": None,
            "tx_hex": None,
            "reason": reason,
            "created_at": self._clock(),
        }
        anchors.append(record)
        self._save_store(store)
        if self.config.broadcast_enabled:
            return self._broadcast_or_report(
                store, record, raise_on_broadcast_failure
            )
        return dict(record)

    def _broadcast_or_report(
        self, store: dict, record: dict, raise_on_broadcast_failure: bool
    ) -> dict:
        """Broadcast, or report the failure on the returned pending record."""
        try:
            return self._broadcast_record(store, record)
        except Exception as exc:  # noqa: BLE001 - broadcaster errors are reported, not hidden
            if raise_on_broadcast_failure:
                raise
            failed = dict(record)
            failed["broadcast_error"] = str(exc)
            return failed

    # -- offline signing ceremony (export / broadcast-signed) -----------

    @_locked
    def export_unsigned(
        self,
        *,
        funding_txid: str,
        funding_vout: int,
        change_address: str,
        fee_sats: int = 500,
        woc_base: str,
        network: str = "testnet",
        request_fn: Any = None,
    ) -> dict:
        """Build the unsigned anchor tx for the current head and stop.

        The offline-signing ceremony's handoff: the publisher prepares
        everything up to the signature and exports the unsigned tx hex.
        This method never signs and never broadcasts — it takes no
        signer and makes no POST. The caller writes ``unsigned_hex`` to
        the file the human carries to the signer, and cross-checks
        ``unsigned_txid`` + the payload summary against the signer's
        display.

        The funding UTXO must pay to ``change_address`` (the anchor
        address): the previous anchor's change output is the funding
        source, so a funding claim pointing elsewhere is operator error
        and fails here instead of producing an unusable unsigned tx.
        Mainnet is refused unconditionally.
        """
        if validate_network(network) != "testnet":
            raise PublisherError(
                "export-unsigned refuses mainnet: the offline-signing "
                "flow is testnet-only until a witnessed mainnet-key "
                "step exists"
            )
        try:
            woc_base = validate_woc_network_base(woc_base, network)
        except ValueError as exc:
            raise PublisherError(str(exc)) from exc
        record = self.build_checkpoint("scheduled")
        payload = bytes.fromhex(record["payload_hex"])
        try:
            script_hex, value = fetch_prev_output(
                woc_base, funding_txid, funding_vout, request_fn
            )
        except BroadcastError as exc:
            raise PublisherError(
                f"cannot fetch funding output: {exc}"
            ) from exc
        funding_script = bytes.fromhex(script_hex)
        if funding_script != build_p2pkh_script_for_address(
            change_address, network=network
        ):
            raise PublisherError(
                "funding UTXO does not pay to the change/anchor address: "
                "the funding outpoint must be the previous anchor's change"
            )
        try:
            unsigned = Tx.build_anchor_unsigned(
                funding=FundingUTXO(
                    txid=funding_txid,
                    vout=funding_vout,
                    value=value,
                    script_hex=script_hex,
                ),
                payload=payload,
                change_address=change_address,
                fee_sats=fee_sats,
                network=network,
            )
        except BroadcastError as exc:
            raise PublisherError(
                f"cannot build unsigned anchor tx: {exc}"
            ) from exc
        return {
            "unsigned_hex": unsigned.serialize().hex(),
            # Hash of the UNSIGNED tx. NOT the final txid: adding the
            # signature changes the bytes, so the broadcast txid will
            # differ. The human cross-checks this hash against the
            # signer's display, which binds approval to it.
            "unsigned_txid": unsigned.txid(),
            "payload": decode_anchor_payload(payload),
            "record": dict(record),
            "fee_sats": fee_sats,
            "change_address": change_address,
            "funding_txid": funding_txid,
            "funding_vout": funding_vout,
            "funding_value": value,
            "network": network,
        }

    @_locked
    def broadcast_signed(
        self,
        *,
        signed_hex: str,
        funding_txid: str,
        funding_vout: int,
        change_address: str,
        fee_sats: int = 500,
        woc_base: str,
        network: str = "testnet",
        request_fn: Any = None,
    ) -> dict:
        """Verify a human-signed anchor tx, then broadcast it.

        Verification rebuilds the expected unsigned tx fresh from the
        journal + record store (same inputs as :meth:`export_unsigned`)
        and requires: the signed tx, with its script_sig stripped,
        serializes byte-identically to the expected unsigned tx; the
        script_sig is exactly ``push(DER || SIGHASH_ALL|FORKID) +
        push(pubkey)``; the pubkey matches the funding output's P2PKH
        script; and the signature verifies against the FORKID sighash.
        Any mismatch refuses, with no broadcast. On success the
        canonical re-serialization of the verified tx is posted, so
        the recorded txid is exactly the broadcast tx's txid.

        A retry of the same signed tx is idempotent (the network
        answers already-known). A different signed tx for an
        already-broadcast head is refused.
        Mainnet is refused unconditionally.
        """
        if validate_network(network) != "testnet":
            raise PublisherError(
                "broadcast-signed refuses mainnet: the offline-signing "
                "flow is testnet-only until a witnessed mainnet-key "
                "step exists"
            )
        try:
            woc_base = validate_woc_network_base(woc_base, network)
        except ValueError as exc:
            raise PublisherError(str(exc)) from exc
        try:
            signed = parse_tx(bytes.fromhex(signed_hex))
        except ValueError as exc:
            raise PublisherError(f"signed tx does not decode: {exc}") from exc
        if len(signed.inputs) != 1:
            raise PublisherError(
                f"signed tx must have exactly 1 input, has {len(signed.inputs)}"
            )
        script_sig = signed.inputs[0].script_sig
        if not script_sig:
            raise PublisherError(
                "signed tx input has an empty script_sig: nothing was signed"
            )
        record = self.build_checkpoint("scheduled")
        payload = bytes.fromhex(record["payload_hex"])
        try:
            script_hex, value = fetch_prev_output(
                woc_base, funding_txid, funding_vout, request_fn
            )
        except BroadcastError as exc:
            raise PublisherError(
                f"cannot fetch funding output: {exc}"
            ) from exc
        funding_script = bytes.fromhex(script_hex)
        if funding_script != build_p2pkh_script_for_address(
            change_address, network=network
        ):
            raise PublisherError(
                "funding UTXO does not pay to the change/anchor address: "
                "the funding outpoint must be the previous anchor's change"
            )
        try:
            expected = Tx.build_anchor_unsigned(
                funding=FundingUTXO(
                    txid=funding_txid,
                    vout=funding_vout,
                    value=value,
                    script_hex=script_hex,
                ),
                payload=payload,
                change_address=change_address,
                fee_sats=fee_sats,
                network=network,
            )
        except BroadcastError as exc:
            raise PublisherError(
                f"cannot rebuild expected unsigned tx: {exc}"
            ) from exc
        stripped = Tx(
            version=signed.version,
            inputs=[
                TxIn(
                    signed.inputs[0].prev_txid,
                    signed.inputs[0].prev_index,
                    b"",
                    signed.inputs[0].sequence,
                )
            ],
            outputs=signed.outputs,
            locktime=signed.locktime,
        )
        if stripped.serialize() != expected.serialize():
            raise PublisherError(
                "signed tx does not match the expected unsigned tx: "
                "version, input outpoint, outputs, or locktime differ"
            )
        der, pubkey = _parse_anchor_script_sig(script_sig)
        if funding_script != build_p2pkh_script(pubkey):
            raise PublisherError(
                "signing pubkey does not match the funding output's "
                "locking script"
            )
        digest = sighash_forkid(expected, 0, funding_script, value)
        if not verify_sig(pubkey, digest, der):
            raise PublisherError(
                "anchor input signature does not verify against the "
                "funding output"
            )
        signed_txid = signed.txid()
        if record["status"] == "broadcast" and record["txid"] != signed_txid:
            raise PublisherError(
                f"head already broadcast as {record['txid']}, refusing "
                "a different tx for the same head"
            )
        canonical_hex = signed.serialize().hex()
        try:
            txid = post_raw_tx(
                woc_base, canonical_hex, request_fn, local_txid=signed_txid
            )
        except BroadcastError as exc:
            raise PublisherError(f"broadcast failed: {exc}") from exc
        if txid != signed_txid:
            raise PublisherError(
                f"broadcast returned txid {txid}, expected {signed_txid}: "
                "refusing to record a txid that is not the verified tx"
            )
        store = self._load_store()
        for stored in store["anchors"]:
            if stored["head_hash"] == record["head_hash"] and stored[
                "status"
            ] in ("pending", "broadcast"):
                stored["txid"] = txid
                # The signed tx was fully verified above (rebuilt
                # unsigned tx, script_sig shape, pubkey, signature),
                # so its canonical bytes are trustworthy to store:
                # this is also how a legacy broadcast record for this
                # head gains tx_hex, via a verified re-broadcast.
                stored["tx_hex"] = canonical_hex
                stored["status"] = "broadcast"
                self._save_store(store)
                return dict(stored)
        raise PublisherError(  # pragma: no cover - store changed under lock
            "internal error: anchor record vanished after broadcast"
        )

    def on_release_accepted(self) -> dict:
        """Anchor immediately when a new release acceptance lands."""
        return self.build_checkpoint(reason="release")

    # -- scheduling ----------------------------------------------------

    @_locked
    def run_once(self, now: float | None = None) -> dict:
        """One scheduler tick.

        Returns ``{"action": "anchored"|"none", "reason": ..., "record": ...}``.
        Anchors when a new acceptance landed since the last anchor, or
        when the checkpoint interval elapsed since the last anchor, or
        (bootstrap) when no anchor exists yet. Otherwise a no-op. A head
        whose record was only prepared — broadcast disabled, so the
        payload was recorded locally but never sent — reports reason
        ``"already-prepared"``; ``"already-anchored"`` is reserved for
        a head whose record was actually broadcast. A
        malformed or unverifiable journal raises :class:`PublisherError`
        — the scheduler never silently skips a broken journal. A
        broadcast failure does NOT raise here: the anchor is already
        recorded as pending and the decision carries ``broadcast_error``;
        the next tick retries the same record (best-effort, protocol
        doc §8).
        """
        at = self._clock() if now is None else now
        store = self._load_store()
        anchors: list[dict] = store["anchors"]
        events = self._read_verified_events()
        if not events:
            return {"action": "none", "reason": "empty-journal", "record": None}

        head_hash = events[-1]["event_hash"].lower()
        last = anchors[-1] if anchors else None
        # Scheduler state comes from an attacker-writable store: never
        # trust the last record's coverage or timing without
        # re-derivation. Broadcast records are re-derived against the
        # journal here (as in build_checkpoint); a record whose
        # created_at lies in the future cannot be trusted to suppress
        # a scheduled anchor, so it fails closed instead of silently
        # returning "interval-not-elapsed".
        self._verify_broadcast_chain(anchors, events)
        if last is not None and last["status"] == "superseded":
            raise PublisherError(
                "anchor record store is inconsistent: last anchor is "
                "superseded; refusing to trust scheduler state"
            )
        if last is not None and last["created_at"] > at:
            raise PublisherError(
                "anchor record store is inconsistent: last anchor "
                "created_at is in the future; refusing to trust "
                "scheduler state"
            )
        if last is not None and last["status"] in ("pending", "broadcast"):
            rederived = self._rederive_payload(anchors, len(anchors) - 1, events)
            if rederived != last.get("payload_hex"):
                raise PublisherError(
                    "anchor record store is inconsistent with the "
                    "journal: the last stored record does not match "
                    "the payload derived from the journal; refusing "
                    "to trust scheduler state"
                )
        if last is not None and last["head_hash"] == head_hash:
            # A pending record whose broadcast failed is retried here:
            # without this, the scheduler would report the head as
            # already handled forever and the anchor would never reach
            # the chain.
            if self.config.broadcast_enabled and last["status"] == "pending":
                record = self.build_checkpoint(
                    reason=last["reason"], raise_on_broadcast_failure=False
                )
                return {
                    "action": "anchored",
                    "reason": last["reason"],
                    "record": record,
                    "broadcast_error": record.pop("broadcast_error", None),
                }
            # "already-anchored" is reserved for a head that was actually
            # broadcast (status "broadcast", txid set). A merely prepared
            # record — broadcast disabled, or broadcast not yet attempted
            # — is "already-prepared": it was recorded locally but never
            # reached the chain, and calling it anchored would mislead
            # automation and operators (finding A20).
            reason = (
                "already-anchored"
                if last["status"] == "broadcast"
                else "already-prepared"
            )
            return {"action": "none", "reason": reason, "record": dict(last)}

        if last is None:
            record = self.build_checkpoint(
                reason="scheduled", raise_on_broadcast_failure=False
            )
            return {
                "action": "anchored",
                "reason": "scheduled",
                "record": record,
                "broadcast_error": record.pop("broadcast_error", None),
            }

        # A new acceptance since the last anchor triggers immediately.
        covered = last["end_seq"]
        new_acceptance = any(
            event.get("event_type") == MANIFEST_ACCEPTED_EVENT_TYPE
            and isinstance(event.get("seq"), int)
            and event["seq"] > covered
            for event in events
        )
        if new_acceptance:
            record = self.build_checkpoint(
                reason="release", raise_on_broadcast_failure=False
            )
            return {
                "action": "anchored",
                "reason": "release",
                "record": record,
                "broadcast_error": record.pop("broadcast_error", None),
            }
        if at - last["created_at"] >= self.config.checkpoint_interval_seconds:
            record = self.build_checkpoint(
                reason="scheduled", raise_on_broadcast_failure=False
            )
            return {
                "action": "anchored",
                "reason": "scheduled",
                "record": record,
                "broadcast_error": record.pop("broadcast_error", None),
            }
        return {"action": "none", "reason": "interval-not-elapsed", "record": None}

    def run_loop(
        self,
        interval_seconds: int | None = None,
        max_iterations: int | None = None,
    ) -> list[dict]:
        """Run scheduler ticks until interrupted (or ``max_iterations``).

        ``max_iterations`` is a test / operator safety cap; ``None`` runs
        forever. Returns the list of tick decisions.
        """
        interval = (
            self.config.checkpoint_interval_seconds
            if interval_seconds is None
            else interval_seconds
        )
        if interval <= 0:
            raise PublisherError("loop interval must be positive")
        decisions: list[dict] = []
        count = 0
        while max_iterations is None or count < max_iterations:
            decisions.append(self.run_once())
            count += 1
            if max_iterations is not None and count >= max_iterations:
                break
            time.sleep(interval)
        return decisions
