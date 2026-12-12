"""Finding A12: a fabricated chain must not pass the header-chain
walk by declaring trivial bits.

Regression: on unfixed code, ``verify_chain_to_checkpoint`` checked
proof-of-work against each header's own self-declared ``bits``,
so a 2-header chain extending the pinned checkpoint with bits
0x1f00ffff (~195,815x easier than the checkpoint target, mined
with a few tens of thousands of hashes) verified. The walk now
rejects any header above the checkpoint whose declared target
exceeds 16x the checkpoint header's own target.

Calibration note: the ceiling is deliberately not "never easier
than the checkpoint" — the real Teratestnet headers used here
drift easier by 0.45% over two blocks, and real mainnet windows
drift up to 4.0x, so a strict ceiling would reject the real
chain (see ``test_real_chain_still_verifies``).
"""
import copy

from sealrun.spv import (
    BlockHeader,
    HeaderChainVerifier,
    header_hash,
    verify_chain_to_checkpoint,
    verify_pow,
)

BLOCK_36721 = {
    "hash": "0000000048cb33f8f96e4927e4e8066742076b180d7091c013e7e36d4b246eae",
    "prev": "000000002f9d0b6a01c151cd796a9ce6fd6f9a967da4ed7a12ff4a83ef38d67a",
    "root": "63b2cda9b315b4532bf532ae2d9a0500a326a56597ae4ee7dbed1bad77ffe0d6",
    "version": 536870912,
    "time": 1792196982,
    "bits": 0x1C55AD80,
    "nonce": 87798228,
}

BLOCK_36722 = {
    "hash": "000000001d8a81abcf3b84b3d610cb1cc9161dce73c8a1c2bb512ae27ef46daf",
    "prev": "0000000048cb33f8f96e4927e4e8066742076b180d7091c013e7e36d4b246eae",
    "root": "8e55225402e64109e0974b4e0dc810c4d4ca3c2e61800d7559e05d04d175f4bb",
    "version": 536870912,
    "time": 1792198024,
    "bits": 0x1C55DEB0,
    "nonce": 21614930,
}

BLOCK_36723 = {
    "hash": "0000000023615eaeee840cb73143947abb46069a58f1dcd77d544447297149d2",
    "prev": "000000001d8a81abcf3b84b3d610cb1cc9161dce73c8a1c2bb512ae27ef46daf",
    "root": "ba817c0213543c2e7ffbb9bc0c317017a3d165058d2e980f655a63ec7c650544",
    "version": 536870912,
    "time": 1792199107,
    "bits": 0x1C561092,
    "nonce": 1396520704,
}

BLOCKS = {36721: BLOCK_36721, 36722: BLOCK_36722, 36723: BLOCK_36723}
CHECKPOINT_HASH = BLOCK_36721["hash"]
CHECKPOINT_HEIGHT = 36721
FABRICATED_BITS = 0x1F00FFFF

TX2 = "d8407bb7a60f23aadcf021e9cb0098c6ae362a519aa04cbd8536265519c09230"


def _header(block: dict, height: int) -> BlockHeader:
    return BlockHeader(
        version=block["version"],
        prev_hash=block["prev"],
        merkle_root=block["root"],
        time=block["time"],
        bits=block["bits"],
        nonce=block["nonce"],
        height=height,
        hash=block["hash"],
    )


def _mine(prev_hash: str, merkle_root: str, time_: int, bits: int,
          height: int) -> BlockHeader:
    """Mine a header at its own declared bits (trivial at FABRICATED_BITS)."""
    header = BlockHeader(
        version=536870912, prev_hash=prev_hash, merkle_root=merkle_root,
        time=time_, bits=bits, nonce=0, height=height,
    )
    for nonce in range(1000000):
        candidate = BlockHeader(
            version=header.version, prev_hash=header.prev_hash,
            merkle_root=header.merkle_root, time=header.time,
            bits=header.bits, nonce=nonce, height=height,
        )
        if verify_pow(candidate.to_bytes(), candidate.bits):
            return BlockHeader(
                version=candidate.version, prev_hash=candidate.prev_hash,
                merkle_root=candidate.merkle_root, time=candidate.time,
                bits=candidate.bits, nonce=candidate.nonce,
                height=height, hash=header_hash(candidate.to_bytes()),
            )
    raise AssertionError("could not mine even at trivial difficulty")


def _fabricated_chain() -> dict[int, BlockHeader]:
    fab22 = _mine(CHECKPOINT_HASH, "11" * 32, 1792198024,
                  FABRICATED_BITS, 36722)
    fab23 = _mine(fab22.hash or "", "22" * 32, 1792199107,
                  FABRICATED_BITS, 36723)
    return {
        36721: _header(BLOCK_36721, 36721),
        36722: fab22,
        36723: fab23,
    }


class FakeFetcher:
    def __init__(self, headers: dict[int, BlockHeader]):
        self.headers = headers

    def fetch_header(self, height: int) -> BlockHeader:
        return self.headers[height]

    def fetch_tx(self, txid: str) -> dict:
        return {"blockheight": 36723, "blockhash": self.headers[36723].hash}


def test_fabricated_easy_bits_chain_rejected():
    headers = _fabricated_chain()
    verified, checked, reason = verify_chain_to_checkpoint(
        FakeFetcher(headers),
        tip_height=36723,
        tip_hash=headers[36723].hash or "",
        checkpoint_hash=CHECKPOINT_HASH,
        checkpoint_height=CHECKPOINT_HEIGHT,
    )
    assert verified is False
    assert checked == 3
    assert "checkpoint ceiling" in reason


def test_fabricated_easy_bits_chain_rejected_via_verifier():
    headers = _fabricated_chain()
    result = HeaderChainVerifier(
        FakeFetcher(headers),
        checkpoint_hash=CHECKPOINT_HASH,
        checkpoint_height=CHECKPOINT_HEIGHT,
    ).verify_chain_for_tx(TX2)
    assert result.verified is False
    assert "checkpoint ceiling" in result.reason


def test_single_fabricated_header_rejected():
    fab22 = _mine(CHECKPOINT_HASH, "11" * 32, 1792198024,
                  FABRICATED_BITS, 36722)
    headers = {36721: _header(BLOCK_36721, 36721), 36722: fab22}
    verified, _, reason = verify_chain_to_checkpoint(
        FakeFetcher(headers),
        tip_height=36722,
        tip_hash=fab22.hash or "",
        checkpoint_hash=CHECKPOINT_HASH,
        checkpoint_height=CHECKPOINT_HEIGHT,
    )
    assert verified is False
    assert "checkpoint ceiling" in reason
    assert "36722" in reason


def test_real_chain_still_verifies():
    """The ceiling must not reject legitimate difficulty drift:
    the real headers 36722/36723 declare targets up to 0.45%
    easier than the checkpoint's."""
    headers = {h: _header(copy.deepcopy(BLOCKS[h]), h) for h in BLOCKS}
    verified, checked, reason = verify_chain_to_checkpoint(
        FakeFetcher(headers),
        tip_height=36723,
        tip_hash=BLOCK_36723["hash"],
        checkpoint_hash=CHECKPOINT_HASH,
        checkpoint_height=CHECKPOINT_HEIGHT,
    )
    assert verified is True, reason
    assert checked == 3
