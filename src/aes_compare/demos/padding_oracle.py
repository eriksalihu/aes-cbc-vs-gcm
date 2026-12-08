"""Demo 2 - Padding oracle attack on unauthenticated AES-CBC (Vaudenay, EUROCRYPT 2002).

The "server" decrypts with :class:`~aes_compare.cbc.AesCbc` and reveals a
single bit: whether the PKCS#7 padding was valid. That bit is enough to
decrypt the whole message, block by block and last byte first, without the
key.

For a target block C_i the attacker sends ``X ‖ C_i`` with a crafted 16-byte
X. The server computes P' = D_K(C_i) ⊕ X. When the padding of P' is valid
with pad value p at position j, the intermediate byte is I[j] = X[j] ⊕ p and
the plaintext byte is P_i[j] = I[j] ⊕ C_{i-1}[j].

Educational demo: it attacks only functions in this repository (no network).
Run it with ``python -m aes_compare demo padding-oracle``.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from itertools import pairwise

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import padding

from ..cbc import BLOCK_SIZE, TAG_SIZE, AesCbc, AesCbcHmac
from ..gcm import TAG_SIZE as GCM_TAG_SIZE
from ..gcm import AesGcm

SECRET = b"student=1042;grade=A+;note=padding oracles leak plaintext"

Oracle = Callable[[bytes], bool]


def make_oracle(scheme: AesCbc | AesCbcHmac | AesGcm) -> Oracle:
    """Wrap *scheme* as a "server" that answers only: was the input accepted?

    For AES-CBC a False answer means "padding error", which is the leak.
    The authenticated schemes check the MAC/tag before anything else, so
    every tampered input fails the same way and the answer says nothing
    about the padding.
    """

    def oracle(blob: bytes) -> bool:
        try:
            scheme.decrypt(blob)
        except (ValueError, InvalidTag):
            return False
        return True

    return oracle


@dataclass
class AttackResult:
    """Outcome of :func:`attack`."""

    padded_plaintext: bytes  # everything recovered, padding included (partial on failure)
    complete: bool
    queries: int
    seconds: float
    block_queries: list[int] = field(default_factory=list)


def xor(a: bytes, b: bytes) -> bytes:
    """XOR two byte strings of equal length."""
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def recover_block(
    oracle: Oracle, previous: bytes, target: bytes, suffix: bytes = b""
) -> tuple[bytes | None, int]:
    """Recover ``P = D_K(target) ⊕ previous`` using only the padding oracle.

    Returns the plaintext block (or None if the oracle never confirmed a
    guess) and the number of oracle queries spent.
    """
    intermediate = bytearray(BLOCK_SIZE)
    queries = 0
    for j in range(BLOCK_SIZE - 1, -1, -1):
        pad = BLOCK_SIZE - j
        crafted = bytearray(BLOCK_SIZE)
        for k in range(j + 1, BLOCK_SIZE):
            crafted[k] = intermediate[k] ^ pad  # force the bytes after j to the pad value
        for guess in range(256):
            crafted[j] = guess
            queries += 1
            if not oracle(bytes(crafted) + target + suffix):
                continue
            if j == BLOCK_SIZE - 1:
                # The padding may be valid by accident (e.g. P' ends in 02 02),
                # not because P'[15] = 01. Change X[14] and ask again: a real
                # 01 stays valid, an accidental 02 02 breaks.
                crafted[j - 1] ^= 0x01
                queries += 1
                confirmed = oracle(bytes(crafted) + target + suffix)
                crafted[j - 1] ^= 0x01
                if not confirmed:
                    continue
            intermediate[j] = guess ^ pad
            break
        else:
            return None, queries
    return xor(bytes(intermediate), previous), queries


def attack(oracle: Oracle, blob: bytes, suffix: bytes = b"") -> AttackResult:
    """Decrypt ``iv ‖ C_1 ‖ … ‖ C_n`` block by block using nothing but *oracle*.

    *suffix* is appended to every query; the CBC-HMAC case uses it to carry
    the original tag, because the attacker cannot compute a valid one.
    """
    blocks = [blob[i : i + BLOCK_SIZE] for i in range(0, len(blob), BLOCK_SIZE)]
    recovered = b""
    block_queries: list[int] = []
    start = time.perf_counter()
    complete = True
    for previous, target in pairwise(blocks):
        block, queries = recover_block(oracle, previous, target, suffix)
        block_queries.append(queries)
        if block is None:
            complete = False
            break
        recovered += block
    return AttackResult(
        recovered, complete, sum(block_queries), time.perf_counter() - start, block_queries
    )


def signal_test(oracle: Oracle, blob: bytes, tag_size: int) -> int:
    """Set one ciphertext byte to each of its 255 other values; count accepted inputs.

    The byte is the last byte of the second-to-last ciphertext block, which
    controls the final padding byte in CBC. Any accepted input is
    information for the attacker.
    """
    position = len(blob) - tag_size - BLOCK_SIZE - 1
    accepted = 0
    for value in range(256):
        if value == blob[position]:
            continue
        forged = bytearray(blob)
        forged[position] = value
        accepted += oracle(bytes(forged))
    return accepted


def _unpad(data: bytes) -> bytes:
    unpadder = padding.PKCS7(BLOCK_SIZE * 8).unpadder()
    return unpadder.update(data) + unpadder.finalize()


def run() -> dict:
    """Run the demo and return structured results (the tests use this)."""
    cbc = AesCbc(os.urandom(32))
    blob = cbc.encrypt(SECRET)
    result = attack(make_oracle(cbc), blob)
    recovered = _unpad(result.padded_plaintext) if result.complete else b""

    # Against CBC-HMAC the attacker must keep the original tag: they cannot
    # compute a valid one for X ‖ C_i, and the server checks the MAC first.
    hmac_scheme = AesCbcHmac(os.urandom(32))
    hmac_blob = hmac_scheme.encrypt(SECRET)
    hmac_result = attack(
        make_oracle(hmac_scheme), hmac_blob[:-TAG_SIZE], suffix=hmac_blob[-TAG_SIZE:]
    )

    gcm = AesGcm(os.urandom(32))
    gcm_blob = gcm.encrypt(SECRET)

    return {
        "secret": SECRET,
        "cbc": {
            "success": recovered == SECRET,
            "recovered": recovered,
            "blocks": len(blob) // BLOCK_SIZE - 1,
            "queries": result.queries,
            "queries_per_byte": result.queries / max(len(result.padded_plaintext), 1),
            "seconds": result.seconds,
            "block_queries": result.block_queries,
            "blocks_text": [
                result.padded_plaintext[i : i + BLOCK_SIZE]
                for i in range(0, len(result.padded_plaintext), BLOCK_SIZE)
            ],
        },
        "cbc_hmac": {
            "success": hmac_result.complete,
            "recovered_bytes": len(hmac_result.padded_plaintext),
            "queries": hmac_result.queries,
        },
        "signal": {
            cbc.name: signal_test(make_oracle(cbc), blob, 0),
            hmac_scheme.name: signal_test(make_oracle(hmac_scheme), hmac_blob, TAG_SIZE),
            gcm.name: signal_test(make_oracle(gcm), gcm_blob, GCM_TAG_SIZE),
        },
    }


def main() -> None:
    """Print a narrated walk-through of the demo."""
    result = run()
    cbc, hm = result["cbc"], result["cbc_hmac"]
    print("=" * 76)
    print("Demo 2 - Padding oracle attack on AES-CBC (Vaudenay 2002)")
    print("=" * 76)
    print('Server  : decrypts AES-CBC and reveals only "padding valid?" (True/False)')
    print(f"Target  : IV + {cbc['blocks']} ciphertext blocks; the attacker never uses the key")
    for i, (text, queries) in enumerate(
        zip(cbc["blocks_text"], cbc["block_queries"], strict=True), start=1
    ):
        print(f"  block {i}: {text!r}  ({queries:,} queries)")
    print(f"Recovered plaintext: {cbc['recovered']!r}")
    print(
        f"Exact match: {cbc['success']} | {cbc['queries']:,} queries "
        f"({cbc['queries_per_byte']:.1f} per byte) | {cbc['seconds']:.2f} s"
    )
    print()
    print("Signal test - one ciphertext byte set to its 255 other values; inputs accepted:")
    for name, accepted in result["signal"].items():
        meaning = "leaks padding validity" if accepted else "no signal: MAC/tag checked first"
        print(f"  {name:<26}: {accepted:>3}  ({meaning})")
    print()
    status = (
        "succeeded"
        if hm["success"]
        else f"failed after {hm['queries']} queries, {hm['recovered_bytes']} bytes recovered"
    )
    print(f"Same attack against AES-256-CBC-HMAC-SHA256: {status}")
    print()
    print(
        "Takeaway: never let unauthenticated CBC padding errors be observable. Verify a MAC first, or use AEAD."
    )


if __name__ == "__main__":
    main()
