"""Demo 3 - Nonce reuse in AES-GCM (educational).

GCM encrypts with CTR mode: C = P ⊕ keystream(K, nonce). Encrypt two messages
under the same key AND the same nonce and the keystream cancels out:
C1 ⊕ C2 = P1 ⊕ P2. Anyone who knows or guesses P1 can then read P2 without
the key.

It gets worse (explained here, not implemented): the GHASH tag is a
polynomial in the secret hash key H. Two tags made under one nonce give an
equation whose roots include H, and with H an attacker can forge valid tags
(Joux 2006). Böck et al. (USENIX WOOT 2016) found real TLS servers that
repeated GCM nonces.

For contrast, a repeated CBC IV only reveals whether two messages start with
identical 16-byte blocks.

Educational demo: it attacks only functions in this repository (no network).
Run it with ``python -m aes_compare demo nonce-reuse``.
"""

from __future__ import annotations

import os

from ..cbc import BLOCK_SIZE, cbc_encrypt_with_iv
from ..gcm import NONCE_SIZE, TAG_SIZE, gcm_encrypt_with_nonce

KNOWN = b"Lecture 7 slides: GCM nonces must never repeat."  # public or guessable
SECRET = b"exam=crypto;room=B-204;password=blue-folder-777"  # same length as KNOWN

CBC_A = b"role=student;uid=1042;course=crypto"
CBC_B = b"role=student;uid=7777;course=crypto"  # same first block as CBC_A
CBC_C = b"role=teacher;uid=1042;course=crypto"  # different first block


def xor(a: bytes, b: bytes) -> bytes:
    """XOR two byte strings of equal length."""
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def _identical_leading_blocks(c1: bytes, c2: bytes) -> int:
    """Number of identical 16-byte blocks at the start of two ciphertexts."""
    count = 0
    for i in range(0, min(len(c1), len(c2)), BLOCK_SIZE):
        if c1[i : i + BLOCK_SIZE] != c2[i : i + BLOCK_SIZE]:
            break
        count += 1
    return count


def run() -> dict:
    """Run the demo and return structured results (the tests use this)."""
    if len(KNOWN) != len(SECRET):
        raise RuntimeError("the demo messages must have equal length")
    key = os.urandom(32)
    nonce = os.urandom(NONCE_SIZE)  # generated once and then REUSED below: that is the bug
    c1 = gcm_encrypt_with_nonce(key, nonce, KNOWN)[:-TAG_SIZE]
    c2 = gcm_encrypt_with_nonce(key, nonce, SECRET)[:-TAG_SIZE]
    xor_c, xor_p = xor(c1, c2), xor(KNOWN, SECRET)
    recovered = xor(xor_c, KNOWN)  # (P1 ⊕ P2) ⊕ P1 = P2

    cbc_key, iv = os.urandom(32), os.urandom(16)  # the IV is also reused below
    ca, cb, cc = (cbc_encrypt_with_iv(cbc_key, iv, m) for m in (CBC_A, CBC_B, CBC_C))

    return {
        "gcm": {
            "ciphertext_xor_equals_plaintext_xor": xor_c == xor_p,
            "xor_hex": xor_c.hex(),
            "recovered": recovered,
            "success": recovered == SECRET,
        },
        "cbc": {
            "blocks": len(ca) // BLOCK_SIZE,
            "same_first_block_identical": _identical_leading_blocks(ca, cb),
            "different_first_block_identical": _identical_leading_blocks(ca, cc),
        },
    }


def main() -> None:
    """Print a narrated walk-through of the demo."""
    result = run()
    gcm, cbc = result["gcm"], result["cbc"]
    print("=" * 76)
    print("Demo 3 - Nonce reuse: AES-GCM with the same key AND nonce twice")
    print("=" * 76)
    print(f"P1 (known to the attacker): {KNOWN!r}")
    print("P2 (secret)               : <unknown to the attacker>")
    print(f"C1 XOR C2 == P1 XOR P2    : {gcm['ciphertext_xor_equals_plaintext_xor']}")
    print(f"P2 = (C1 XOR C2) XOR P1   : {gcm['recovered']!r}")
    print(f"Recovered without the key : {gcm['success']}")
    print()
    print("Not implemented, but worse: two tags under one nonce reveal the GHASH key H,")
    print("which lets the attacker forge tags for arbitrary messages (Joux 2006).")
    print("Böck et al. (2016) found real TLS servers that repeated GCM nonces.")
    print()
    print("Contrast - AES-CBC with a repeated IV (3-block messages):")
    print(f"  {CBC_A!r} vs {CBC_B!r}")
    print(
        f"    -> identical leading ciphertext blocks: {cbc['same_first_block_identical']} of {cbc['blocks']}"
    )
    print(f"  {CBC_A!r} vs {CBC_C!r}")
    print(
        f"    -> identical leading ciphertext blocks: {cbc['different_first_block_identical']} of {cbc['blocks']}"
    )
    print("  A repeated CBC IV only reveals whether messages share identical leading blocks.")
    print()
    print("Takeaway: never reuse a GCM nonce under one key. Use random 96-bit nonces")
    print(
        "(at most 2^32 messages per key) or a counter, or a misuse-resistant mode such as AES-GCM-SIV."
    )


if __name__ == "__main__":
    main()
