"""Demo 1 - CBC is malleable: a bit-flipping attack (educational).

The attacker never sees the key. They XOR a chosen difference into the IV,
and AES-CBC decryption silently returns attacker-chosen plaintext. The same
tampering is rejected by AES-CBC-HMAC and AES-GCM.

Educational demo: it attacks only functions in this repository (no network).
Run it with ``python -m aes_compare demo bit-flipping``.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag

from ..cbc import BLOCK_SIZE, IV_SIZE, AesCbc, AesCbcHmac
from ..gcm import NONCE_SIZE, AesGcm

MESSAGE = b"role=student;uid=1042;course=crypto"
ORIGINAL = b"student"
REPLACEMENT = b"admin__"  # same length as ORIGINAL
OFFSET = MESSAGE.index(ORIGINAL)  # 5, so the attack touches IV bytes 5-11
EXPECTED = MESSAGE.replace(ORIGINAL, REPLACEMENT)

FLIP_BYTE = 1  # position inside ciphertext block 1 for the propagation experiment
FLIP_MASK = 0x01  # the bit that gets flipped


def xor(a: bytes, b: bytes) -> bytes:
    """XOR two byte strings of equal length."""
    if len(a) != len(b):
        raise ValueError("xor() needs inputs of equal length")
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def inject(blob: bytes, start: int) -> bytes:
    """XOR ``ORIGINAL ⊕ REPLACEMENT`` into *blob* at *start*. No key is involved."""
    forged = bytearray(blob)
    for i, delta in enumerate(xor(ORIGINAL, REPLACEMENT)):
        forged[start + i] ^= delta
    return bytes(forged)


def _rejected(scheme: AesCbcHmac | AesGcm, blob: bytes) -> bool:
    """True if decryption refuses the blob with InvalidTag."""
    try:
        scheme.decrypt(blob)
    except InvalidTag:
        return True
    return False


def run() -> dict:
    """Run the demo and return structured results (the tests use this)."""
    cbc = AesCbc(os.urandom(32))
    blob = cbc.encrypt(MESSAGE)
    forged_plaintext = cbc.decrypt(inject(blob, OFFSET))  # OFFSET < 16: inside the IV

    # Flip one bit of ciphertext block 1: plaintext block 1 is garbled and the
    # same bit of plaintext block 2 flips. Block 3 holds the padding and is
    # untouched, so decryption still "succeeds".
    tampered = bytearray(blob)
    tampered[IV_SIZE + FLIP_BYTE] ^= FLIP_MASK
    garbled = cbc.decrypt(bytes(tampered))
    block1 = (MESSAGE[:BLOCK_SIZE], garbled[:BLOCK_SIZE])
    block2 = (MESSAGE[BLOCK_SIZE : 2 * BLOCK_SIZE], garbled[BLOCK_SIZE : 2 * BLOCK_SIZE])

    hmac_scheme = AesCbcHmac(os.urandom(32))
    hmac_detected = _rejected(hmac_scheme, inject(hmac_scheme.encrypt(MESSAGE), OFFSET))

    # GCM encrypts with CTR mode, so its raw ciphertext is malleable too: XOR
    # the same difference into the ciphertext bytes that encrypt b"student".
    gcm = AesGcm(os.urandom(32))
    gcm_detected = _rejected(gcm, inject(gcm.encrypt(MESSAGE), NONCE_SIZE + OFFSET))

    return {
        "message": MESSAGE,
        "cbc": {"forged_plaintext": forged_plaintext, "accepted": forged_plaintext == EXPECTED},
        "propagation": {
            "flip_byte": FLIP_BYTE,
            "flip_mask": FLIP_MASK,
            "block1_before": block1[0],
            "block1_after": block1[1],
            "block1_bits_changed": sum(b.bit_count() for b in xor(*block1)),
            "block2_before": block2[0],
            "block2_after": block2[1],
            "block2_diff": xor(*block2),
        },
        "cbc_hmac": {"detected": hmac_detected},
        "gcm": {"detected": gcm_detected},
    }


def main() -> None:
    """Print a narrated walk-through of the demo."""
    result = run()
    prop = result["propagation"]
    verdict = {True: "InvalidTag - tampering detected, nothing decrypted", False: "ACCEPTED"}
    print("=" * 76)
    print("Demo 1 - Bit flipping: AES-CBC is malleable")
    print("=" * 76)
    print(f"Plaintext            : {MESSAGE!r}")
    print(
        f"Attacker XORs        : {ORIGINAL!r} ^ {REPLACEMENT!r} into IV bytes "
        f"{OFFSET}-{OFFSET + len(ORIGINAL) - 1} (no key needed)"
    )
    print(f"AES-CBC decrypts to  : {result['cbc']['forged_plaintext']!r}  <- no error")
    print()
    print(
        f"One bit flipped in ciphertext block 1 (byte {prop['flip_byte']}, mask 0x{prop['flip_mask']:02x}):"
    )
    print(
        f"  plaintext block 1  : {prop['block1_bits_changed']}/128 bits changed "
        f"(garbled: {prop['block1_after'].hex()})"
    )
    print(f"  plaintext block 2  : {prop['block2_before']!r} -> {prop['block2_after']!r}")
    print()
    print(f"AES-CBC-HMAC-SHA256  : {verdict[result['cbc_hmac']['detected']]}")
    print(f"AES-GCM              : {verdict[result['gcm']['detected']]}")
    print()
    print(
        "Takeaway: CBC gives confidentiality only. Integrity needs Encrypt-then-MAC or an AEAD mode."
    )


if __name__ == "__main__":
    main()
