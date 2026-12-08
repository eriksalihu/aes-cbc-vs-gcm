"""Demo 4 - Tamper matrix: flip one bit in each region of each scheme's blob.

Possible outcomes:

* ``detected`` - decryption refused the input (InvalidTag);
* ``accepted, corrupted plaintext`` - decryption "succeeded" with wrong data;
* ``padding error`` - CBC's padding check failed. This is NOT integrity
  protection: random corruption passes the check about 1 time in 255.

Educational demo: it attacks only functions in this repository (no network).
Run it with ``python -m aes_compare demo tamper-matrix``.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag

from ..cbc import IV_SIZE, AesCbc, AesCbcHmac
from ..cbc import TAG_SIZE as HMAC_TAG_SIZE
from ..gcm import NONCE_SIZE, AesGcm
from ..gcm import TAG_SIZE as GCM_TAG_SIZE

MESSAGE = b"Tamper matrix demo: flip one bit per region!"  # 3 AES blocks after padding

DETECTED = "detected"
ACCEPTED = "accepted, corrupted plaintext"
PADDING_ERROR = "padding error"
NOT_APPLICABLE = "n/a"

REGIONS = ("IV / nonce", "first ciphertext byte", "last ciphertext byte", "tag")
PADDING_TRIALS = 4096
EXPECTED_PADDING_PASS_RATE = sum(256.0**-p for p in range(1, 17))  # ≈ 1/255 for a random block


def flip_bit(blob: bytes, index: int, mask: int = 0x01) -> bytes:
    """Return a copy of *blob* with one bit flipped at *index*."""
    out = bytearray(blob)
    out[index] ^= mask
    return bytes(out)


def _layout(scheme: AesCbc | AesCbcHmac | AesGcm, blob: bytes) -> dict[str, int | None]:
    """Byte index to flip for every region of this scheme's blob format (None = no such region)."""
    if isinstance(scheme, AesGcm):
        head, tag = NONCE_SIZE, GCM_TAG_SIZE
    elif isinstance(scheme, AesCbcHmac):
        head, tag = IV_SIZE, HMAC_TAG_SIZE
    else:
        head, tag = IV_SIZE, 0
    end = len(blob) - tag  # one past the last ciphertext byte
    return {
        "IV / nonce": 0,
        "first ciphertext byte": head,
        "last ciphertext byte": end - 1,
        "tag": end if tag else None,
    }


def classify(scheme: AesCbc | AesCbcHmac | AesGcm, blob: bytes, original: bytes) -> str:
    """Decrypt a tampered blob and name the outcome."""
    try:
        plaintext = scheme.decrypt(blob)
    except InvalidTag:
        return DETECTED
    except ValueError:
        return PADDING_ERROR
    return ACCEPTED if plaintext != original else "accepted, plaintext unchanged"


def to_markdown(matrix: dict[str, dict[str, str]]) -> str:
    """Render the matrix as a Markdown table (one column per scheme)."""
    names = list(matrix)
    lines = [
        "| Bit flipped in | " + " | ".join(names) + " |",
        "|---|" + "---|" * len(names),
    ]
    for region in REGIONS:
        lines.append(f"| {region} | " + " | ".join(matrix[name][region] for name in names) + " |")
    return "\n".join(lines)


def run(trials: int = PADDING_TRIALS) -> dict:
    """Build the matrix and measure how often random corruption passes the CBC padding check."""
    schemes = [AesCbc(os.urandom(32)), AesCbcHmac(os.urandom(32)), AesGcm(os.urandom(32))]
    matrix: dict[str, dict[str, str]] = {}
    for scheme in schemes:
        blob = scheme.encrypt(MESSAGE)
        row = {}
        for region, index in _layout(scheme, blob).items():
            row[region] = (
                NOT_APPLICABLE
                if index is None
                else classify(scheme, flip_bit(blob, index), MESSAGE)
            )
        matrix[scheme.name] = row

    cbc = schemes[0]
    passed = 0
    for _ in range(trials):
        blob = cbc.encrypt(MESSAGE)  # fresh IV every time
        if classify(cbc, flip_bit(blob, len(blob) - 1), MESSAGE) == ACCEPTED:
            passed += 1

    return {
        "matrix": matrix,
        "markdown": to_markdown(matrix),
        "padding_check": {
            "trials": trials,
            "passed": passed,
            "rate": passed / trials,
            "expected_rate": EXPECTED_PADDING_PASS_RATE,
        },
    }


def main() -> None:
    """Print the matrix as a Markdown table plus the padding-check statistic."""
    result = run()
    stats = result["padding_check"]
    print("=" * 76)
    print("Demo 4 - Tamper matrix: one flipped bit per region")
    print("=" * 76)
    print(f"Message: {MESSAGE!r}")
    print()
    print(result["markdown"])
    print()
    print("A padding error is not integrity protection. Flipping a bit of the last CBC")
    print("ciphertext byte garbles the whole last block, and that random block still")
    print(
        f"passed the padding check in {stats['passed']} of {stats['trials']} trials "
        f"({stats['rate']:.2%}; expected about 1/255 = {stats['expected_rate']:.2%})."
    )
    print()
    print("Takeaway: only CBC-HMAC and GCM detect every modification, before decrypting.")


if __name__ == "__main__":
    main()
