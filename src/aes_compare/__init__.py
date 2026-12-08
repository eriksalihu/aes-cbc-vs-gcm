"""aes_compare: practical implementation and comparison of AES-CBC, AES-CBC-HMAC and AES-GCM.

The three schemes wrap the vetted pyca/cryptography library behind one small
interface, :class:`Scheme`, so they can be tested, attacked (educational demos)
and benchmarked side by side::

    import os
    from aes_compare import AesGcm

    scheme = AesGcm(os.urandom(32))
    blob = scheme.encrypt(b"exam results", aad=b"course=crypto")
    assert scheme.decrypt(blob, aad=b"course=crypto") == b"exam results"
"""

from __future__ import annotations

import os
from typing import Protocol, runtime_checkable

from .cbc import AesCbc, AesCbcHmac
from .gcm import AesGcm

__version__ = "1.0.0"

__all__ = ["AesCbc", "AesCbcHmac", "AesGcm", "Scheme", "__version__", "all_schemes"]


@runtime_checkable
class Scheme(Protocol):
    """Interface shared by :class:`AesCbc`, :class:`AesCbcHmac` and :class:`AesGcm`."""

    name: str
    """Human-readable name such as ``"AES-256-GCM"``."""

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        """Encrypt *plaintext* and return a self-contained blob (IV/nonce, ciphertext, tag)."""

    def decrypt(self, blob: bytes, aad: bytes = b"") -> bytes:
        """Decrypt a blob produced by :meth:`encrypt` and return the plaintext."""

    def overhead(self, plaintext_len: int) -> int:
        """Return ``len(blob) - plaintext_len`` for a plaintext of the given length."""


def all_schemes(key_bits: int) -> list[Scheme]:
    """Return one instance of each scheme, each with its own fresh random key.

    Args:
        key_bits: AES key size in bits: 128, 192 or 256.

    Raises:
        ValueError: if *key_bits* is not a valid AES key size.
    """
    if key_bits not in (128, 192, 256):
        raise ValueError(f"key_bits must be 128, 192 or 256, got {key_bits!r}")
    key_len = key_bits // 8
    return [
        AesCbc(os.urandom(key_len)),
        AesCbcHmac(os.urandom(key_len)),
        AesGcm(os.urandom(key_len)),
    ]
