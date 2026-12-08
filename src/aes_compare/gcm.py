"""AES-GCM (Galois/Counter Mode), built on pyca/cryptography.

GCM is an AEAD mode (RFC 5116): CTR-mode encryption plus a GHASH-based
authentication tag that covers both the associated data and the ciphertext.

Blob format::

    nonce(12) ‖ ciphertext ‖ tag(16)

.. warning::
   A nonce must **never** repeat under the same key. A repeated nonce reuses
   the CTR keystream (C1 ⊕ C2 = P1 ⊕ P2) and leaks the GHASH key, which
   allows forgeries (Joux 2006; see ``demos/nonce_reuse.py``).

The ``gcm_encrypt_with_nonce`` helper takes an explicit nonce. It exists for
test vectors and demos only - never use it in applications.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

__all__ = ["NONCE_SIZE", "TAG_SIZE", "AesGcm", "gcm_encrypt_with_nonce"]

NONCE_SIZE = 12  # 96-bit nonce, the size GCM is designed for
TAG_SIZE = 16  # full 128-bit tag
KEY_SIZES = (16, 24, 32)  # AES-128, AES-192, AES-256


def _check_key(key: bytes) -> bytes:
    """Return *key* as ``bytes`` after checking that it is a valid AES key."""
    if not isinstance(key, (bytes, bytearray, memoryview)):
        raise TypeError("key must be a bytes-like object")
    key = bytes(key)
    if len(key) not in KEY_SIZES:
        raise ValueError(f"AES key must be 16, 24 or 32 bytes long, got {len(key)}")
    return key


class AesGcm:
    """AES-GCM with a fresh random 96-bit nonce per message.

    .. warning::
       A nonce must never repeat under one key. Nonces here come from
       :func:`os.urandom`. With random 96-bit nonces, stay at or below 2^32
       messages per key (NIST SP 800-38D §8.3); beyond that the chance of a
       nonce collision is no longer negligible, so rotate the key first.

    Blob format: ``nonce(12) ‖ ciphertext ‖ tag(16)``. Any change to the blob,
    to *aad* or to the key makes :meth:`decrypt` raise
    :class:`cryptography.exceptions.InvalidTag`.

    Args:
        key: 16, 24 or 32 bytes (AES-128, AES-192 or AES-256).

    Raises:
        ValueError: if the key length is invalid.
    """

    def __init__(self, key: bytes) -> None:
        key = _check_key(key)
        self.key_bits = len(key) * 8
        self.name = f"AES-{self.key_bits}-GCM"
        self._aead = AESGCM(key)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(<{self.key_bits}-bit key>)"

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        """Encrypt *plaintext*, authenticate *aad* and return ``nonce ‖ ciphertext ‖ tag``."""
        nonce = os.urandom(NONCE_SIZE)
        return nonce + self._aead.encrypt(nonce, plaintext, aad)

    def decrypt(self, blob: bytes, aad: bytes = b"") -> bytes:
        """Verify the tag and decrypt ``nonce ‖ ciphertext ‖ tag``.

        Raises:
            cryptography.exceptions.InvalidTag: if the blob is malformed or was
                modified, or if *aad* or the key is wrong.
        """
        if len(blob) < NONCE_SIZE + TAG_SIZE:
            raise InvalidTag()
        view = memoryview(blob)
        return self._aead.decrypt(bytes(view[:NONCE_SIZE]), view[NONCE_SIZE:], aad)

    def overhead(self, plaintext_len: int) -> int:
        """Nonce (12 bytes) plus tag (16 bytes); GCM needs no padding."""
        return NONCE_SIZE + TAG_SIZE


def gcm_encrypt_with_nonce(key: bytes, nonce: bytes, data: bytes, aad: bytes = b"") -> bytes:
    """AES-GCM encryption under a caller-chosen 96-bit nonce; returns ``ciphertext ‖ tag(16)``.

    .. warning::
       Tests/demos only - never use in applications. Choosing nonces by hand
       is exactly how nonce reuse happens (``demos/nonce_reuse.py``).

    Raises:
        ValueError: if the key or nonce length is invalid.
    """
    if len(nonce) != NONCE_SIZE:
        raise ValueError(f"nonce must be {NONCE_SIZE} bytes long, got {len(nonce)}")
    return AESGCM(_check_key(key)).encrypt(bytes(nonce), data, aad)
