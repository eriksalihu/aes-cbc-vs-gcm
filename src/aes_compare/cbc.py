"""AES-CBC and AES-CBC + HMAC-SHA256 (Encrypt-then-MAC), built on pyca/cryptography.

Two schemes live in this module:

* :class:`AesCbc` - CBC with PKCS#7 padding. It provides confidentiality only:
  it is malleable and, whenever decryption errors are observable, it is
  vulnerable to padding oracle attacks. It is here for comparison and for the
  educational demos.
* :class:`AesCbcHmac` - CBC followed by HMAC-SHA256 over the associated data,
  the IV and the ciphertext. This is Encrypt-then-MAC, the generic composition
  that Bellare & Namprempre (ASIACRYPT 2000) showed to be secure. RFC 7518
  §5.2 (AES_CBC_HMAC_SHA2) standardises a close relative of it.

Blob formats::

    AesCbc     : iv(16) ‖ ciphertext
    AesCbcHmac : iv(16) ‖ ciphertext ‖ tag(32)

The ``*_with_iv`` helpers at the end of the module take an explicit IV. They
exist for test vectors and demos only - never use them in applications.
"""

from __future__ import annotations

import hmac
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

__all__ = [
    "BLOCK_SIZE",
    "IV_SIZE",
    "TAG_SIZE",
    "AesCbc",
    "AesCbcHmac",
    "cbc_decrypt_with_iv",
    "cbc_encrypt_with_iv",
]

BLOCK_SIZE = 16  # AES block size in bytes
IV_SIZE = 16  # a CBC IV is one block
TAG_SIZE = 32  # full HMAC-SHA256 output, not truncated
KEY_SIZES = (16, 24, 32)  # AES-128, AES-192, AES-256

_HKDF_INFO_ENC = b"aes-compare/v1 AES-CBC-HMAC-SHA256 encryption key"
_HKDF_INFO_MAC = b"aes-compare/v1 AES-CBC-HMAC-SHA256 MAC key"


def _check_key(key: bytes) -> bytes:
    """Return *key* as ``bytes`` after checking that it is a valid AES key."""
    if not isinstance(key, (bytes, bytearray, memoryview)):
        raise TypeError("key must be a bytes-like object")
    key = bytes(key)
    if len(key) not in KEY_SIZES:
        raise ValueError(f"AES key must be 16, 24 or 32 bytes long, got {len(key)}")
    return key


def _check_iv(iv: bytes) -> bytes:
    """Return *iv* as ``bytes`` after checking that it is exactly one block long."""
    iv = bytes(iv)
    if len(iv) != IV_SIZE:
        raise ValueError(f"CBC IV must be {IV_SIZE} bytes long, got {len(iv)}")
    return iv


def _reject_aad(aad: bytes) -> None:
    """Plain CBC has no way to authenticate associated data, so refuse it loudly."""
    if aad:
        raise ValueError("AES-CBC cannot authenticate associated data; use AesCbcHmac or AesGcm")


def _hkdf_sha256(key: bytes, length: int, info: bytes) -> bytes:
    """Derive *length* bytes from *key* with HKDF-SHA256 (no salt, purpose-specific *info*)."""
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(key)


def _encrypt(algorithm: algorithms.AES, iv: bytes, data: bytes, *, pad: bool) -> list[bytes]:
    """CBC-encrypt *data* and return the ciphertext as a list of chunks.

    With ``pad=True`` only the final partial block goes through the PKCS#7
    padder. PKCS#7 depends only on ``len(data) % 16``, so the ciphertext is
    identical to padding the whole message, but a large message is not copied
    first. Returning chunks lets the caller join IV, ciphertext and tag with a
    single copy.
    """
    # Deliberately unauthenticated: AesCbc is the comparison baseline; AesCbcHmac adds the MAC.
    # nosemgrep: crypto-mode-without-authentication
    encryptor = Cipher(algorithm, modes.CBC(iv)).encryptor()
    if not pad:
        if len(data) % BLOCK_SIZE:
            raise ValueError("data length must be a multiple of 16 bytes when pad=False")
        return [encryptor.update(data), encryptor.finalize()]
    view = memoryview(data)
    split = len(data) - len(data) % BLOCK_SIZE
    padder = padding.PKCS7(BLOCK_SIZE * 8).padder()
    last_block = padder.update(bytes(view[split:])) + padder.finalize()
    return [encryptor.update(view[:split]), encryptor.update(last_block), encryptor.finalize()]


def _decrypt(algorithm: algorithms.AES, iv: bytes, ciphertext: bytes, *, unpad: bool) -> bytes:
    """CBC-decrypt *ciphertext*; with ``unpad=True`` also check and strip the PKCS#7 padding.

    Raises:
        ValueError: if the ciphertext length is invalid or the padding is malformed.
    """
    if len(ciphertext) % BLOCK_SIZE or (unpad and not len(ciphertext)):
        raise ValueError("ciphertext length must be a positive multiple of 16 bytes")
    # nosemgrep: crypto-mode-without-authentication (the MAC, if any, is verified by the caller)
    decryptor = Cipher(algorithm, modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    if not unpad:
        return padded
    unpadder = padding.PKCS7(BLOCK_SIZE * 8).unpadder()
    last_block = unpadder.update(padded[-BLOCK_SIZE:]) + unpadder.finalize()
    return padded[: len(padded) - BLOCK_SIZE + len(last_block)]


class AesCbc:
    """AES-CBC with PKCS#7 padding: confidentiality ONLY.

    .. warning::
       Never use CBC without a MAC. This scheme is **malleable**: flipping a
       bit of the IV flips the same bit of plaintext block 1, and flipping a
       bit of ciphertext block *i* garbles plaintext block *i* and flips the
       same bit of block *i + 1* (``demos/bit_flipping.py``). It is also
       **vulnerable to padding oracles**: if an attacker can tell a padding
       error apart from success, they can decrypt any message without the key
       (Vaudenay 2002, ``demos/padding_oracle.py``). Use :class:`AesCbcHmac`
       or :class:`~aes_compare.gcm.AesGcm` instead.

    Every message gets a fresh random 16-byte IV from :func:`os.urandom`.
    Blob format: ``iv(16) ‖ ciphertext``.

    Args:
        key: 16, 24 or 32 bytes (AES-128, AES-192 or AES-256).

    Raises:
        ValueError: if the key length is invalid.
    """

    def __init__(self, key: bytes) -> None:
        key = _check_key(key)
        self.key_bits = len(key) * 8
        self.name = f"AES-{self.key_bits}-CBC"
        self._algorithm = algorithms.AES(key)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(<{self.key_bits}-bit key>)"

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        """Encrypt *plaintext* under a fresh random IV and return ``iv ‖ ciphertext``.

        Raises:
            ValueError: if *aad* is non-empty, because CBC cannot authenticate it.
        """
        _reject_aad(aad)
        iv = os.urandom(IV_SIZE)
        return b"".join([iv, *_encrypt(self._algorithm, iv, plaintext, pad=True)])

    def decrypt(self, blob: bytes, aad: bytes = b"") -> bytes:
        """Decrypt ``iv ‖ ciphertext`` and strip the padding.

        Nothing is authenticated: tampered input either decrypts to corrupted
        plaintext or fails the padding check.

        Raises:
            ValueError: if *aad* is non-empty, the blob length is invalid or the
                padding is malformed.
        """
        _reject_aad(aad)
        if len(blob) < IV_SIZE + BLOCK_SIZE or (len(blob) - IV_SIZE) % BLOCK_SIZE:
            raise ValueError("invalid AES-CBC blob length")
        view = memoryview(blob)
        return _decrypt(self._algorithm, bytes(view[:IV_SIZE]), view[IV_SIZE:], unpad=True)

    def overhead(self, plaintext_len: int) -> int:
        """IV (16 bytes) plus PKCS#7 padding (1-16 bytes)."""
        return IV_SIZE + BLOCK_SIZE - plaintext_len % BLOCK_SIZE


class AesCbcHmac:
    """AES-CBC + HMAC-SHA256 in the Encrypt-then-MAC composition (authenticated encryption).

    * **Key separation.** ``enc_key`` (same length as *key*) and ``mac_key``
      (32 bytes) are derived from *key* with HKDF-SHA256 under two distinct
      ``info`` labels, so one key is never used for two purposes.
    * **Tag.** ``HMAC-SHA256(mac_key, len(aad) ‖ aad ‖ iv ‖ ciphertext)``, where
      ``len(aad)`` is 8 bytes big-endian. The length prefix makes the boundary
      between *aad* and the ciphertext unambiguous.
    * **Verify before decrypting.** :meth:`decrypt` checks the length, then
      compares tags with :func:`hmac.compare_digest` (constant time) **before**
      any decryption or unpadding, so tampered input never reaches the padding
      check and there is no padding oracle.

    RFC 7518 §5.2 (AES_CBC_HMAC_SHA2) is the standardised relative of this
    construction. Every message gets a fresh random IV from :func:`os.urandom`.
    Blob format: ``iv(16) ‖ ciphertext ‖ tag(32)``.

    Args:
        key: 16, 24 or 32 bytes (AES-128, AES-192 or AES-256).

    Raises:
        ValueError: if the key length is invalid.
    """

    def __init__(self, key: bytes) -> None:
        key = _check_key(key)
        self.key_bits = len(key) * 8
        self.name = f"AES-{self.key_bits}-CBC-HMAC-SHA256"
        self._algorithm = algorithms.AES(_hkdf_sha256(key, len(key), _HKDF_INFO_ENC))
        self._mac_key = _hkdf_sha256(key, TAG_SIZE, _HKDF_INFO_MAC)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(<{self.key_bits}-bit key>)"

    def _tag(self, aad: bytes, iv: bytes, ciphertext_chunks: list[bytes]) -> bytes:
        """HMAC-SHA256 over ``len(aad) ‖ aad ‖ iv ‖ ciphertext``, fed chunk by chunk (no copies)."""
        mac = hmac.new(self._mac_key, digestmod="sha256")
        mac.update(len(aad).to_bytes(8, "big"))
        mac.update(aad)
        mac.update(iv)
        for chunk in ciphertext_chunks:
            mac.update(chunk)
        return mac.digest()

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        """Encrypt *plaintext*, authenticate *aad* and return ``iv ‖ ciphertext ‖ tag``."""
        iv = os.urandom(IV_SIZE)
        chunks = _encrypt(self._algorithm, iv, plaintext, pad=True)
        tag = self._tag(aad, iv, chunks)
        return b"".join([iv, *chunks, tag])

    def decrypt(self, blob: bytes, aad: bytes = b"") -> bytes:
        """Verify the tag, then decrypt ``iv ‖ ciphertext ‖ tag``.

        Raises:
            cryptography.exceptions.InvalidTag: if the blob is malformed or was
                modified, or if *aad* or the key is wrong.
        """
        size = len(blob)
        if size < IV_SIZE + BLOCK_SIZE + TAG_SIZE or (size - IV_SIZE - TAG_SIZE) % BLOCK_SIZE:
            raise InvalidTag()
        view = memoryview(blob)
        iv = bytes(view[:IV_SIZE])
        ciphertext = view[IV_SIZE : size - TAG_SIZE]
        expected = self._tag(aad, iv, [ciphertext])
        if not hmac.compare_digest(expected, bytes(view[size - TAG_SIZE :])):
            raise InvalidTag()
        # Only authenticated ciphertext reaches decryption and the padding check.
        try:
            return _decrypt(self._algorithm, iv, ciphertext, unpad=True)
        except ValueError as exc:  # unreachable for blobs produced by encrypt()
            raise InvalidTag() from exc

    def overhead(self, plaintext_len: int) -> int:
        """IV (16 bytes) plus PKCS#7 padding (1-16 bytes) plus tag (32 bytes)."""
        return IV_SIZE + BLOCK_SIZE - plaintext_len % BLOCK_SIZE + TAG_SIZE


def cbc_encrypt_with_iv(key: bytes, iv: bytes, data: bytes, pad: bool = True) -> bytes:
    """AES-CBC encryption under a caller-chosen IV; returns the ciphertext only (no IV).

    .. warning::
       Tests/demos only - never use in applications. Hand-picked IVs invite
       reuse and predictability, and the output is not authenticated.

    Args:
        key: 16, 24 or 32 bytes.
        iv: 16 bytes.
        data: the plaintext.
        pad: apply PKCS#7 padding. With ``pad=False``, *data* must be a
            multiple of 16 bytes (raw CBC, as in NIST SP 800-38A, F.2).
    """
    return b"".join(_encrypt(algorithms.AES(_check_key(key)), _check_iv(iv), data, pad=pad))


def cbc_decrypt_with_iv(key: bytes, iv: bytes, data: bytes, unpad: bool = True) -> bytes:
    """AES-CBC decryption under an explicit IV; the inverse of :func:`cbc_encrypt_with_iv`.

    .. warning::
       Tests/demos only - never use in applications. Nothing is authenticated.

    Raises:
        ValueError: if the length is invalid or, with ``unpad=True``, the padding is malformed.
    """
    return _decrypt(algorithms.AES(_check_key(key)), _check_iv(iv), data, unpad=unpad)
