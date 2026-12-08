"""CBC mode and PKCS#7 padding written by hand (NIST SP 800-38A, §6.2).

WARNING - EDUCATIONAL CODE. It is not constant-time, it is slow and it has
not been reviewed for side channels. Never use it in production; use
:class:`aes_compare.AesGcm` or :class:`aes_compare.AesCbcHmac` instead.

Only the raw AES block function (one 16-byte block in, one block out) comes
from pyca/cryptography. The chaining and the padding are written here::

    Encryption:  C_0 = IV,  C_i = E_K(P_i XOR C_{i-1})
    Decryption:             P_i = D_K(C_i) XOR C_{i-1}

The test suite checks this module against the NIST SP 800-38A vectors and
against the library on random inputs.
"""

from __future__ import annotations

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

__all__ = [
    "BLOCK_SIZE",
    "AesBlock",
    "cbc_decrypt",
    "cbc_encrypt",
    "pkcs7_pad",
    "pkcs7_unpad",
    "xor_bytes",
]

BLOCK_SIZE = 16


class AesBlock:
    """The raw AES block function E_K / D_K, applied to exactly one 16-byte block per call.

    ``modes.ECB()`` is used here ONLY as the single-block AES primitive: every
    call processes exactly one block, so no ECB "mode of operation" (and none
    of its weaknesses on multi-block data) is involved. The modes are built on
    top of this primitive in this package.
    """

    def __init__(self, key: bytes) -> None:
        if len(key) not in (16, 24, 32):
            raise ValueError(f"AES key must be 16, 24 or 32 bytes long, got {len(key)}")
        # ECB = the single-block AES primitive only (one block per call, never a mode).
        cipher = Cipher(algorithms.AES(bytes(key)), modes.ECB())
        self._encryptor = cipher.encryptor()
        self._decryptor = cipher.decryptor()

    def encrypt(self, block: bytes) -> bytes:
        """Return E_K(block) for one 16-byte block."""
        if len(block) != BLOCK_SIZE:
            raise ValueError("the AES block function takes exactly 16 bytes")
        return self._encryptor.update(bytes(block))

    def decrypt(self, block: bytes) -> bytes:
        """Return D_K(block) for one 16-byte block."""
        if len(block) != BLOCK_SIZE:
            raise ValueError("the AES block function takes exactly 16 bytes")
        return self._decryptor.update(bytes(block))


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """XOR two byte strings of equal length."""
    if len(a) != len(b):
        raise ValueError("xor_bytes() needs inputs of equal length")
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


def pkcs7_pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Append PKCS#7 padding: n bytes of value n, where 1 <= n <= block_size.

    A message whose length is already a multiple of the block size gets a full
    extra block of padding, so the padding can always be removed unambiguously.
    """
    n = block_size - len(data) % block_size
    return bytes(data) + bytes([n]) * n


def pkcs7_unpad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Check and remove PKCS#7 padding.

    Every condition is validated: the length is a positive multiple of the
    block size, the pad value n is in 1..block_size and the last n bytes all
    equal n. Note the early exits: whether (and how quickly) this function
    fails is exactly the signal a padding oracle attack exploits
    (``demos/padding_oracle.py``).

    Raises:
        ValueError: if the padding is malformed.
    """
    if not data or len(data) % block_size:
        raise ValueError("padded data must be a positive multiple of the block size")
    n = data[-1]
    if not 1 <= n <= block_size:
        raise ValueError("invalid padding")
    if data[-n:] != bytes([n]) * n:
        raise ValueError("invalid padding")
    return bytes(data[:-n])


def cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes, pad: bool = True) -> bytes:
    """Encrypt with CBC: C_0 = IV, C_i = E_K(P_i XOR C_{i-1}). Returns the ciphertext (no IV).

    Args:
        key: 16, 24 or 32 bytes.
        iv: 16 bytes; must be unpredictable and fresh for every message.
        plaintext: the message.
        pad: apply PKCS#7 padding; with ``pad=False`` the plaintext must be a
            multiple of 16 bytes.
    """
    if len(iv) != BLOCK_SIZE:
        raise ValueError("the IV must be 16 bytes long")
    data = pkcs7_pad(plaintext) if pad else bytes(plaintext)
    if len(data) % BLOCK_SIZE:
        raise ValueError("plaintext length must be a multiple of 16 bytes when pad=False")
    aes = AesBlock(key)
    previous = bytes(iv)
    out = bytearray()
    for i in range(0, len(data), BLOCK_SIZE):
        previous = aes.encrypt(xor_bytes(data[i : i + BLOCK_SIZE], previous))
        out += previous
    return bytes(out)


def cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes, unpad: bool = True) -> bytes:
    """Decrypt with CBC: P_i = D_K(C_i) XOR C_{i-1}. The inverse of :func:`cbc_encrypt`.

    Raises:
        ValueError: if a length is invalid or, with ``unpad=True``, the padding is malformed.
    """
    if len(iv) != BLOCK_SIZE:
        raise ValueError("the IV must be 16 bytes long")
    if len(ciphertext) % BLOCK_SIZE:
        raise ValueError("ciphertext length must be a multiple of 16 bytes")
    aes = AesBlock(key)
    previous = bytes(iv)
    out = bytearray()
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        block = bytes(ciphertext[i : i + BLOCK_SIZE])
        out += xor_bytes(aes.decrypt(block), previous)
        previous = block
    return pkcs7_unpad(bytes(out)) if unpad else bytes(out)
