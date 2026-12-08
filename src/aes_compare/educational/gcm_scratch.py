"""AES-GCM written by hand: GCTR plus GHASH over GF(2^128), following NIST SP 800-38D.

WARNING - EDUCATIONAL CODE. It is not constant-time (the GF(2^128)
multiplication branches on secret bits), it is slow and it supports only
96-bit IVs. Never use it in production; use :class:`aes_compare.AesGcm`.

Only the raw AES block function comes from pyca/cryptography (see
:class:`~aes_compare.educational.cbc_scratch.AesBlock`). Everything else
follows SP 800-38D, Algorithm 4 (encryption) and Algorithm 5 (decryption)::

    H  = E_K(0^128)                                        hash subkey
    J0 = IV ‖ 0x00000001                                   pre-counter block
    C  = GCTR_K(inc32(J0), P)                              CTR-mode encryption
    S  = GHASH_H(A ‖ 0^v ‖ C ‖ 0^u ‖ [8·len(A)]64 ‖ [8·len(C)]64)
    T  = GCTR_K(J0, S)                                     128-bit tag

The test suite checks this module against the McGrew & Viega test cases and
against the library on random inputs.
"""

from __future__ import annotations

import hmac

from cryptography.exceptions import InvalidTag

from .cbc_scratch import BLOCK_SIZE, AesBlock, xor_bytes

__all__ = [
    "IV_SIZE",
    "R",
    "TAG_SIZE",
    "gcm_decrypt",
    "gcm_encrypt",
    "gctr",
    "gf_mult",
    "ghash",
    "inc32",
]

IV_SIZE = 12  # only 96-bit IVs are supported here
TAG_SIZE = 16

R = 0xE1 << 120
"""Reduction constant R = 11100001 ‖ 0^120 (SP 800-38D, §6.3)."""


def gf_mult(x: int, y: int) -> int:
    """Multiply two elements of GF(2^128) as GCM defines it (SP 800-38D, Algorithm 1).

    Blocks are read as big-endian integers, so bit 127 of the integer is the
    leftmost bit of the block, which GCM treats as the coefficient of x^0.
    The loop walks the bits of *x* from left to right. *v* starts as *y* and
    is multiplied by x at every step: a right shift moves every coefficient
    to the next power of x, and when a coefficient falls off the end, R
    reduces modulo x^128 + x^7 + x^2 + x + 1.
    """
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ R if v & 1 else v >> 1
    return z


def ghash(h: int, data: bytes) -> int:
    """GHASH_H(X): Y_0 = 0 and Y_i = (Y_{i-1} XOR X_i) • H for each 16-byte block X_i."""
    if len(data) % BLOCK_SIZE:
        raise ValueError("GHASH input must be a multiple of 16 bytes")
    y = 0
    for i in range(0, len(data), BLOCK_SIZE):
        y = gf_mult(y ^ int.from_bytes(data[i : i + BLOCK_SIZE], "big"), h)
    return y


def inc32(block: bytes) -> bytes:
    """Increment the rightmost 32 bits of a 16-byte block, modulo 2^32."""
    counter = (int.from_bytes(block[12:], "big") + 1) % (1 << 32)
    return bytes(block[:12]) + counter.to_bytes(4, "big")


def gctr(aes: AesBlock, icb: bytes, data: bytes) -> bytes:
    """GCTR_K(ICB, X): XOR each 16-byte chunk of X with E_K(CB_i).

    CB_1 = ICB and CB_{i+1} = inc32(CB_i). The last chunk may be partial; it
    uses only the leading bytes of its keystream block.
    """
    out = bytearray()
    counter_block = bytes(icb)
    for i in range(0, len(data), BLOCK_SIZE):
        chunk = data[i : i + BLOCK_SIZE]
        keystream = aes.encrypt(counter_block)
        out += xor_bytes(chunk, keystream[: len(chunk)])
        counter_block = inc32(counter_block)
    return bytes(out)


def _zero_pad(data: bytes) -> bytes:
    """Append zero bytes up to the next multiple of 16 (the 0^v and 0^u in the spec)."""
    return data + bytes(-len(data) % BLOCK_SIZE)


def _setup(key: bytes, iv: bytes) -> tuple[AesBlock, int, bytes]:
    """Return the block cipher, the hash subkey H = E_K(0^128) and J0 = IV ‖ 0x00000001."""
    if len(iv) != IV_SIZE:
        raise ValueError("this educational implementation supports only 96-bit (12-byte) IVs")
    aes = AesBlock(key)
    h = int.from_bytes(aes.encrypt(bytes(BLOCK_SIZE)), "big")
    j0 = bytes(iv) + b"\x00\x00\x00\x01"
    return aes, h, j0


def _tag(aes: AesBlock, h: int, j0: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    """T = GCTR_K(J0, GHASH_H(A ‖ 0^v ‖ C ‖ 0^u ‖ [8·len(A)]64 ‖ [8·len(C)]64))."""
    lengths = (8 * len(aad)).to_bytes(8, "big") + (8 * len(ciphertext)).to_bytes(8, "big")
    s = ghash(h, _zero_pad(aad) + _zero_pad(ciphertext) + lengths)
    return gctr(aes, j0, s.to_bytes(BLOCK_SIZE, "big"))


def gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    """Authenticated encryption (SP 800-38D, Algorithm 4). Returns ``(ciphertext, tag)``."""
    aes, h, j0 = _setup(key, iv)
    ciphertext = gctr(aes, inc32(j0), bytes(plaintext))
    return ciphertext, _tag(aes, h, j0, bytes(aad), ciphertext)


def gcm_decrypt(key: bytes, iv: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    """Authenticated decryption (SP 800-38D, Algorithm 5).

    The tag is recomputed and compared with :func:`hmac.compare_digest`
    **before** any plaintext is produced.

    Raises:
        cryptography.exceptions.InvalidTag: if the tag does not match.
    """
    aes, h, j0 = _setup(key, iv)
    expected = _tag(aes, h, j0, bytes(aad), bytes(ciphertext))
    if not hmac.compare_digest(expected, bytes(tag)):
        raise InvalidTag()
    return gctr(aes, inc32(j0), bytes(ciphertext))
