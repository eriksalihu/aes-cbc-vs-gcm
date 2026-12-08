"""Behaviour of the three library-backed schemes: round trips, IV/nonce freshness, tamper detection."""

import os

import pytest
from cryptography.exceptions import InvalidTag

from aes_compare import AesCbc, AesCbcHmac, AesGcm, Scheme, all_schemes

SCHEMES = [AesCbc, AesCbcHmac, AesGcm]
AUTHENTICATED = [AesCbcHmac, AesGcm]
KEY_SIZES = [16, 24, 32]
LENGTHS = [0, 1, 15, 16, 17, 31, 32, 1000, 65536]


def _flip(blob: bytes, index: int, mask: int = 0x01) -> bytes:
    out = bytearray(blob)
    out[index] ^= mask
    return bytes(out)


@pytest.mark.parametrize("length", LENGTHS)
@pytest.mark.parametrize("key_size", KEY_SIZES)
@pytest.mark.parametrize("cls", SCHEMES, ids=lambda c: c.__name__)
def test_round_trip(cls, key_size, length):
    scheme = cls(os.urandom(key_size))
    plaintext = os.urandom(length)
    blob = scheme.encrypt(plaintext)
    assert scheme.decrypt(blob) == plaintext
    assert len(blob) - length == scheme.overhead(length)


@pytest.mark.parametrize("aad_len", [1, 16, 100])
@pytest.mark.parametrize("length", [0, 17, 1000])
@pytest.mark.parametrize("cls", AUTHENTICATED, ids=lambda c: c.__name__)
def test_round_trip_with_aad(cls, length, aad_len):
    scheme = cls(os.urandom(32))
    plaintext, aad = os.urandom(length), os.urandom(aad_len)
    assert scheme.decrypt(scheme.encrypt(plaintext, aad), aad) == plaintext


@pytest.mark.parametrize("cls", SCHEMES, ids=lambda c: c.__name__)
def test_same_plaintext_encrypts_differently(cls):
    scheme = cls(os.urandom(32))
    plaintext = b"identical message" * 3
    first, second = scheme.encrypt(plaintext), scheme.encrypt(plaintext)
    assert first != second
    head = 12 if cls is AesGcm else 16
    assert first[:head] != second[:head]  # a fresh IV / nonce per message


def test_overhead_values():
    key = os.urandom(16)
    cbc, hmac_scheme, gcm = AesCbc(key), AesCbcHmac(key), AesGcm(key)
    assert [cbc.overhead(n) for n in (0, 1, 15, 16, 17)] == [32, 31, 17, 32, 31]
    assert [hmac_scheme.overhead(n) for n in (0, 1, 15, 16, 17)] == [64, 63, 49, 64, 63]
    assert [gcm.overhead(n) for n in (0, 1, 15, 16, 17)] == [28] * 5


@pytest.mark.parametrize("cls", AUTHENTICATED, ids=lambda c: c.__name__)
def test_wrong_key_is_rejected(cls):
    blob = cls(os.urandom(32)).encrypt(b"secret")
    with pytest.raises(InvalidTag):
        cls(os.urandom(32)).decrypt(blob)


@pytest.mark.parametrize("cls", AUTHENTICATED, ids=lambda c: c.__name__)
def test_wrong_aad_is_rejected(cls):
    scheme = cls(os.urandom(32))
    blob = scheme.encrypt(b"secret", b"header-1")
    with pytest.raises(InvalidTag):
        scheme.decrypt(blob, b"header-2")
    with pytest.raises(InvalidTag):
        scheme.decrypt(blob)


@pytest.mark.parametrize("cls", AUTHENTICATED, ids=lambda c: c.__name__)
def test_truncated_blob_is_rejected(cls):
    scheme = cls(os.urandom(32))
    blob = scheme.encrypt(b"x" * 40)
    for cut in (1, 15, 16, 17, 32, len(blob) - 1, len(blob)):
        with pytest.raises(InvalidTag):
            scheme.decrypt(blob[: len(blob) - cut])


@pytest.mark.parametrize("cls", AUTHENTICATED, ids=lambda c: c.__name__)
def test_extended_blob_is_rejected(cls):
    scheme = cls(os.urandom(32))
    blob = scheme.encrypt(b"x" * 40)
    for extra in (b"\x00", bytes(16)):
        with pytest.raises(InvalidTag):
            scheme.decrypt(blob + extra)


@pytest.mark.parametrize("cls", AUTHENTICATED, ids=lambda c: c.__name__)
def test_any_flipped_byte_is_rejected(cls):
    scheme = cls(os.urandom(32))
    aad = b"course=crypto"
    blob = scheme.encrypt(b"a message of moderate length!", aad)
    for index in range(len(blob)):
        with pytest.raises(InvalidTag):
            scheme.decrypt(_flip(blob, index), aad)


@pytest.mark.parametrize("bad_length", [0, 1, 8, 15, 17, 20, 23, 25, 31, 33, 48, 64])
@pytest.mark.parametrize("cls", SCHEMES, ids=lambda c: c.__name__)
def test_bad_key_length_raises_value_error(cls, bad_length):
    with pytest.raises(ValueError):
        cls(b"k" * bad_length)


@pytest.mark.parametrize("cls", SCHEMES, ids=lambda c: c.__name__)
def test_non_bytes_key_raises_type_error(cls):
    with pytest.raises(TypeError):
        cls("0123456789abcdef")


def test_cbc_rejects_aad():
    scheme = AesCbc(os.urandom(32))
    with pytest.raises(ValueError):
        scheme.encrypt(b"data", aad=b"header")
    blob = scheme.encrypt(b"data")
    with pytest.raises(ValueError):
        scheme.decrypt(blob, aad=b"header")


def test_cbc_rejects_bad_length():
    scheme = AesCbc(os.urandom(32))
    blob = scheme.encrypt(b"data")
    for bad in (b"", blob[:16], blob[:-1], blob + b"\x00"):
        with pytest.raises(ValueError):
            scheme.decrypt(bad)


def test_cbc_rejects_invalid_padding():
    from aes_compare.cbc import cbc_encrypt_with_iv

    key, iv = os.urandom(32), os.urandom(16)
    # A plaintext block ending in 0x00 can never be valid PKCS#7 padding.
    ciphertext = cbc_encrypt_with_iv(key, iv, b"A" * 15 + b"\x00", pad=False)
    with pytest.raises(ValueError):
        AesCbc(key).decrypt(iv + ciphertext)


def test_cbc_is_not_authenticated():
    scheme = AesCbc(os.urandom(32))
    blob = scheme.encrypt(b"pay 100 EUR to Alice")
    assert scheme.decrypt(_flip(blob, 0)) != b"pay 100 EUR to Alice"  # accepted, but corrupted


@pytest.mark.parametrize("key_bits", [128, 192, 256])
def test_all_schemes(key_bits):
    schemes = all_schemes(key_bits)
    assert [s.name for s in schemes] == [
        f"AES-{key_bits}-CBC",
        f"AES-{key_bits}-CBC-HMAC-SHA256",
        f"AES-{key_bits}-GCM",
    ]
    for scheme in schemes:
        assert isinstance(scheme, Scheme)
        assert scheme.decrypt(scheme.encrypt(b"hello")) == b"hello"


def test_all_schemes_rejects_bad_key_bits():
    with pytest.raises(ValueError):
        all_schemes(512)


def test_repr_does_not_leak_the_key():
    key = bytes(range(32))
    for cls in SCHEMES:
        text = repr(cls(key))
        assert key.hex() not in text and "256-bit" in text
