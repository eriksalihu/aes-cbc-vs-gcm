"""The from-scratch CBC and GCM modes: official vectors, agreement with the library, edge cases."""

import random

import pytest
from cryptography.exceptions import InvalidTag
from test_vectors import CBC_IV, CBC_P, CBC_VECTORS, GCM_VECTORS

from aes_compare.cbc import cbc_decrypt_with_iv, cbc_encrypt_with_iv
from aes_compare.educational import cbc_scratch, gcm_scratch
from aes_compare.gcm import gcm_encrypt_with_nonce

RANDOM_CASES = 128  # at least 100, as required


def _case(i: int):
    """Deterministic pseudo-random inputs for case *i* (test data, not real keys)."""
    rng = random.Random(f"aes-compare-{i}")
    key = rng.randbytes(rng.choice([16, 24, 32]))
    iv, nonce = rng.randbytes(16), rng.randbytes(12)
    plaintext, aad = rng.randbytes(rng.randint(0, 100)), rng.randbytes(rng.randint(0, 40))
    return key, iv, nonce, plaintext, aad


@pytest.mark.parametrize(("key", "ciphertext"), CBC_VECTORS)
def test_cbc_scratch_matches_vectors_and_library(key, ciphertext):
    assert cbc_scratch.cbc_encrypt(key, CBC_IV, CBC_P, pad=False) == ciphertext
    assert cbc_scratch.cbc_decrypt(key, CBC_IV, ciphertext, unpad=False) == CBC_P
    padded = cbc_scratch.cbc_encrypt(key, CBC_IV, CBC_P)
    assert len(padded) == 80 and padded[:64] == ciphertext
    assert padded == cbc_encrypt_with_iv(key, CBC_IV, CBC_P)
    assert cbc_scratch.cbc_decrypt(key, CBC_IV, padded) == CBC_P


@pytest.mark.parametrize(("key", "iv", "plaintext", "aad", "ciphertext", "tag"), GCM_VECTORS)
def test_gcm_scratch_matches_vectors_and_library(key, iv, plaintext, aad, ciphertext, tag):
    assert gcm_scratch.gcm_encrypt(key, iv, plaintext, aad) == (ciphertext, tag)
    assert gcm_scratch.gcm_decrypt(key, iv, ciphertext, tag, aad) == plaintext
    assert gcm_encrypt_with_nonce(key, iv, plaintext, aad) == ciphertext + tag


@pytest.mark.parametrize("i", range(RANDOM_CASES))
def test_cbc_scratch_equals_library_random(i):
    key, iv, _, plaintext, _ = _case(i)
    ciphertext = cbc_scratch.cbc_encrypt(key, iv, plaintext)
    assert ciphertext == cbc_encrypt_with_iv(key, iv, plaintext)
    assert cbc_scratch.cbc_decrypt(key, iv, ciphertext) == plaintext
    assert cbc_decrypt_with_iv(key, iv, ciphertext) == plaintext


@pytest.mark.parametrize("i", range(RANDOM_CASES))
def test_gcm_scratch_equals_library_random(i):
    key, _, nonce, plaintext, aad = _case(i)
    ciphertext, tag = gcm_scratch.gcm_encrypt(key, nonce, plaintext, aad)
    assert ciphertext + tag == gcm_encrypt_with_nonce(key, nonce, plaintext, aad)
    assert gcm_scratch.gcm_decrypt(key, nonce, ciphertext, tag, aad) == plaintext


def test_gcm_scratch_rejects_modified_tag_ciphertext_and_aad():
    key, _, nonce, _, _ = _case(0)
    plaintext, aad = b"educational GCM must verify before decrypting", b"header"
    ciphertext, tag = gcm_scratch.gcm_encrypt(key, nonce, plaintext, aad)
    for i in range(len(tag)):
        bad_tag = bytearray(tag)
        bad_tag[i] ^= 0x80
        with pytest.raises(InvalidTag):
            gcm_scratch.gcm_decrypt(key, nonce, ciphertext, bytes(bad_tag), aad)
    bad_ct = bytearray(ciphertext)
    bad_ct[0] ^= 0x01
    with pytest.raises(InvalidTag):
        gcm_scratch.gcm_decrypt(key, nonce, bytes(bad_ct), tag, aad)
    with pytest.raises(InvalidTag):
        gcm_scratch.gcm_decrypt(key, nonce, ciphertext, tag, b"other header")
    with pytest.raises(InvalidTag):
        gcm_scratch.gcm_decrypt(key, nonce, ciphertext, tag[:12], aad)


def test_gcm_scratch_requires_96_bit_iv():
    with pytest.raises(ValueError):
        gcm_scratch.gcm_encrypt(bytes(16), bytes(16), b"data")


def test_gf_mult_field_properties():
    mul = gcm_scratch.gf_mult
    one = 1 << 127  # leftmost bit = coefficient of x^0 in GCM's bit order
    rng = random.Random(7)
    for _ in range(20):
        a, b, c = (rng.getrandbits(128) for _ in range(3))
        assert mul(a, one) == a == mul(one, a)
        assert mul(a, b) == mul(b, a)
        assert mul(a ^ b, c) == mul(a, c) ^ mul(b, c)
        assert mul(a, 0) == 0


def test_inc32_wraps_only_the_last_32_bits():
    prefix = bytes(11) + b"\x01"
    assert gcm_scratch.inc32(prefix + b"\xff\xff\xff\xff") == prefix + bytes(4)
    assert gcm_scratch.inc32(bytes(15) + b"\x01") == bytes(15) + b"\x02"


@pytest.mark.parametrize("length", range(0, 33))
def test_pkcs7_round_trip(length):
    data = bytes(range(length))
    padded = cbc_scratch.pkcs7_pad(data)
    assert len(padded) % 16 == 0 and 1 <= len(padded) - length <= 16
    assert cbc_scratch.pkcs7_unpad(padded) == data


@pytest.mark.parametrize(
    "bad",
    [
        b"",
        b"A" * 15,
        b"A" * 15 + b"\x00",
        b"A" * 15 + b"\x11",
        b"A" * 14 + b"\x03\x02",
        b"A" * 13 + b"\x03\x01\x03",
        b"\x10" * 15 + b"\x11",
    ],
)
def test_pkcs7_unpad_rejects_malformed_padding(bad):
    with pytest.raises(ValueError):
        cbc_scratch.pkcs7_unpad(bad)


def test_aes_block_rejects_wrong_sizes():
    with pytest.raises(ValueError):
        cbc_scratch.AesBlock(bytes(10))
    block = cbc_scratch.AesBlock(bytes(16))
    with pytest.raises(ValueError):
        block.encrypt(bytes(15))
    assert block.decrypt(block.encrypt(bytes(16))) == bytes(16)
