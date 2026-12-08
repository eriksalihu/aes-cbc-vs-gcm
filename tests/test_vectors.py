"""Official test vectors: NIST SP 800-38A F.2 (CBC) and McGrew & Viega test cases (GCM).

These tests check the library-backed wrappers. tests/test_educational.py
reuses the same vectors for the from-scratch implementations.
"""

import pytest

from aes_compare import AesCbc, AesGcm
from aes_compare.cbc import cbc_decrypt_with_iv, cbc_encrypt_with_iv
from aes_compare.gcm import gcm_encrypt_with_nonce

h = bytes.fromhex

# --- NIST SP 800-38A, Appendix F.2 (raw CBC, no padding) ---------------------------------
CBC_IV = h("000102030405060708090a0b0c0d0e0f")
CBC_P = h(
    "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"
)
CBC_VECTORS = [
    pytest.param(
        h("2b7e151628aed2a6abf7158809cf4f3c"),
        h(
            "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
            "73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7"
        ),
        id="F.2.1-CBC-AES128",
    ),
    pytest.param(
        h("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"),
        h(
            "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"
            "39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b"
        ),
        id="F.2.5-CBC-AES256",
    ),
]

# --- McGrew & Viega, "The Galois/Counter Mode of Operation (GCM)": (K, IV, P, A, C, T) ----
K_ZERO_128, K_ZERO_256 = bytes(16), bytes(32)
K_128 = h("feffe9928665731c6d6a8f9467308308")
K_256 = h("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
IV_ZERO, IV_CAFE = bytes(12), h("cafebabefacedbaddecaf888")
P_64 = h(
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
    "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"
)
P_60 = h(
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
    "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
)
A_20 = h("feedfacedeadbeeffeedfacedeadbeefabaddad2")

GCM_VECTORS = [
    pytest.param(
        K_ZERO_128, IV_ZERO, b"", b"", b"", h("58e2fccefa7e3061367f1d57a4e7455a"), id="TC1"
    ),
    pytest.param(
        K_ZERO_128,
        IV_ZERO,
        bytes(16),
        b"",
        h("0388dace60b6a392f328c2b971b2fe78"),
        h("ab6e47d42cec13bdf53a67b21257bddf"),
        id="TC2",
    ),
    pytest.param(
        K_128,
        IV_CAFE,
        P_64,
        b"",
        h(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
            "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985"
        ),
        h("4d5c2af327cd64a62cf35abd2ba6fab4"),
        id="TC3",
    ),
    pytest.param(
        K_128,
        IV_CAFE,
        P_60,
        A_20,
        h(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
            "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
        ),
        h("5bc94fbc3221a5db94fae95ae7121a47"),
        id="TC4",
    ),
    pytest.param(
        K_ZERO_256, IV_ZERO, b"", b"", b"", h("530f8afbc74536b9a963b4f1c4cb738b"), id="TC13"
    ),
    pytest.param(
        K_ZERO_256,
        IV_ZERO,
        bytes(16),
        b"",
        h("cea7403d4d606b6e074ec5d3baf39d18"),
        h("d0d1c8a799996bf0265b98b5d48ab919"),
        id="TC14",
    ),
    pytest.param(
        K_256,
        IV_CAFE,
        P_64,
        b"",
        h(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
            "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad"
        ),
        h("b094dac5d93471bdec1a502270e3cc6c"),
        id="TC15",
    ),
    pytest.param(
        K_256,
        IV_CAFE,
        P_60,
        A_20,
        h(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
            "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
        ),
        h("76fc6ece0f4e1768cddf8853bb2d551b"),
        id="TC16",
    ),
]


# --- CBC: library wrappers -----------------------------------------------------------------
@pytest.mark.parametrize(("key", "ciphertext"), CBC_VECTORS)
def test_cbc_raw_encrypt(key, ciphertext):
    assert cbc_encrypt_with_iv(key, CBC_IV, CBC_P, pad=False) == ciphertext


@pytest.mark.parametrize(("key", "ciphertext"), CBC_VECTORS)
def test_cbc_raw_decrypt(key, ciphertext):
    assert cbc_decrypt_with_iv(key, CBC_IV, ciphertext, unpad=False) == CBC_P


@pytest.mark.parametrize(("key", "ciphertext"), CBC_VECTORS)
def test_cbc_pkcs7_adds_one_block_and_keeps_prefix(key, ciphertext):
    padded = cbc_encrypt_with_iv(key, CBC_IV, CBC_P)
    assert len(padded) == 80
    assert padded[:64] == ciphertext


@pytest.mark.parametrize(("key", "ciphertext"), CBC_VECTORS)
def test_cbc_scheme_decrypts_vector(key, ciphertext):
    padded = cbc_encrypt_with_iv(key, CBC_IV, CBC_P)
    assert AesCbc(key).decrypt(CBC_IV + padded) == CBC_P


# --- GCM: library wrappers -----------------------------------------------------------------
@pytest.mark.parametrize(("key", "iv", "plaintext", "aad", "ciphertext", "tag"), GCM_VECTORS)
def test_gcm_encrypt(key, iv, plaintext, aad, ciphertext, tag):
    assert gcm_encrypt_with_nonce(key, iv, plaintext, aad) == ciphertext + tag


@pytest.mark.parametrize(("key", "iv", "plaintext", "aad", "ciphertext", "tag"), GCM_VECTORS)
def test_gcm_scheme_decrypts_vector(key, iv, plaintext, aad, ciphertext, tag):
    assert AesGcm(key).decrypt(iv + ciphertext + tag, aad) == plaintext
