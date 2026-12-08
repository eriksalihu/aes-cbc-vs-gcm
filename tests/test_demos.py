"""Every attack succeeds against plain CBC and is detected by CBC-HMAC and GCM."""

from aes_compare.__main__ import main
from aes_compare.demos import bit_flipping, nonce_reuse, padding_oracle, tamper_matrix


def test_bit_flipping():
    result = bit_flipping.run()
    assert result["cbc"]["accepted"]
    assert result["cbc"]["forged_plaintext"] == b"role=admin__;uid=1042;course=crypto"
    prop = result["propagation"]
    assert prop["block1_bits_changed"] > 0
    expected_diff = bytearray(16)
    expected_diff[prop["flip_byte"]] = prop["flip_mask"]
    assert prop["block2_diff"] == bytes(expected_diff)
    assert result["cbc_hmac"]["detected"]
    assert result["gcm"]["detected"]


def test_padding_oracle_recovers_exact_plaintext():
    result = padding_oracle.run()
    assert result["cbc"]["success"]
    assert result["cbc"]["recovered"] == padding_oracle.SECRET
    assert result["cbc"]["queries"] > 0
    assert not result["cbc_hmac"]["success"]
    assert result["cbc_hmac"]["recovered_bytes"] == 0
    signal = result["signal"]
    assert signal["AES-256-CBC"] >= 1
    assert signal["AES-256-CBC-HMAC-SHA256"] == 0
    assert signal["AES-256-GCM"] == 0


def test_nonce_reuse():
    result = nonce_reuse.run()
    assert result["gcm"]["ciphertext_xor_equals_plaintext_xor"]
    assert result["gcm"]["success"]
    assert result["gcm"]["recovered"] == nonce_reuse.SECRET
    assert result["cbc"]["same_first_block_identical"] == 1
    assert result["cbc"]["different_first_block_identical"] == 0


def test_tamper_matrix():
    result = tamper_matrix.run(trials=1024)
    cbc = result["matrix"]["AES-256-CBC"]
    assert cbc["IV / nonce"] == tamper_matrix.ACCEPTED
    assert cbc["first ciphertext byte"] == tamper_matrix.ACCEPTED
    assert cbc["last ciphertext byte"] in (tamper_matrix.PADDING_ERROR, tamper_matrix.ACCEPTED)
    assert cbc["tag"] == tamper_matrix.NOT_APPLICABLE
    for name in ("AES-256-CBC-HMAC-SHA256", "AES-256-GCM"):
        assert set(result["matrix"][name].values()) == {tamper_matrix.DETECTED}
    assert result["padding_check"]["rate"] < 0.05
    assert result["markdown"].startswith("| Bit flipped in |")


def test_cli_runs_every_demo(capsys):
    assert main(["demo", "all"]) == 0
    out = capsys.readouterr().out
    for number in range(1, 5):
        assert f"Demo {number}" in out
