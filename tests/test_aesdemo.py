import os

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import padding as lib_padding

from aesdemo import avalanche, ctr_nonce_reuse, feistel, modes, tampering
from aesdemo.padding import PaddingError, pkcs7_pad, pkcs7_unpad
from aesdemo.xor_basics import repeating_key_xor, xor_bytes

KEY = bytes(range(16))


def test_xor_is_its_own_inverse():
    p, k = b"hello world", b"k3y"
    assert repeating_key_xor(repeating_key_xor(p, k), k) == p
    assert xor_bytes(p, p) == bytes(len(p))


def test_feistel_round_trip_and_changes_data():
    block = b"0123456789ABCDEF"
    c = feistel.encrypt_block(block, b"key")
    assert c != block
    assert feistel.decrypt_block(c, b"key") == block


@pytest.mark.parametrize("length", [0, 1, 15, 16, 17, 31, 32])
def test_pkcs7_matches_library(length):
    data = os.urandom(length)
    padder = lib_padding.PKCS7(128).padder()
    assert pkcs7_pad(data) == padder.update(data) + padder.finalize()
    assert pkcs7_unpad(pkcs7_pad(data)) == data


@pytest.mark.parametrize("bad", [b"", b"A" * 15, b"A" * 15 + b"\x00", b"A" * 14 + b"\x01\x02"])
def test_pkcs7_rejects_bad_padding(bad):
    with pytest.raises(PaddingError):
        pkcs7_unpad(bad)


@pytest.mark.parametrize("enc, dec", [
    (modes.ecb_encrypt, modes.ecb_decrypt),
    (modes.cbc_encrypt, modes.cbc_decrypt),
    (modes.ctr_encrypt, modes.ctr_decrypt),
])
def test_modes_round_trip(enc, dec):
    msg = b"Spring floods in Kazakhstan, 2024."
    assert dec(KEY, enc(KEY, msg)) == msg


def test_ecb_leaks_repeated_blocks_but_cbc_does_not():
    msg = b"A" * 64
    assert modes.repeated_blocks(modes.ecb_encrypt(KEY, msg)) == 3
    assert modes.repeated_blocks(modes.cbc_encrypt(KEY, msg)[16:]) == 0


def test_aes_matches_fips197_vector():
    # FIPS-197 Appendix C.1 (AES-128)
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert avalanche.aes_block(key, pt).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"


def test_avalanche_is_close_to_half():
    counts = avalanche.avalanche(trials=300)
    assert 58 < sum(counts) / len(counts) < 70


def test_ctr_nonce_reuse_recovers_second_message():
    nonce = os.urandom(16)
    p1, p2 = b"known message here", b"secret message!!!!"
    c1 = modes.ctr_encrypt(KEY, p1, nonce)[16:]
    c2 = modes.ctr_encrypt(KEY, p2, nonce)[16:]
    assert ctr_nonce_reuse.recover_with_known_plaintext(c1, c2, p1) == p2


def test_ctr_bit_flip_succeeds_but_gcm_detects_it():
    msg = b"PAY amount=100 to=Aigerim"
    off = msg.index(b"100")
    forged = tampering.ctr_bit_flip(modes.ctr_encrypt(KEY, msg), off, b"100", b"900")
    assert modes.ctr_decrypt(KEY, forged) == b"PAY amount=900 to=Aigerim"

    sealed = bytearray(tampering.gcm_encrypt(KEY, msg, aad=b"hdr"))
    assert tampering.gcm_decrypt(KEY, bytes(sealed), aad=b"hdr") == msg
    sealed[12 + off] ^= 0x08
    with pytest.raises(InvalidTag):
        tampering.gcm_decrypt(KEY, bytes(sealed), aad=b"hdr")


def test_gcm_detects_changed_aad():
    sealed = tampering.gcm_encrypt(KEY, b"data", aad=b"v1")
    with pytest.raises(InvalidTag):
        tampering.gcm_decrypt(KEY, sealed, aad=b"v2")
