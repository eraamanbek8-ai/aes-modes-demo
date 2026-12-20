"""Encryption is not integrity: bit-flipping CTR versus authenticated AES-GCM."""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .modes import ctr_decrypt, ctr_encrypt
from .xor_basics import xor_bytes


def ctr_bit_flip(data: bytes, offset: int, old: bytes, new: bytes) -> bytes:
    """Change known plaintext `old` at `offset` into `new` without the key.

    `data` is nonce || ciphertext as returned by ctr_encrypt.
    """
    if len(old) != len(new):
        raise ValueError("old and new must have the same length")
    start = 16 + offset
    chunk = data[start:start + len(old)]
    patched = xor_bytes(chunk, xor_bytes(old, new))
    return data[:start] + patched + data[start + len(old):]


def gcm_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"",
                nonce: bytes | None = None) -> bytes:
    """Returns nonce || ciphertext || 16-byte tag."""
    if nonce is None:
        nonce = os.urandom(12)  # 96-bit nonce, never reuse with the same key
    if len(nonce) != 12:
        raise ValueError("GCM nonce must be 12 bytes")
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def gcm_decrypt(key: bytes, data: bytes, aad: bytes = b"") -> bytes:
    """Raises cryptography.exceptions.InvalidTag if anything was changed."""
    if len(data) < 28:
        raise ValueError("GCM data must be at least a 12-byte nonce plus a 16-byte tag")
    return AESGCM(key).decrypt(data[:12], data[12:], aad)


def demo() -> None:
    key = AESGCM.generate_key(bit_length=128)
    msg = b"PAY amount=100 to=Aigerim"
    offset = msg.index(b"100")

    forged = ctr_bit_flip(ctr_encrypt(key, msg), offset, b"100", b"900")
    print("CTR, attacker flipped bits ->", ctr_decrypt(key, forged), "(accepted!)")

    sealed = bytearray(gcm_encrypt(key, msg, aad=b"header-v1"))
    sealed[12 + offset] ^= ord("1") ^ ord("9")  # same trick on GCM
    try:
        gcm_decrypt(key, bytes(sealed), aad=b"header-v1")
        print("GCM accepted the change (this should not happen)")
    except InvalidTag:
        print("GCM, same bit flip        -> InvalidTag, message rejected")
