"""A toy Feistel network (the structure behind DES).

Each round: L, R  ->  R, L XOR F(R, round_key)
Decryption runs the same rounds with the keys in reverse order, so F
itself never has to be invertible. Here F is a truncated SHA-256 - fine
for a demo, but this cipher is NOT secure.
"""

from __future__ import annotations

import hashlib

from .xor_basics import xor_bytes

BLOCK = 16  # bytes; two halves of 8


def round_keys(key: bytes, rounds: int) -> list[bytes]:
    return [hashlib.sha256(key + bytes([i])).digest()[:8] for i in range(rounds)]


def f(half: bytes, round_key: bytes) -> bytes:
    return hashlib.sha256(half + round_key).digest()[:8]


def _run(block: bytes, keys: list[bytes]) -> bytes:
    if len(block) != BLOCK:
        raise ValueError(f"block must be {BLOCK} bytes")
    left, right = block[:8], block[8:]
    for k in keys:
        left, right = right, xor_bytes(left, f(right, k))
    return right + left  # final swap so decryption is the same procedure


def encrypt_block(block: bytes, key: bytes, rounds: int = 8) -> bytes:
    return _run(block, round_keys(key, rounds))


def decrypt_block(block: bytes, key: bytes, rounds: int = 8) -> bytes:
    return _run(block, list(reversed(round_keys(key, rounds))))


def demo() -> None:
    key = b"feistel-demo-key"
    p = b"SIXTEEN BYTE MSG"
    c = encrypt_block(p, key)
    print("plaintext :", p)
    print("ciphertext:", c.hex())
    print("decrypted :", decrypt_block(c, key))
