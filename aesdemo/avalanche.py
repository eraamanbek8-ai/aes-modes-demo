"""Avalanche effect: flip one input bit and about half of the AES output bits change."""

from __future__ import annotations

import os

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def aes_block(key: bytes, block: bytes) -> bytes:
    """Encrypt exactly one 16-byte block with raw AES (ECB on a single block)."""
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(block) + encryptor.finalize()


def flip_bit(data: bytes, bit: int) -> bytes:
    buf = bytearray(data)
    buf[bit // 8] ^= 1 << (7 - bit % 8)
    return bytes(buf)


def bit_difference(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def avalanche(trials: int = 200, seed_key: bytes | None = None) -> list[int]:
    """Changed output bits for `trials` random single-bit flips of the plaintext."""
    key = seed_key or os.urandom(16)
    counts = []
    for i in range(trials):
        p = os.urandom(16)
        counts.append(bit_difference(aes_block(key, p), aes_block(key, flip_bit(p, i % 128))))
    return counts


def demo() -> None:
    counts = avalanche()
    print(f"1 plaintext bit flipped -> on average {sum(counts) / len(counts):.1f} "
          f"of 128 ciphertext bits change (min {min(counts)}, max {max(counts)})")
