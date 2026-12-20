"""XOR: the building block of stream ciphers and of every mode below."""

from __future__ import annotations

from itertools import cycle


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """XOR two byte strings of equal length."""
    if len(a) != len(b):
        raise ValueError("inputs must have the same length")
    return bytes(x ^ y for x, y in zip(a, b))


def repeating_key_xor(data: bytes, key: bytes) -> bytes:
    """'Vigenere with XOR'. Encrypting twice with the same key gives the input back."""
    if not key:
        raise ValueError("key must not be empty")
    return bytes(d ^ k for d, k in zip(data, cycle(key)))


def demo() -> None:
    p = b"ATTACK AT DAWN"
    k = b"KEY"
    c = repeating_key_xor(p, k)
    print("plaintext :", p)
    print("ciphertext:", c.hex())
    print("decrypted :", repeating_key_xor(c, k))
    print("Rule: (p XOR k) XOR k = p, and p XOR p = 0 - this is why key reuse is dangerous.")
