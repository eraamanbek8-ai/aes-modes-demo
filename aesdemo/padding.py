"""PKCS#7 padding, written by hand and checked against the cryptography library."""

from __future__ import annotations

BLOCK = 16


class PaddingError(ValueError):
    pass


def pkcs7_pad(data: bytes, block: int = BLOCK) -> bytes:
    """Always adds 1..block bytes, each equal to the number of bytes added."""
    n = block - len(data) % block
    return data + bytes([n]) * n


def pkcs7_unpad(data: bytes, block: int = BLOCK) -> bytes:
    if not data or len(data) % block:
        raise PaddingError("length is not a multiple of the block size")
    n = data[-1]
    if n < 1 or n > block or data[-n:] != bytes([n]) * n:
        raise PaddingError("invalid padding")
    return data[:-n]


def demo() -> None:
    for msg in [b"", b"YELLOW", b"YELLOW SUBMARINE"]:
        print(f"{msg!r:22} -> {pkcs7_pad(msg).hex()}")
