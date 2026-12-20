"""Why a CTR nonce must never be reused with the same key.

CTR turns AES into a keystream: c = p XOR keystream(key, nonce).
With the same key and nonce twice: c1 XOR c2 = p1 XOR p2 - the key cancels out.
If the attacker knows (or guesses) p1, they get p2 without the key.
"""

from __future__ import annotations

import os

from .modes import ctr_encrypt
from .xor_basics import xor_bytes


def recover_with_known_plaintext(c1: bytes, c2: bytes, known_p1: bytes) -> bytes:
    n = min(len(c1), len(c2), len(known_p1))
    return xor_bytes(xor_bytes(c1[:n], c2[:n]), known_p1[:n])


def demo() -> None:
    key, nonce = os.urandom(16), os.urandom(16)
    p1 = b"Transfer 100 KZT to Aigerim, ref 2024-04"
    p2 = b"Meeting moved to 15:00, bring the report"
    c1 = ctr_encrypt(key, p1, nonce)[16:]
    c2 = ctr_encrypt(key, p2, nonce)[16:]  # MISTAKE: same nonce
    print("Attacker knows p1 and sees c1, c2. Recovered p2:")
    print(" ", recover_with_known_plaintext(c1, c2, p1))
