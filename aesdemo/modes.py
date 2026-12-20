"""AES in ECB, CBC and CTR mode, plus the classic 'ECB shows the picture' demo."""

from __future__ import annotations

import os
from pathlib import Path

import numpy as np
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .padding import pkcs7_pad, pkcs7_unpad


def _run(cipher: Cipher, data: bytes, encrypt: bool) -> bytes:
    ctx = cipher.encryptor() if encrypt else cipher.decryptor()
    return ctx.update(data) + ctx.finalize()


def ecb_encrypt(key: bytes, plaintext: bytes) -> bytes:
    return _run(Cipher(algorithms.AES(key), modes.ECB()), pkcs7_pad(plaintext), True)


def ecb_decrypt(key: bytes, ciphertext: bytes) -> bytes:
    return pkcs7_unpad(_run(Cipher(algorithms.AES(key), modes.ECB()), ciphertext, False))


def cbc_encrypt(key: bytes, plaintext: bytes, iv: bytes | None = None) -> bytes:
    """Returns IV || ciphertext. A fresh random IV for every message."""
    if iv is None:
        iv = os.urandom(16)
    if len(iv) != 16:
        raise ValueError("CBC IV must be 16 bytes")
    return iv + _run(Cipher(algorithms.AES(key), modes.CBC(iv)), pkcs7_pad(plaintext), True)


def cbc_decrypt(key: bytes, data: bytes) -> bytes:
    if len(data) < 32 or len(data) % 16 != 0:
        raise ValueError("CBC data must be a 16-byte IV plus a non-empty multiple of 16 bytes")
    iv, body = data[:16], data[16:]
    return pkcs7_unpad(_run(Cipher(algorithms.AES(key), modes.CBC(iv)), body, False))


def ctr_encrypt(key: bytes, plaintext: bytes, nonce: bytes | None = None) -> bytes:
    """Returns nonce || ciphertext. CTR is a stream cipher: no padding needed."""
    if nonce is None:
        nonce = os.urandom(16)
    if len(nonce) != 16:
        raise ValueError("CTR nonce must be 16 bytes")
    return nonce + _run(Cipher(algorithms.AES(key), modes.CTR(nonce)), plaintext, True)


def ctr_decrypt(key: bytes, data: bytes) -> bytes:
    if len(data) < 16:
        raise ValueError("CTR data must start with a 16-byte nonce")
    nonce, body = data[:16], data[16:]
    return _run(Cipher(algorithms.AES(key), modes.CTR(nonce)), body, False)


def repeated_blocks(ciphertext: bytes, block: int = 16) -> int:
    """How many 16-byte blocks are exact repeats of an earlier block."""
    blocks = [ciphertext[i:i + block] for i in range(0, len(ciphertext), block)]
    return len(blocks) - len(set(blocks))


def make_test_image(size: int = 256) -> np.ndarray:
    """A grayscale picture with large flat areas (like the famous 'ECB penguin')."""
    img = np.full((size, size), 230, dtype=np.uint8)
    yy, xx = np.mgrid[:size, :size]
    img[(yy - size * 0.4) ** 2 + (xx - size * 0.5) ** 2 < (size * 0.28) ** 2] = 40
    img[(yy > size * 0.7) & (yy < size * 0.9) & (xx > size * 0.2) & (xx < size * 0.8)] = 120
    img[(yy - size * 0.33) ** 2 + (xx - size * 0.4) ** 2 < (size * 0.05) ** 2] = 250
    img[(yy - size * 0.33) ** 2 + (xx - size * 0.6) ** 2 < (size * 0.05) ** 2] = 250
    return img


def encrypt_image(img: np.ndarray, mode: str, key: bytes) -> np.ndarray:
    raw = img.tobytes()  # 256*256 bytes = a multiple of 16, so no padding is needed
    if mode == "ECB":
        cipher = Cipher(algorithms.AES(key), modes.ECB())
    elif mode == "CBC":
        cipher = Cipher(algorithms.AES(key), modes.CBC(os.urandom(16)))
    else:
        raise ValueError(mode)
    out = _run(cipher, raw, True)
    return np.frombuffer(out, dtype=np.uint8).reshape(img.shape)


def save_ecb_vs_cbc(path: Path, key: bytes | None = None) -> Path:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    key = key or os.urandom(16)
    img = make_test_image()
    panels = [("Original", img), ("AES-ECB", encrypt_image(img, "ECB", key)),
              ("AES-CBC", encrypt_image(img, "CBC", key))]
    fig, axes = plt.subplots(1, 3, figsize=(10, 3.6))
    for ax, (title, data) in zip(axes, panels):
        ax.imshow(data, cmap="gray", vmin=0, vmax=255)
        ax.set_title(title)
        ax.axis("off")
    fig.suptitle("Same key, same picture: ECB leaks the shape, CBC does not")
    fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return path


def demo(figure_dir: Path = Path("figures")) -> None:
    key = os.urandom(16)
    msg = b"SAME 16B BLOCK!!" * 4
    print("Message of 4 identical blocks:")
    print(f"  ECB repeated ciphertext blocks: {repeated_blocks(ecb_encrypt(key, msg))}")
    print(f"  CBC repeated ciphertext blocks: {repeated_blocks(cbc_encrypt(key, msg)[16:])}")
    print(f"  CTR repeated ciphertext blocks: {repeated_blocks(ctr_encrypt(key, msg)[16:])}")
    print("Saved", save_ecb_vs_cbc(figure_dir / "ecb_vs_cbc.png", key))
