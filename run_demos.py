"""Run every demo in order. Usage: python run_demos.py"""

from pathlib import Path

from aesdemo import avalanche, ctr_nonce_reuse, feistel, modes, padding, tampering, xor_basics

SECTIONS = [
    ("1. XOR basics", xor_basics.demo),
    ("2. Toy Feistel network", feistel.demo),
    ("3. AES avalanche effect", avalanche.demo),
    ("4. PKCS#7 padding", padding.demo),
    ("5. ECB vs CBC vs CTR", lambda: modes.demo(Path(__file__).parent / "figures")),
    ("6. CTR nonce reuse", ctr_nonce_reuse.demo),
    ("7. Tampering: CTR vs AES-GCM", tampering.demo),
]

if __name__ == "__main__":
    for title, run in SECTIONS:
        print(f"\n=== {title} ===")
        run()
