# AES and block cipher modes: hands-on demos

Small, readable Python demos that show **why** block cipher modes matter, built
while studying the Cryptography course at Astana IT University. Each demo is a
short module with a test that proves the claim it makes.

![ECB vs CBC](figures/ecb_vs_cbc.png)

> **For learning only.** This is not production crypto. Real systems should use
> a high-level, reviewed API (for example AES-GCM from the `cryptography` library)
> and never roll their own primitives.

## What is inside

| # | Demo | What it shows |
|---|---|---|
| 1 | `xor_basics.py` | XOR is its own inverse; why reusing a key is dangerous |
| 2 | `feistel.py` | A toy Feistel network: decryption works even though F is not invertible |
| 3 | `avalanche.py` | Flip 1 plaintext bit → about 64 of 128 AES output bits change |
| 4 | `padding.py` | PKCS#7 padding written by hand, checked against the library |
| 5 | `modes.py` | ECB / CBC / CTR; ECB leaks patterns (the picture above) |
| 6 | `ctr_nonce_reuse.py` | Reusing a CTR nonce lets an attacker recover a message without the key |
| 7 | `tampering.py` | Bit-flipping attack changes `amount=100` to `amount=900` in CTR; AES-GCM rejects the same change |

## Quick start

```bash
git clone https://github.com/eraamanbek8-ai/aes-modes-demo.git
cd aes-modes-demo
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python run_demos.py                # prints every demo, saves figures/ecb_vs_cbc.png
python -m pytest                   # 55 tests, including the FIPS-197 AES test vector
```

Example output:

```
=== 3. AES avalanche effect ===
1 plaintext bit flipped -> on average 64.0 of 128 ciphertext bits change (min 50, max 80)

=== 6. CTR nonce reuse ===
Attacker knows p1 and sees c1, c2. Recovered p2:
  b'Meeting moved to 15:00, bring the report'

=== 7. Tampering: CTR vs AES-GCM ===
CTR, attacker flipped bits -> b'PAY amount=900 to=Aigerim' (accepted!)
GCM, same bit flip        -> InvalidTag, message rejected
```

## Key takeaways

1. **Never use ECB** for more than one block: equal plaintext blocks give equal
   ciphertext blocks, so structure leaks.
2. **CBC needs a random IV** for every message; **CTR needs a unique nonce**. A
   repeated CTR nonce turns the cipher into a reused one-time pad.
3. **Confidentiality is not integrity.** Without authentication an attacker can
   change the plaintext in predictable ways. Use an AEAD mode such as **AES-GCM**,
   and never reuse its 96-bit nonce with the same key.

## Project structure

```
aes-modes-demo/
├── aesdemo/            # one module per idea
├── tests/              # pytest tests
├── figures/            # generated images
├── run_demos.py        # runs everything in order
└── requirements.txt
```

## References

* NIST FIPS 197, *Advanced Encryption Standard (AES)*
* NIST SP 800-38A, *Recommendation for Block Cipher Modes of Operation*
* NIST SP 800-38D, *Galois/Counter Mode (GCM) and GMAC*
* `cryptography` library documentation: https://cryptography.io/

## How this was built

Developed with AI assistance (Claude). Problem choice, design decisions, review of every change and testing were done by me.

## License

MIT – see [LICENSE](LICENSE).
