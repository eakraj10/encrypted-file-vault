# Encrypted File Vault

A command-line tool for storing files encrypted at rest. Built as a study project in applied cryptography — every design choice is documented so the cryptographic properties are explicit and defensible.

## Quickstart

```bash
pip install cryptography
python -m vault init
python -m vault add notes.txt
python -m vault list
python -m vault get notes.txt -o restored.txt
python -m vault verify-log
```

## What it does

- Encrypts files using **AES-256-CBC** with **PBKDF2-HMAC-SHA256** key derivation from a master password.
- Authenticates every stored file using **HMAC-SHA256** in **Encrypt-then-MAC** order, so tampering is detected before decryption.
- Records every operation in an **append-only, hash-chained audit log** that is tamper-evident.
- No plaintext is ever written to disk by the tool.

## Design choices

### Key derivation: PBKDF2-HMAC-SHA256, 600,000 iterations

PBKDF2 is in the Python standard library (`hashlib.pbkdf2_hmac`), so the project has zero external dependencies for derivation. 600k iterations is the current OWASP recommendation for PBKDF2-SHA256 as of 2023.

**Known limitation:** Argon2id is preferred for new designs because it is memory-hard, which makes GPU and ASIC brute-force attacks much more expensive. PBKDF2 was chosen here for stdlib simplicity. A production system would use Argon2id.

### Key separation: two independent keys per password

PBKDF2 derives 64 bytes, which are split into a 32-byte encryption key and a 32-byte HMAC key. Using a single key for both encryption and authentication is a cryptographic smell — even when no concrete attack is known, key separation is the standard practice.

### Encryption: AES-256 in CBC mode with PKCS7 padding

AES-256 is NIST-approved and broadly analyzed. CBC was chosen over GCM for **educational clarity**: every IV and padding decision is explicit, which makes the security properties easy to discuss. A production system would prefer **AES-256-GCM**, which provides authenticated encryption (AEAD) in a single primitive — combining the role of CBC and HMAC.

A fresh 16-byte IV is generated from `os.urandom` for every encryption. Reusing an IV under the same key in CBC leaks whether two plaintexts share a prefix.

### Authentication: Encrypt-then-MAC

The HMAC is computed over `IV || ciphertext` and **verified before decryption**. This is the single most important security property of the design. It defeats **padding oracle attacks**: an attacker who can submit ciphertexts and observe whether padding validation fails cannot recover plaintext, because we refuse to decrypt anything that fails HMAC verification first.

`hmac.compare_digest` is used for tag comparison, which is **constant-time**. A naive `==` comparison would leak the tag byte by byte through timing differences and allow an attacker to forge tags.

### Audit log: SHA-256 hash chain

Each log entry contains `hash = SHA-256(prev_hash || canonical_json(payload))`. Editing or deleting any entry breaks the chain on the next verification.

**This is tamper-EVIDENT, not tamper-PROOF.** An attacker with write access can edit the log freely. What the chain provides is **detection** — `vault verify-log` will catch any modification on the next run. A production system would additionally pin the latest hash externally (separate machine, hardware token, or remote witness).

## On-disk layout

```
~/.vault/
├── config.json     # vault version, created_at — no secrets
├── audit.log       # one JSON entry per line, hash-chained
└── blobs/
    ├── <uuid>.bin  # salt || iv || tag || ciphertext
    └── <uuid>.meta # plaintext: { uuid, name, size, added_at }
```

Filenames are UUIDs so a directory listing reveals nothing about what is stored. **Note that the `.meta` sidecar contains the original filename in plaintext** — this is a deliberate trade-off: encrypting metadata would require a different key-management story (e.g., a separate "metadata key" derived at vault init time). Acceptable for a personal vault, would not be acceptable for adversarial threat models.

## Known limitations

These are documented intentionally — they would be the first things to fix for a real deployment:

1. **No file integrity for the audit log payload itself.** If an attacker rewrites the entire log from genesis with consistent hashes, `verify-log` will pass. The hash chain only protects against partial edits. Pinning the latest hash externally is the standard mitigation.
2. **No memory hygiene.** Plaintext and derived keys sit in Python memory and are not actively zeroed. Python doesn't make this easy. A C/Rust implementation would use `mlock` and explicit zeroing.
3. **Metadata is plaintext.** See above.
4. **Single-user.** No notion of multiple identities, key rotation, or shared vaults.
5. **PKCS7 padding** is fine here because we authenticate first, but in a system that ever decrypts unauthenticated input, PKCS7 + CBC is a classic padding oracle vulnerability.

## Tests

```bash
pip install pytest cryptography
pytest tests/ -v
```

Test suite covers:
- Roundtrip correctness across empty, small, large, and block-aligned inputs.
- Authentication failure on wrong password.
- Tamper detection: bit-flips in ciphertext and IV both rejected.
- IV uniqueness across encryptions.
- Key separation: encryption key ≠ HMAC key.
- Audit log: append, verify, detect modified entries, detect deleted entries.

## Threat model

**In scope:**
- Attacker with read access to the encrypted vault directory cannot recover plaintext without the master password.
- Attacker with write access to the vault cannot produce ciphertext that decrypts to chosen plaintext (existential unforgeability).
- Tampering with stored blobs is detected on retrieval.
- Tampering with the audit log is detected on `verify-log`.

**Out of scope:**
- Attacker with code execution on the user's machine while they have the vault unlocked.
- Memory disclosure attacks (cold boot, Spectre/Meltdown, swap).
- Coercion of the user to reveal the master password.
- An attacker who can capture and replay the entire log file before any tampering.

## File tree

```
vault-cli/
├── vault/
│   ├── __init__.py
│   ├── crypto.py    # AES-256-CBC + HMAC-SHA256 + PBKDF2
│   ├── audit.py     # hash-chained append-only log
│   ├── storage.py   # on-disk vault layout
│   └── cli.py       # argparse entry point
└── tests/
    └── test_vault.py
```
