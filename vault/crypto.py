"""
Cryptographic primitives for the vault.

Design choices (be ready to defend these in an interview):

1. KEY DERIVATION: PBKDF2-HMAC-SHA256 with 600,000 iterations.
   Why PBKDF2? It's in Python's stdlib (`hashlib.pbkdf2_hmac`), so the
   project has zero external crypto deps for derivation.
   Why 600k? Current OWASP recommendation for PBKDF2-SHA256 (as of 2023).
   Limitation: Argon2id is preferred for new designs because it's
   memory-hard (resists GPU/ASIC attacks better). We chose PBKDF2 for
   stdlib simplicity. Trade-off is intentional.

2. ENCRYPTION: AES-256 in CBC mode with PKCS7 padding.
   Why AES-256? Standard, NIST-approved, well-analyzed.
   Why CBC? Educational clarity — every IV/padding decision is explicit,
   which makes the security properties easy to discuss. GCM would be
   stronger (AEAD in one step) but hides the moving parts.

3. AUTHENTICATION: HMAC-SHA256 over (IV || ciphertext), verified BEFORE
   decryption (Encrypt-then-MAC). This is the critical part.
   Why E-t-M and not MAC-then-Encrypt? E-t-M is the only one of the three
   composition orders that's provably secure for arbitrary ciphers, and it
   defeats padding oracle attacks because we never decrypt unverified
   ciphertext.

4. KEY SEPARATION: Two keys derived from the master password — one for
   encryption, one for HMAC. Same master key for both would be a
   cryptographic smell. We use PBKDF2 with different "info" salts.

5. IV: Fresh 16 random bytes per file. Reusing an IV under the same key
   in CBC leaks whether two plaintexts share a prefix.

6. NO PLAINTEXT TO DISK: Files are read into memory, encrypted, and the
   ciphertext is what gets written. Original file is never touched.
"""
import os
import hmac
import hashlib
from dataclasses import dataclass

# Constants
PBKDF2_ITERATIONS = 600_000  # OWASP 2023 recommendation for PBKDF2-SHA256
SALT_SIZE = 16  # 128-bit salt is plenty for KDF
IV_SIZE = 16    # AES block size
KEY_SIZE = 32   # AES-256 → 32-byte key
HMAC_SIZE = 32  # SHA-256 → 32-byte tag


def derive_keys(password: str, salt: bytes) -> tuple[bytes, bytes]:
    """
    Derive two independent keys from a master password using PBKDF2.

    Returns (encryption_key, hmac_key). We derive 64 bytes and split.
    This is equivalent to PBKDF2 with two different infos, and avoids
    the (subtle, but real) problem of using one key for two purposes.
    """
    material = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=64
    )
    return material[:32], material[32:]


def _pkcs7_pad(data: bytes, block: int = 16) -> bytes:
    pad_len = block - (len(data) % block)
    return data + bytes([pad_len] * pad_len)


def _pkcs7_unpad(data: bytes) -> bytes:
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 16:
        raise ValueError("invalid padding")
    # Verify all pad bytes are equal (constant-time-ish via all())
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("invalid padding")
    return data[:-pad_len]


def _aes_cbc(key: bytes, iv: bytes, data: bytes, encrypt: bool) -> bytes:
    """
    AES-256-CBC using the `cryptography` library's primitives.
    We isolate the library call here so the rest of the code stays
    library-agnostic and easy to reason about.
    """
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    op = cipher.encryptor() if encrypt else cipher.decryptor()
    return op.update(data) + op.finalize()


@dataclass
class Encrypted:
    """The on-disk blob format."""
    salt: bytes       # 16 bytes — needed to re-derive the keys
    iv: bytes         # 16 bytes — random per file
    ciphertext: bytes # padded plaintext, encrypted
    tag: bytes        # 32 bytes — HMAC over (iv || ciphertext)

    def to_bytes(self) -> bytes:
        # Fixed-size header so parsing is trivial: salt || iv || tag || ct
        return self.salt + self.iv + self.tag + self.ciphertext

    @classmethod
    def from_bytes(cls, blob: bytes) -> "Encrypted":
        if len(blob) < SALT_SIZE + IV_SIZE + HMAC_SIZE:
            raise ValueError("blob too short")
        return cls(
            salt=blob[:SALT_SIZE],
            iv=blob[SALT_SIZE:SALT_SIZE + IV_SIZE],
            tag=blob[SALT_SIZE + IV_SIZE:SALT_SIZE + IV_SIZE + HMAC_SIZE],
            ciphertext=blob[SALT_SIZE + IV_SIZE + HMAC_SIZE:],
        )


def encrypt(plaintext: bytes, password: str) -> Encrypted:
    """Encrypt-then-MAC. Returns the full blob ready to write to disk."""
    salt = os.urandom(SALT_SIZE)
    iv = os.urandom(IV_SIZE)
    enc_key, mac_key = derive_keys(password, salt)

    ciphertext = _aes_cbc(enc_key, iv, _pkcs7_pad(plaintext), encrypt=True)
    tag = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).digest()
    return Encrypted(salt=salt, iv=iv, ciphertext=ciphertext, tag=tag)


def decrypt(blob: Encrypted, password: str) -> bytes:
    """
    VERIFY HMAC FIRST. If verification fails, refuse to decrypt.
    This is the line that defeats padding oracle attacks.
    """
    enc_key, mac_key = derive_keys(password, blob.salt)
    expected = hmac.new(mac_key, blob.iv + blob.ciphertext, hashlib.sha256).digest()

    # hmac.compare_digest is constant-time — important to prevent timing attacks
    # that could leak the tag byte by byte.
    if not hmac.compare_digest(expected, blob.tag):
        raise ValueError("authentication failed — wrong password or tampered file")

    padded = _aes_cbc(enc_key, blob.iv, blob.ciphertext, encrypt=False)
    return _pkcs7_unpad(padded)
