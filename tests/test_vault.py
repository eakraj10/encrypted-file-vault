"""
Test suite. Run with: `pytest tests/`

These tests are organized around three properties:
1. CORRECTNESS  — encrypt(decrypt(x)) == x
2. AUTHENTICATION — any tampering is detected
3. SECURITY HYGIENE — IVs are unique, wrong passwords fail cleanly
"""
import os
import pytest
from pathlib import Path

from vault import crypto, audit
from vault.storage import Vault, BlobMeta


# === crypto ==================================================================

class TestCrypto:
    def test_roundtrip_small(self):
        blob = crypto.encrypt(b"hello world", "correct horse battery staple")
        assert crypto.decrypt(blob, "correct horse battery staple") == b"hello world"

    def test_roundtrip_large(self):
        plaintext = os.urandom(100_000)
        blob = crypto.encrypt(plaintext, "pw")
        assert crypto.decrypt(blob, "pw") == plaintext

    def test_roundtrip_empty(self):
        blob = crypto.encrypt(b"", "pw")
        assert crypto.decrypt(blob, "pw") == b""

    def test_roundtrip_block_aligned(self):
        # AES block is 16 bytes — make sure we pad correctly at boundaries
        blob = crypto.encrypt(b"x" * 16, "pw")
        assert crypto.decrypt(blob, "pw") == b"x" * 16

    def test_wrong_password_fails_authentication(self):
        blob = crypto.encrypt(b"secret", "right")
        with pytest.raises(ValueError, match="authentication failed"):
            crypto.decrypt(blob, "wrong")

    def test_tampered_ciphertext_detected(self):
        blob = crypto.encrypt(b"important data", "pw")
        # Flip one bit in the ciphertext
        ct = bytearray(blob.ciphertext)
        ct[0] ^= 0x01
        blob.ciphertext = bytes(ct)
        with pytest.raises(ValueError, match="authentication failed"):
            crypto.decrypt(blob, "pw")

    def test_tampered_iv_detected(self):
        blob = crypto.encrypt(b"important data", "pw")
        iv = bytearray(blob.iv)
        iv[0] ^= 0x01
        blob.iv = bytes(iv)
        with pytest.raises(ValueError, match="authentication failed"):
            crypto.decrypt(blob, "pw")

    def test_unique_iv_per_encryption(self):
        """Same plaintext + same password should produce different ciphertexts.
        If they collide, our IVs aren't actually random."""
        b1 = crypto.encrypt(b"same plaintext", "same pw")
        b2 = crypto.encrypt(b"same plaintext", "same pw")
        assert b1.iv != b2.iv
        assert b1.ciphertext != b2.ciphertext

    def test_serialization_roundtrip(self):
        blob = crypto.encrypt(b"data", "pw")
        wire = blob.to_bytes()
        restored = crypto.Encrypted.from_bytes(wire)
        assert crypto.decrypt(restored, "pw") == b"data"

    def test_different_passwords_derive_different_keys(self):
        salt = os.urandom(16)
        k1 = crypto.derive_keys("password1", salt)
        k2 = crypto.derive_keys("password2", salt)
        assert k1 != k2

    def test_enc_and_mac_keys_are_different(self):
        """Key separation: encryption key must NOT equal HMAC key."""
        enc, mac = crypto.derive_keys("pw", os.urandom(16))
        assert enc != mac


# === audit log ===============================================================

class TestAuditLog:
    def test_append_and_verify(self, tmp_path):
        log = tmp_path / "audit.log"
        audit.append(log, "init")
        audit.append(log, "add", name="foo.txt")
        audit.append(log, "get", name="foo.txt")
        ok, _ = audit.verify(log)
        assert ok

    def test_detects_modified_entry(self, tmp_path):
        log = tmp_path / "audit.log"
        audit.append(log, "add", name="real.txt")
        audit.append(log, "rm", name="real.txt")

        # Tamper: change "real.txt" to "fake.txt" in the first line
        lines = log.read_text().splitlines()
        lines[0] = lines[0].replace("real.txt", "fake.txt")
        log.write_text("\n".join(lines) + "\n")

        ok, msg = audit.verify(log)
        assert not ok
        assert "hash mismatch" in msg

    def test_detects_deleted_entry(self, tmp_path):
        log = tmp_path / "audit.log"
        audit.append(log, "a")
        audit.append(log, "b")
        audit.append(log, "c")

        # Remove the middle line
        lines = log.read_text().splitlines()
        del lines[1]
        log.write_text("\n".join(lines) + "\n")

        ok, _ = audit.verify(log)
        assert not ok

    def test_empty_log_is_valid(self, tmp_path):
        ok, _ = audit.verify(tmp_path / "nonexistent.log")
        assert ok


# === storage + integration ===================================================

class TestStorage:
    def test_init_and_roundtrip(self, tmp_path):
        v = Vault(tmp_path / "vault")
        v.init()
        assert v.exists()

        blob = crypto.encrypt(b"file contents", "pw")
        meta = BlobMeta(uuid=Vault.new_uuid(), name="doc.txt", size=13, added_at=0.0)
        v.put(blob.to_bytes(), meta)

        loaded_blob, loaded_meta = v.get(meta.uuid)
        assert loaded_meta.name == "doc.txt"
        assert crypto.decrypt(crypto.Encrypted.from_bytes(loaded_blob), "pw") == b"file contents"

    def test_list_returns_added_files(self, tmp_path):
        v = Vault(tmp_path / "vault")
        v.init()
        for name in ["a.txt", "b.txt", "c.txt"]:
            blob = crypto.encrypt(b"x", "pw")
            v.put(blob.to_bytes(), BlobMeta(
                uuid=Vault.new_uuid(), name=name, size=1, added_at=0.0,
            ))
        names = sorted(m.name for m in v.list())
        assert names == ["a.txt", "b.txt", "c.txt"]
