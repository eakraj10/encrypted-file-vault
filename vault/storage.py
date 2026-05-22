"""
Storage layer — manages the on-disk vault structure.

Vault layout:
    ~/.vault/
      ├── config.json       # vault version, created_at — NOT secrets
      ├── audit.log         # tamper-evident log
      └── blobs/
          ├── <uuid>.bin    # one encrypted blob per file
          └── <uuid>.meta   # plaintext metadata (name, size, added_at)

We keep filenames as UUIDs so the directory listing doesn't leak what's
stored. Metadata file holds the human-readable name (encrypted? no — see
the limitations section in README. This is a deliberate trade-off.)
"""
import json
import uuid
from pathlib import Path
from dataclasses import dataclass, asdict
from typing import Iterator


DEFAULT_VAULT_DIR = Path.home() / ".vault"


@dataclass
class BlobMeta:
    uuid: str
    name: str       # original filename
    size: int       # plaintext size in bytes
    added_at: float


class Vault:
    def __init__(self, root: Path = DEFAULT_VAULT_DIR):
        self.root = root
        self.blobs_dir = root / "blobs"
        self.config_path = root / "config.json"
        self.audit_path = root / "audit.log"

    # --- lifecycle -----------------------------------------------------------
    def exists(self) -> bool:
        return self.config_path.exists()

    def init(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        self.blobs_dir.mkdir(exist_ok=True)
        import time
        self.config_path.write_text(json.dumps({
            "version": 1, "created_at": time.time(),
        }, indent=2))

    # --- blob CRUD -----------------------------------------------------------
    def put(self, blob_bytes: bytes, meta: BlobMeta) -> None:
        (self.blobs_dir / f"{meta.uuid}.bin").write_bytes(blob_bytes)
        (self.blobs_dir / f"{meta.uuid}.meta").write_text(json.dumps(asdict(meta)))

    def get(self, blob_uuid: str) -> tuple[bytes, BlobMeta]:
        blob = (self.blobs_dir / f"{blob_uuid}.bin").read_bytes()
        meta = BlobMeta(**json.loads(
            (self.blobs_dir / f"{blob_uuid}.meta").read_text()
        ))
        return blob, meta

    def delete(self, blob_uuid: str) -> None:
        (self.blobs_dir / f"{blob_uuid}.bin").unlink(missing_ok=True)
        (self.blobs_dir / f"{blob_uuid}.meta").unlink(missing_ok=True)

    def list(self) -> Iterator[BlobMeta]:
        for meta_file in sorted(self.blobs_dir.glob("*.meta")):
            yield BlobMeta(**json.loads(meta_file.read_text()))

    def find_by_name(self, name: str) -> BlobMeta | None:
        for meta in self.list():
            if meta.name == name:
                return meta
        return None

    @staticmethod
    def new_uuid() -> str:
        return uuid.uuid4().hex
