"""
Tamper-evident audit log.

Every entry includes the SHA-256 hash of the previous entry. If anyone
edits or deletes a line, the chain breaks and `verify()` catches it.

This is the same idea as a Merkle log or Certificate Transparency.
It does NOT prevent tampering — an attacker with write access to the log
can edit it. But it makes tampering DETECTABLE on the next verify().

Interview note: this is "tamper-EVIDENT" not "tamper-PROOF". The
distinction matters and they may push on it.
"""
import json
import hashlib
import time
from pathlib import Path

GENESIS = "0" * 64  # 64 zeros = hash of the "nothing before this" state


def _hash_entry(prev_hash: str, payload: dict) -> str:
    """Hash = SHA-256(prev_hash || canonical_json(payload))."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    h = hashlib.sha256()
    h.update(prev_hash.encode("ascii"))
    h.update(canonical.encode("utf-8"))
    return h.hexdigest()


def append(log_path: Path, action: str, **fields) -> None:
    """Append a new entry, chained to the previous one."""
    log_path.parent.mkdir(parents=True, exist_ok=True)

    prev_hash = GENESIS
    if log_path.exists():
        with log_path.open("rb") as f:
            # Read last line cheaply by seeking from end
            last_line = None
            for line in f:
                last_line = line
            if last_line:
                prev_hash = json.loads(last_line)["hash"]

    payload = {"ts": time.time(), "action": action, **fields}
    entry = {"prev": prev_hash, "payload": payload}
    entry["hash"] = _hash_entry(prev_hash, payload)

    with log_path.open("a") as f:
        f.write(json.dumps(entry) + "\n")


def verify(log_path: Path) -> tuple[bool, str]:
    """
    Walk the chain. Returns (is_intact, message).
    """
    if not log_path.exists():
        return True, "log is empty"

    prev_hash = GENESIS
    with log_path.open() as f:
        for line_num, line in enumerate(f, start=1):
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                return False, f"line {line_num}: malformed JSON"

            if entry.get("prev") != prev_hash:
                return False, f"line {line_num}: prev hash mismatch (chain broken)"

            expected = _hash_entry(prev_hash, entry["payload"])
            if entry.get("hash") != expected:
                return False, f"line {line_num}: hash mismatch (entry tampered)"

            prev_hash = entry["hash"]

    return True, f"chain intact ({line_num} entries)"
