"""
Command-line interface.

Usage:
    vault init
    vault add <file>
    vault get <name> [-o <output>]
    vault list
    vault rm <name>
    vault verify-log
"""
import sys
import time
import getpass
import argparse
from pathlib import Path

from . import crypto, audit
from .storage import Vault, BlobMeta


def _get_password(prompt: str = "Master password: ") -> str:
    """Read password from stdin without echoing. Falls back for piped input."""
    if sys.stdin.isatty():
        return getpass.getpass(prompt)
    return sys.stdin.readline().rstrip("\n")


def cmd_init(args, vault: Vault) -> int:
    if vault.exists():
        print(f"vault already exists at {vault.root}", file=sys.stderr)
        return 1
    vault.init()
    audit.append(vault.audit_path, "init", vault_root=str(vault.root))
    print(f"initialized vault at {vault.root}")
    return 0


def cmd_add(args, vault: Vault) -> int:
    if not vault.exists():
        print("vault not initialized — run `vault init` first", file=sys.stderr)
        return 1

    src = Path(args.file)
    if not src.is_file():
        print(f"not a file: {src}", file=sys.stderr)
        return 1

    if vault.find_by_name(src.name):
        print(f"name collision: '{src.name}' already in vault", file=sys.stderr)
        return 1

    password = _get_password()
    plaintext = src.read_bytes()
    encrypted = crypto.encrypt(plaintext, password)

    meta = BlobMeta(
        uuid=Vault.new_uuid(),
        name=src.name,
        size=len(plaintext),
        added_at=time.time(),
    )
    vault.put(encrypted.to_bytes(), meta)
    audit.append(vault.audit_path, "add", name=meta.name, uuid=meta.uuid, size=meta.size)
    print(f"added '{meta.name}' ({meta.size} bytes) → {meta.uuid}")
    return 0


def cmd_get(args, vault: Vault) -> int:
    meta = vault.find_by_name(args.name)
    if not meta:
        print(f"not found: {args.name}", file=sys.stderr)
        audit.append(vault.audit_path, "get_failed", reason="not_found", name=args.name)
        return 1

    password = _get_password()
    blob_bytes, _ = vault.get(meta.uuid)
    try:
        plaintext = crypto.decrypt(crypto.Encrypted.from_bytes(blob_bytes), password)
    except ValueError as e:
        # Could be wrong password OR tampering. We log both and don't distinguish
        # to the user — distinguishing would be an oracle.
        audit.append(vault.audit_path, "get_failed", reason="auth_failed", name=meta.name)
        print(f"failed to decrypt: {e}", file=sys.stderr)
        return 2

    out = Path(args.output) if args.output else Path(meta.name)
    out.write_bytes(plaintext)
    audit.append(vault.audit_path, "get", name=meta.name, uuid=meta.uuid)
    print(f"wrote {len(plaintext)} bytes → {out}")
    return 0


def cmd_list(args, vault: Vault) -> int:
    items = list(vault.list())
    if not items:
        print("(vault is empty)")
        return 0
    print(f"{'NAME':<40} {'SIZE':>10}  ADDED")
    for m in items:
        added = time.strftime("%Y-%m-%d %H:%M", time.localtime(m.added_at))
        print(f"{m.name:<40} {m.size:>10}  {added}")
    return 0


def cmd_rm(args, vault: Vault) -> int:
    meta = vault.find_by_name(args.name)
    if not meta:
        print(f"not found: {args.name}", file=sys.stderr)
        return 1
    vault.delete(meta.uuid)
    audit.append(vault.audit_path, "rm", name=meta.name, uuid=meta.uuid)
    print(f"removed {meta.name}")
    return 0


def cmd_verify_log(args, vault: Vault) -> int:
    ok, msg = audit.verify(vault.audit_path)
    print(("OK: " if ok else "FAIL: ") + msg)
    return 0 if ok else 3


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vault", description="Encrypted file vault.")
    p.add_argument("--vault-dir", type=Path, default=None,
                   help="override vault location (defaults to ~/.vault)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="initialize a new vault").set_defaults(func=cmd_init)

    add = sub.add_parser("add", help="encrypt and store a file")
    add.add_argument("file")
    add.set_defaults(func=cmd_add)

    get = sub.add_parser("get", help="decrypt and retrieve a file")
    get.add_argument("name")
    get.add_argument("-o", "--output", help="write to this path instead of cwd")
    get.set_defaults(func=cmd_get)

    sub.add_parser("list", help="list stored files").set_defaults(func=cmd_list)

    rm = sub.add_parser("rm", help="remove a file from the vault")
    rm.add_argument("name")
    rm.set_defaults(func=cmd_rm)

    sub.add_parser("verify-log", help="verify audit log integrity").set_defaults(func=cmd_verify_log)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    vault = Vault(args.vault_dir) if args.vault_dir else Vault()
    return args.func(args, vault)


if __name__ == "__main__":
    sys.exit(main())
