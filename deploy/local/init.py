#!/usr/bin/env python3
"""Create private local-development credentials for the Compose profile."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat


def create_file(path: Path, data: str, mode: int) -> None:
    with path.open("x", encoding="utf-8") as handle:
        handle.write(data)
        handle.flush()
        os.fchmod(handle.fileno(), mode)
        os.fsync(handle.fileno())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--directory",
        type=Path,
        default=Path(__file__).parent / "secrets",
        help="new private directory for credentials, the signing key, and the admin token",
    )
    args = parser.parse_args()
    directory = args.directory
    try:
        # Exclusive directory ownership makes repeated or overlapping requests safe.
        directory.mkdir(mode=0o700)
    except FileExistsError:
        parser.exit(1, f"Secret directory already exists. Preserved: {directory}\n")
    if stat.S_IMODE(directory.stat().st_mode) != 0o700:
        directory.chmod(0o700)

    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    credentials = [
        {
            "id": "local-administrator",
            "actor": "local-admin",
            "token_sha256": digest,
            "roles": ["admin"],
        }
    ]
    create_file(directory / "admin-token", f"{token}\n", 0o600)
    # Compose's file secrets are bind-mounted. The container runs with its own
    # UID; these mounts need read permission. Host access is restricted by
    # the enclosing 0700 directory. The raw admin token is never mounted.
    create_file(directory / "credentials.json", json.dumps(credentials, indent=2) + "\n", 0o444)
    create_file(directory / "ticket-key", f"{secrets.token_urlsafe(32)}\n", 0o444)
    create_file(directory / "trusted-keys.json", "{}\n", 0o644)
    print(f"Local Compose credentials created under {directory}")
    print(f"Pass the admin token file to the CLI: {directory / 'admin-token'}")


if __name__ == "__main__":
    main()
