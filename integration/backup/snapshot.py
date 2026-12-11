#!/usr/bin/env python3
"""Capture and restore a stopped, single-node SQLite/filesystem registry."""
from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

SCHEMA = "infracairn.sqlite-backup/v1"
SHA256 = re.compile(r"[0-9a-f]{64}")
BINDINGS = {
    "credentials": "INFRACAIRN_CREDENTIALS_FILE",
    "provider_keys": "INFRACAIRN_TRUSTED_KEYS_FILE",
    "ticket_key": "INFRACAIRN_TICKET_KEY_FILE",
    "tls_certificate": "INFRACAIRN_TLS_CERT_FILE",
    "tls_key": "INFRACAIRN_TLS_KEY_FILE",
}
PRIVATE_BINDINGS = {"credentials", "ticket_key", "tls_key"}
MAX_JSON = 128 * 1024 * 1024
MAX_OBJECTS = 1_000_000


class Refused(RuntimeError):
    pass


def need(condition, message: str) -> None:
    if not condition:
        raise Refused(message)


def write_json(path: Path, value) -> None:
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")


def regular(path: Path) -> None:
    need(path.is_file() and not path.is_symlink(), f"expected a regular file: {path.name}")


def sha(path: Path) -> str:
    regular(path)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_json(path: Path) -> dict:
    regular(path)
    need(path.stat().st_size <= MAX_JSON, f"oversized JSON file: {path.name}")

    def unique(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result, f"duplicate JSON key: {path.name}")
            result[key] = value
        return result

    data = json.loads(path.read_bytes(), object_pairs_hook=unique)
    need(isinstance(data, dict), f"expected a JSON object: {path.name}")
    return data


def keys(value, expected, label: str) -> None:
    need(isinstance(value, dict) and set(value) == set(expected), f"unexpected or missing fields in {label}")


def origin(value) -> str:
    parsed = urlsplit(value) if isinstance(value, str) else None
    need(parsed and parsed.scheme == "https" and parsed.hostname and parsed.username is None and
         parsed.password is None and parsed.path in ("", "/") and not parsed.query and not parsed.fragment,
         "bindings require a canonical HTTPS origin")
    port = parsed.port
    need(port is None or port > 0, "registry binding specifies an invalid HTTPS port")
    return f"https://{parsed.netloc}"


def binding_files(path: Path) -> dict:
    config = read_json(path)
    keys(config, {"origin", "files"}, "registry bindings")
    keys(config["files"], BINDINGS, "required credential and trust references")
    files = {}
    for key, value in config["files"].items():
        need(isinstance(value, str) and Path(value).is_absolute(), f"provide an absolute path for {key}")
        resolved = Path(value)
        regular(resolved)
        details = resolved.stat()
        need(details.st_size > 0, f"empty registry binding: {key}")
        if key in PRIVATE_BINDINGS:
            need(stat.S_IMODE(details.st_mode) & 0o077 == 0, f"restrict file permissions for {key}")
        files[key] = str(resolved)
    return {"origin": origin(config["origin"]), "files": files}


def sqlite_snapshot(source: Path, destination: Path) -> None:
    regular(source)
    need(not destination.exists() and not destination.is_symlink(), "snapshot output already exists")
    with closing(sqlite3.connect(source.absolute().as_uri() + "?mode=ro", uri=True, timeout=5)) as old:
        with closing(sqlite3.connect(destination)) as target:
            old.backup(target)
            mode = target.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
            need(mode == "delete", "SQLite backup could not produce a standalone database")
    destination.chmod(0o600)
    sqlite_check(destination)


def sqlite_check(path: Path) -> set[str]:
    with closing(sqlite3.connect(path.absolute().as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        need(db.execute("PRAGMA quick_check").fetchall() == [("ok",)], "SQLite snapshot failed quick_check")
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
        need({"namespaces", "releases", "audit"} <= tables, "SQLite snapshot does not contain a registry catalog")
        if "recovery_control" in tables:
            state = db.execute("SELECT sealed FROM recovery_control WHERE id=1").fetchone()
            need(state == (0,), "sealed install-set catalogs require the signed recovery workflow")
        if "migration_control" in tables:
            active = db.execute("SELECT fence_id FROM migration_control WHERE id=1").fetchone()
            need(active == ("",), "finish the catalog's storage migration before creating this backup")
    return tables


def storage(binary: Path, data: Path, action: str, arguments: list[str], *, output_file: Path | None = None) -> dict:
    env = {"PATH": os.environ["PATH"], "LC_ALL": "C", "INFRACAIRN_DATABASE": "sqlite",
           "INFRACAIRN_DATA_DIR": str(data)}
    result = subprocess.run([str(binary), "storage", action, *arguments], env=env, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=120)
    need(result.returncode == 0, f"registry storage {action} returned {result.returncode}, expected 0")
    output = json.loads(result.stdout)
    need(isinstance(output, dict), f"registry storage {action} did not return JSON")
    if output_file is not None:
        with os.fdopen(os.open(output_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
            stream.write(result.stdout)
    return output


def members(value) -> dict[str, int]:
    need(isinstance(value, list) and 0 < len(value) <= MAX_OBJECTS, "invalid or empty backup object inventory")
    inventory = {}
    for item in value:
        keys(item, {"sha256", "size"}, "inventory object")
        digest, size = item["sha256"], item["size"]
        need(isinstance(digest, str) and SHA256.fullmatch(digest) and type(size) is int and
             size >= 0 and digest not in inventory, "invalid or repeated backup object")
        inventory[digest] = size
    return inventory


def object_path(root: Path, digest: str) -> Path:
    return root / "sha256" / digest[:2] / digest


def verify_objects(root: Path, inventory: dict[str, int]) -> None:
    need(root.is_dir() and not root.is_symlink(), "backup object directory is missing")
    expected = set(inventory)
    observed = set()
    for path in root.rglob("*"):
        need(not path.is_symlink(), "backup objects contain a symbolic link")
        if path.is_dir():
            continue
        need(path.name in expected and path == object_path(root, path.name),
             "object directory contains an unlisted or misplaced file")
        regular(path)
        need(path.stat().st_size == inventory[path.name] and sha(path) == path.name, "backup object failed length or digest verification")
        observed.add(path.name)
    need(observed == expected, "backup is missing a referenced object")


def canonical_target(path: Path) -> Path:
    need(path.is_absolute() and path.absolute() == path.resolve(), "use an absolute canonical data directory without links")
    return path


def capture(binary: Path, data: Path, bindings: Path, output: Path, *, quiesced: bool) -> dict:
    need(quiesced, "stop all writers before capture, then pass --quiesced")
    config = binding_files(bindings)
    data = canonical_target(data)
    output = canonical_target(output.absolute())
    need(not output.exists() and not output.is_symlink() and output.parent.is_dir() and not output.is_relative_to(data),
         "choose a fresh backup directory outside the source directory")
    source = canonical_target(data / "objects")
    need(source.is_dir(), "the filesystem object directory must already exist")
    with tempfile.TemporaryDirectory(prefix=".infracairn-backup-", dir=output.parent) as temp:
        work = Path(temp)
        stage = work / "backup"
        stage.mkdir(mode=0o700)
        sqlite_snapshot(data / "catalog.db", stage / "catalog.db")
        # Opening a catalog for the planning command may initialize a newer schema.
        # The operator's snapshot must retain the old format exactly.
        scratch_data = work / "catalog-query"
        scratch_data.mkdir()
        shutil.copyfile(stage / "catalog.db", scratch_data / "catalog.db")
        endpoints = []
        for label, directory in (("source", source), ("destination", stage / "objects")):
            spec = work / (label + ".json")
            write_json(spec, {"backend": "filesystem", "directory": str(directory)})
            endpoints.extend(("--" + label, str(spec)))
        plan_file = work / "plan.json"
        plan = storage(binary, scratch_data, "plan", endpoints, output_file=plan_file)
        inventory = members(plan["objects"])
        copied = storage(binary, scratch_data, "copy", [*endpoints, "--plan", str(plan_file)])
        need(copied["plan_sha256"] == plan["plan_sha256"] and copied["verified"] == len(inventory),
             "registry could not verify the full backup inventory")
        verify_objects(stage / "objects", inventory)
        manifest = {
            "schema": SCHEMA, "origin": config["origin"], "data_directory": str(data),
            "settings": sorted(BINDINGS), "catalog_sha256": sha(stage / "catalog.db"),
            "storage_plan_sha256": plan["plan_sha256"],
            "objects": [{"sha256": digest, "size": size} for digest, size in sorted(inventory.items())],
        }
        write_json(stage / "manifest.json", manifest)
        checkpoint = sha(stage / "manifest.json")
        need(not output.exists() and not output.is_symlink(), "backup output appeared during capture")
        stage.rename(output)
    return {"status": "captured", "manifest_sha256": checkpoint,
            "catalog_sha256": manifest["catalog_sha256"], "objects": len(inventory)}


def verify(backup: Path, checkpoint: str, bindings: Path) -> tuple[dict, dict[str, int]]:
    config = binding_files(bindings)
    need(backup.is_dir() and not backup.is_symlink() and
         {p.name for p in backup.iterdir()} == {"manifest.json", "catalog.db", "objects"},
         "backup requires exactly its manifest, catalog and object directory")
    manifest_path = backup / "manifest.json"
    need(SHA256.fullmatch(checkpoint) and sha(manifest_path) == checkpoint, "backup manifest does not match the pinned digest")
    manifest = read_json(manifest_path)
    keys(manifest, {"schema", "origin", "data_directory", "settings", "catalog_sha256",
                    "storage_plan_sha256", "objects"}, "backup manifest")
    need(manifest["schema"] == SCHEMA and config["origin"] == manifest["origin"] and
         manifest["settings"] == sorted(BINDINGS), "backup and supplied registry bindings are incompatible")
    need(isinstance(manifest["storage_plan_sha256"], str) and SHA256.fullmatch(manifest["storage_plan_sha256"]),
         "backup manifest lacks a valid storage plan digest")
    need(isinstance(manifest["catalog_sha256"], str) and sha(backup / "catalog.db") == manifest["catalog_sha256"],
         "backup catalog failed digest verification")
    sqlite_check(backup / "catalog.db")
    inventory = members(manifest["objects"])
    verify_objects(backup / "objects", inventory)
    return manifest, inventory


def restore(backup: Path, checkpoint: str, bindings: Path, data: Path) -> dict:
    manifest, inventory = verify(backup, checkpoint, bindings)
    data = canonical_target(data)
    need(str(data) == manifest["data_directory"], "restore requires the original absolute filesystem storage layout")
    need(data.parent.is_dir() and not data.exists() and not data.is_symlink(),
         "restore requires a fresh data directory with an existing parent")
    with tempfile.TemporaryDirectory(prefix=".infracairn-restore-", dir=data.parent) as temp:
        stage = Path(temp) / "data"
        stage.mkdir(mode=0o700)
        shutil.copyfile(backup / "catalog.db", stage / "catalog.db")
        (stage / "catalog.db").chmod(0o600)
        for digest in inventory:
            target = object_path(stage / "objects", digest)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(object_path(backup / "objects", digest), target)
            target.chmod(0o600)
        need(sha(stage / "catalog.db") == manifest["catalog_sha256"], "restored catalog differs from backup")
        verify_objects(stage / "objects", inventory)
        need(not data.exists() and not data.is_symlink(), "restore data location appeared during verification")
        stage.rename(data)
    return {"status": "restored", "manifest_sha256": checkpoint,
            "catalog_sha256": manifest["catalog_sha256"], "objects": len(inventory)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    backup = commands.add_parser("capture")
    backup.add_argument("--registry-binary", type=Path, required=True)
    backup.add_argument("--quiesced", action="store_true")
    backup.add_argument("--output", type=Path, required=True)
    check = commands.add_parser("verify")
    recovery = commands.add_parser("restore")
    for command in (check, recovery):
        command.add_argument("--backup", type=Path, required=True)
        command.add_argument("--manifest-sha256", required=True)
    for command in (backup, recovery):
        command.add_argument("--data-dir", type=Path, required=True)
    for command in (backup, recovery, check):
        command.add_argument("--bindings", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "capture":
            result = capture(args.registry_binary.resolve(), args.data_dir, args.bindings, args.output, quiesced=args.quiesced)
        elif args.command == "restore":
            result = restore(args.backup, args.manifest_sha256, args.bindings, args.data_dir)
        else:
            manifest, inventory = verify(args.backup, args.manifest_sha256, args.bindings)
            result = {"status": "verified", "manifest_sha256": args.manifest_sha256,
                      "catalog_sha256": manifest["catalog_sha256"], "objects": len(inventory)}
    except Refused as error:
        print(f"Backup operation refused: {error}", file=sys.stderr)
        return 2
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as error:
        print(f"Backup operation failed: {type(error).__name__}", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
