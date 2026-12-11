#!/usr/bin/env python3
"""Capture or restore a stopped, ordinary PostgreSQL/filesystem registry."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import parse_qsl, unquote, urlsplit

sys.dont_write_bytecode = True

from snapshot import (BINDINGS, SHA256, Refused, binding_files, canonical_target, keys,
                      members, need, object_path, read_json, regular, sha, verify_objects, write_json)


SCHEMA = "infracairn.postgres-backup/v1"
CATALOG = "catalog.pgdump"
IDENTIFIER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}")
ORDINARY_SQL = """
SELECT (NOT r.sealed AND m.fence_id = '' AND m.active_store_id <> '')::text
FROM recovery_control r CROSS JOIN migration_control m WHERE r.id = 1 AND m.id = 1
"""
EMPTY_TARGET_SQL = """
SELECT (NOT (SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname = current_user)
    AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE left(nspname, 3) <> 'pg_'
                    AND nspname NOT IN ('information_schema', 'public'))
    AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
                    WHERE n.nspname = 'public')
    AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
                    WHERE n.nspname = 'public')
    AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid=t.typnamespace
                    WHERE n.nspname = 'public')
    AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_extension WHERE extname <> 'plpgsql'))::text
"""


def private_text(path: Path, text: str) -> None:
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as stream:
        stream.write(text)


def read_connection(path: Path) -> str:
    regular(path)
    need(path.stat().st_mode & 0o077 == 0 and path.stat().st_size <= 64 * 1024,
         "use a bounded owner-only PostgreSQL connection file")
    raw = path.read_text().strip()
    need(not any(character in raw for character in "\r\n\x00"), "provide one PostgreSQL URL in the connection file")
    return raw


def private_dsn(path: Path) -> tuple[dict, str]:
    raw = read_connection(path)
    address = urlsplit(raw)
    user, password, database = (unquote(value) for value in (address.username or "", address.password or "", address.path[1:]))
    need(address.scheme in {"postgres", "postgresql"} and address.hostname and not address.fragment and
         bool(IDENTIFIER.fullmatch(user)) and bool(IDENTIFIER.fullmatch(database)) and password and
         not any(c in password for c in "\r\n\x00") and
         re.fullmatch(r"[A-Za-z0-9.:-]+", address.hostname),
         "provide a single TCP PostgreSQL URL with a named database and login")
    params = parse_qsl(address.query, keep_blank_values=True, strict_parsing=True)
    values = dict(params)
    need(len(values) == len(params) and set(values) <= {"sslmode", "sslrootcert"} and
         values.get("sslmode") in {"disable", "require", "verify-ca", "verify-full"},
         "specify an explicit supported sslmode and optional sslrootcert in the PostgreSQL URL")
    environment = {"PATH": os.environ["PATH"], "LC_ALL": "C", "PGHOST": address.hostname,
                   "PGPORT": str(address.port or 5432), "PGDATABASE": database, "PGUSER": user,
                   "PGSSLMODE": values["sslmode"], "PGCONNECT_TIMEOUT": "10"}
    if "sslrootcert" in values:
        root = Path(values["sslrootcert"])
        need(root.is_absolute(), "sslrootcert must name an absolute file")
        regular(root)
        environment["PGSSLROOTCERT"] = str(root)
    return environment, password


@contextmanager
def postgres_environment(connection: Path, scratch: Path):
    environment, password = private_dsn(connection)
    passfile = scratch / "pgpass"
    fields = [environment[key] for key in ("PGHOST", "PGPORT", "PGDATABASE", "PGUSER")] + [password]
    private_text(passfile, ":".join(value.replace("\\", "\\\\").replace(":", "\\:") for value in fields) + "\n")
    yield {**environment, "PGPASSFILE": str(passfile)}


def query(environment: dict, sql: str) -> str:
    result = subprocess.run(["psql", "-XAtw", "--set", "ON_ERROR_STOP=1"], input=sql.encode(),
                            capture_output=True, env=environment, timeout=30)
    need(result.returncode == 0 and not result.stderr, "PostgreSQL validation query failed")
    return result.stdout.decode().strip()


def dump(environment: dict, output: Path) -> None:
    with os.fdopen(os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
        result = subprocess.run(["pg_dump", "--format=custom", "--no-owner", "--no-acl", "--no-password"],
                                stdout=stream, stderr=subprocess.PIPE, env=environment,
                                stdin=subprocess.DEVNULL, timeout=600)
        need(result.returncode == 0 and not result.stderr, "PostgreSQL custom dump failed or emitted diagnostics")
        stream.flush()
        os.fsync(stream.fileno())
    need(output.stat().st_size > 0, "PostgreSQL dump was empty")


def restore_catalog(environment: dict, source: Path) -> None:
    with source.open("rb") as stream:
        result = subprocess.run(["pg_restore", "--single-transaction", "--exit-on-error", "--no-owner", "--no-acl",
                                 "--no-password", "--dbname", environment["PGDATABASE"]], stdin=stream,
                                capture_output=True, env=environment, timeout=600)
    need(result.returncode == 0 and not result.stderr, "PostgreSQL restore failed or emitted diagnostics; inspect the isolated target")


def storage(binary: Path, connection: Path, scratch: Path, action: str, *arguments: str) -> bytes:
    env = {"PATH": os.environ["PATH"], "LC_ALL": "C", "INFRACAIRN_DATABASE": "postgres",
           "INFRACAIRN_DATABASE_URL_FILE": str(connection), "INFRACAIRN_UPLOAD_DIR": str(scratch)}
    result = subprocess.run([str(binary), "storage", action, *arguments], env=env, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=600)
    need(result.returncode == 0 and not result.stderr,
         f"registry storage {action} returned {result.returncode}; verify the ordinary catalog and object locations")
    return result.stdout


def endpoints(work: Path, source: Path, destination: Path) -> list[str]:
    result = []
    for role, directory in (("source", source), ("destination", destination)):
        spec = work / (role + ".json")
        write_json(spec, {"backend": "filesystem", "directory": str(directory)})
        result.extend(("--" + role, str(spec)))
    return result


def sync_folder(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def freeze_connection(connection: Path, work: Path) -> Path:
    private = work / "database-url"
    private_text(private, read_connection(connection) + "\n")
    return private


def capture(binary: Path, connection: Path, planning_connection: Path, objects: Path, bindings: Path, output: Path,
            *, quiesced: bool) -> dict:
    need(quiesced, "stop and drain all writers before capture, then pass --quiesced")
    config = binding_files(bindings)
    objects = canonical_target(objects)
    output = canonical_target(output.absolute())
    need(objects.is_dir() and output.parent.is_dir() and not output.exists() and not output.is_relative_to(objects),
         "choose an existing filesystem store and a fresh backup directory outside it")
    with tempfile.TemporaryDirectory(prefix=".infracairn-postgres-backup-", dir=output.parent) as temp:
        work = Path(temp)
        source = work / "source"
        planner = work / "planner"
        source.mkdir(mode=0o700)
        planner.mkdir(mode=0o700)
        connection = freeze_connection(connection, source)
        planning_connection = freeze_connection(planning_connection, planner)
        stage = work / "backup"
        stage.mkdir(mode=0o700)
        transfer = endpoints(work, objects, stage / "objects")
        with postgres_environment(connection, source) as environment:
            need(query(environment, ORDINARY_SQL) == "true", "require a bound ordinary catalog with no storage migration in progress")
            dump(environment, stage / CATALOG)
            need(query(environment, ORDINARY_SQL) == "true", "source catalog mode changed during backup")
        # Using the registry planner directly against the source could apply
        # schema initialization from a newer binary. Open only a fresh copy.
        with postgres_environment(planning_connection, planner) as environment:
            need(query(environment, EMPTY_TARGET_SQL) == "true", "capture requires an empty planning database owned by a non-superuser")
            restore_catalog(environment, stage / CATALOG)
            need(query(environment, ORDINARY_SQL) == "true", "planning database did not retain the ordinary bound mode")
        raw_plan = storage(binary, planning_connection, work / "spool", "plan", *transfer)
        plan_file = work / "plan.json"
        private_text(plan_file, raw_plan.decode())
        plan = json.loads(raw_plan)
        inventory = members(plan["objects"])
        copied = json.loads(storage(binary, planning_connection, work / "spool", "copy", *transfer, "--plan", str(plan_file)))
        need(copied["plan_sha256"] == plan["plan_sha256"] and copied["verified"] == len(inventory),
             "registry did not verify every referenced object")
        need(storage(binary, planning_connection, work / "spool", "plan", *transfer) == raw_plan,
             "backup planning catalog changed during capture")
        verify_objects(stage / "objects", inventory)
        manifest = {"schema": SCHEMA, "origin": config["origin"], "object_directory": str(objects), "settings": sorted(BINDINGS),
                    "catalog_sha256": sha(stage / CATALOG), "catalog_generation": plan["generation"],
                    "active_storage_id": plan["source_id"], "objects": plan["objects"]}
        write_json(stage / "manifest.json", manifest)
        checkpoint = sha(stage / "manifest.json")
        with (stage / "manifest.json").open("rb") as file:
            os.fsync(file.fileno())
        sync_folder(stage)
        need(not output.exists() and not output.is_symlink(), "backup output appeared during capture")
        stage.rename(output)
        sync_folder(output.parent)
    return {"status": "captured", "manifest_sha256": checkpoint, "catalog_sha256": manifest["catalog_sha256"], "objects": len(inventory)}


def verify(backup: Path, checkpoint: str, bindings: Path) -> tuple[dict, dict[str, int]]:
    config = binding_files(bindings)
    need(backup.is_dir() and not backup.is_symlink() and {p.name for p in backup.iterdir()} == {"manifest.json", CATALOG, "objects"},
         "backup requires exactly its manifest, PostgreSQL dump and object directory")
    manifest_path = backup / "manifest.json"
    need(SHA256.fullmatch(checkpoint) and sha(manifest_path) == checkpoint, "backup manifest does not match the pinned digest")
    manifest = read_json(manifest_path)
    keys(manifest, {"schema", "origin", "object_directory", "settings", "catalog_sha256", "catalog_generation",
                    "active_storage_id", "objects"}, "PostgreSQL backup manifest")
    need(manifest["schema"] == SCHEMA and config["origin"] == manifest["origin"] and manifest["settings"] == sorted(BINDINGS),
         "backup and supplied registry bindings are incompatible")
    for field in ("catalog_sha256", "catalog_generation", "active_storage_id"):
        need(isinstance(manifest[field], str) and SHA256.fullmatch(manifest[field]), f"invalid backup {field}")
    need(sha(backup / CATALOG) == manifest["catalog_sha256"], "backup PostgreSQL dump failed digest verification")
    inventory = members(manifest["objects"])
    verify_objects(backup / "objects", inventory)
    return manifest, inventory


def restore(binary: Path, connection: Path, backup: Path, checkpoint: str, bindings: Path, objects: Path) -> dict:
    manifest, inventory = verify(backup, checkpoint, bindings)
    objects = canonical_target(objects)
    need(str(objects) == manifest["object_directory"] and objects.parent.is_dir() and not objects.exists(),
         "restore requires a fresh object directory at the original absolute path")
    with tempfile.TemporaryDirectory(prefix=".infracairn-postgres-restore-", dir=objects.parent) as temp:
        work = Path(temp)
        connection = freeze_connection(connection, work)
        with postgres_environment(connection, work) as environment:
            need(query(environment, EMPTY_TARGET_SQL) == "true", "restore requires an empty database owned by a non-superuser")
            stage = work / "objects"
            stage.mkdir(mode=0o700)
            for digest in inventory:
                target = object_path(stage, digest)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(object_path(backup / "objects", digest), target)
                target.chmod(0o600)
                with target.open("rb") as file:
                    os.fsync(file.fileno())
            verify_objects(stage, inventory)
            staged_catalog = work / CATALOG
            shutil.copyfile(backup / CATALOG, staged_catalog)
            staged_catalog.chmod(0o600)
            need(sha(staged_catalog) == manifest["catalog_sha256"], "backup PostgreSQL dump changed while staging")
            for directory in sorted((path for path in stage.rglob("*") if path.is_dir()), reverse=True):
                sync_folder(directory)
            sync_folder(stage)
            # The operator keeps this new database offline if any check after
            # pg_restore fails. This command never drops a database or catalog.
            restore_catalog(environment, staged_catalog)
            need(query(environment, ORDINARY_SQL) == "true", "restored catalog did not retain the ordinary bound mode")
            need(not objects.exists() and not objects.is_symlink(), "restore object location appeared during verification")
            stage.rename(objects)
            try:
                transfer = endpoints(work, objects, work / "unused-target")
                restored = json.loads(storage(binary, connection, work / "spool", "plan", *transfer))
                need(restored["generation"] == manifest["catalog_generation"] and restored["source_id"] == manifest["active_storage_id"] and
                     members(restored["objects"]) == inventory, "restored catalog and verified object snapshot disagree")
                sync_folder(objects.parent)
            except BaseException:
                objects.rename(stage)
                raise
    return {"status": "restored", "manifest_sha256": checkpoint, "catalog_sha256": manifest["catalog_sha256"], "objects": len(inventory)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    create = actions.add_parser("capture")
    check = actions.add_parser("verify")
    recover = actions.add_parser("restore")
    for command in (create, recover):
        command.add_argument("--registry-binary", type=Path, required=True)
        command.add_argument("--database-url-file", type=Path, required=True)
        command.add_argument("--object-dir", type=Path, required=True)
    for command in (check, recover):
        command.add_argument("--backup", type=Path, required=True)
        command.add_argument("--manifest-sha256", required=True)
    for command in (create, check, recover):
        command.add_argument("--bindings", type=Path, required=True)
    create.add_argument("--output", type=Path, required=True)
    create.add_argument("--planning-database-url-file", type=Path, required=True)
    create.add_argument("--quiesced", action="store_true")
    args = parser.parse_args()
    try:
        if args.action == "capture":
            result = capture(args.registry_binary.resolve(), args.database_url_file.resolve(), args.planning_database_url_file.resolve(), args.object_dir,
                             args.bindings, args.output, quiesced=args.quiesced)
        elif args.action == "restore":
            result = restore(args.registry_binary.resolve(), args.database_url_file.resolve(), args.backup,
                             args.manifest_sha256, args.bindings, args.object_dir)
        else:
            manifest, inventory = verify(args.backup, args.manifest_sha256, args.bindings)
            result = {"status": "verified", "manifest_sha256": args.manifest_sha256,
                      "catalog_sha256": manifest["catalog_sha256"], "objects": len(inventory)}
    except Refused as error:
        print(f"PostgreSQL backup refused: {error}", file=sys.stderr)
        return 2
    except (OSError, ValueError, UnicodeError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        print(f"PostgreSQL backup failed: {type(error).__name__}", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
