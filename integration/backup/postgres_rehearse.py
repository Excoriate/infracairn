#!/usr/bin/env python3
"""Rehearse ordinary PostgreSQL backup and restore on a disposable local cluster."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from fixtures import digest, module
from postgres_snapshot import (CATALOG, EMPTY_TARGET_SQL, capture, postgres_environment, private_text, query, restore, verify)
from rehearse import ACTIVE, ACTIVE_SOURCE, NAME, REVOKED, REVOKED_SOURCE, active_bytes, history, reflected_control
from run import CheckFailed, Registry, isolated_env, loopback_port
from snapshot import Refused, need, object_path, sha, write_json


MOUNT = "/infracairn-fixture"
IMAGE = "docker.io/library/postgres@sha256:160c9d77c84f677c94b26bd4756374f9e5a482a2d225b727776e4d8ad864bf58"
DOCKER_VARIABLES = {"PATH", "HOME", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG"}


def docker(args: list[str], *, data: bytes | None = None, expected: int | set[int] = 0) -> str:
    process = subprocess.run(["docker", *args], input=data, capture_output=True, timeout=100,
                             env={key: value for key, value in os.environ.items() if key in DOCKER_VARIABLES})
    codes = {expected} if isinstance(expected, int) else expected
    need(process.returncode in codes, f"fixture Docker {args[0]} returned {process.returncode}")
    return process.stdout.decode().strip()


@contextmanager
def postgres_cluster(work: Path):
    socket = os.environ.get("DOCKER_HOST") or docker(["context", "inspect", "--format", "{{.Endpoints.docker.Host}}"])
    need(socket.startswith("unix://"), "rehearsal requires a local Docker Engine on a Unix socket")
    image_id = docker(["image", "inspect", "--format", "{{.Id}}", IMAGE])
    need(re.fullmatch(r"sha256:[a-f0-9]{64}", image_id), "use a locally cached PostgreSQL fixture image")
    admin = work / "cluster-password"
    private_text(admin, secrets.token_urlsafe(34) + "\n")
    container = docker(["run", "--pull", "never", "--rm", "-d", "--publish", "127.0.0.1::5432",
                        "--mount", f"type=bind,source={work},target={MOUNT}",
                        "--env", f"POSTGRES_PASSWORD_FILE={MOUNT}/{admin.name}",
                        "--label", "io.infracairn.postgres-backup-fixture=true", image_id])
    need(re.fullmatch(r"[a-f0-9]{64}", container), "Docker did not return an owned fixture container ID")
    try:
        for _ in range(60):
            readiness = docker(["exec", container, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"], expected={0, 1, 2})
            if readiness.endswith("accepting connections"):
                break
            time.sleep(0.2)
        else:
            raise Refused("PostgreSQL fixture did not become ready")
        mapping = docker(["port", container, "5432/tcp"])
        need(re.fullmatch(r"127\.0\.0\.1:[0-9]+", mapping), "fixture PostgreSQL requires an exclusive loopback binding")
        yield container, mapping, image_id
    finally:
        docker(["stop", "-t", "2", container])


def configure_databases(work: Path, container: str, mapping: str) -> dict[str, Path]:
    statements = []
    files = {}
    for label in ("source", "target", "plan", "failed_plan"):
        role, database = label + "_owner", label + "_catalog"
        password = secrets.token_urlsafe(34)
        statements.extend((f"CREATE ROLE {role} LOGIN PASSWORD '{password}';",
                           f"CREATE DATABASE {database} OWNER {role};",
                           f"REVOKE ALL ON DATABASE {database} FROM PUBLIC;",
                           f"GRANT CONNECT ON DATABASE {database} TO {role};"))
        file = work / (role + ".url")
        private_text(file, f"postgresql://{role}:{password}@{mapping}/{database}?sslmode=disable\n")
        files[label] = file
    # Passwords are delivered through standard input. No command arguments,
    # tool output or receipts contain any credential value.
    bootstrap = "\n".join(statements) + "\n"
    docker(["exec", "-i", container, "psql", "-Xq", "-U", "postgres", "--dbname", "postgres", "--set", "ON_ERROR_STOP=1"],
           data=bootstrap.encode())
    return files


def wrap_libpq(work: Path, container: str) -> Path:
    directory = work / "tools"
    directory.mkdir(mode=0o700)
    docker_env = {key: value for key, value in os.environ.items() if key in DOCKER_VARIABLES}
    program = f'''#!{sys.executable}
import os, pathlib, sys
command = ["docker", "exec", "-i", "--env", "PGHOST=127.0.0.1", "--env", "PGPORT=5432"]
for key in ("PGUSER", "PGDATABASE", "PGSSLMODE", "PGCONNECT_TIMEOUT", "LC_ALL"):
    command.extend(("--env", key + "=" + os.environ[key]))
relative = pathlib.Path(os.environ["PGPASSFILE"]).resolve().relative_to(pathlib.Path({str(work)!r}))
command.extend(("--env", "PGPASSFILE=" + {MOUNT!r} + "/" + relative.as_posix(), {container!r}, pathlib.Path(sys.argv[0]).name))
os.execvpe("docker", command + sys.argv[1:], {docker_env!r})
'''
    for tool in ("psql", "pg_dump", "pg_restore"):
        path = directory / tool
        private_text(path, program)
        path.chmod(0o700)
    return directory


@contextmanager
def live(registry: Registry, connection: Path):
    def environment(path: Path) -> dict:
        return {**isolated_env(path), "INFRACAIRN_DATABASE": "postgres", "INFRACAIRN_DATABASE_URL_FILE": str(connection),
                "INFRACAIRN_STORAGE": "filesystem"}

    with patch("run.isolated_env", environment), registry.run():
        yield


def rehearse(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="infracairn-postgres-fixture-") as temp:
        work = Path(temp).resolve()
        with postgres_cluster(work) as (container, mapping, image_id):
            databases = configure_databases(work, container, mapping)
            tools = wrap_libpq(work, container)
            path = str(tools) + os.pathsep + os.environ["PATH"]
            with patch.dict(os.environ, {"PATH": path}):
                return exercise(binary, work, databases, image_id)


def exercise(binary: Path, work: Path, databases: dict[str, Path], image_id: str) -> dict:
    source_db, target_db = databases["source"], databases["target"]
    instance = work / "registry"
    instance.mkdir(mode=0o700)
    registry = Registry(instance, binary, "0" * 40, loopback_port())
    bindings = work / "bindings.json"
    write_json(bindings, {"origin": registry.origin, "files": {
        "credentials": str(registry.credential_file), "provider_keys": str(registry.trust_file),
        "ticket_key": str(registry.ticket_file), "tls_certificate": str(registry.tls.certificate), "tls_key": str(registry.tls.private_key),
    }})
    objects = instance / "data" / "objects"
    with live(registry, source_db):
        registry.tls_checks()
        registry.json("PUT", "/api/v1/namespaces/modules", 200, "operator", {"name": "modules", "public": False})
        manifest, files = module(NAME, ACTIVE, ACTIVE_SOURCE.decode())
        archive = files[manifest["archive"]["filename"]]
        active = registry.decide(registry.stage(manifest, files, 201, "module-publisher").json(), "promote", credential="module-approver")
        manifest, files = module(NAME, REVOKED, REVOKED_SOURCE.decode())
        revoked = registry.decide(registry.stage(manifest, files, 201, "module-publisher").json(), "promote", credential="module-approver")
        active_ticket = registry.download_module(NAME, ACTIVE, "module-reader")
        revoked_ticket = registry.download_module(NAME, REVOKED, "module-reader")
        registry.check_bytes(revoked_ticket, files[manifest["archive"]["filename"]])
        registry.decide(revoked, "revoke", credential="module-approver")
        active_bytes(registry, active_ticket, archive)
        events = history(registry, revoked_ticket)
        need(any(row["action"] == "release.revoked" and row["release_id"] == revoked["id"] for row in events["events"]),
             "source did not retain the revocation event")

    # The source registry and every synthetic writer have exited before the
    # transactionally consistent dump and exact object transfer begin.
    active_object = object_path(objects, digest(archive))
    withheld = work / "withheld-object"
    active_object.rename(withheld)
    failed = work / "no-backup"
    try:
        reflected_control("registry storage copy returned", lambda: capture(binary, source_db, databases["failed_plan"],
                                                                            objects, bindings, failed, quiesced=True))
        need(not failed.exists(), "incomplete source published a backup")
    finally:
        withheld.rename(active_object)
    orphan_blob = b"unreferenced fixture artifact"
    orphan = object_path(objects, digest(orphan_blob))
    orphan.parent.mkdir(parents=True, exist_ok=True)
    orphan.write_bytes(orphan_blob)
    backup = work / "backup"
    reflected_control("empty planning database", lambda: capture(binary, source_db, source_db, objects, bindings, backup, quiesced=True))
    need(not backup.exists(), "planning against a populated database exposed a backup")
    receipt = capture(binary, source_db, databases["plan"], objects, bindings, backup, quiesced=True)
    checkpoint = receipt["manifest_sha256"]
    manifest, inventory = verify(backup, checkpoint, bindings)
    need(len(inventory) == 3 and digest(archive) in inventory and revoked["manifest"]["archive"]["sha256"] in inventory and orphan.name not in inventory,
         "backup did not preserve exactly the two release objects and readiness sentinel")
    retained = work / "source-files-retained"
    objects.rename(retained)

    incomplete = work / "incomplete"
    shutil.copytree(backup, incomplete)
    object_path(incomplete / "objects", digest(archive)).unlink()
    reflected_control("backup is missing a referenced object", lambda: restore(binary, target_db, incomplete, checkpoint, bindings, objects))
    truncated = work / "truncated-dump"
    shutil.copytree(backup, truncated)
    with (truncated / CATALOG).open("r+b") as file:
        file.truncate(128)
    reflected_control("dump failed digest verification", lambda: restore(binary, target_db, truncated, checkpoint, bindings, objects))
    sql_check = work / "check-fresh"
    sql_check.mkdir()
    with postgres_environment(target_db, sql_check) as environment:
        need(query(environment, EMPTY_TARGET_SQL) == "true", "incomplete restore modified the target database")
        target_version = query(environment, "SHOW server_version")
    need(not objects.exists(), "incomplete restore installed object data")
    reflected_control("empty database", lambda: restore(binary, source_db, backup, checkpoint, bindings, objects))
    need(not objects.exists(), "restore against a populated database installed object data")

    restored = restore(binary, target_db, backup, checkpoint, bindings, objects)
    need(restored["catalog_sha256"] == receipt["catalog_sha256"] and restored["objects"] == len(inventory), "backup identity changed")
    with live(registry, target_db):
        registry.tls_checks()
        active_bytes(registry, active_ticket, archive)
        history(registry, revoked_ticket, events)
        following, new_files = module(NAME, "1.0.2", 'output "witness" { value = "independent target write" }\n')
        created = registry.stage(following, new_files, 201, "module-publisher").json()
        need(created["state"] == "candidate", "restored ordinary catalog refused an authorized new stage")
    source_check = work / "check-source"
    source_check.mkdir()
    with postgres_environment(source_db, source_check) as environment:
        need(query(environment, "SELECT COUNT(*) FROM releases") == "2", "restore changed the source catalog")
    return {
        "status": "passed", "observed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "profile": "ordinary-postgresql-filesystem-disposable-loopback", "registry_binary_sha256": sha(binary),
        "postgresql": {"version": target_version, "image_id": image_id, "separate_non_superuser_database_owners": True},
        "backup": {"manifest_sha256": checkpoint, "catalog_sha256": manifest["catalog_sha256"],
                   "catalog_generation": manifest["catalog_generation"], "objects": len(inventory)},
        "registry": {"active_archive_sha256": digest(archive), "retained_capability_redeemed_exact_bytes": True,
                     "revoked_archive_sha256": revoked["manifest"]["archive"]["sha256"], "revoked_id_and_prior_capability_denied": True,
                     "audit_sha256": hashlib.sha256(json.dumps(events, sort_keys=True).encode()).hexdigest(),
                     "audit_events": len(events["events"]), "unrelated_namespace_denied": True, "authorized_post_restore_stage": True},
        "negative_controls": {"missing_source_artifact_refused_capture": True, "missing_backup_artifact_left_target_empty": True,
                              "populated_database_refused": True, "populated_planning_database_refused": True,
                              "truncated_database_dump_left_target_empty": True, "unreferenced_object_excluded": True},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry-binary", type=Path, default=HERE.parent.parent / "build" / "infracairn")
    args = parser.parse_args()
    try:
        binary = args.registry_binary.resolve()
        need(binary.is_file() and os.access(binary, os.X_OK), "build the registry binary before rehearsal")
        result = rehearse(binary)
    except (Refused, CheckFailed) as error:
        print(f"PostgreSQL backup rehearsal refused: {error}", file=sys.stderr)
        return 2
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        print(f"PostgreSQL backup rehearsal failed: {type(error).__name__}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
