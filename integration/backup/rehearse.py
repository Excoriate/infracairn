#!/usr/bin/env python3
"""Exercise ordinary backup, upgrade and rollback with both stock clients."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from fixtures import digest, module
from run import Client, Registry, loopback_port
from snapshot import Refused, capture, need, object_path, read_json, restore, sha, sqlite_check, verify, write_json

NAME = "backup-module"
ACTIVE = "1.0.0"
REVOKED = "1.0.1"
ACTIVE_SOURCE = b'output "witness" { value = "verified ordinary restore" }\n'
REVOKED_SOURCE = b'output "witness" { value = "historically revoked version" }\n'


def reflected_control(expected: str, action) -> None:
    try:
        action()
    except Refused as error:
        need(expected in str(error), f"control hit the wrong failure; expected {expected}")
    else:
        raise Refused(f"control unexpectedly passed; expected {expected}")


def native(client: Client, directory: Path, registry: Registry) -> str:
    configuration = f'''module "verified" {{
  source = "{registry.address}/modules/{NAME}/test"
  version = "{ACTIVE}"
}}
output "witness" {{ value = module.verified.witness }}
'''
    env = client.configure(directory, registry, registry.tokens["module-reader"], configuration)
    for args in (["init", "-backend=false", "-input=false", "-no-color"],
                 ["validate", "-no-color"]):
        result = subprocess.run([client.executable, *args], env=env, cwd=directory, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=60)
        need(result.returncode == 0, f"{client.name} {args[0]} failed on the exact native registry address")
    selected = read_json(directory / ".terraform/modules/modules.json")
    matches = [item for item in selected["Modules"] if item["Key"] == "verified"]
    need(len(matches) == 1 and matches[0].get("Version") == ACTIVE, f"{client.name} installed a different version")
    path = (directory / matches[0]["Dir"]).resolve()
    need(path.is_relative_to(directory.resolve() / ".terraform" / "modules"),
         f"{client.name} did not install from the registry into its cold module cache")
    installed = (path / "main.tf").read_bytes()
    need(installed == ACTIVE_SOURCE, f"{client.name} installed bytes differ from the approved fixture")
    return digest(installed)


def active_bytes(registry: Registry, original_ticket: str, archive: bytes) -> None:
    registry.check_bytes(original_ticket, archive)
    registry.check_bytes(registry.download_module(NAME, ACTIVE, "module-reader"), archive)


def history(registry: Registry, revoked_ticket: str, expected_audit: dict | None = None) -> dict:
    versions = f"/v1/modules/modules/{NAME}/test/versions"
    result = registry.json("GET", versions, 200, "module-reader")
    need([item["version"] for entry in result["modules"] for item in entry["versions"]] == [ACTIVE],
         "native discovery lost its active/revoked distinction")
    revoked = f"/v1/modules/modules/{NAME}/test/{REVOKED}/download"
    registry.request("GET", revoked, 404, credential="module-reader")
    registry.request("GET", revoked_ticket, 404)
    registry.request("GET", f"/v1/modules/modules/{NAME}/test/{ACTIVE}/download", 404, credential="other-reader")
    audit = registry.json("GET", "/api/v1/namespaces/modules/audit", 200, "module-approver")
    if expected_audit is not None:
        need(audit == expected_audit, "restored audit differs from the original history")
    return audit


def restore_control(archive: Path, checkpoint: str, bindings: Path, data: Path, workspace: Path) -> None:
    partial = workspace / "partial-bindings.json"
    shared = read_json(bindings)
    del shared["files"]["ticket_key"]
    write_json(partial, shared)
    reflected_control("required credential and trust references", lambda: restore(archive, checkpoint, partial, data))
    need(not data.exists(), "partial restore exposed a data directory")
    stale = workspace / "different-origin.json"
    different = read_json(bindings)
    different["origin"] = "https://127.0.0.1:1"
    write_json(stale, different)
    reflected_control("registry bindings are incompatible", lambda: restore(archive, checkpoint, stale, data))
    need(not data.exists(), "different-origin restore exposed a data directory")
    wrong_path = data.with_name("wrong-layout")
    reflected_control("original absolute filesystem storage layout",
                      lambda: restore(archive, checkpoint, bindings, wrong_path))
    need(not wrong_path.exists(), "different-layout restore exposed a data directory")


def run(old: Path, new: Path, baseline_revision: str | None) -> dict:
    need({p.name for p in Path("/sys/class/net").iterdir()} == {"lo"}, "use an isolated Linux network namespace")
    need(sha(old) != sha(new), "supply two different, immutable registry executables")
    with tempfile.TemporaryDirectory(prefix="infracairn-ordinary-") as temp:
        workspace = Path(temp).resolve()
        instance = workspace / "ordinary"
        instance.mkdir()
        registry = Registry(instance, old, "0" * 40, loopback_port())
        data = instance / "data"
        objects = data / "objects"
        config = workspace / "bindings-references.json"
        write_json(config, {
            "origin": registry.origin,
            "files": {"credentials": str(registry.credential_file), "provider_keys": str(registry.trust_file),
                      "ticket_key": str(registry.ticket_file), "tls_certificate": str(registry.tls.certificate),
                      "tls_key": str(registry.tls.private_key)},
        })
        client_probe = workspace / "client-probe"
        client_probe.mkdir(mode=0o700)
        clients = [Client.find(name, client_probe) for name in ("terraform", "tofu")]
        results = {client.name: {"version": client.version, "target": f"{client.os}/{client.architecture}",
                                 "installed_main_sha256": {}} for client in clients}

        def install(phase: str):
            for client in clients:
                installed = native(client, workspace / f"{phase}-{client.name}", registry)
                results[client.name]["installed_main_sha256"][phase] = installed

        with registry.run():
            registry.json("PUT", "/api/v1/namespaces/modules", 200, "operator", {"name": "modules", "public": False})
            first, files = module(NAME, ACTIVE, ACTIVE_SOURCE.decode())
            archive = files[first["archive"]["filename"]]
            active = registry.decide(registry.stage(first, files, 201, "module-publisher").json(),
                                     "promote", credential="module-approver")
            second, files = module(NAME, REVOKED, REVOKED_SOURCE.decode())
            revoked = registry.decide(registry.stage(second, files, 201, "module-publisher").json(),
                                      "promote", credential="module-approver")
            first_ticket = registry.download_module(NAME, ACTIVE, "module-reader")
            second_ticket = registry.download_module(NAME, REVOKED, "module-reader")
            registry.check_bytes(second_ticket, files[second["archive"]["filename"]])
            registry.decide(revoked, "revoke", credential="module-approver")
            original_audit = history(registry, second_ticket)
            events = original_audit["events"]
            need(any(item["release_id"] == revoked["id"] and item["action"] == "release.revoked" for item in events),
                 "source did not record historic revocation")
            active_bytes(registry, first_ticket, archive)
            install("before")

        # The source process is stopped and no operator or direct object writers
        # run while the catalog snapshot and referenced objects are captured.
        live_archive = object_path(objects, digest(archive))
        saved = workspace / "temporarily-withheld-archive"
        live_archive.rename(saved)
        failed = workspace / "failed-backup"
        try:
            reflected_control("registry storage copy returned 6",
                              lambda: capture(new, data, config, failed, quiesced=True))
            need(not failed.exists(), "failed source capture exposed a backup")
        finally:
            saved.rename(live_archive)

        orphan_body = b"unreferenced fixture data must stay out of an ordinary backup"
        orphan = object_path(objects, digest(orphan_body))
        orphan.parent.mkdir(parents=True, exist_ok=True)
        orphan.write_bytes(orphan_body)
        backup = workspace / "backup"
        captured = capture(new, data, config, backup, quiesced=True)
        checkpoint = captured["manifest_sha256"]
        manifest, inventory = verify(backup, checkpoint, config)
        need(digest(archive) in inventory and second["archive"]["sha256"] in inventory and len(inventory) == 3 and
             orphan.name not in inventory, "backup did not contain just the two released objects and readiness probe")
        before_tables = sqlite_check(backup / "catalog.db")

        # Retain original data separately. Repopulate only the original logical
        # data path so the configured filesystem location stays identical.
        retained = workspace / "original-source-retained"
        data.rename(retained)
        restore_control(backup, checkpoint, config, data, workspace)
        missing = workspace / "incomplete-backup"
        shutil.copytree(backup, missing)
        object_path(missing / "objects", digest(archive)).unlink()
        reflected_control("missing a referenced object", lambda: restore(missing, checkpoint, config, data))
        need(not data.exists(), "incomplete object set exposed a data directory")
        restored = restore(backup, checkpoint, config, data)
        need(restored["catalog_sha256"] == manifest["catalog_sha256"], "restore replaced catalog snapshot bytes")
        registry.binary = new
        with registry.run():
            active_bytes(registry, first_ticket, archive)
            history(registry, second_ticket, original_audit)
            install("upgraded")

        upgraded_tables = sqlite_check(data / "catalog.db")
        added = sorted(upgraded_tables - before_tables)
        need(added and before_tables <= upgraded_tables, "the newer binary did not exercise an additive catalog change")
        need(sha(data / "catalog.db") != manifest["catalog_sha256"], "catalog migration did not change database bytes")

        # Roll back by opening a fresh copy under the old binary. The upgraded
        # catalog is retained separately, and no new publication occurred there.
        upgraded = workspace / "upgraded-retained"
        data.rename(upgraded)
        rolled_back = restore(backup, checkpoint, config, data)
        need(rolled_back["catalog_sha256"] == manifest["catalog_sha256"], "rollback did not restore the preserved format")
        need(sqlite_check(data / "catalog.db") == before_tables, "rollback copy already contained migrated tables")
        registry.binary = old
        with registry.run():
            active_bytes(registry, first_ticket, archive)
            history(registry, second_ticket, original_audit)
            install("rolled_back")
        need(sha(backup / "manifest.json") == checkpoint and sha(backup / "catalog.db") == manifest["catalog_sha256"],
             "upgrade or rollback changed the backup")
        return {
            "status": "passed", "observed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "profile": "single-node-sqlite-filesystem-linux-loopback",
            "baseline": {"revision": baseline_revision, "binary_sha256": sha(old)},
            "upgrade": {"binary_sha256": sha(new), "catalog_tables_added": added},
            "archive": {"release_id": active["id"], "sha256": digest(archive), "bytes": len(archive),
                        "revoked_release_id": revoked["id"], "revoked_archive_sha256": second["archive"]["sha256"]},
            "backup": {"manifest_sha256": checkpoint, "catalog_sha256": manifest["catalog_sha256"],
                       "object_count": len(inventory), "sqlite_version": sqlite3.sqlite_version,
                       "sqlite_backup_api": True, "separate_credential_and_trust_bindings": True},
            "clients": results, "audit_event_count": len(events),
            "observations": {
                "missed_source_object_refused_capture": True, "missing_backup_object_refused_restore": True,
                "partial_configuration_refused_restore": True, "different_origin_refused_restore": True,
                "different_store_layout_refused_restore": True, "unreferenced_object_excluded": True,
                "held_active_ticket_redeemed_after_upgrade_and_rollback": True,
                "held_revoked_ticket_denied_after_upgrade_and_rollback": True,
                "scoped_access_preserved": True, "audit_history_equal": True,
                "rollback_started_from_pre_upgrade_database": True, "upgrade_trial_used_reads_only": True,
            },
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-binary", type=Path, required=True)
    parser.add_argument("--baseline-revision")
    parser.add_argument("--upgrade-binary", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(run(args.baseline_binary.resolve(strict=True), args.upgrade_binary.resolve(strict=True),
                             args.baseline_revision), indent=2, sort_keys=True))
    except Refused as error:
        print(f"Ordinary backup rehearsal refused: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
