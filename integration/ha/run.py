#!/usr/bin/env python3
"""Exercise two real InfraCairn replicas through process loss and storage cutover."""
from __future__ import annotations

import argparse
from contextlib import ExitStack, closing
from datetime import datetime, timezone
import hashlib
from http.client import HTTPSConnection
import json
import os
import secrets
from pathlib import Path
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "integration"))

from fixtures import digest, issue_certificate, issue_grants, module, private_file, release_id
from services import AZURITE, POSTGRES, SEAWEED, Backend, Docker, Failure, S3, azure, command, postgres, require, wait_until

NAME = "ha-sample"
VERSION = "1.0.0"
RELEASE_ID = release_id("module", "", "modules", NAME, "test", VERSION)
DOWNLOAD = f"/v1/modules/modules/{NAME}/test/{VERSION}/download"
VERSIONS = f"/v1/modules/modules/{NAME}/test/versions"


def next_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def fixture_env() -> dict[str, str]:
    return {
        "PATH": os.environ["PATH"], "LC_ALL": "C", "TZ": "UTC", "NO_PROXY": "127.0.0.1,localhost",
        "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
    }


def json_object(raw: bytes) -> dict:
    value = json.loads(raw)
    require(isinstance(value, dict), "expected a JSON object")
    return value


class Replica:
    def __init__(self, cleanup: ExitStack, name: str, root: Path, binary: Path, shared: dict,
                 backend: Backend, origin: str, context: ssl.SSLContext, tokens: dict, port: int | None = None):
        self.name = name
        self.port = port or next_port()
        self.address = f"127.0.0.1:{self.port}"
        self.authority = urlsplit(origin).netloc
        self.context = context
        self.tokens = tokens
        workspace = root / name
        workspace.mkdir()
        env = backend.environment | shared | {
            "INFRACAIRN_LISTEN": self.address, "INFRACAIRN_PUBLIC_URL": origin,
            "INFRACAIRN_DATA_DIR": str(workspace / "local-data"),
        }
        self.logs = workspace / "registry.log"
        with self.logs.open("xb") as log:
            self.process = subprocess.Popen([str(binary), "serve"], env=env, cwd=workspace,
                                            stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        cleanup.callback(self.stop)

    def stop(self) -> None:
        if self.process.poll() is not None:
            return
        self.process.terminate()
        try:
            self.process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)

    def wait_ready(self) -> None:
        def ready():
            require(self.process.poll() is None, f"{self.name} exited before readiness")
            try:
                status, _, body = self.request("/readyz")
                return status == 200 and json_object(body) == {
                    "status": "ready", "database": "ready", "storage": "ready",
                }
            except OSError:
                return False
        wait_until(self.name, ready, seconds=35)

    def request(self, path: str, credential: str | None = None, *, method: str = "GET",
                data: bytes | None = None, content_type: str | None = None) -> tuple[int, dict, bytes]:
        headers = {"Host": self.authority}
        if content_type:
            headers["Content-Type"] = content_type
        if credential:
            headers["Authorization"] = "Bearer " + self.tokens[credential]
        with closing(HTTPSConnection("127.0.0.1", self.port, context=self.context, timeout=6)) as connection:
            connection.request(method, path, body=data, headers=headers)
            response = connection.getresponse()
            body = response.read(2 * 1024 * 1024 + 1)
            require(len(body) <= 2 * 1024 * 1024, f"{self.name} served an oversized fixture response")
            return response.status, {key.lower(): value for key, value in response.getheaders()}, body

    def get(self, path: str, status: int, credential: str | None = None, code: str | None = None) -> tuple[dict, bytes]:
        return self.expect(path, status, credential, code)

    def expect(self, path: str, status: int, credential: str | None, code: str | None, **options) -> tuple[dict, bytes]:
        observed, headers, body = self.request(path, credential, **options)
        label = "download capability" if path.startswith("/downloads/") else path
        require(observed == status, f"{self.name} {label} returned {observed}, expected {status}")
        if code:
            require(json_object(body).get("code") == code, f"{self.name} {label} did not report {code}")
        return headers, body

    def write_json(self, method: str, path: str, status: int, credential: str, data: dict,
                   code: str | None = None) -> dict:
        _, body = self.expect(path, status, credential, code, method=method,
                              data=json.dumps(data).encode(), content_type="application/json")
        return json_object(body)

    def stage(self, manifest: dict, files: dict[str, bytes], status: int = 201, code: str | None = None) -> dict:
        boundary = secrets.token_hex(18)
        parts = [
            f'--{boundary}\r\nContent-Disposition: form-data; name="manifest"\r\n\r\n'.encode(),
            json.dumps(manifest).encode(), b"\r\n",
        ]
        for name, body in sorted(files.items()):
            parts.extend([
                f'--{boundary}\r\nContent-Disposition: form-data; name="artifact"; filename="{name}"\r\n'.encode(),
                b"Content-Type: application/octet-stream\r\n\r\n", body, b"\r\n",
            ])
        parts.append(f"--{boundary}--\r\n".encode())
        _, raw = self.expect("/api/v1/releases", status, "module-publisher", code, method="POST",
                             data=b"".join(parts), content_type=f"multipart/form-data; boundary={boundary}")
        return json_object(raw)

    def ticket(self, version: str = VERSION) -> str:
        path = f"/v1/modules/modules/{NAME}/test/{version}/download"
        headers, _ = self.get(path, 204, "module-reader")
        target = urlsplit(headers.get("x-terraform-get", ""))
        require(target.scheme == "https" and target.netloc == self.authority and not target.query and
                not target.fragment and target.path.startswith("/downloads/"),
                f"{self.name} did not mint a ticket for the shared HTTPS origin")
        return target.path

    def bytes(self, ticket: str, expected: bytes) -> None:
        headers, contents = self.get(ticket, 200)
        require(contents == expected and "no-store" in headers.get("cache-control", ""),
                f"{self.name} served different or cacheable private archive bytes")

    def private_release(self) -> None:
        self.get(DOWNLOAD, 404)
        self.get(DOWNLOAD, 404, "other-reader")
        _, listing = self.get(VERSIONS, 200, "module-reader")
        modules = json_object(listing).get("modules", [])
        require(len(modules) == 1 and [item["version"] for item in modules[0]["versions"]] == [VERSION],
                f"{self.name} did not expose exactly the admitted module version")


def operator(argv: list[str], environment: dict, label: str, expected: int = 0, code: str | None = None) -> dict:
    result = command(argv, env=environment, timeout=35, check=False)
    require(result.returncode == expected, f"{label} exited with {result.returncode}, expected {expected}")
    require(not (result.stdout if expected else result.stderr), f"{label} mixed result and diagnostic streams")
    output = json_object(result.stderr if expected else result.stdout)
    if code:
        require(output.get("code") == code, f"{label} did not report {code}")
    return output


def verify_fixture(binary: Path, root: Path, destination_type: str, docker: Docker, cleanup: ExitStack) -> dict:
    env = fixture_env()
    dsn, postgres_version = postgres(docker, cleanup)
    s3 = S3(docker, cleanup, root, env)
    source = s3.bucket("ha-source")
    destination = s3.bucket("ha-destination") if destination_type == "s3" else azure(docker, cleanup, root, env)

    tls = issue_certificate(root / "tls")
    context = ssl.create_default_context(cafile=str(tls.root_certificate))
    credentials, seal, database = (root / name for name in ("credentials.json", "ticket-key", "database-dsn"))
    tokens = issue_grants(credentials, RELEASE_ID)
    private_file(seal, secrets.token_urlsafe(34))
    private_file(database, dsn)
    shared = {
        "INFRACAIRN_DATABASE": "postgres", "INFRACAIRN_DATABASE_URL_FILE": str(database),
        "INFRACAIRN_CREDENTIALS_FILE": str(credentials), "INFRACAIRN_TICKET_KEY_FILE": str(seal),
        "INFRACAIRN_TLS_CERT_FILE": str(tls.certificate), "INFRACAIRN_TLS_KEY_FILE": str(tls.private_key),
    }
    canonical_port = next_port()
    origin = f"https://127.0.0.1:{canonical_port}"

    def start(name: str, store: Backend, port: int | None = None, ready: bool = True) -> Replica:
        replica = Replica(cleanup, name, root, binary, shared, store, origin, context, tokens, port)
        if ready:
            replica.wait_ready()
        return replica

    first = start("first", source, canonical_port)
    second = start("second", source)
    wrong = start("wrong-backend", destination, ready=False)
    status = wrong.process.wait(timeout=35)
    require(status != 0 and b"storage binding failed" in wrong.logs.read_bytes(),
            "a replica configured for a different storage backend did not fail binding")
    second.get("/readyz", 200)

    namespace = {"name": "modules", "public": False}
    first.write_json("PUT", "/api/v1/namespaces/modules", 200, "operator", namespace)
    manifest, files = module(NAME, VERSION, 'output "replica_fixture" { value = "same published bytes" }\n')
    archive = files[manifest["archive"]["filename"]]
    artifact_sha = digest(archive)
    staged = first.stage(manifest, files)
    require(staged["id"] == RELEASE_ID and staged["state"] == "candidate", "first replica did not stage the exact candidate")
    second.get(DOWNLOAD, 404, "module-reader")
    active = second.write_json("POST", f"/api/v1/releases/{RELEASE_ID}/promote", 200, "module-approver",
                               {"reason": "HA fixture release"})
    require(active["id"] == RELEASE_ID and active["state"] == "active" and
            active["manifest_sha256"] == staged["manifest_sha256"], "cross-replica promotion changed the staged identity")
    first.private_release()
    second.private_release()
    issued_on_first = first.ticket()
    second.bytes(issued_on_first, archive)

    first.process.kill()
    require(first.process.wait(timeout=8) == -signal.SIGKILL, "the first owned replica did not exit from SIGKILL")
    started = time.monotonic()
    second.bytes(issued_on_first, archive)
    surviving_read_ms = round((time.monotonic() - started) * 1000)
    try:
        first.request("/healthz")
    except OSError:
        pass
    else:
        raise Failure("the stopped replica is still responding on its fixture port")
    second.private_release()
    second.bytes(second.ticket(), archive)
    replacement = start("replacement", source, canonical_port)
    replacement.private_release()
    replacement.bytes(issued_on_first, archive)
    second.bytes(replacement.ticket(), archive)

    paths = ["--source", str(source.operator_config), "--destination", str(destination.operator_config)]
    storage_env = s3.env | shared | {"INFRACAIRN_DATA_DIR": str(root / "migration-cli")}

    def storage(action: str, options: list[str], expected: int = 0, code: str | None = None) -> dict:
        return operator([str(binary), "storage", action, *options], storage_env, "storage " + action, expected, code)

    frozen = storage("freeze", paths)
    require(frozen["fence_id"] and frozen["active_store_id"] == frozen["source_store_id"] and
            frozen["source_store_id"] != frozen["destination_store_id"], "the publication fence did not hold the source")
    second.bytes(issued_on_first, archive)
    next_version = "1.0.1"
    next_manifest, next_files = module(NAME, next_version,
                                      'output "replica_fixture" { value = "published after cutover" }\n')
    second.stage(next_manifest, next_files, 409, "storage_publish_frozen")

    plan = storage("plan", paths)
    inventory = {item["sha256"]: item["size"] for item in plan["objects"]}
    require(len(inventory) == 2 and inventory.get(artifact_sha) == len(archive),
            "frozen inventory did not contain the exact artifact and readiness sentinel")
    plan_file = root / "plan.json"
    private_file(plan_file, json.dumps(plan))
    copy_args = [*paths, "--plan", str(plan_file)]
    switch_args = [*copy_args, "--fence", frozen["fence_id"]]
    storage("cutover", switch_args, 6, "storage_unavailable")
    second.bytes(issued_on_first, archive)
    copied = storage("copy", copy_args)
    require(copied["copied"] == copied["verified"] == len(inventory) and
            copied["plan_sha256"] == plan["plan_sha256"], "copy did not verify the full frozen inventory")
    replay = storage("copy", copy_args)
    require(replay["already_present"] == replay["verified"] == len(inventory) and replay["copied"] == 0,
            "retry did not verify and reuse the exact destination bytes")
    cutover = storage("cutover", switch_args)
    require(cutover["fence_id"] == frozen["fence_id"] and cutover["active_store_id"] == frozen["destination_store_id"],
            "cutover did not persist the verified destination under the fence")
    require(s3.read_object(source, artifact_sha, root / "old-object") == archive,
            "the stale source stopped containing the expected artifact bytes")

    for stale in (second, replacement):
        stale.get("/healthz", 200)
        stale.get("/readyz", 503, code="storage_target_changed")
        headers, _ = stale.get(DOWNLOAD, 503, "module-reader", code="storage_target_changed")
        require("x-terraform-get" not in headers, f"{stale.name} leaked a ticket on stale storage")
        stale.get(issued_on_first, 503, code="storage_target_changed")

    updated_first = start("updated-first", destination)
    updated_second = start("updated-second", destination)
    for replica in (updated_first, updated_second):
        replica.private_release()
        replica.bytes(issued_on_first, archive)
    updated_first.bytes(updated_second.ticket(), archive)

    thawed = storage("thaw", ["--active", str(destination.operator_config), "--fence", frozen["fence_id"]])
    require(thawed.get("fence_id", "") == "" and thawed["active_store_id"] == cutover["active_store_id"],
            "reopening publication changed the verified storage binding")
    next_release = updated_second.stage(next_manifest, next_files)
    expected_next_id = release_id("module", "", "modules", NAME, "test", next_version)
    require(next_release["id"] == expected_next_id and next_release["state"] == "candidate",
            "publication did not resume on the verified destination")
    next_active = updated_first.write_json("POST", f"/api/v1/releases/{expected_next_id}/promote",
                                          200, "module-approver", {"reason": "HA fixture after cutover"})
    require(next_active["state"] == "active" and next_active["id"] == expected_next_id,
            "the destination could not approve the post-cutover candidate")
    updated_second.bytes(updated_first.ticket(next_version), next_files[next_manifest["archive"]["filename"]])
    updated_first.bytes(issued_on_first, archive)

    return {
        "status": "passed", "observed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "postgres": {"version": postgres_version, "image": POSTGRES},
        "storage_images": {"source": SEAWEED, "destination": SEAWEED if destination_type == "s3" else AZURITE},
        "destination": destination_type,
        "release": {"id": RELEASE_ID, "manifest_sha256": active["manifest_sha256"], "artifact_sha256": artifact_sha,
                    "artifact_bytes": len(archive)},
        "observations": {
            "stage_first_promote_second": True, "private_native_distribution": True, "wrong_backend_start_refused": True,
            "cross_replica_pre_stop_ticket": True, "owned_replica_sigkill": True,
            "surviving_replica_held_ticket": True, "single_surviving_read_ms": surviving_read_ms,
            "replacement_empty_local_directory": True, "freeze_denied_publish_and_kept_reads": True,
            "uncopied_destination_refused": True, "verified_copied_objects": copied["verified"],
            "retry_reused_objects": replay["already_present"], "stale_replicas_live_but_read_denied": 2,
            "stale_source_still_had_archive": True, "destination_replicas_redeemed_held_ticket": 2,
            "thaw_restored_publish_and_native_download": True,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, help="test an exact executable instead of building from the current checkout")
    parser.add_argument("--destination", choices=["s3", "azure"], default="s3")
    args = parser.parse_args()
    try:
        for tool in ("docker", "openssl", "aws", "go", "git", *(("az",) if args.destination == "azure" else ())):
            require(shutil.which(tool), f"{tool} is required")
        with tempfile.TemporaryDirectory(prefix="infracairn-ha-") as work, ExitStack() as cleanup:
            root = Path(work)
            binary = root / "infracairn"
            if args.binary:
                supplied = args.binary.resolve(strict=True)
                require(supplied.is_file() and os.access(supplied, os.X_OK), "supply a regular executable registry binary")
                shutil.copy2(supplied, binary)
            else:
                build = subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-o", str(binary),
                                        "./cmd/infracairn"], cwd=ROOT, stdin=subprocess.DEVNULL, check=False,
                                       env=os.environ | {"GOTOOLCHAIN": "go1.26.12", "CGO_ENABLED": "0"}, timeout=180)
                require(build.returncode == 0, "could not build the registry")
            docker = Docker()
            result = verify_fixture(binary, root, args.destination, docker, cleanup)
            with binary.open("rb") as stream:
                binary_sha = hashlib.file_digest(stream, "sha256").hexdigest()
            metadata = command(["go", "version", "-m", str(binary)]).stdout.decode().splitlines()
            result["binary"] = {"sha256": binary_sha, "built_in_fixture": args.binary is None,
                                "version": json_object(command([str(binary), "version"]).stdout)["version"],
                                "build": [line.strip() for line in metadata if line.lstrip().startswith(
                                    ("build\tvcs.revision=", "build\tvcs.modified=", "build\tGOOS=", "build\tGOARCH="))]}
        docker.assert_clean()
        result["observations"]["owned_containers_after_cleanup"] = 0
        print(json.dumps(result, indent=2, sort_keys=True))
    except (Failure, OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        # Child argv and provider diagnostics can contain fixture secrets.
        detail = str(error) if isinstance(error, Failure) else type(error).__name__
        print(f"HA check failed: {detail}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
