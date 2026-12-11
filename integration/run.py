#!/usr/bin/env python3
"""Exercise the built registry and both stock CLIs over trusted loopback TLS."""

import argparse
import contextlib
import copy
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from fixtures import (
    artifact, digest, issue_certificate, issue_evidence_signer, issue_grants, module,
    private_file, provider, release_id,
)


class CheckFailed(RuntimeError):
    pass


def require(condition: object, message: str) -> None:
    if not condition:
        raise CheckFailed(message)


def loopback_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def isolated_env(home: Path) -> dict[str, str]:
    return {
        "HOME": str(home), "PATH": os.environ["PATH"], "LC_ALL": "C",
        "CHECKPOINT_DISABLE": "1", "TF_IN_AUTOMATION": "1",
        # Reserve the route to this fixture. On Linux the recommended Docker
        # invocation also denies network at the namespace boundary.
        "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
        "NO_PROXY": "127.0.0.1,localhost",
    }


@dataclass(frozen=True)
class Response:
    status: int
    headers: dict
    body: bytes

    def json(self) -> dict:
        value = json.loads(self.body)
        require(isinstance(value, dict), "expected a JSON object")
        return value


class Registry:
    def __init__(self, directory: Path, binary: Path, fingerprint: str, port: int):
        self.directory = directory
        self.binary = binary
        self.port = port
        self.address = f"127.0.0.1:{port}"
        self.origin = f"https://{self.address}"
        self.tls = issue_certificate(directory / "tls")
        self.ctx = ssl.create_default_context(cafile=str(self.tls.root_certificate))
        self.credential_file = directory / "credentials.json"
        candidate = release_id("module", "", "modules", "network", "test", "1.1.0")
        self.tokens = issue_grants(self.credential_file, candidate)
        self.ticket_file = directory / "ticket-key"
        private_file(self.ticket_file, secrets.token_urlsafe(34))
        self.trust_file = directory / "trusted-keys.json"
        private_file(self.trust_file, json.dumps({"providers": [fingerprint]}))
        self.process: subprocess.Popen | None = None

    def request(
        self, method: str, path: str, expected: int | set[int], *,
        credential: str | None = None, body: bytes | None = None,
        headers: dict | None = None, context: ssl.SSLContext | None = None,
        code: str | None = None,
    ) -> Response:
        header = dict(headers or {})
        if credential:
            header["Authorization"] = "Bearer " + self.tokens[credential]
        absolute = urlsplit(path)
        # Download URLs are capabilities. Treat them as secret, and never
        # follow another origin when a response contains a bad ticket URL.
        if absolute.scheme:
            require(absolute.scheme == "https" and absolute.netloc == self.address,
                    "download capability did not stay on the fixture origin")
            path = absolute.path + (f"?{absolute.query}" if absolute.query else "")
        with contextlib.closing(http.client.HTTPSConnection(
            "127.0.0.1", self.port, context=context or self.ctx, timeout=7,
        )) as conn:
            conn.request(method, path, body=body, headers=header)
            response = conn.getresponse()
            result = Response(response.status, {key.lower(): value for key, value in response.getheaders()}, response.read())
        expected_set = {expected} if isinstance(expected, int) else expected
        route = "/downloads/{capability}" if path.startswith("/downloads/") else path
        require(result.status in expected_set,
                f"{method} {route}: status {result.status}, expected {sorted(expected_set)}")
        if code:
            require(result.json().get("code") == code, f"{method} {route}: expected error {code}")
        return result

    def json(
        self, method: str, path: str, expected: int, credential: str | None = None,
        value: dict | None = None, code: str | None = None,
    ) -> dict:
        body = json.dumps(value).encode() if value is not None else None
        headers = {"Content-Type": "application/json"} if body is not None else {}
        return self.request(method, path, expected, credential=credential, body=body, headers=headers, code=code).json()

    def stage(self, manifest: dict, files: dict[str, bytes], expected: int | set[int], credential: str = "operator") -> Response:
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
        return self.request("POST", "/api/v1/releases", expected, credential=credential, body=b"".join(parts),
                            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})

    def cli(self, arguments: list[str], credential: str, expected: int = 0) -> dict:
        env = {
            **isolated_env(self.directory), "INFRACAIRN_URL": self.origin,
            "INFRACAIRN_TOKEN": self.tokens[credential],
            "SSL_CERT_FILE": str(self.tls.root_certificate),
        }
        result = subprocess.run([str(self.binary), *arguments], cwd=self.directory, env=env,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
        require(result.returncode == expected, f"management CLI {arguments[0]} returned {result.returncode}, expected {expected}")
        response = result.stdout if expected == 0 else result.stderr
        require(not (result.stderr if expected == 0 else result.stdout),
                f"management CLI {arguments[0]} mixed JSON and diagnostic streams")
        decoded = json.loads(response)
        require(isinstance(decoded, dict), f"management CLI {arguments[0]} did not return one JSON object")
        return decoded

    @contextlib.contextmanager
    def run(self):
        env = {
            **isolated_env(self.directory), "INFRACAIRN_LISTEN": self.address,
            "INFRACAIRN_PUBLIC_URL": self.origin,
            "INFRACAIRN_DATA_DIR": str(self.directory / "data"),
            "INFRACAIRN_CREDENTIALS_FILE": str(self.credential_file),
            "INFRACAIRN_TICKET_KEY_FILE": str(self.ticket_file),
            "INFRACAIRN_TRUSTED_KEYS_FILE": str(self.trust_file),
            "INFRACAIRN_TLS_CERT_FILE": str(self.tls.certificate),
            "INFRACAIRN_TLS_KEY_FILE": str(self.tls.private_key),
        }
        with (self.directory / "server.log").open("ab") as logs:
            self.process = subprocess.Popen(
                [str(self.binary), "serve"], cwd=self.directory, env=env,
                stdin=subprocess.DEVNULL, stdout=logs, stderr=logs,
            )
            try:
                for _ in range(120):
                    require(self.process.poll() is None, "registry exited before serving HTTPS readiness")
                    try:
                        self.request("GET", "/readyz", 200)
                        break
                    except ssl.SSLCertVerificationError as error:
                        raise CheckFailed(f"registry failed disposable CA verification: {error.verify_message}") from error
                    except OSError:
                        time.sleep(0.1)
                else:
                    raise CheckFailed("registry did not reach HTTPS readiness on its loopback listener")
                yield self
            finally:
                if self.process.poll() is None:
                    self.process.terminate()
                    try:
                        self.process.wait(timeout=25)
                    except subprocess.TimeoutExpired:
                        self.process.kill()
                        self.process.wait(timeout=5)
                self.process = None

    def tls_checks(self) -> None:
        discovery = self.json("GET", "/.well-known/terraform.json", 200)
        require(discovery == {"modules.v1": "/v1/modules/", "providers.v1": "/v1/providers/"},
                "discovery response advertises unexpected services")
        try:
            self.request("GET", "/.well-known/terraform.json", 200,
                         context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
        except ssl.SSLCertVerificationError:
            return
        raise CheckFailed("client without the disposable CA trusted the registry")

    def decide(self, release: dict, operation: str, expected: int = 200, credential: str = "operator", code: str | None = None) -> dict:
        return self.json("POST", f"/api/v1/releases/{release['id']}/{operation}", expected,
                         credential, {"reason": "integration decision"}, code)

    def download_module(self, package: str, version: str, credential: str) -> str:
        result = self.request("GET", f"/v1/modules/modules/{package}/test/{version}/download", 204,
                              credential=credential)
        ticket = result.headers.get("x-terraform-get", "")
        require(ticket, "native module response has no download capability")
        return ticket

    def check_bytes(self, ticket: str, expected: bytes, subdir: str = "") -> None:
        if subdir:
            suffix = f"//{subdir}"
            require(ticket.endswith(suffix), "native module omitted its declared subdirectory")
            ticket = ticket[:-len(suffix)]
        result = self.request("GET", ticket, 200)
        require(result.body == expected, "downloaded bytes differ from the staged artifact")


def module_lifecycle(registry: Registry, client: "Client") -> tuple[dict, str]:
    registry.json("PUT", "/api/v1/namespaces/modules", 200, "operator", {"name": "modules", "public": False})
    registry.json("PUT", "/api/v1/namespaces/other", 200, "operator", {"name": "other", "public": False})
    leaf_source = 'output "constant" { value = "from nested registry module" }\n'
    leaf, leaf_files = module("leaf", "1.0.0", leaf_source)
    management_fixture = registry.directory / "management-fixture"
    management_fixture.mkdir()
    for name, body in leaf_files.items():
        (management_fixture / name).write_bytes(body)
    # Omit caller-supplied digest and size to check its upload preparation.
    minimal_manifest = {**leaf, "archive": {"filename": leaf["archive"]["filename"]}}
    meta = management_fixture / "manifest.json"
    meta.write_text(json.dumps(minimal_manifest))
    staged_leaf = registry.cli(["publish", "--manifest", str(meta)], "module-publisher")
    require(staged_leaf["manifest"]["archive"] == leaf["archive"], "CLI did not stage the exact supplied archive")
    registry.decide(staged_leaf, "promote")

    source = f'''variable "label" {{ type = string }}
module "leaf" {{
  source  = "{registry.address}/modules/leaf/test"
  version = "1.0.0"
}}
output "identity" {{ value = "${{var.label}}:${{module.leaf.constant}}" }}
'''
    different_source = source.replace("var.label", "upper(var.label)")
    old, old_files = module("network", "1.0.0", different_source)
    old_release = registry.decide(registry.stage(old, old_files, 201).json(), "promote")
    other_major, files = module("network", "2.0.0", different_source)
    registry.decide(registry.stage(other_major, files, 201).json(), "promote")

    registry.json("PUT", "/api/v1/namespaces/modules", 200, "operator",
                  {"name": "modules", "public": False, "required_profiles": ["native"]})
    source += """variable "tags" {
  type = map(string)
  default = {}
}
"""
    manifest, files = module("network", "1.1.0", source, "modules/network")
    candidate = registry.stage(manifest, files, 201, "module-publisher").json()
    require(candidate.get("state") == "candidate", "stage unexpectedly activated a release")
    coordinates = f"/api/v1/releases/{candidate['id']}"
    registry.json("GET", coordinates, 404, code="not_found")
    registry.json("GET", coordinates, 404, "module-reader", code="not_found")
    registry.json("GET", coordinates, 404, "other-reader", code="not_found")
    registry.json("GET", coordinates, 401, "expired-reader", code="invalid_credential")
    registry.json("GET", coordinates, 200, "preview-ci")
    catalog = registry.json("GET", "/api/v1/catalog?q=network", 200, "other-reader")
    require(catalog.get("packages") == [], "a reader from another namespace saw a private package")
    versions = "/v1/modules/modules/network/test/versions"
    ordinary = registry.json("GET", versions, 200, "module-reader")["modules"][0]["versions"]
    require({x["version"] for x in ordinary} == {"1.0.0", "2.0.0"}, "candidate leaked to ordinary version discovery")
    preview = registry.json("GET", versions, 200, "preview-ci")["modules"][0]["versions"]
    require({x["version"] for x in preview} == {"1.0.0", "1.1.0", "2.0.0"},
            "preview grant did not combine the exact candidate with permitted published versions")
    ticket = registry.download_module("network", "1.1.0", "preview-ci")
    registry.check_bytes(ticket, files[manifest["archive"]["filename"]], manifest["module_subdir"])

    registry.decide(candidate, "promote", 404, "module-publisher", "not_found")
    registry.decide(candidate, "promote", 422, "module-approver", "evidence_required")
    rehearsal = registry.directory / "candidate-rehearsal"
    client.native_module(rehearsal, registry, source, credential="preview-ci", constraint="1.1.0")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    signer = issue_evidence_signer(registry.directory / "evidence-signing")
    profile = {
        "profile": "native", "prior_sha256": old["archive"]["sha256"],
        "lock_sha256": digest(b""), "fixture_sha256": digest((rehearsal / "main.tf").read_bytes()),
        "engine": "opentofu" if client.name == "tofu" else client.name,
        "engine_version": client.version, "target": f"{client.os}_{client.architecture}", "test_kind": "validate",
    }
    registry.json("PUT", "/api/v1/namespaces/modules", 200, "operator", {
        "name": "modules", "public": False, "required_profiles": ["native"],
        "evidence_policies": [{
            **profile, "workflow": "preview-ci", "ed25519_public_key": signer.public_key, "max_age_seconds": 120,
        }],
    })
    archive_digest = manifest["archive"]["sha256"]
    unsigned = {
        **profile, "release_id": candidate["id"], "observed_sha256": archive_digest,
        "candidate_sha256": archive_digest, "run_id": "integration-fixture", "result": "pass",
        "observed_at": now.isoformat().replace("+00:00", "Z"),
        "expires_at": (now + timedelta(minutes=10)).isoformat().replace("+00:00", "Z"),
    }
    evidence = signer.sign(unsigned)
    registry.json("POST", coordinates + "/evidence", 404, "other-reader", evidence, "not_found")
    registry.json("POST", coordinates + "/evidence", 422, "other-ci", evidence, "evidence_required")
    for invalid in (
        unsigned,
        signer.sign({**unsigned, "candidate_sha256": "1" * 64}),
        signer.sign({**unsigned, "observed_sha256": "2" * 64}),
        signer.sign({**unsigned, "target": "other_amd64"}),
        signer.sign({**unsigned, "release_id": "3" * 64}),
        {**evidence, "run_id": "changed-after-signing"},
    ):
        registry.json("POST", coordinates + "/evidence", 422, "preview-ci", invalid, "evidence_required")
    result = registry.json("POST", coordinates + "/evidence", 201, "preview-ci", evidence)
    require(result == {"recorded": True}, "evidence acknowledgment differs from API contract")
    retry = registry.json("POST", coordinates + "/evidence", 200, "preview-ci", evidence)
    require(retry == {"recorded": False}, "identical evidence retry was unexpectedly recorded")
    released = registry.decide(candidate, "promote", credential="module-approver")
    require(released["state"] == "active" and released["manifest_sha256"] == candidate["manifest_sha256"],
            "approval did not activate the observed candidate bytes")
    stored = registry.stage(manifest, files, 200, "module-publisher").json()
    require(stored["manifest_sha256"] == candidate["manifest_sha256"], "exact upload retry changed the release")
    conflict, conflict_bytes = module("network", "1.1.0", different_source, "modules/network")
    registry.stage(conflict, conflict_bytes, 409, "module-publisher")
    found = registry.cli(["show", candidate["id"]], "module-reader")
    require(found["id"] == candidate["id"] and found["manifest_sha256"] == candidate["manifest_sha256"],
            "management CLI disagrees with the verified candidate identity")
    changes = registry.cli(["compare", old_release["id"], candidate["id"]], "module-reader")["changes"]
    require(any(item.get("kind") == "input.added" and item.get("subject") == "var.tags" and item.get("after")
                for item in changes), "management CLI comparison did not expose a source-linked input change")
    return candidate, source


MIXED_MODULE_SOURCE = 'output "identity" { value = "mixed case module" }\n'


def coordinate_admission(registry: Registry, fixture) -> None:
    public = {"name": "Platform_Team", "public": False}
    registry.json("PUT", "/api/v1/namespaces/Platform_Team", 200, "operator", public)
    manifest, files = module("Network-Core", "1.0.0", MIXED_MODULE_SOURCE)
    manifest["namespace"] = public["name"]
    checks = [
        ({**manifest, "system": "test_case"}, files),
        ({**manifest, "name": "Network-"}, files),
        ({**fixture.manifest, "name": "fixture_name"}, fixture.files),
        ({**fixture.manifest, "name": "fixture--name"}, fixture.files),
    ]
    for invalid, serialized in checks:
        error = registry.stage(invalid, serialized, 400).json()
        require(error.get("code") == "invalid_upload", "uninstallable address did not fail before staging")
    registry.decide(registry.stage(manifest, files, 201).json(), "promote")


def concurrent_publication(registry: Registry) -> None:
    candidates = [
        module("parallel", "1.0.0", f'output "result" {{ value = "{index}" }}\n')
        for index in ("first", "second")
    ]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda item: registry.stage(*item, {201, 409}), candidates))
    require(sorted(item.status for item in results) == [201, 409],
            "conflicting publishers did not produce exactly one committed candidate")
    winner = next(item.json() for item in results if item.status == 201)
    registry.json("GET", f"/api/v1/releases/{winner['id']}", 404, "module-reader")


def reject_changed_storage(registry: Registry, client: "Client", fixture) -> None:
    route = f"/v1/providers/providers/fixture/1.0.0/download/{client.os}/{client.architecture}"
    metadata = registry.json("GET", route, 200, "provider-reader")
    artifact = next(item["archive"] for item in fixture.manifest["platforms"]
                    if item["os"] == client.os and item["arch"] == client.architecture)
    expected_digest = artifact["sha256"]
    expected_bytes = fixture.files[artifact["filename"]]
    require(metadata.get("shasum") == expected_digest, "native provider metadata changed its published SHA-256")
    ticket = metadata["download_url"]
    registry.check_bytes(ticket, expected_bytes)
    # This file belongs to this suite's ephemeral filesystem backend. Simulate
    # a storage fault after publication without mutating operator-owned data.
    stored = registry.directory / "data" / "objects" / "sha256" / expected_digest[:2] / expected_digest
    require(stored.read_bytes() == expected_bytes, "filesystem backend stored unexpected bytes")
    stored.write_bytes(bytes([expected_bytes[0] ^ 1]) + expected_bytes[1:])
    try:
        registry.request("GET", ticket, 503, code="operation_unavailable")
    finally:
        stored.write_bytes(expected_bytes)
    registry.check_bytes(ticket, expected_bytes)


def provider_lifecycle(registry: Registry, fixture) -> None:
    registry.json("PUT", "/api/v1/namespaces/providers", 200, "operator",
                  {"name": "providers", "public": False})
    manifest, files = fixture.manifest, fixture.files
    bad = copy.deepcopy(manifest)
    filename = manifest["signature"]["filename"]
    original = files[filename]
    invalid = original[:-1] + bytes([original[-1] ^ 1])
    bad["signature"] = artifact(filename, invalid)
    registry.stage(bad, {**files, filename: invalid}, 422)
    staged = registry.stage(manifest, files, 201).json()
    registry.json("GET", "/v1/providers/providers/fixture/versions", 404, "provider-reader")
    registry.decide(staged, "promote")
    registry.json("GET", "/v1/providers/providers/fixture/versions", 404, "module-reader")
    registry.json("GET", "/v1/providers/providers/fixture/1.0.0/download/unsupported/amd64", 404, "provider-reader")
    mirror = {**manifest, "kind": "mirror", "origin": "origin.infracairn.invalid"}
    staged = registry.stage(mirror, files, 201).json()
    registry.decide(staged, "promote")


def clean_output(text: str) -> str:
    text = re.sub(r"https?://[^\s]+/downloads/[^\s]+", "[download capability]", text)
    return re.sub(r"bearer [^\s]+", "Bearer [credential]", text, flags=re.IGNORECASE)


@dataclass(frozen=True)
class Client:
    name: str
    executable: str
    version: str
    os: str
    architecture: str

    @classmethod
    def find(cls, name: str, home: Path):
        exe = shutil.which(name)
        require(exe, f"required stock client is missing: {name}")
        # A shell shim can use the operator's home to resolve a binary. This
        # version probe has no configuration, token, or registry operations.
        result = subprocess.run([exe, "version", "-json"], env=isolated_env(home),
                                cwd=home, capture_output=True, timeout=30)
        require(result.returncode == 0,
                f"{name} version probe failed in an isolated HOME; set PATH to an actual CLI binary")
        reported = json.loads(result.stdout)
        os_name, architecture = reported["platform"].split("_", 1)
        return cls(name, exe, reported["terraform_version"], os_name, architecture)

    def configure(self, directory: Path, registry: Registry, token: str,
                  configuration: str, mirror_lock: str = "", trust: bool = True) -> dict[str, str]:
        directory.mkdir(mode=0o700)
        home = directory / "home"
        home.mkdir()
        (directory / "main.tf").write_text(configuration)
        install = "provider_installation { direct {} }"
        if mirror_lock:
            (directory / ".terraform.lock.hcl").write_text(mirror_lock)
            install = f'''provider_installation {{
  network_mirror {{
    url     = "{registry.origin}/mirror/"
    include = ["origin.infracairn.invalid/providers/fixture"]
  }}
}}'''
        config_file = home / "settings.tfrc"
        private_file(config_file, f'''disable_checkpoint = true
credentials "{registry.address}" {{
  token = "{token}"
}}
{install}
''')
        env = {**isolated_env(home), "TF_CLI_CONFIG_FILE": str(config_file)}
        if trust:
            env["SSL_CERT_FILE"] = str(registry.tls.root_certificate)
        return env

    def run(self, directory: Path, env: dict[str, str], args: list[str], failure_fragment: str = "") -> str:
        result = subprocess.run([self.executable, *args], env=env, cwd=directory,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=90, text=True)
        output = result.stdout + result.stderr
        if failure_fragment:
            require(result.returncode != 0 and failure_fragment.lower() in output.lower(),
                    f"{self.name} expected {failure_fragment!r} rejection: {clean_output(output)}")
        else:
            require(result.returncode == 0, f"{self.name} {args[0]} failed: {clean_output(output)}")
        return output

    def native_module(self, directory: Path, registry: Registry, source: str, *,
                      credential: str = "module-reader", constraint: str = "~> 1.0",
                      trust: bool = True) -> None:
        configuration = f'''module "network" {{
  source  = "{registry.address}/modules/network/test"
  version = "{constraint}"
  label   = "wire fixture"
}}
output "witness" {{ value = module.network.identity }}
'''
        env = self.configure(directory, registry, registry.tokens[credential], configuration, trust=trust)
        options = ["init", "-backend=false", "-input=false", "-no-color"]
        if not trust:
            self.run(directory, env, options, failure_fragment="certificate")
            return
        self.run(directory, env, options)
        self.run(directory, env, ["validate", "-no-color"])
        recorded = json.loads((directory / ".terraform/modules/modules.json").read_text())["Modules"]
        indexed = {entry["Key"]: entry for entry in recorded}
        network, leaf = indexed["network"], indexed["network.leaf"]
        require(network["Version"] == "1.1.0" and leaf["Version"] == "1.0.0",
                f"{self.name} did not resolve the constrained and exact module versions")
        installed = (directory / network["Dir"] / "main.tf").resolve()
        require(installed.is_relative_to(directory) and installed.read_text() == source,
                f"{self.name} installed a different subdirectory or module revision")

    def mixed_module(self, directory: Path, registry: Registry) -> None:
        configuration = f'''module "mixed" {{
  source  = "{registry.address}/Platform_Team/Network-Core/test"
  version = "1.0.0"
}}
output "witness" {{ value = module.mixed.identity }}
'''
        env = self.configure(directory, registry, registry.tokens["mixed-reader"], configuration)
        self.run(directory, env, ["init", "-backend=false", "-input=false", "-no-color"])
        self.run(directory, env, ["validate", "-no-color"])
        installed = directory / ".terraform/modules/mixed/main.tf"
        require(installed.read_text() == MIXED_MODULE_SOURCE,
                f"{self.name} did not install the mixed-case package's actual source")

    def native_provider(self, directory: Path, registry: Registry, fixture, mirror: bool) -> None:
        source_host = "origin.infracairn.invalid" if mirror else registry.address
        source = f"{source_host}/providers/fixture"
        configuration = f'''terraform {{
  required_providers {{
    fixture = {{
      source  = "{source}"
      version = "1.0.0"
    }}
  }}
}}
'''
        platform = next(p for p in fixture.manifest["platforms"] if p["os"] == self.os and p["arch"] == self.architecture)
        expected = "zh:" + platform["archive"]["sha256"]
        lock = f'''provider "{source}" {{
  version = "1.0.0"
  constraints = "1.0.0"
  hashes = ["{expected}"]
}}
''' if mirror else ""
        env = self.configure(directory, registry, registry.tokens["provider-reader"], configuration, lock)
        options = ["init", "-backend=false", "-input=false", "-no-color"]
        if mirror:
            options.append("-lockfile=readonly")
        self.run(directory, env, options)
        installed = list((directory / ".terraform/providers").rglob("terraform-provider-fixture_v1.0.0"))
        require(len(installed) == 1 and installed[0].read_bytes() == fixture.executable,
                f"{self.name} did not install the staged platform provider")
        lock_after = (directory / ".terraform.lock.hcl").read_text()
        require(f'provider "{source}"' in lock_after and expected in lock_after,
                f"{self.name} lock lacks the origin identity and expected archive digest")
        if mirror:
            require(lock_after == lock, f"{self.name} changed the readonly source lock during mirror install")


def suite(directory: Path, binary: Path) -> None:
    clients = [Client.find(name, directory) for name in ("terraform", "tofu")]
    for client in clients:
        require(client.os in {"linux", "darwin"} and client.architecture in {"amd64", "arm64"},
                f"no inert native provider fixture for {client.name} {client.os}_{client.architecture}")
    fixture = provider(directory / "signing")
    registry = Registry(directory, binary, fixture.fingerprint, loopback_port())
    with registry.run():
        registry.tls_checks()
        release, source = module_lifecycle(registry, clients[0])
        concurrent_publication(registry)
        provider_lifecycle(registry, fixture)
        coordinate_admission(registry, fixture)
        reject_changed_storage(registry, clients[0], fixture)
        for client in clients:
            client.native_module(directory / f"{client.name}-untrusted", registry, source, trust=False)
            client.native_module(directory / f"{client.name}-module", registry, source)
            client.mixed_module(directory / f"{client.name}-mixed", registry)
            client.native_provider(directory / f"{client.name}-provider", registry, fixture, False)
            client.native_provider(directory / f"{client.name}-mirror", registry, fixture, True)
            print(f"PASS {client.name} {client.version} {client.os}_{client.architecture}: HTTPS modules, signed provider and pinned-origin mirror")
        capability = registry.download_module("network", "1.1.0", "module-reader")
        ticket = capability.removesuffix("//modules/network")
        registry.decide(release, "deprecate")
        registry.request("GET", ticket, 200)
    with registry.run():
        registry.request("GET", ticket, 200)
        registry.decide(release, "revoke")
        registry.request("GET", ticket, 404, code="not_found")
        registry.request("GET", "/v1/modules/modules/network/test/1.1.0/download", 404,
                         credential="module-reader", code="not_found")
        registry.decide(release, "promote", 409, code="invalid_state")
        audit = registry.json("GET", "/api/v1/namespaces/modules/audit", 200, "module-approver")
        actions = {event["action"] for event in audit.get("events", []) if event.get("release_id") == release["id"]}
        require({"release.staged", "evidence.recorded", "release.promoted", "release.revoked"} <= actions,
                "release audit did not preserve the supervised lifecycle across restart")
    print("PASS TLS trust, scoped preview and evidence, coordinate admission, concurrent conflicting publish,")
    print("     storage corruption refusal, persisted deprecation and live ticket revocation")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="path to the built InfraCairn binary")
    parser.add_argument("--expected-binary-sha256", help="bind the executable under test to verified artifact bytes")
    args = parser.parse_args()
    binary = args.binary.resolve()
    try:
        require(binary.is_file() and os.access(binary, os.X_OK), "build the executable before running this suite")
        if args.expected_binary_sha256 is not None:
            with binary.open("rb") as stream:
                hash_value = hashlib.file_digest(stream, "sha256").hexdigest()
            require(hash_value == args.expected_binary_sha256, "registry executable differs from the verified artifact")
            print(f"PASS registry executable SHA-256 {hash_value}", flush=True)
        for tool in ("openssl", "gpg", "gpgconf"):
            require(shutil.which(tool), f"required fixture tool is missing: {tool}")
        # A short scoped directory also accommodates GnuPG's Unix socket path.
        with tempfile.TemporaryDirectory(prefix="infracairn-wire-", dir="/tmp") as work:
            suite(Path(work).resolve(), binary)
    except (CheckFailed, OSError, RuntimeError, subprocess.SubprocessError, ValueError, KeyError) as error:
        print(f"FAIL integration: {clean_output(str(error))}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
