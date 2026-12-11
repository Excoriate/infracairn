"""Run the privileged browser journey against its own disposable loopback registry."""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
from urllib.request import ProxyHandler, Request, build_opener
from urllib.parse import urlsplit
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[2]
LOCAL_HTTP = build_opener(ProxyHandler({}))


def local_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def private_file(path: Path, contents: str) -> None:
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        file.write(contents)


def wait_ready(server: subprocess.Popen[bytes], origin: str) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if server.poll() is not None:
            raise RuntimeError("The test registry exited before reporting readiness.")
        try:
            with LOCAL_HTTP.open(origin + "/readyz", timeout=1) as response:
                if response.status == 200:
                    return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("Timed out waiting for the test registry.")


def prepare_provider_fixtures(temp: Path, env: dict) -> Path:
    fixtures = temp / "providers"
    fixtures.mkdir()
    generated = subprocess.run(["go", "run", "./web/tests/fixtures/providers", str(fixtures)],
                               cwd=ROOT, env=env, capture_output=True, timeout=60)
    if generated.returncode:
        raise RuntimeError("Could not generate the signed provider browser fixture.")
    return fixtures


def seed_provider_schemas(binary: Path, origin: str, fixtures: Path, token_path: Path, token: str, env: dict) -> dict:
    def registry_cli(*args: str) -> dict:
        invoked = subprocess.run([str(binary), "--url", origin, "--allow-http-loopback",
                                  "--token-file", str(token_path), *args], cwd=fixtures,
                                 env=env, capture_output=True, timeout=15)
        if invoked.returncode:
            raise RuntimeError(f"Registry could not {args[0]} the signed provider fixture (CLI exit {invoked.returncode}).")
        return json.loads(invoked.stdout)

    source = f"{urlsplit(origin).netloc}/browser/edge"
    releases = {}
    for version in ("1.0.0", "1.1.0"):
        manifest_path = fixtures / version / "manifest.json"
        archive_sha = json.loads(manifest_path.read_bytes())["platforms"][0]["archive"]["sha256"]
        candidate = registry_cli("publish", "--manifest", str(manifest_path))
        release_id = candidate["id"]
        attributes = {"name": {"type": "string", "required": True}}
        if version == "1.1.0":
            attributes["routing_domain"] = {"type": "string", "required": True}
        endpoint_block = {
            "nesting_mode": "list", "min_items": 1,
            "block": {"attributes": {"cidr": {"type": "string", "optional": True}}},
        }
        gateway = {"version": 1, "block": {"attributes": attributes, "block_types": {"endpoint": endpoint_block}}}
        schema = {"format_version": "1.0", "provider_schemas": {source: {
            "provider": {"version": 0, "block": {}},
            "resource_schemas": {"edge_gateway": gateway},
            "data_source_schemas": {},
        }}}
        contexts = [("terraform", "1.11.4")]
        if version == "1.1.0":
            contexts.append(("opentofu", "1.10.3"))
        for engine, engine_version in contexts:
            endpoint = f"{origin}/api/v1/releases/{release_id}/provider-schema"
            submitted = Request(endpoint, method="POST",
                                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                                data=json.dumps({"source": source, "os": "linux", "arch": "amd64", "archive_sha256": archive_sha,
                                                 "engine": engine, "engine_version": engine_version, "schema": schema}).encode())
            with LOCAL_HTTP.open(submitted, timeout=5) as response:
                receipt = json.load(response)
                if response.status != 201 or receipt.get("recorded") is not True or receipt.get("release_id") != release_id:
                    raise RuntimeError("The registry did not record the provider schema fixture.")
        registry_cli("promote", "--reason", "Publish the signed browser schema fixture.", release_id)
        releases[version] = {"id": release_id, "archiveSHA256": archive_sha, "manifestSHA256": candidate["manifest_sha256"]}
    return releases


def local_observation_command(binary: Path, temp: Path, env: dict, *args: str) -> dict:
    invoked = subprocess.run([str(binary), *args], cwd=temp, env=env, capture_output=True, timeout=15)
    if invoked.returncode:
        raise RuntimeError(f"Observation fixture command failed ({args[0]} {args[1]}, exit {invoked.returncode}).")
    return json.loads(invoked.stdout)


def prepare_observation_config(binary: Path, temp: Path, origin: str, env: dict) -> None:
    def key(name: str) -> str:
        return local_observation_command(binary, temp, env, "bundle", "keygen", "--key-id", name,
                                         "--out", str(temp / f"{name}.json"))["public_key"]

    attest_public = key("fixture-attestor")
    report_public = key("fixture-reporter").rstrip("=").replace("+", "-").replace("/", "_")
    trust, policies = temp / "attestation-trust.json", temp / "deployment-policies.json"
    private_file(trust, json.dumps({"browser": {"fixture-attestor": attest_public}}))
    enrolled = [("browser-reporter", "browser-rollout"), ("browser-operator", "operator-rollout")]
    private_file(policies, json.dumps([{
        "origin": origin, "namespace": "browser", "principal_id": principal, "workflow": "fixture/observe", "profile": profile,
        "target": "linux_amd64", "ed25519_public_key": report_public, "max_age_seconds": 300, "retention_seconds": 3600,
    } for principal, profile in enrolled]))
    env["INFRACAIRN_ATTESTATION_KEYS_FILE"] = str(trust)
    env["INFRACAIRN_ADOPTION_POLICIES_FILE"] = str(policies)


def seed_release_observations(binary: Path, temp: Path, origin: str, latest: dict, operator: str, reporter: str, env: dict) -> str:
    endpoint = f"{origin}/api/v1/releases/{latest['id']}"

    def record(kind: str, signed: dict, credential: str) -> dict:
        request = Request(f"{endpoint}/{kind}", method="POST",
                          headers={"Authorization": f"Bearer {credential}", "Content-Type": "application/json"},
                          data=json.dumps(signed).encode())
        with LOCAL_HTTP.open(request, timeout=5) as response:
            receipt = json.load(response)
            if response.status != 201 or receipt.get("recorded") is not True:
                raise RuntimeError(f"Registry did not record the {kind} fixture.")
            return receipt

    document = temp / "provider.cdx.json"
    private_file(document, json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                                      "components": [{"type": "library", "name": "unfetched-sbom-component"}]}))
    signed = local_observation_command(binary, temp, env, "attest", "sign", "--namespace", "browser", "--release-id", latest["id"],
                                       "--archive-sha256", latest["archiveSHA256"], "--os", "linux", "--arch", "amd64",
                                       "--format", "cyclonedx", "--document", str(document), "--key-file", str(temp / "fixture-attestor.json"))
    attestation_id = record("attestations", signed, operator)["attestation"]["id"]
    for principal, profile, credential in [("browser-reporter", "browser-rollout", reporter), ("browser-operator", "operator-rollout", operator)]:
        report = temp / f"{profile}.json"
        private_file(report, json.dumps({
            "schema_version": 1, "origin": origin, "namespace": "browser", "workflow": "fixture/observe", "profile": profile,
            "target": "linux_amd64", "engine": "terraform", "engine_version": "1.11.4", "lock_sha256": "1" * 64,
            "observed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), "result": "deployed",
            "workflow_run_sha256": hashlib.sha256(profile.encode()).hexdigest(),
            "release": {"release_id": latest["id"], "manifest_sha256": latest["manifestSHA256"], "archive_sha256": latest["archiveSHA256"]},
        }))
        signed = local_observation_command(binary, temp, env, "deployment", "sign", "--principal-id", principal, "--file", str(report),
                                           "--key-file", str(temp / "fixture-reporter.json"))
        record("deployments", signed, credential)
    return attestation_id


def run() -> None:
    binary = ROOT / "build" / "infracairn"
    assets = ROOT / "web" / "dist"
    if not binary.is_file() or not (assets / "index.html").is_file():
        raise RuntimeError("Run make build before the authenticated browser test.")
    port = local_port()
    origin = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory(prefix="infracairn-auth-browser-") as directory:
        temp = Path(directory)
        token = secrets.token_urlsafe(32)
        token_path = temp / "token"
        provider_token = secrets.token_urlsafe(32)
        provider_token_path = temp / "provider-token"
        reporter_token = secrets.token_urlsafe(32)
        reporter_token_path = temp / "reporter-token"
        credentials = temp / "credentials.json"
        mirror_intents = temp / "mirror-intents.json"
        archive = temp / "gateway.zip"
        private_file(token_path, token)
        private_file(provider_token_path, provider_token)
        private_file(reporter_token_path, reporter_token)
        private_file(credentials, json.dumps([
            {"id": "browser-operator", "actor": "browser-operator", "roles": ["admin"],
             "token_sha256": hashlib.sha256(token.encode()).hexdigest()},
            {"id": "browser-publisher", "actor": "browser-publisher", "roles": ["publisher"], "namespaces": ["browser"],
             "token_sha256": hashlib.sha256(provider_token.encode()).hexdigest()},
            {"id": "browser-reporter", "actor": "browser-reporter", "roles": ["reader", "deployment_reporter"], "namespaces": ["browser"],
             "token_sha256": hashlib.sha256(reporter_token.encode()).hexdigest()},
        ]))
        provider_origin = "registry.browser.example"
        private_file(mirror_intents, json.dumps([{
            "id": "random-policy-hold",
            "origin": provider_origin,
            "namespace": "browser",
            "name": "random",
            "version": "3.7.2",
            "platforms": [{"os": "linux", "arch": "amd64"}],
            "registry_endpoints": [{"origin": f"https://{provider_origin}", "path_prefix": "/providers/"}],
            "artifact_endpoints": [{"origin": f"https://{provider_origin}", "path_prefix": "/artifacts/"}],
            "signer_fingerprints": ["0" * 40],
            "suppressed": True,
        }]))
        with ZipFile(archive, "w") as fixture:
            fixture.writestr("main.tf", 'variable "network_name" { type = string }\n')
            fixture.writestr("README.md", "An isolated browser publication fixture.\n")
            fixture.writestr("CHANGELOG.md", "# Gateway 1.0.0\n\nThe first private gateway release. [Basic usage](examples/basic/README.md)\n")
            fixture.writestr("examples/basic/README.md", "# Basic gateway\n\nThe example sets the gateway name.\n")
            fixture.writestr("examples/basic/main.tf", 'module "gateway" {\n  source = "../.."\n  network_name = "basic"\n}\n')
            fixture.writestr("modules/routing/main.tf", 'output "scope" { value = "private" }\n')
        env = {key: value for key, value in os.environ.items() if not key.startswith("INFRACAIRN_")}
        env["INFRACAIRN_CREDENTIALS_FILE"] = str(credentials)
        env["INFRACAIRN_MIRROR_INTENTS_FILE"] = str(mirror_intents)
        env["NO_PROXY"] = env["no_proxy"] = "127.0.0.1"
        provider_fixtures = prepare_provider_fixtures(temp, env)
        env["INFRACAIRN_TRUSTED_KEYS_FILE"] = str(provider_fixtures / "trusted-keys.json")
        prepare_observation_config(binary, temp, origin, env)
        with (temp / "registry.log").open("wb") as logs:
            server = subprocess.Popen([
                str(binary), "serve", "--listen", f"127.0.0.1:{port}", "--public-url", origin,
                "--data-dir", str(temp / "registry"), "--web-root", str(assets), "--allow-http-loopback",
            ], cwd=temp, env=env, stdout=logs, stderr=logs)
            try:
                wait_ready(server, origin)
                namespace = Request(origin + "/api/v1/namespaces/browser", method="PUT",
                                    headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                                    data=b'{"name":"browser","public":false}')
                with LOCAL_HTTP.open(namespace, timeout=5) as response:
                    if response.status != 200:
                        raise RuntimeError("Could not configure the private test namespace.")
                env["INFRACAIRN_LIVE_URL"] = origin
                env["INFRACAIRN_LIVE_TOKEN_FILE"] = str(token_path)
                env["INFRACAIRN_LIVE_PROVIDER_TOKEN_FILE"] = str(provider_token_path)
                env["INFRACAIRN_LIVE_REPORTER_TOKEN_FILE"] = str(reporter_token_path)
                env["INFRACAIRN_LIVE_ARCHIVE"] = str(archive)
                releases = seed_provider_schemas(binary, origin, provider_fixtures, token_path, token, env)
                env["INFRACAIRN_LIVE_PROVIDER_SCHEMA_RELEASES"] = json.dumps(releases)
                env["INFRACAIRN_LIVE_ATTESTATION_ID"] = seed_release_observations(binary, temp, origin, releases["1.1.0"], token, reporter_token, env)
                subprocess.run(["npm", "test"], cwd=ROOT / "web", env=env, check=True, timeout=90)
            finally:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)


if __name__ == "__main__":
    run()
