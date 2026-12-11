#!/usr/bin/env python3
"""Publish local-only fixture releases and run the real InfraCairn web app."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from urllib.parse import urljoin, urlsplit
import zipfile


ROOT = Path(__file__).resolve().parents[1]
NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))

NETWORK = """terraform {
  required_version = ">= 1.6"
}

variable "subnet" {
  description = "Subnet allocation and availability zone settings."
  nullable    = false
  type = object({
    cidr    = string
    zones   = optional(list(string), ["west", "east"])
    __NESTED__
  })

  validation {
    condition     = can(cidrhost(var.subnet.cidr, 1))
    error_message = "Supply a valid IPv4 or IPv6 CIDR."
  }
}

variable "resource_tags" {
  description = "Tags forwarded to a consuming module."
  type        = map(string)
  default     = {}
}

output "network_profile" {
  description = "The selected subnet profile for downstream consumers."
  value = {
    subnet = var.subnet
    tags   = var.resource_tags
  }
}
"""

NETWORK_DOCS = """# Network foundation

A small, composable network interface for a shared application landing zone.
Use the release contract to inspect the shape of the subnet object, then compare
versions before changing an existing configuration.

## What this module returns

- A typed subnet profile with an explicit CIDR and availability zone defaults.
- Tags for downstream modules that use the network profile.

This demonstration fixture defines a Terraform interface and returns values
only. It does not create cloud resources.
"""

OTHER_MODULE = """terraform {
  required_version = ">= 1.6"
}

variable "name" {
  description = "Stable name of the profile."
  type        = string
}

variable "tags" {
  description = "Labels exported with the profile."
  type        = map(string)
  default     = {}
}

output "profile" {
  description = "The configuration profile passed to downstream modules."
  value = {
    name = var.name
    tags = var.tags
  }
}
"""


def private_file(path: Path, data: str) -> None:
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        file.write(data)


def choose_port(requested: int) -> int:
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", requested))
        except OSError as error:
            raise RuntimeError(f"Could not open demo port {requested}: {error}") from error
        return sock.getsockname()[1]


def fixture_module(
    temporary: Path,
    namespace: str,
    name: str,
    system: str,
    version: str,
    title: str,
    summary: str,
    source: str,
    docs: str,
) -> Path:
    directory = temporary / f"{namespace}-{name}-{version}"
    directory.mkdir()
    filename = f"{name}-{version}.zip"
    with zipfile.ZipFile(directory / filename, "w") as archive:
        for path, contents in (("main.tf", source), ("README.md", docs)):
            entry = zipfile.ZipInfo(path, date_time=(2020, 1, 1, 0, 0, 0))
            archive.writestr(entry, contents, compress_type=zipfile.ZIP_DEFLATED)
    payload = {
        "kind": "module",
        "namespace": namespace,
        "name": name,
        "system": system,
        "version": version,
        "title": title,
        "summary": summary,
        "archive": {"filename": filename},
    }
    manifest = directory / "manifest.json"
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    return manifest


def seed(cli, temporary: Path) -> dict[str, str]:
    for ns in ("atlas", "platform"):
        definition = temporary / f"{ns}.json"
        definition.write_text(
            json.dumps({"name": ns, "public": True, "required_profiles": []}),
            encoding="utf-8",
        )
        cli("namespace", "configure", "--file", definition, ns)
    samples = [
        (
            "atlas", "network", "aws", "1.3.1", "Network foundation",
            "A CIDR and availability zone profile for application landing zones.",
            NETWORK.replace("__NESTED__", ""), NETWORK_DOCS,
        ),
        (
            "atlas", "network", "aws", "1.3.2", "Network foundation",
            "A CIDR and availability zone profile for application landing zones.",
            NETWORK.replace("__NESTED__", 'ipv6 = optional(bool, false)'), NETWORK_DOCS,
        ),
        (
            "atlas", "network", "aws", "1.4.0", "Network foundation",
            "A versioned interface for subnet, availability zone, and routing policy.",
            NETWORK.replace("__NESTED__", 'ipv6 = optional(bool, false)\n    routing_domain = string'), NETWORK_DOCS,
        ),
        (
            "atlas", "route-policy", "aws", "0.8.1", "Route policy",
            "A stable route classification profile for application networks.",
            OTHER_MODULE, "# Route policy\n\nExports a named routing profile.\n",
        ),
        (
            "platform", "identity", "azure", "2.1.0", "Identity boundary",
            "A shared identity naming and tagging interface for platform workloads.",
            OTHER_MODULE, "# Identity boundary\n\nExports a named identity profile.\n",
        ),
        (
            "platform", "observability", "kubernetes", "1.2.0", "Observability profile",
            "Consistent service labels and a profile name for telemetry consumers.",
            OTHER_MODULE, "# Observability profile\n\nExports a named telemetry profile.\n",
        ),
    ]
    releases = {}
    for specification in samples:
        manifest = fixture_module(temporary, *specification)
        candidate = cli("publish", "--manifest", manifest)
        if candidate["state"] != "candidate":
            raise RuntimeError("Demo publication did not return a candidate.")
        promoted = cli("promote", "--reason", "Publish a local demonstration fixture.", candidate["id"])
        if promoted["state"] != "active" or promoted["manifest_sha256"] != candidate["manifest_sha256"]:
            raise RuntimeError("Candidate and published fixture do not match.")
        releases[f"{specification[0]}/{specification[1]}@{specification[3]}"] = promoted["id"]
    return releases


def ready(url: str, server: subprocess.Popen, log_path: Path) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and server.poll() is None:
        try:
            if b'msg="registry listening"' in log_path.read_bytes():
                with NO_PROXY.open(url + "/readyz", timeout=1) as response:
                    if response.status == 200 and json.load(response)["status"] == "ready":
                        return
        except (OSError, KeyError, ValueError):
            pass
        time.sleep(0.1)
    raise RuntimeError("The disposable registry did not become ready.")


def assert_launch(url: str, releases: dict[str, str]) -> None:
    with NO_PROXY.open(url + "/", timeout=3) as response:
        if b"<title>InfraCairn" not in response.read(64 * 1024):
            raise RuntimeError("The registry did not serve its built web application.")
    with NO_PROXY.open(url + "/api/v1/catalog", timeout=3) as response:
        records = json.load(response)["packages"]
    if {r["latest"]["id"] for r in records} != {
        value for key, value in releases.items() if not key.endswith(("@1.3.1", "@1.3.2"))
    }:
        raise RuntimeError("The public catalog does not match the published fixtures.")
    with NO_PROXY.open(url + "/.well-known/terraform.json", timeout=3) as response:
        discovery = json.load(response)
    if discovery.get("modules.v1") != "/v1/modules/":
        raise RuntimeError("Native module discovery did not expose the expected endpoint.")
    version_path = "/v1/modules/atlas/network/aws/1.4.0/download"
    with NO_PROXY.open(url + version_path, timeout=3) as response:
        location = response.headers.get("X-Terraform-Get")
        if response.status != 204 or not location:
            raise RuntimeError("The native module endpoint did not return its download location.")
    location = urljoin(url + version_path, location)
    if urlsplit(location).netloc != urlsplit(url).netloc or urlsplit(location).scheme != "http":
        raise RuntimeError("The demo archive must be available from the local registry.")
    with NO_PROXY.open(location, timeout=3) as archive:
        data = archive.read(128 * 1024)
    release_id = releases["atlas/network@1.4.0"]
    with NO_PROXY.open(url + "/api/v1/releases/" + release_id, timeout=3) as response:
        published = json.load(response)["manifest"]["archive"]
    if len(data) != published["size"] or hashlib.sha256(data).hexdigest() != published["sha256"]:
        raise RuntimeError("The native archive no longer matches the promoted release.")


def interrupt_demo(signum: int, _frame) -> None:
    if signum == signal.SIGINT:
        raise KeyboardInterrupt
    raise SystemExit(128 + signum)


@contextmanager
def registry_process(command, *, cwd, env, logs):
    pending = None
    deferring = True

    def stop(signum, frame):
        nonlocal pending
        if deferring:
            if pending is None:
                pending = signum
        else:
            interrupt_demo(signum, frame)

    handlers = {signum: signal.getsignal(signum) for signum in (signal.SIGINT, signal.SIGTERM)}
    server = None
    try:
        # A signal can arrive after the child starts but before Popen returns it.
        for signum in handlers:
            signal.signal(signum, stop)
        server = subprocess.Popen(command, cwd=cwd, env=env, stdout=logs, stderr=logs)
        deferring = False
        if pending is not None:
            interrupt_demo(pending, None)
        yield server
    finally:
        deferring = True
        try:
            if server is not None and server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)
        finally:
            for signum, handler in handlers.items():
                signal.signal(signum, handler)
    if pending is not None:
        interrupt_demo(pending, None)


def launch(args) -> None:
    binary = args.binary.resolve(strict=True)
    web = args.web.resolve(strict=True)
    if not (web / "index.html").is_file():
        raise RuntimeError("Build the web application first with just build.")
    port = choose_port(args.port)
    url = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory(prefix="infracairn-demo-") as directory:
        temporary = Path(directory)
        if args.capture:
            # Keep all screenshots and video frames on one built web revision.
            captured_web = temporary / "web"
            shutil.copytree(web, captured_web)
            web = captured_web
        token = secrets.token_urlsafe(32)
        token_file = temporary / "admin-token"
        private_file(token_file, token + "\n")
        credentials_file = temporary / "credentials.json"
        private_file(
            credentials_file,
            json.dumps([
                {
                    "id": "demo-operator",
                    "actor": "demo-operator",
                    "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
                    "roles": ["admin"],
                }
            ]),
        )
        # The registry and CLI use only this fixture configuration.
        env = {key: value for key, value in os.environ.items() if not key.startswith("INFRACAIRN_")}
        env["INFRACAIRN_CREDENTIALS_FILE"] = str(credentials_file)
        env["NO_PROXY"] = env["no_proxy"] = "127.0.0.1"
        log_path = temporary / "server.log"
        with log_path.open("w", encoding="utf-8") as logs:
            with registry_process(
                [
                    str(binary), "serve",
                    "--listen", f"127.0.0.1:{port}",
                    "--public-url", url,
                    "--data-dir", str(temporary / "registry"),
                    "--web-root", str(web),
                    "--allow-http-loopback",
                ],
                cwd=temporary,
                env=env,
                logs=logs,
            ) as server:
                ready(url, server, log_path)

                def cli(*command):
                    result = subprocess.run(
                        [
                            str(binary), "--url", url,
                            "--allow-http-loopback", "--token-file", str(token_file),
                            *map(str, command),
                        ],
                        cwd=temporary,
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    if result.returncode:
                        detail = result.stderr.strip().replace(token, "[redacted]")
                        raise RuntimeError(f"Fixture CLI operation failed: {detail}")
                    return json.loads(result.stdout)

                releases = seed(cli, temporary)
                assert_launch(url, releases)
                if args.check:
                    check_public_examples(binary, port, releases, env)
                if args.capture:
                    env["INFRACAIRN_DEMO_URL"] = url
                    env["INFRACAIRN_DEMO_RELEASES"] = json.dumps(releases)
                    subprocess.run(
                        ["node", str(ROOT / "demo" / "capture.mjs"), str(args.capture.resolve())],
                        env=env,
                        cwd=ROOT,
                        check=True,
                        timeout=100,
                    )
                else:
                    print(f"InfraCairn demo ready at {url}/", flush=True)
                    print("Six published fixture releases. Demo data is discarded on exit.", flush=True)
                    if args.check:
                        return
                    code = server.wait()
                    if code != 0:
                        raise RuntimeError(f"The disposable registry exited with status {code}.")


def check_public_examples(binary: Path, port: int, releases: dict[str, str], env: dict[str, str]) -> None:
    example = ROOT / "examples" / "network-upgrade" / "review.py"
    cases = (
        ("1.3.2", "1.4.0", "var.subnet.routing_domain", "breaking"),
        ("1.3.1", "1.3.2", "var.subnet.ipv6", "review"),
    )
    for before, after, subject, severity in cases:
        result = subprocess.run(
            [sys.executable, str(example), "--binary", str(binary), "--port", str(port),
             "--before", before, "--after", after],
            env=env, stdout=subprocess.PIPE, text=True, check=True, timeout=30,
        )
        review = json.loads(result.stdout)
        for side, version in (("before", before), ("after", after)):
            release = review[side]
            if release["version"] != version or release["release_id"] != releases[f"atlas/network@{version}"]:
                raise RuntimeError(f"The public example returned the wrong release for {version}.")
        if not any(change["subject"] == subject and change["severity"] == severity for change in review["changes"]):
            raise RuntimeError(f"The public example did not report {subject} with severity {severity}.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "build" / "infracairn")
    parser.add_argument("--web", type=Path, default=ROOT / "web" / "dist")
    parser.add_argument("--port", type=int, default=0, help="Local port, picked automatically by default.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Publish and check the application, then exit.")
    mode.add_argument("--capture", type=Path, help="Record a tour and screenshots to this directory.")
    args = parser.parse_args()
    if args.port < 0 or args.port > 65535:
        parser.error("--port must be between 0 and 65535")
    signal.signal(signal.SIGTERM, interrupt_demo)
    try:
        launch(args)
    except KeyboardInterrupt:
        print("\nDemo stopped.")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Demo failed: {error}\n")


if __name__ == "__main__":
    main()
