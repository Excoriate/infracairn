"""Run the privileged browser journey against its own disposable loopback registry."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
from urllib.request import ProxyHandler, Request, build_opener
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
        credentials = temp / "credentials.json"
        archive = temp / "gateway.zip"
        private_file(token_path, token)
        private_file(credentials, json.dumps([{
            "id": "browser-operator", "actor": "browser-operator", "roles": ["admin"],
            "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
        }]))
        with ZipFile(archive, "w") as fixture:
            fixture.writestr("main.tf", 'variable "network_name" { type = string }\n')
            fixture.writestr("README.md", "An isolated browser publication fixture.\n")
        env = {key: value for key, value in os.environ.items() if not key.startswith("INFRACAIRN_")}
        env["INFRACAIRN_CREDENTIALS_FILE"] = str(credentials)
        env["NO_PROXY"] = env["no_proxy"] = "127.0.0.1"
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
                env["INFRACAIRN_LIVE_ARCHIVE"] = str(archive)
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
