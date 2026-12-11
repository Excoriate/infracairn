"""Run public browser journeys against a real, seeded, disposable registry."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
from urllib.request import ProxyHandler, build_opener


ROOT = Path(__file__).resolve().parents[2]
LOCAL_HTTP = build_opener(ProxyHandler({}))


def local_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_catalog(origin: str, server: subprocess.Popen[bytes]) -> None:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if server.poll() is not None:
            raise RuntimeError("The demo exited during setup. Run python3 demo/run.py --check for diagnosis.")
        try:
            with LOCAL_HTTP.open(origin + "/api/v1/catalog", timeout=1) as response:
                packages = json.load(response)["packages"]
            network = any(
                entry["address"]["namespace"] == "atlas"
                and entry["address"]["name"] == "network"
                and entry["latest"]["version"] == "1.4.0"
                for entry in packages
            )
            if len(packages) == 4 and network:
                return
        except (OSError, ValueError, KeyError):
            pass
        time.sleep(0.1)
    raise RuntimeError("The seeded catalog did not become available in time.")


def run(browser: str | None) -> None:
    if not (ROOT / "build" / "infracairn").is_file() or not (ROOT / "web" / "dist" / "index.html").is_file():
        raise RuntimeError("Run just build before the live browser tests.")
    port = local_port()
    origin = f"http://127.0.0.1:{port}"
    env = {key: value for key, value in os.environ.items() if not key.startswith("INFRACAIRN_")}
    env["NO_PROXY"] = env["no_proxy"] = "127.0.0.1"
    command = ["npm", "test"]
    if browser:
        command.extend(["--", "--browser", browser])
    if browser in {"all", "firefox", "webkit"}:
        env.pop("CHROME_PATH", None)
    with tempfile.TemporaryFile() as logs:
        demo = subprocess.Popen(
            [sys.executable, str(ROOT / "demo" / "run.py"), "--port", str(port)],
            cwd=ROOT, env=env, stdout=logs, stderr=logs, start_new_session=True,
        )
        try:
            wait_for_catalog(origin, demo)
            env["INFRACAIRN_LIVE_URL"] = origin
            subprocess.run(command, cwd=ROOT / "web", env=env, check=True, timeout=90)
        finally:
            if demo.poll() is None:
                os.killpg(demo.pid, signal.SIGINT)
                try:
                    demo.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(demo.pid, signal.SIGTERM)
                    demo.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser", choices=["chromium", "firefox", "webkit", "all"],
                        help="Select Playwright engines for the live tests (default: Chromium)")
    run(parser.parse_args().browser)
