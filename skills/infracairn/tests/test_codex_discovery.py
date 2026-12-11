#!/usr/bin/env python3
"""Check discovery by the installed Codex app server without installing the skill."""

import json
from pathlib import Path
import selectors
import shutil
import subprocess
import tempfile
import time


def send(host, message):
    host.stdin.write((json.dumps(message) + "\n").encode("utf-8"))
    host.stdin.flush()


def wait_for(host, message_id, timeout=15):
    deadline = time.monotonic() + timeout
    with selectors.DefaultSelector() as selector:
        selector.register(host.stdout, selectors.EVENT_READ)
        while time.monotonic() < deadline:
            if not selector.select(max(0, deadline - time.monotonic())):
                break
            line = host.stdout.readline()
            if not line:
                break
            message = json.loads(line)
            if message.get("id") == message_id:
                if "error" in message:
                    raise RuntimeError(f"app-server rejected request {message_id}")
                return message["result"]
    raise RuntimeError(f"app-server did not answer request {message_id}")


def list_skill(host, directory, request_id):
    send(host, {"id": request_id, "method": "skills/list", "params": {
        "cwds": [str(directory)], "forceReload": True,
    }})
    receipt = wait_for(host, request_id)
    return [
        skill for entry in receipt["data"] for skill in entry.get("skills", [])
        if skill.get("name") == "infracairn"
    ]


def assert_discovered(host, directory, source, request_id):
    matched = [skill for skill in list_skill(host, directory, request_id)
               if Path(skill["path"]).resolve() == (source / "SKILL.md").resolve()]
    assert len(matched) == 1, "expected one discovery entry for the canonical skill"
    assert matched[0]["enabled"] and matched[0]["scope"] == "repo"
    assert matched[0]["interface"]["displayName"] == "InfraCairn"


def main():
    source = Path(__file__).resolve().parents[1]
    checkout = source.parents[1]
    with tempfile.TemporaryDirectory(prefix="infracairn-skill-host-") as scratch:
        directory = Path(scratch).resolve()
        canonical = directory / "skills" / "infracairn"
        shutil.copytree(source, canonical)
        target = directory / ".agents" / "skills" / "infracairn"
        target.parent.mkdir(parents=True)
        target.symlink_to("../../skills/infracairn", target_is_directory=True)
        with subprocess.Popen(
            ["codex", "app-server", "--listen", "stdio://"],
            cwd=directory, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, bufsize=0,
        ) as host:
            try:
                send(host, {"id": 0, "method": "initialize", "params": {
                    "clientInfo": {"name": "infracairn-verification",
                                   "title": "InfraCairn skill check", "version": "1.0.0"}
                }})
                wait_for(host, 0)
                send(host, {"method": "initialized"})
                assert_discovered(host, checkout, source, 1)
                assert_discovered(host, directory, canonical, 2)

                # Keep the skill's support files in place. Removing the load
                # surface in this scratch copy must remove the discovery result.
                (target / "SKILL.md").unlink()
                assert not any(
                    Path(skill["path"]).resolve() == (target / "SKILL.md").resolve()
                    for skill in list_skill(host, directory, 3)
                )
                print(json.dumps({"discovery": "repo", "enabled": True,
                                  "display_name": "InfraCairn",
                                  "checkout_link": "canonical source discovered",
                                  "negative_control": "missing SKILL.md not discovered"}))
            finally:
                host.stdin.close()
                try:
                    host.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    host.kill()
                    host.wait(timeout=3)


if __name__ == "__main__":
    main()
