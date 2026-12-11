#!/usr/bin/env python3
"""Exercise the skill's command examples against an isolated InfraCairn service."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
from http import client, server
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from urllib import request
from zipfile import ZipFile, ZipInfo


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def grant(actor, token, role, **scope):
    return {
        "id": actor,
        "actor": actor,
        "token_sha256": digest(token.encode("ascii")),
        "roles": [role],
        **scope,
    }


def module_fixture(root, version, default=None):
    directory = root / version
    directory.mkdir()
    module = ['variable "subnet" {', "  type = string"]
    if default is not None:
        module.append(f'  default = "{default}"')
    module.append("}")
    with ZipFile(directory / "network.zip", "w") as archive:
        archive.writestr(ZipInfo("main.tf"), "\n".join(module) + "\n")
    manifest = directory / "manifest.json"
    write_json(manifest, {
        "kind": "module",
        "namespace": "platform",
        "name": "network",
        "system": "aws",
        "version": version,
        "archive": {"filename": "network.zip"},
    })
    return manifest


def run_cli(binary, origin, token, args, expected=0):
    env = dict(os.environ, INFRACAIRN_TOKEN=token, NO_PROXY="127.0.0.1",
               no_proxy="127.0.0.1")
    result = subprocess.run(
        [binary, "--allow-http-loopback", "--url", origin, *map(str, args)],
        env=env, text=True, capture_output=True, timeout=15, check=False,
    )
    if token and (token in result.stdout or token in result.stderr):
        raise AssertionError("CLI disclosed a fixture credential")
    if result.returncode != expected:
        raise AssertionError(f"{args[0]} returned {result.returncode}; expected {expected}")
    if expected == 0:
        assert not result.stderr, f"{args[0]} wrote diagnostics on success"
        return json.loads(result.stdout)
    assert not result.stdout, f"{args[0]} wrote a success payload on failure"
    return json.loads(result.stderr)


@contextmanager
def local_registry(binary, root, grants):
    config = root / "credentials.json"
    write_json(config, grants)
    with socket.socket() as available:
        available.bind(("127.0.0.1", 0))
        port = available.getsockname()[1]
    origin = f"http://127.0.0.1:{port}"
    env = {
        key: value for key, value in os.environ.items()
        if not key.startswith("INFRACAIRN_")
    }
    env.update(INFRACAIRN_CREDENTIALS_FILE=str(config), NO_PROXY="127.0.0.1")
    opener = request.build_opener(request.ProxyHandler({}))
    with subprocess.Popen(
        [binary, "serve", "--listen", f"127.0.0.1:{port}", "--data-dir",
         str(root / "data"), "--public-url", origin, "--allow-http-loopback"],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ) as process:
        try:
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError("registry exited before readiness")
                try:
                    with opener.open(origin + "/readyz", timeout=1) as response:
                        if response.status == 200:
                            break
                except OSError:
                    pass
                time.sleep(0.05)
            else:
                raise RuntimeError("local registry readiness timed out")
            yield origin, port
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)


class DroppedStageReply(server.BaseHTTPRequestHandler):
    """Forward one controlled local upload, then omit its committed reply."""

    def do_POST(self):  # noqa: N802
        if self.path != "/api/v1/releases":
            self.send_error(404)
            return
        self.server.forwarded += 1
        upstream = client.HTTPConnection("127.0.0.1", self.server.upstream, timeout=5)
        try:
            headers = {
                name: self.headers[name] for name in ("Authorization", "Content-Type")
            }
            if self.headers.get("Transfer-Encoding") == "chunked":
                pieces = []
                while length := int(self.rfile.readline().strip(), 16):
                    pieces.append(self.rfile.read(length))
                    assert self.rfile.read(2) == b"\r\n"
                assert self.rfile.readline() == b"\r\n"
                body = b"".join(pieces)
            else:
                body = self.rfile.read(int(self.headers["Content-Length"]))
            upstream.request("POST", self.path, body, headers)
            with upstream.getresponse() as response:
                self.server.receipt = (response.status, json.loads(response.read()))
        finally:
            upstream.close()
            self.close_connection = True

    def log_message(self, *_):
        return


@contextmanager
def drop_proxy(port):
    with server.HTTPServer(("127.0.0.1", 0), DroppedStageReply) as listener:
        listener.forwarded = 0
        listener.receipt = None
        listener.upstream = port
        worker = threading.Thread(target=listener.serve_forever)
        worker.start()
        try:
            yield f"http://127.0.0.1:{listener.server_port}", listener
        finally:
            listener.shutdown()
            worker.join(timeout=3)


def terraform_validation(terraform, root, path):
    with ZipFile(path) as archive:
        (root / "main.tf").write_bytes(archive.read("main.tf"))
    env = {key: value for key, value in os.environ.items() if not key.startswith("TF_")}
    env.update(TF_IN_AUTOMATION="true", TF_DATA_DIR=str(root / "terraform-data"),
               TF_CLI_CONFIG_FILE=os.devnull, CHECKPOINT_DISABLE="1")
    version = subprocess.run([terraform, "version", "-json"], cwd=root, env=env,
                             check=True, capture_output=True, timeout=15)
    validate = subprocess.run([terraform, "validate", "-json"], cwd=root, env=env,
                              check=True, capture_output=True, timeout=15)
    assert json.loads(validate.stdout)["valid"], "Terraform fixture did not validate"
    return json.loads(version.stdout)["terraform_version"]


def test_scoped_evidence(run, terraform, root, archive, after, before, preview):
    fixture = root / "validate-candidate"
    fixture.mkdir()
    terraform_version = terraform_validation(terraform, fixture, archive)
    observed_at = datetime.now(timezone.utc)
    report = {
        "profile": "linux", "candidate_sha256": after["manifest"]["archive"]["sha256"],
        "prior_sha256": before["manifest"]["archive"]["sha256"],
        # This stand-alone fixture has no provider dependencies or lock file.
        "lock_sha256": digest(b""), "fixture_sha256": digest((fixture / "main.tf").read_bytes()),
        "engine": "terraform", "engine_version": terraform_version, "target": "local-fixture",
        "test_kind": "validate", "run_id": "cli-skill-fixture", "result": "pass",
        "observed_at": observed_at.isoformat(),
        "expires_at": (observed_at + timedelta(hours=1)).isoformat(),
    }
    path = fixture / "result.json"
    write_json(path, report)
    run(preview, "evidence", "submit", "--file", path, before["id"], expected=4)
    assert run(preview, "evidence", "submit", "--file", path, after["id"]) == {"recorded": True}
    evidence = run(preview, "show", after["id"])["evidence"]
    assert len(evidence) == 1 and evidence[0]["actor"] == "preview-runner"
    assert all(evidence[0][key] == report[key] for key in (
        "candidate_sha256", "engine", "engine_version", "target", "test_kind", "result",
    ))
    return {"engine": "terraform", "version": terraform_version, "test_kind": "validate",
            "target": "local-fixture"}


def exercise(binary, root, terraform=None):
    operator = secrets.token_urlsafe(32)
    reader = secrets.token_urlsafe(32)
    preview = secrets.token_urlsafe(32)
    candidate_id = digest(b"module//platform/network/aws/2.0.0")
    grants = [
        grant("maintainer", operator, "admin"),
        grant("consumer", reader, "reader", namespaces=["platform"]),
        grant("preview-runner", preview, "evidence", namespaces=["platform"],
              preview=[candidate_id], profiles=["linux"]),
    ]
    with local_registry(binary, root, grants) as (origin, port):
        def run(token, *args, expected=0):
            return run_cli(binary, origin, token, args, expected)

        namespace = root / "namespace.json"
        write_json(namespace, {"public": False, "required_profiles": []})
        run(operator, "namespace", "configure", "--file", namespace, "platform")
        before_manifest = module_fixture(root, "1.0.0", "public")
        before = run(operator, "publish", "--manifest", before_manifest)
        assert before["state"] == "candidate"
        run(operator, "promote", "--reason", "Fixture approval", before["id"])

        after_manifest = module_fixture(root, "2.0.0")
        with drop_proxy(port) as (proxy, listener):
            unknown = run_cli(binary, proxy, operator,
                              ("publish", "--manifest", after_manifest), 6)
            assert unknown["operation_outcome"] == "unknown"
            assert candidate_id in unknown["recovery"]
            assert listener.forwarded == 1
            status, received = listener.receipt
            assert status == 201 and received["id"] == candidate_id

        after = run(operator, "show", candidate_id)
        assert after["state"] == "candidate"
        assert after["manifest_sha256"] == received["manifest_sha256"]
        assert after["manifest"]["archive"]["sha256"] == digest(
            after_manifest.with_name("network.zip").read_bytes()
        )
        hidden = run(reader, "show", candidate_id, expected=4)
        missing = run(reader, "show", "f" * 64, expected=4)
        assert hidden == missing, "candidate presence leaked through the read response"
        assert run(preview, "show", candidate_id)["id"] == candidate_id
        run(preview, "show", before["id"], expected=4)
        run(preview, "promote", "--reason", "Out of scope", candidate_id, expected=4)
        scoped_evidence = None
        if terraform is not None:
            scoped_evidence = test_scoped_evidence(
                run, terraform, root, after_manifest.with_name("network.zip"),
                after, before, preview,
            )

        # The test harness owns this separately authorized effect. A reader
        # performing the upgrade review has no role that can promote.
        run(reader, "promote", "--reason", "Out of scope", candidate_id, expected=4)
        run(operator, "promote", "--reason", "Fixture approval", candidate_id)
        version = run(reader, "show", candidate_id)
        assert version["state"] == "active" and version["evidence"] == []
        query = run(reader, "versions", "--kind", "module", "--namespace", "platform",
                    "--name", "network", "--system", "aws")
        assert {item["id"] for item in query["releases"]} == {before["id"], candidate_id}
        comparison = run(reader, "compare", before["id"], candidate_id)
        selected = [
            {key: change[key] for key in ("kind", "severity", "subject", "message")}
            for change in comparison["changes"] if "subnet" in change["subject"]
        ]
        assert [(change["kind"], change["severity"], change["subject"]) for change in selected] == [
            ("input.required", "breaking", "var.subnet"),
        ]
        run("", "show", candidate_id, expected=4)

        # Precision control. A new exact version containing the same interface
        # and bytes cannot acquire the removed-default finding.
        clean_manifest = module_fixture(root, "1.0.1", "public")
        clean = run(operator, "publish", "--manifest", clean_manifest)
        run(operator, "promote", "--reason", "Fixture approval", clean["id"])
        clean_comparison = run(reader, "compare", before["id"], clean["id"])
        assert clean_comparison["changes"] == []
        reason = "Exercise withdrawal authority"
        revoked = run(operator, "revoke", "--reason", reason, candidate_id)
        assert revoked["state"] == "revoked"
        assert run(operator, "show", candidate_id)["state"] == "revoked"
        assert run(reader, "show", candidate_id, expected=4) == missing
        events = run(operator, "audit", "platform")["events"]
        revocations = [event for event in events if event["action"] == "release.revoked"]
        assert len(revocations) == 1
        assert revocations[0]["release_id"] == candidate_id and revocations[0]["reason"] == reason
        return {
            "package": "platform/network/aws",
            "before": {"version": "1.0.0", "release_id": before["id"],
                       "archive_sha256": before["manifest"]["archive"]["sha256"]},
            "after": {"version": "2.0.0", "release_id": candidate_id,
                      "archive_sha256": after["manifest"]["archive"]["sha256"]},
            "scope": "consumer reader, fixture registry",
            "visible_consumer_evidence": version["evidence"],
            "changes": selected,
            "clean_control_changes": clean_comparison["changes"],
            "scoped_evidence": scoped_evidence,
            "revocation": {"state": "revoked", "operator_event_count": len(revocations),
                           "reader_visibility": "unavailable"},
            "lost_reply": {"reported": "unknown", "writes_forwarded": 1,
                           "readback_state": "candidate", "matching_archive": True},
            "visibility": "reader saw neither candidate nor unrelated missing release",
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="path to a locally built infracairn CLI")
    parser.add_argument("--terraform", type=Path, help="optional Terraform binary for real evidence validation")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="infracairn-skill-") as directory:
        terraform = str(args.terraform.resolve()) if args.terraform else None
        print(json.dumps(exercise(str(args.binary.resolve()), Path(directory), terraform), indent=2))


if __name__ == "__main__":
    main()
