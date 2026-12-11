#!/usr/bin/env python3
"""Build a baseline and candidate and run the isolated ordinary backup rehearsal."""
from __future__ import annotations

import argparse
from contextlib import redirect_stdout
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
# Use the same version and checksum pins as the established native wire gate.
sys.path.insert(0, str(HERE.parent))
from linux import CLIENTS, PLATFORM, fetch_client, local_docker


BUILD = "github.com/Excoriate/infracairn/internal/cli.Version"
LABEL = "io.infracairn.ordinary-backup-fixture"


def checked(args, *, cwd=ROOT, timeout=180, env=None) -> bytes:
    result = subprocess.run(args, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, env=env)
    if result.returncode:
        # The rehearsal communicates product failures without response bodies,
        # addresses or credential values. Keep build and Docker diagnostics local.
        tail = result.stderr.decode(errors="replace").strip()
        if tail.startswith(("Ordinary backup rehearsal refused:", "integration failed:")):
            raise RuntimeError(tail)
        raise RuntimeError(f"{Path(args[0]).name} fixture operation failed with code {result.returncode}")
    return result.stdout


def build(source: Path, binary: Path, version: str) -> None:
    env = os.environ | {"GOTOOLCHAIN": "go1.26.12", "CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": "amd64"}
    checked(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags", f"-X {BUILD}={version}",
             "-o", str(binary), "./cmd/infracairn"], cwd=source, env=env)


def release_source(revision: str, target: Path) -> None:
    target.mkdir()
    with tempfile.TemporaryFile() as output:
        subprocess.run(["git", "archive", "--format=tar", revision, "go.mod", "go.sum", "cmd", "internal"],
                       cwd=ROOT, stdin=subprocess.DEVNULL, stdout=output, check=True, timeout=40)
        output.seek(0)
        with tarfile.open(fileobj=output) as archive:
            archive.extractall(target, filter="data")


def image_identity(docker, image: str) -> str:
    raw = checked([*docker, "image", "inspect", "--format", "{{.Id}} {{.Os}} {{.Architecture}}", image])
    identifier, os_name, architecture = raw.decode().strip().split()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", identifier) or (os_name, architecture) != ("linux", "amd64"):
        raise RuntimeError("supply a local Linux amd64 tools image")
    return identifier


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools-image", required=True, help="already-local Linux amd64 image with Python and OpenSSL")
    parser.add_argument("--baseline-revision", default="e1ab2036c1c3e1c8114a4b7d45082ae832aba0e2")
    parser.add_argument("--client-dir", type=Path, help="use prepared Linux amd64 terraform and tofu binaries")
    args = parser.parse_args()
    try:
        docker, _ = local_docker()
        image = image_identity(docker, args.tools_image)
        baseline = checked(["git", "rev-parse", "--verify", "--end-of-options", args.baseline_revision + "^{commit}"])
        baseline = baseline.decode().strip()
        checkout = checked(["git", "rev-parse", "HEAD"]).decode().strip()
        modified = bool(checked(["git", "status", "--porcelain"]))
        owner = secrets.token_hex(8)
        name = f"infracairn-backup-{owner}"
        with tempfile.TemporaryDirectory(prefix="infracairn-backup-build-") as temp:
            work = Path(temp)
            inputs = work / "inputs"
            inputs.mkdir(mode=0o755)
            tools = inputs / "tools"
            tools.mkdir(mode=0o755)
            release_source(baseline, work / "baseline")
            build(work / "baseline", inputs / "baseline", "0.0.0-backup-baseline")
            build(ROOT, inputs / "candidate", "0.0.0-backup-upgrade")
            for tool, (url, digest) in CLIENTS.items():
                target = tools / tool
                if args.client_dir:
                    upstream = args.client_dir / tool
                    if not upstream.is_file() or not os.access(upstream, os.X_OK):
                        raise RuntimeError(f"prepared client is missing: {tool}")
                    shutil.copyfile(upstream, target)
                    target.chmod(0o555)
                else:
                    with redirect_stdout(sys.stderr):
                        fetch_client(tool, url, digest, inputs)
            tool_hashes = {}
            for name_in_path in CLIENTS:
                with (tools / name_in_path).open("rb") as stream:
                    tool_hashes[name_in_path] = hashlib.file_digest(stream, "sha256").hexdigest()
            try:
                output = checked([
                    *docker, "run", "--pull", "never", "--rm", "--label", f"{LABEL}={owner}", "--name", name,
                    "--platform", PLATFORM, "--network", "none", "--read-only", "--cap-drop", "ALL",
                    "--security-opt", "no-new-privileges", "--user", "65534:65534", "--tmpfs",
                    "/tmp:exec,mode=1777,size=256m", "--env",
                    "PATH=/inputs/tools:/usr/local/bin:/usr/bin:/bin", "--mount",
                    f"type=bind,src={inputs},dst=/inputs,readonly", "--mount",
                    f"type=bind,src={ROOT / 'integration'},dst=/suite/integration,readonly",
                    "--entrypoint", "python3", image, "-B", "/suite/integration/backup/rehearse.py",
                    "--baseline-binary", "/inputs/baseline", "--upgrade-binary", "/inputs/candidate",
                    "--baseline-revision", baseline,
                ], timeout=240)
            finally:
                found = subprocess.run([*docker, "inspect", "--format", '{{index .Config.Labels "' + LABEL + '"}}',
                                        name], capture_output=True, text=True, timeout=15)
                if found.returncode == 0:
                    if found.stdout.strip() != owner:
                        raise RuntimeError("refusing to remove an unowned backup container")
                    checked([*docker, "rm", "--force", "--volumes", name], timeout=30)
            result = json.loads(output)
            if result["status"] != "passed":
                raise RuntimeError("backup container did not return a passing receipt")
            result["upgrade"]["checkout_head"] = checkout
            result["upgrade"]["checkout_modified"] = modified
            result["fixture"] = {"tools_image_id": image, "network": "none", "clients_sha256": tool_hashes,
                                 "clients_from_pinned_archives": args.client_dir is None}
            print(json.dumps(result, indent=2, sort_keys=True))
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError, tarfile.TarError) as error:
        print(f"Linux backup rehearsal failed: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
