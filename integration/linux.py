#!/usr/bin/env python3
"""Build and run the native wire and cold restore gates on Linux loopback."""

import hashlib
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
from urllib.request import urlopen
import zipfile


ROOT = Path(__file__).resolve().parents[1]
LABEL = "io.infracairn.integration-run"
PLATFORM = "linux/amd64"
COLD_RESTORE_TEST = "TestBundleColdRestoreClients"
CLIENTS = {
    "terraform": (
        "https://releases.hashicorp.com/terraform/1.17.3/terraform_1.17.3_linux_amd64.zip",
        "c020da3e2b9e6ab1484119034bfe4233aa2b1669fc10e2455edded020ccd0510",
    ),
    "tofu": (
        "https://github.com/opentofu/opentofu/releases/download/v1.13.11/tofu_1.13.11_linux_amd64.zip",
        "3bbd03884e96daa05e11c94ae3d785ba4506d945993c636868eb9b847e3298ba",
    ),
}


def fetch_client(name, url, expected_digest, workspace):
    archive = workspace / f"{name}.zip"
    digest = hashlib.sha256()
    size = 0
    with urlopen(url, timeout=60) as response, archive.open("wb") as target:
        while chunk := response.read(1024 * 1024):
            size += len(chunk)
            if size > 128 * 1024 * 1024:
                raise RuntimeError(f"{name} archive exceeds 128 MiB")
            digest.update(chunk)
            target.write(chunk)
    if digest.hexdigest() != expected_digest:
        raise RuntimeError(f"{name} archive SHA-256 does not match the pinned digest")
    binary = workspace / "tools" / name
    with zipfile.ZipFile(archive) as release:
        member = release.getinfo(name)
        if member.file_size > 256 * 1024 * 1024:
            raise RuntimeError(f"{name} executable exceeds 256 MiB")
        with release.open(member) as source, binary.open("wb") as target:
            shutil.copyfileobj(source, target)
    binary.chmod(0o555)
    archive.unlink()
    print(f"Verified {name} archive SHA-256 {expected_digest}.", flush=True)


def copy_sources(workspace):
    paths = [
        Path("go.mod"),
        Path("go.sum"),
        Path("integration/run.py"),
        Path("integration/fixtures.py"),
        Path("integration/Dockerfile"),
        Path("cmd/infracairn/bundle_test.go"),
    ]
    for package in ("cmd", "internal"):
        paths.extend(
            path.relative_to(ROOT)
            for path in (ROOT / package).rglob("*.go")
            if not path.name.endswith("_test.go")
        )
    for path in paths:
        source = ROOT / path
        if source.is_symlink() or not source.resolve().is_relative_to(ROOT):
            raise RuntimeError(f"source points outside the clean build context: {path}")
        destination = workspace / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)


def command(*args, capture=False, check=True):
    return subprocess.run(args, check=check, text=True, capture_output=capture)


def local_docker():
    context = command("docker", "context", "show", capture=True).stdout.strip()
    host = command(
        "docker", "context", "inspect", context,
        "--format", "{{.Endpoints.docker.Host}}", capture=True,
    ).stdout.strip()
    endpoint = urlsplit(host)
    if endpoint.scheme != "unix" or not Path(endpoint.path).is_socket():
        raise RuntimeError("select a Docker context with a local Unix socket")
    docker = ("docker", "--context", context)
    engine = command(*docker, "info", "--format", "{{.OSType}}", capture=True)
    if engine.stdout.strip() != "linux":
        raise RuntimeError("the Docker context must provide a Linux engine")
    builder = command(*docker, "buildx", "inspect", context, capture=True)
    if not any(line.split() == ["Driver:", "docker"] for line in builder.stdout.splitlines()):
        raise RuntimeError("the Docker context needs its built-in docker Buildx driver")
    return docker, context


def cleanup(docker, resources, run_id):
    """Remove only resources carrying the current run's label."""
    failed = []
    for kind, name in resources:
        found = command(
            *docker, kind, "inspect", "--format",
            '{{ index .Config.Labels "' + LABEL + '" }}', name,
            capture=True, check=False,
        )
        if found.returncode:
            if "no such" not in found.stderr.lower():
                failed.append(f"inspect {kind} {name}: {found.stderr.strip()}")
            continue
        if found.stdout.strip() != run_id:
            failed.append(f"{kind} {name} lacks the run label")
            continue
        if kind == "container":
            state = command(
                *docker, kind, "inspect", "--format", "{{.State.Running}}", name,
                capture=True, check=False,
            )
            if state.stdout.strip() == "true":
                command(*docker, kind, "stop", "--time", "5", name, capture=True, check=False)
        removed = command(*docker, kind, "rm", name, capture=True, check=False)
        if removed.returncode:
            failed.append(f"remove {kind} {name}: {removed.stderr.strip()}")
    return failed


def run_gate(docker, name, label, title, image, *, options=(), arguments=(), test=None):
    command(
        *docker, "container", "create", "--name", name, "--label", label,
        "--platform", PLATFORM, "--network", "none", "--read-only",
        "--tmpfs", "/tmp:exec,mode=1777,size=256m", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", *options, image, *arguments,
        capture=True,
    )
    network = command(
        *docker, "container", "inspect", "--format", "{{.HostConfig.NetworkMode}}",
        name, capture=True,
    ).stdout.strip()
    if network != "none":
        raise RuntimeError(f"{title} requires loopback-only networking, Docker reported {network}")
    print(f"Running {title} with Docker network mode none.", flush=True)
    attached = command(
        *docker, "container", "start", "--attach", name,
        capture=test is not None, check=False,
    )
    if test is not None:
        print(attached.stdout, end="", flush=True)
        print(attached.stderr, end="", file=sys.stderr, flush=True)
    status = command(
        *docker, "container", "inspect", "--format", "{{.State.ExitCode}}",
        name, capture=True,
    ).stdout.strip()
    if attached.returncode or status != "0":
        raise RuntimeError(f"{title} failed with container exit {status} and Docker exit {attached.returncode}")
    if test is not None and not any(
        line.startswith(f"--- PASS: {test} (") for line in attached.stdout.splitlines()
    ):
        raise RuntimeError(f"{title} did not execute and pass {test}")


def run():
    docker, builder = local_docker()
    run_id = secrets.token_hex(8)
    image = f"infracairn-stock-fixture:{run_id}"
    wire = f"infracairn-wire-{run_id}"
    restore = f"infracairn-restore-{run_id}"
    label = f"{LABEL}={run_id}"
    resources = [("container", wire), ("container", restore), ("image", image)]
    with tempfile.TemporaryDirectory(prefix="infracairn-linux-") as directory:
        workspace = Path(directory)
        copy_sources(workspace)
        (workspace / "tools").mkdir()
        for name, (url, digest) in CLIENTS.items():
            fetch_client(name, url, digest, workspace)

        print(f"Preparing the Linux fixture on local Docker ({run_id}).", flush=True)
        try:
            command(
                *docker, "buildx", "build", "--builder", builder, "--load",
                "--platform", PLATFORM, "--label", label, "--tag", image,
                "--file", str(workspace / "integration/Dockerfile"), str(workspace),
            )
            run_gate(docker, wire, label, "stock client wire gate", image)
            run_gate(
                docker, restore, label, "cold restore gate", image,
                options=(
                    "--add-host", "registry.infracairn.invalid:127.0.0.1",
                    "--add-host", "upstream.infracairn.invalid:127.0.0.1",
                    "--sysctl", "net.ipv4.ip_unprivileged_port_start=443",
                    "--env", "INFRACAIRN_COLD_RESTORE_BINARY=/usr/local/bin/infracairn",
                    "--entrypoint", "/usr/local/bin/infracairn-cold-restore.test",
                ),
                arguments=("-test.v", "-test.run", f"^{COLD_RESTORE_TEST}$"),
                test=COLD_RESTORE_TEST,
            )
        finally:
            remaining = cleanup(docker, resources, run_id)
            if remaining:
                raise RuntimeError("Docker fixture cleanup failed\n" + "\n".join(remaining))
        print(f"Removed the labeled test image and containers ({run_id}).", flush=True)


if __name__ == "__main__":
    try:
        run()
    except KeyboardInterrupt:
        sys.exit("Linux integration interrupted")
    except subprocess.CalledProcessError as error:
        details = f"\n{error.stderr.strip()}" if error.stderr else ""
        sys.exit(f"Linux integration command exited {error.returncode}: {error.cmd}{details}")
    except (OSError, RuntimeError, zipfile.BadZipFile) as error:
        sys.exit(f"Linux integration failed: {error}")
