#!/usr/bin/env python3
"""Check exact packaged archive and multi-platform OCI behavior on this host."""

import argparse
import hashlib
import json
import os
import platform
import secrets
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from inventory import file_hash, verify_inventory
from probe import consume, require

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))
from fixtures import issue_certificate, issue_grants, module, release_id

CLIENT_IMAGE = "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
CONTAINER_PORT = 8080
TARGETS = ("darwin-arm64", "linux-amd64", "linux-arm64")


@dataclass(frozen=True)
class ImageExpectation:
    revision: str
    archive: Path
    npm_lock: dict


def command(*args, expected=0, **kwargs):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=120, **kwargs)
    require(result.returncode == expected, f"{args[0]} {args[1]} failed with status {result.returncode}")
    return result.stdout


def fixture(root):
    root.mkdir(mode=0o755)
    tokens = issue_grants(root / "credentials.json", release_id("module", "", "modules", "network", "test", "1.1.0"))
    issue_certificate(root / "tls")
    manifest, files = module("network", "1.0.0", 'output "witness" { value = "artifact consumer" }\n')
    (root / "manifest.json").write_text(json.dumps(manifest))
    (root / "fixture.zip").write_bytes(files[manifest["archive"]["filename"]])
    (root / "tokens.json").write_text(json.dumps(tokens))
    (root / "ticket-key").write_text(secrets.token_urlsafe(34))
    # The host TemporaryDirectory remains 0700. This read-only Docker mount
    # must also be readable by the image's existing 65532 user.
    (root / "tls").chmod(0o755)
    for name in ("credentials.json", "tokens.json", "ticket-key", "tls/tls.key", "tls/tls.crt", "tls/ca.crt"):
        (root / name).chmod(0o444)
    return root


def environment(port, trust, files, web, data):
    return {
        "INFRACAIRN_LISTEN": f"127.0.0.1:{port}",
        "INFRACAIRN_PUBLIC_URL": f"{'https' if trust else 'http'}://127.0.0.1:{port}",
        "INFRACAIRN_CREDENTIALS_FILE": f"{files}/credentials.json",
        "INFRACAIRN_TICKET_KEY_FILE": f"{files}/ticket-key",
        "INFRACAIRN_DATA_DIR": str(data),
        "INFRACAIRN_WEB_ROOT": str(web),
        **({"INFRACAIRN_TLS_CERT_FILE": f"{files}/tls/tls.crt", "INFRACAIRN_TLS_KEY_FILE": f"{files}/tls/tls.key"}
           if trust else {"INFRACAIRN_ALLOW_HTTP_LOOPBACK": "true"}),
    }


def executable_platform(binary):
    with binary.open("rb") as stream:
        header = stream.read(20)
    if header.startswith(b"\x7fELF"):
        require(header[4:6] == b"\x02\x01", "expected a little-endian 64-bit ELF")
        arch = {62: "amd64", 183: "arm64"}[struct.unpack_from("<H", header, 18)[0]]
        return "linux-" + arch
    require(header.startswith(b"\xcf\xfa\xed\xfe") and struct.unpack_from("<I", header, 4)[0] == 0x0100000C,
            "expected an arm64 Mach-O executable")
    return "darwin-arm64"


def unpack(path, directory, version, target):
    directory.mkdir()
    prefix = f"infracairn_{version}_{target}"
    with tarfile.open(path, "r:gz") as archive:
        members = archive.getmembers()
        require(members and all((member.isfile() or member.isdir()) and
                                (member.name == prefix or member.name.startswith(prefix + "/"))
                                for member in members), "archive member does not match the release layout")
        archive.extractall(directory, filter="data")
    root = directory / prefix
    binary = root / "bin/infracairn"
    require(executable_platform(binary) == target and os.access(binary, os.X_OK), "archive binary target differs")
    require((root / "LICENSE").read_text() and (root / "skills/infracairn/SKILL.md").is_file(),
            "archive omits the project license or packaged skill")
    used_go = json.loads((root / "dependencies.json").read_text())["go"]
    used_npm = json.loads((root / "web-dependencies.json").read_text())["npm"]
    for entry in used_go:
        item = root / "licenses/go" / entry["module"]
        require(item.is_dir() and any(child.is_file() for child in item.iterdir()), "missing Go dependency notice")
    for entry in used_npm:
        item = root / "licenses/npm" / entry["path"].removeprefix("node_modules/")
        require(item.is_dir() and any(child.is_file() for child in item.iterdir()), "missing npm dependency notice")
    require(used_go and used_npm and (root / "licenses/go-toolchain").is_dir(), "incomplete dependency inventories")
    return root, {"go": len(used_go), "npm": len(used_npm)}


def native_darwin(root, files, data, version):
    require((platform.system(), platform.machine()) == ("Darwin", "arm64"), "Darwin arm64 native host required")
    binary = root / "bin/infracairn"
    require(json.loads(command(binary, "version"))["version"] == version, "archive version differs")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    with subprocess.Popen([binary, "serve"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, env=environment(port, True, files, root / "web", data)) as server:
        try:
            return consume(files, port, True)
        finally:
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=5)


def docker_local():
    name = command("docker", "context", "show").decode().strip()
    host = command("docker", "context", "inspect", name, "--format", "{{.Endpoints.docker.Host}}").decode().strip()
    require(host.startswith("unix://") and Path(host[7:]).is_socket(), "a local Docker context is required")
    return ("docker", "--context", name)


def wait_healthy(docker, container):
    for _ in range(45):
        condition = command(*docker, "inspect", "-f", "{{.State.Health.Status}}", container).decode().strip()
        if condition == "healthy":
            return condition
        time.sleep(1)
    raise RuntimeError(f"shipped healthcheck did not become healthy ({condition})")


def image_inventory(docker, container, target, work, image_binary, licenses, expectation):
    inventory = work / (target + "-image-inventory")
    helper = work / (target + "-image-helper")
    command(*docker, "cp", container + ":/usr/share/infracairn", inventory)
    command(*docker, "cp", container + ":/usr/local/bin/infracairn-health", helper)
    binaries = {name: (path, json.loads(command("go", "version", "-m", "-json", path)))
                for name, path in {"infracairn": image_binary, "infracairn-health": helper}.items()}
    return verify_inventory(inventory, licenses, expectation.archive, binaries, expectation.npm_lock, target)


def health_program(docker, container, ca=None):
    env = ["--env", f"INFRACAIRN_HEALTH_CA_FILE={ca}"] if ca is not None else []
    return subprocess.run([*docker, "exec", *env, container, "/usr/local/bin/infracairn-health"],
                          capture_output=True, timeout=5, check=False)


def docker_report(docker, target, image, expected_manifest, files, work, version,
                  package=None, force_tls=False, expectation=None):
    arch = target.split("-")[1]
    sandbox = f"infracairn-artifact-{secrets.token_hex(7)}"
    tag = f"io.infracairn.artifact-check={sandbox}"
    trust = package is not None or force_tls
    binary = "/bundle/bin/infracairn" if package else "/usr/local/bin/infracairn"
    web = "/bundle/web" if package else "/opt/infracairn/web"
    app_opts = [*docker, "run", "--pull=never", "--platform", f"linux/{arch}", "--network", "none",
                "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--label", tag, "--mount", f"type=bind,source={files},target=/fixture,readonly",
                "--tmpfs", "/var/lib/infracairn:rw,nodev,nosuid,uid=65532,gid=65532,mode=0700"]
    if package:
        app_opts.extend(["--mount", f"type=bind,source={package},target=/bundle,readonly", "--entrypoint", binary])
    for key, value in environment(CONTAINER_PORT, trust, "/fixture", web, "/var/lib/infracairn").items():
        app_opts.extend(["--env", f"{key}={value}"])
    if force_tls and expectation:
        app_opts.extend(["--env", "INFRACAIRN_HEALTH_CA_FILE=/fixture/tls/ca.crt"])
    require(json.loads(command(*app_opts, "--rm", image, "version"))["version"] == version,
            "containerized binary version differs")
    command(*app_opts, "--detach", "--name", sandbox, image, "serve")
    try:
        inspection = json.loads(command(*docker, "container", "inspect", sandbox))[0]
        require(inspection["HostConfig"]["NetworkMode"] == "none", "artifact server could reach another network")
        actual_manifest = inspection.get("ImageManifestDescriptor", {}).get("digest")
        if actual_manifest is None:
            actual_manifest = json.loads(command(*docker, "image", "inspect", "--platform", f"linux/{arch}", image))[0]["Id"]
        require(actual_manifest == expected_manifest, "container manifest does not match the recorded OCI graph")
        require(inspection["Config"]["User"] == "65532:65532", "container lacks the shipped nonroot identity")
        if expectation:
            labels = inspection["Config"]["Labels"]
            require(labels.get("org.opencontainers.image.revision") == expectation.revision
                    and labels.get("org.opencontainers.image.version") == version,
                    "running image revision/version labels differ from the signed candidate")
        args = [*docker, "run", "--rm", "--pull=never", "--network", f"container:{sandbox}",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
                "--mount", f"type=bind,source={files},target=/fixture,readonly",
                "--mount", f"type=bind,source={HERE},target=/scripts,readonly",
                "--env", "PYTHONDONTWRITEBYTECODE=1", CLIENT_IMAGE, "python3", "/scripts/probe.py", "/fixture",
                str(CONTAINER_PORT)]
        if trust:
            args.append("--tls")
        receipt = json.loads(command(*args))
        receipt["network"] = "none"
        receipt["uid_gid"] = inspection["Config"]["User"]
        receipt["carrier_manifest"] = actual_manifest

        if not package:
            image_binary = work / (target + "-image-binary")
            command(*docker, "cp", sandbox + ":" + binary, image_binary)
            require(executable_platform(image_binary) == target, "image binary target differs")
            receipt["binary_sha256"] = file_hash(image_binary)
            licenses = work / (target + "-image-licenses")
            command(*docker, "cp", sandbox + ":/usr/share/licenses/infracairn", licenses)
            if expectation:
                receipt["dependency_inventory"] = image_inventory(docker, sandbox, target, work, image_binary,
                                                                   licenses, expectation)
            else:
                receipt["image_license_files"] = sorted(path.relative_to(licenses).as_posix()
                                                         for path in licenses.rglob("*") if path.is_file())
            if not force_tls:
                receipt["docker_healthcheck"] = wait_healthy(docker, sandbox)
            else:
                check = health_program(docker, sandbox)
                receipt["direct_tls_health_helper_exit"] = check.returncode
                response = check.stderr.decode().strip()
                if response.startswith("health probe: registry returned HTTP "):
                    receipt["direct_tls_health_helper_http"] = response.removeprefix("health probe: registry returned HTTP ")
                if expectation:
                    require(check.returncode == 0, "shipped health program refused trusted direct TLS")
                    for ca in ("", "/fixture/unrelated/ca.crt"):
                        reject = health_program(docker, sandbox, ca)
                        require(reject.returncode == 1 and b"registry is unavailable" in reject.stderr,
                                "shipped health program did not refuse an untrusted private CA")
                    receipt["untrusted_ca_controls"] = ["missing-private-root", "unrelated-root"]
                    receipt["docker_healthcheck"] = wait_healthy(docker, sandbox)
        return receipt
    finally:
        owned = command(*docker, "inspect", "-f", '{{ index .Config.Labels "io.infracairn.artifact-check" }}', sandbox)
        require(owned.decode().strip() == sandbox, "unexpected container owner during cleanup")
        command(*docker, "container", "rm", "--force", sandbox)


def candidates(candidate, trust, revision):
    output = command(sys.executable, "-B", REPO / "release/release.py", "verify", "--candidate", candidate,
                     "--trust", trust, "--revision", revision)
    return json.loads(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--trust", required=True, type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--oci-direct-tls", action="store_true", help="also observe direct TLS and its built-in health program")
    parser.add_argument("--require-complete-oci", action="store_true",
                        help="require exact dependency inventories and working HTTP and direct-TLS health for both variants")
    args = parser.parse_args()
    verify = candidates(args.candidate, args.trust, args.revision)
    document = json.loads((args.candidate / "provenance.json").read_text())
    version = document["predicate"]["version"]
    expected = {subject["name"]: subject["digest"]["sha256"] for subject in document["subject"]}
    index = document["predicate"]["oci"]
    docker = docker_local()
    docker_arch = command(*docker, "version", "--format", "{{.Server.Arch}}").decode().strip()
    path = args.candidate / f"infracairn_{version}_oci.tar"
    require(file_hash(path) == expected[path.name], "OCI tar checksum differs after verification")
    with tarfile.open(path, "r:") as archive:
        raw = archive.extractfile("index.json").read()
    require(hashlib.sha256(raw).hexdigest() == index["index_sha256"], "OCI index digest differs")
    # The verified tar is untagged. Runtime selection goes by its recorded
    # root index reference, while each started container proves its manifest.
    descriptors = json.loads(raw)["manifests"]
    require(len(descriptors) == 1 and not descriptors[0].get("annotations", {}).get("org.opencontainers.image.ref.name"),
            "refuse to overwrite any local image tag")
    image = descriptors[0]["digest"]
    existing = subprocess.run([*docker, "image", "inspect", image], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if existing.returncode != 0:
        command(*docker, "image", "load", "--input", path)
    # The local image store may already contain the candidate for another
    # reviewer. Leave that shared cache untouched; remove only test containers.
    proven = {"revision": verify["revision"], "version": version, "oci_index_sha256": index["index_sha256"],
              "docker_host": f"linux/{docker_arch}", "archives": {}, "oci": {}}
    npm_lock = json.loads(command("git", "-C", REPO, "show", f'{verify["revision"]}:web/package-lock.json')) \
        if args.require_complete_oci else None
    with tempfile.TemporaryDirectory(prefix="infracairn-artifact-consumer-") as scratch:
        workspace = Path(scratch)
        files = fixture(workspace / "fixture")
        if args.require_complete_oci:
            unrelated = files / "unrelated"
            issue_certificate(unrelated)
            unrelated.chmod(0o755)
        unpacked = {}
        for target in TARGETS:
            print(f"Checking signed archive {target}.", file=sys.stderr, flush=True)
            file = args.candidate / f"infracairn_{version}_{target}.tar.gz"
            require(file_hash(file) == expected[file.name], "archive checksum differs after verification")
            package, licenses = unpack(file, workspace / target, version, target)
            unpacked[target] = package
            if target == "darwin-arm64":
                receipt = native_darwin(package, files, workspace / "darwin-data", version)
                receipt["execution"] = "native Darwin arm64"
            else:
                receipt = docker_report(docker, target, image, index["manifests"][target], files, workspace, version, package)
                receipt["execution"] = "native Linux VM" if target.endswith(docker_arch) else "emulated Linux architecture"
            receipt.update({"archive_sha256": expected[file.name], "license_inventory": licenses,
                            "binary_sha256": file_hash(package / "bin/infracairn")})
            proven["archives"][target] = receipt
        for target, manifest in sorted(index["manifests"].items()):
            print(f"Checking recorded OCI manifest {target}.", file=sys.stderr, flush=True)
            expectation = ImageExpectation(verify["revision"], unpacked[target], npm_lock) if npm_lock else None
            receipt = docker_report(docker, target, image, manifest, files, workspace, version, expectation=expectation)
            receipt.update({"image_tar_sha256": expected[path.name], "manifest_digest": manifest,
                            "execution": "native Linux VM" if target.endswith(docker_arch) else "emulated Linux architecture"})
            receipt["binary_matches_archive"] = receipt["binary_sha256"] == proven["archives"][target]["binary_sha256"]
            if expectation:
                require(receipt["binary_matches_archive"], f"{target} OCI registry executable differs from its matched archive")
                print(f"Checking shipped direct TLS health on {target}.", file=sys.stderr, flush=True)
                direct = workspace / (target + "-direct-tls")
                direct.mkdir()
                receipt["direct_tls"] = docker_report(docker, target, image, manifest, files, direct, version,
                                                       force_tls=True, expectation=expectation)
            proven["oci"][target] = receipt
        if args.oci_direct_tls and not args.require_complete_oci:
            target = f"linux-{docker_arch}"
            print(f"Checking built-in health over direct image TLS on {target}.", file=sys.stderr, flush=True)
            direct = workspace / "direct-tls"
            direct.mkdir()
            proven["direct_tls"] = docker_report(docker, target, image, index["manifests"][target], files,
                                                 direct, version, force_tls=True)
    print(json.dumps(proven, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"Artifact smoke failed: {error}")
