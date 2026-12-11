#!/usr/bin/env python3
"""Run the stock HTTPS client suite against the executable in a verified OCI candidate."""

import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile

from linux import CLIENTS, LABEL, PLATFORM, ROOT, cleanup, command, fetch_client, local_docker, run_gate


INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
EXECUTABLE = PurePosixPath("usr/local/bin/infracairn")
ANCESTORS = set(EXECUTABLE.parents) - {PurePosixPath(".")}
WHITEOUTS = {p.parent / (".wh." + p.name) for p in {EXECUTABLE, *ANCESTORS}}
WHITEOUTS.update(p / ".wh..wh..opq" for p in EXECUTABLE.parents)
SHA = re.compile(r"[a-f0-9]{64}")
DESCRIPTOR_SHA = re.compile(r"sha256:[a-f0-9]{64}")
MAX_JSON = 1 << 20
MAX_LAYER = 256 << 20
MAX_EXECUTABLE = 128 << 20


def require(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def canonical(name):
    trimmed = name.removeprefix("./")
    path = PurePosixPath(trimmed or ".")
    require(not path.is_absolute() and ".." not in path.parts and "\\" not in trimmed and
            path.as_posix() == (trimmed or "."), "OCI contains a noncanonical path")
    return path


def unique_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "OCI JSON contains a duplicate key")
            result[key] = value
        return result

    return json.loads(raw, object_pairs_hook=unique)


def extract_candidate(archive_path, expected_archive, expected_manifest):
    require(SHA.fullmatch(expected_archive), "expected a lowercase OCI archive SHA-256")
    require(DESCRIPTOR_SHA.fullmatch(expected_manifest), "expected the signed Linux/amd64 manifest digest")
    require(archive_path.is_file() and not archive_path.is_symlink(), "OCI archive must be a regular file")
    with archive_path.open("rb") as source:
        require(hashlib.file_digest(source, "sha256").hexdigest() == expected_archive,
                "OCI archive SHA-256 differs from the verified candidate")
        source.seek(0)
        with tarfile.open(fileobj=source, mode="r:") as archive:
            files = {}
            entries = 0
            for entry in archive:
                entries += 1
                require(entries <= 4096, "OCI layout contains too many entries")
                path = canonical(entry.name)
                require(entry.isfile() or entry.isdir(), "OCI layout contains a non-file")
                if entry.isfile():
                    require(path not in files, "OCI layout contains duplicate files")
                    files[path] = entry

            def read(path, limit):
                entry = files.get(PurePosixPath(path))
                require(entry is not None and 0 < entry.size <= limit, "OCI blob missing or exceeds its size limit")
                with archive.extractfile(entry) as stream:
                    return stream.read()

            def blob(descriptor, limit):
                digest = descriptor.get("digest")
                require(isinstance(digest, str) and DESCRIPTOR_SHA.fullmatch(digest),
                        "OCI descriptor lacks a SHA-256 digest")
                raw = read("blobs/sha256/" + digest[7:], limit)
                require(type(descriptor.get("size")) is int and len(raw) == descriptor["size"] and
                        hashlib.sha256(raw).hexdigest() == digest[7:], "OCI blob differs from its descriptor")
                return raw

            def manifests(index, depth=0):
                require(depth <= 2 and index.get("schemaVersion") == 2 and isinstance(index.get("manifests"), list),
                        "unsupported OCI image index")
                for descriptor in index["manifests"]:
                    if descriptor.get("mediaType") == INDEX:
                        yield from manifests(unique_json(blob(descriptor, MAX_JSON)), depth + 1)
                    elif descriptor.get("mediaType") == MANIFEST:
                        yield descriptor

            require(unique_json(read("oci-layout", MAX_JSON)) == {"imageLayoutVersion": "1.0.0"},
                    "unsupported OCI layout version")
            picked = [item for item in manifests(unique_json(read("index.json", MAX_JSON)))
                      if item.get("platform", {}).get("os") == "linux" and
                      item.get("platform", {}).get("architecture") == "amd64"]
            require(len(picked) == 1 and picked[0]["digest"] == expected_manifest,
                    "Linux/amd64 OCI manifest differs from the verified candidate")
            image = unique_json(blob(picked[0], MAX_JSON))
            require(image.get("schemaVersion") == 2 and isinstance(image.get("layers"), list),
                    "unsupported OCI image manifest")
            config = unique_json(blob(image["config"], MAX_JSON))
            require(config.get("os") == "linux" and config.get("architecture") == "amd64" and
                    config.get("config", {}).get("Entrypoint") == ["/" + EXECUTABLE.as_posix()],
                    "OCI config does not identify the expected Linux/amd64 executable")
            executable = read_executable(blob(layer, MAX_LAYER) for layer in image["layers"])
    return executable


def read_executable(layers):
    executable = None
    for data in layers:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r|*") as layer:
            for entry in layer:
                path = canonical(entry.name)
                require(path not in WHITEOUTS, "OCI layer can obscure the expected executable")
                if path in ANCESTORS:
                    require(entry.isdir(), "OCI layer replaces an executable ancestor")
                if path == EXECUTABLE:
                    require(executable is None and entry.isfile() and entry.mode & 0o111 and
                            20 <= entry.size <= MAX_EXECUTABLE, "OCI executable is ambiguous or invalid")
                    with layer.extractfile(entry) as stream:
                        executable = stream.read()
    require(executable is not None and executable[:6] == b"\x7fELF\x02\x01" and
            struct.unpack_from("<H", executable, 18)[0] == 62, "expected a Linux amd64 executable")
    return executable


def run_wire(executable, archive_digest, manifest_digest):
    digest = hashlib.sha256(executable).hexdigest()
    print(f"Verified Linux/amd64 OCI identity {archive_digest} / {manifest_digest}.", flush=True)
    print(f"Selected registry executable SHA-256 {digest}.", flush=True)
    docker, builder = local_docker()
    run_id = secrets.token_hex(8)
    image = f"infracairn-oci-wire-fixture:{run_id}"
    container = f"infracairn-oci-wire-{run_id}"
    label = f"{LABEL}={run_id}"
    with tempfile.TemporaryDirectory(prefix="infracairn-oci-wire-") as directory:
        workspace = Path(directory)
        (workspace / "tools").mkdir()
        (workspace / "integration").mkdir()
        for name in ("Dockerfile", "run.py", "fixtures.py"):
            source = ROOT / "integration" / name
            require(not source.is_symlink() and source.resolve().is_relative_to(ROOT),
                    "fixture source points outside the clean build context")
            shutil.copyfile(source, workspace / "integration" / name)
        binary = workspace / "tools" / "infracairn"
        binary.write_bytes(executable)
        binary.chmod(0o555)
        for name, (url, expected) in CLIENTS.items():
            fetch_client(name, url, expected, workspace)
        try:
            command(
                *docker, "buildx", "build", "--builder", builder, "--load", "--platform", PLATFORM,
                "--target", "candidate-wire", "--label", label, "--tag", image,
                "--file", str(workspace / "integration/Dockerfile"), str(workspace),
            )
            run_gate(docker, container, label, "verified OCI stock client wire gate", image,
                     arguments=("--expected-binary-sha256", digest))
        finally:
            remaining = cleanup(docker, [("container", container), ("image", image)], run_id)
            if remaining:
                raise RuntimeError("Docker fixture cleanup failed\n" + "\n".join(remaining))
    print(f"PASS OCI candidate stock client wire gate with registry SHA-256 {digest}.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--oci", required=True, type=Path)
    parser.add_argument("--oci-sha256", required=True, help="archive digest from verified candidate provenance")
    parser.add_argument("--manifest-digest", required=True, help="Linux/amd64 descriptor from verified candidate provenance")
    args = parser.parse_args()
    try:
        binary = extract_candidate(args.oci, args.oci_sha256, args.manifest_digest)
        run_wire(binary, args.oci_sha256, args.manifest_digest)
    except (OSError, RuntimeError, TypeError, AttributeError, KeyError, ValueError, tarfile.TarError,
            zipfile.BadZipFile, subprocess.CalledProcessError) as error:
        print(f"OCI wire gate refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
