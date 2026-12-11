"""Verify the offline OCI archive that accompanies a stable candidate."""
from __future__ import annotations

import hashlib
import tarfile
from pathlib import Path, PurePosixPath

from common import MAX_JSON, SHA, need, parse_json, valid

INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"


def inspect_oci(path: Path, platforms: list[str], commit: str, version: str) -> dict:
    with tarfile.open(path, "r:") as archive:
        files = {}
        for member in archive:
            name = member.name.removeprefix("./")
            if member.isdir() and name in (".", ""):
                continue
            parts = PurePosixPath(name).parts
            need(parts and not PurePosixPath(name).is_absolute() and "\\" not in name and ".." not in parts and name == PurePosixPath(name).as_posix() and
                 (member.isdir() or member.isfile()), "OCI archive contains an unsafe or non-file member")
            if member.isfile():
                need(name not in files, "OCI archive contains duplicate members")
                files[name] = member
            need(len(files) <= 4096, "OCI archive has too many members")

        def read(name: str) -> bytes:
            member = files.get(name)
            need(member and member.size <= MAX_JSON, f"missing or oversized OCI JSON: {name}")
            with archive.extractfile(member) as stream:
                return stream.read()

        seen_blobs = set()

        def blob(descriptor: dict) -> str:
            need(isinstance(descriptor, dict), "invalid OCI descriptor")
            digest = descriptor.get("digest")
            need(isinstance(digest, str) and digest.startswith("sha256:") and valid(SHA, digest[7:]),
                 "expected a SHA-256 OCI descriptor")
            name = "blobs/sha256/" + digest[7:]
            member = files.get(name)
            need(member and type(descriptor.get("size")) is int and member.size == descriptor["size"],
                 "OCI blob missing or the descriptor size differs")
            if name not in seen_blobs:
                with archive.extractfile(member) as stream:
                    need(hashlib.file_digest(stream, "sha256").hexdigest() == digest[7:], "OCI blob digest mismatch")
                seen_blobs.add(name)
            return name

        manifests = {}

        def index(document: dict, depth: int) -> None:
            need(depth <= 2 and isinstance(document, dict) and document.get("schemaVersion") == 2 and
                 isinstance(document.get("manifests"), list), "unexpected OCI index schema or depth")
            for descriptor in document["manifests"]:
                name = blob(descriptor)
                kind = descriptor.get("mediaType")
                item = parse_json(read(name), name)
                if kind == INDEX:
                    index(item, depth + 1)
                    continue
                need(kind == MANIFEST and isinstance(item, dict) and item.get("schemaVersion") == 2 and
                     isinstance(item.get("layers"), list), "unsupported OCI image descriptor")
                platform = descriptor.get("platform")
                need(isinstance(platform, dict) and isinstance(platform.get("os"), str) and
                     isinstance(platform.get("architecture"), str), "missing OCI target platform")
                target = platform["os"] + "-" + platform["architecture"]
                need(target in platforms and target not in manifests, f"unexpected or duplicate OCI target: {target}")
                configuration = parse_json(read(blob(item["config"])), "OCI image configuration")
                need(isinstance(configuration, dict) and configuration.get("os") == platform["os"] and
                     configuration.get("architecture") == platform["architecture"], "OCI platform differs from image config")
                labels = configuration["config"]["Labels"]
                need(isinstance(labels, dict) and labels.get("org.opencontainers.image.revision") == commit and
                     labels.get("org.opencontainers.image.version") == version, "OCI image labels differ from the candidate")
                for layer in item["layers"]:
                    blob(layer)
                manifests[target] = descriptor["digest"]

        need(parse_json(read("oci-layout"), "OCI layout") == {"imageLayoutVersion": "1.0.0"}, "invalid OCI image layout version")
        raw_index = read("index.json")
        index(parse_json(raw_index, "OCI layout index"), 0)
        need(set(manifests) == set(platforms), "OCI archive omits a required platform")
        return {"index_sha256": hashlib.sha256(raw_index).hexdigest(), "manifests": manifests}
