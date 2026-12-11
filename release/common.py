"""Shared input validation for the local release commands."""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MATRIX_FILE = ROOT / "support-matrix.json"
NAMESPACE = "infracairn.release.v1"
VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
SHA = re.compile(r"[0-9a-f]{64}")
REVISION = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
IDENTITY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,95}")
FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,191}")
MAX_JSON = 2 * 1024 * 1024


class Refused(ValueError):
    """The candidate or its qualification evidence failed an admission check."""


def need(condition, message: str) -> None:
    if not condition:
        raise Refused(message)


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_file(path: Path) -> str:
    need(path.is_file() and not path.is_symlink(), f"expected a regular file: {path.name}")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def exact(obj, expected, label: str) -> None:
    need(isinstance(obj, dict) and set(obj) == set(expected), f"unexpected or missing fields in {label}")


def valid(pattern, value) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def json_bytes(value) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def parse_json(raw: bytes, label: str):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result, f"duplicate JSON key in {label}")
            result[key] = value
        return result

    def invalid_number(value):
        raise Refused(f"nonnumeric JSON number in {label}: {value}")

    need(len(raw) <= MAX_JSON, f"oversized JSON: {label}")
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_number)


def read_json(path: Path):
    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_JSON,
         f"missing or oversized JSON file: {path.name}")
    with path.open("rb") as stream:
        return parse_json(stream.read(MAX_JSON + 1), path.name)


def local_file(directory: Path, name: str) -> Path:
    need(valid(FILE, name), "evidence references must be plain filenames")
    file = directory / name
    need(file.is_file() and not file.is_symlink(), f"missing regular file: {name}")
    return file


def revision(repository: Path, name: str) -> str:
    value = run(["git", "rev-parse", "--verify", "--end-of-options", name + "^{commit}"], repository).strip()
    need(valid(REVISION, value), "unexpected Git commit identifier")
    return value


def run(argv, cwd: Path, *, env=None, capture=True) -> str:
    result = subprocess.run(argv, cwd=cwd, env=env, text=True, check=True,
                            stdout=subprocess.PIPE if capture else sys.stderr,
                            stderr=subprocess.PIPE if capture else None, timeout=600)
    return result.stdout or ""


def signature_path(path: Path) -> Path:
    return path.with_name(path.name + ".sig")


def matrix():
    return read_json(MATRIX_FILE)


def filename(version: str, target: str) -> str:
    if target == "oci":
        return f"infracairn_{version}_oci.tar"
    return f"infracairn_{version}_{target}.tar.gz"
