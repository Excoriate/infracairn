"""Generate disposable registry artifacts, trust roots, and identities."""

import base64
import hashlib
import io
import json
import os
import secrets
import stat
import subprocess
import zipfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path


def digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def release_id(kind: str, origin: str, namespace: str, name: str, system: str, version: str) -> str:
    return digest("/".join((kind, origin, namespace, name, system, version)).encode())


def private_file(path: Path, text: str) -> None:
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as file:
        file.write(text)


def run_tool(tool: str, arguments: list[str], cwd: Path) -> bytes:
    # Never print an argument list, key material, or the tool's stderr.
    env = {"HOME": str(cwd), "PATH": os.environ["PATH"], "LC_ALL": "C"}
    process = subprocess.run(
        [tool, *arguments], cwd=cwd, env=env, check=False,
        stdin=subprocess.DEVNULL, capture_output=True, timeout=40,
    )
    if process.returncode:
        raise RuntimeError(f"{tool} could not create the disposable fixture ({process.returncode})")
    return process.stdout


@dataclass(frozen=True)
class TLS:
    certificate: Path
    private_key: Path
    root_certificate: Path


def issue_certificate(directory: Path) -> TLS:
    directory.mkdir(mode=0o700)
    openssl = [
        "req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
        "-subj", "/CN=InfraCairn integration CA",
        "-keyout", "ca.key", "-out", "ca.crt", "-x509", "-days", "1",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-addext", "subjectKeyIdentifier=hash",
    ]
    run_tool("openssl", openssl, directory)
    run_tool("openssl", [
        "req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
        "-subj", "/CN=127.0.0.1", "-keyout", "tls.key", "-out", "tls.csr",
    ], directory)
    (directory / "tls.ext").write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid:always\n"
        "subjectAltName=IP:127.0.0.1\n",
    )
    run_tool("openssl", [
        "x509", "-req", "-days", "1", "-sha256",
        "-in", "tls.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
        "-extfile", "tls.ext", "-out", "tls.crt",
    ], directory)
    return TLS(directory / "tls.crt", directory / "tls.key", directory / "ca.crt")


def issue_grants(path: Path, module_candidate: str) -> dict[str, str]:
    tokens: dict[str, str] = {}
    grants = []

    def add(identity: str, roles: list[str], namespace: str | None = None, **extra: object) -> None:
        token = secrets.token_urlsafe(36)
        tokens[identity] = token
        grant = {
            "id": identity, "actor": identity, "token_sha256": digest(token.encode()),
            "roles": roles, **extra,
        }
        if namespace is not None:
            grant["namespaces"] = [namespace]
        grants.append(grant)

    add("operator", ["admin"])
    add("module-reader", ["reader"], "modules")
    add("mixed-reader", ["reader"], "Platform_Team")
    add("module-publisher", ["publisher"], "modules")
    add("module-approver", ["approver"], "modules")
    add("provider-reader", ["reader"], "providers")
    add("preview-ci", ["evidence", "reader"], "modules", profiles=["native"], preview=[module_candidate])
    add("other-ci", ["evidence"], "modules", profiles=["native"], preview=[module_candidate])
    add("other-reader", ["reader"], "other")
    expired = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    add("expired-reader", ["reader"], "modules", expires_at=expired)
    private_file(path, json.dumps(grants))
    return tokens


def zip_members(members: dict[str, tuple[bytes, int]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, (body, mode) in members.items():
            entry = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | mode) << 16
            archive.writestr(entry, body, compress_type=zipfile.ZIP_DEFLATED)
    return buffer.getvalue()


def artifact(name: str, body: bytes) -> dict:
    return {"filename": name, "sha256": digest(body), "size": len(body)}


def module(name: str, version: str, body: str, module_subdir: str = "") -> tuple[dict, dict[str, bytes]]:
    filename = f"{name}-{version}.zip"
    members = {"main.tf": (body.encode(), 0o644)}
    if module_subdir:
        members = {
            "main.tf": (b'output "decoy" { value = "archive root" }\n', 0o644),
            f"{module_subdir}/main.tf": (body.encode(), 0o644),
            f"{module_subdir}/README.md": (b"# Subdirectory integration fixture\n", 0o644),
        }
    archive = zip_members(members)
    manifest = {
        "kind": "module", "namespace": "modules", "name": name, "system": "test",
        "version": version, "archive": artifact(filename, archive),
        "title": f"Integration module {name}", "summary": "Loopback fixture.",
    }
    if module_subdir:
        manifest["module_subdir"] = module_subdir
    return manifest, {filename: archive}


@dataclass(frozen=True)
class Provider:
    manifest: dict
    files: dict[str, bytes]
    fingerprint: str
    executable: bytes


def provider(directory: Path) -> Provider:
    directory.mkdir(mode=0o700)
    gpg = ["--homedir", str(directory), "--no-options", "--batch", "--pinentry-mode", "loopback"]
    try:
        return signed_provider(directory, gpg)
    finally:
        run_tool("gpgconf", ["--homedir", str(directory), "--kill", "gpg-agent"], directory)


def signed_provider(directory: Path, gpg: list[str]) -> Provider:
    run_tool("gpg", gpg + [
        "--passphrase", "", "--quick-generate-key",
        "InfraCairn Wire Fixture <fixture@infracairn.invalid>", "rsa2048", "sign", "1d",
    ], directory)
    listing = run_tool("gpg", gpg + ["--with-colons", "--list-keys"], directory)
    fingerprints = [line.split(":")[9] for line in listing.decode().splitlines() if line.startswith("fpr:")]
    if len(fingerprints) != 1:
        raise RuntimeError("expected exactly one disposable signing fingerprint")
    fingerprint = fingerprints[0]
    public = run_tool("gpg", gpg + ["--armor", "--export", fingerprint], directory).decode()
    version = "1.0.0"
    executable = b"#!/bin/sh\nexit 79\n"
    platforms = []
    files = {}
    for operating_system, architecture in (("darwin", "amd64"), ("darwin", "arm64"), ("linux", "amd64"), ("linux", "arm64")):
        filename = f"terraform-provider-fixture_{version}_{operating_system}_{architecture}.zip"
        archive = zip_members({
            f"terraform-provider-fixture_v{version}": (executable, 0o755),
            "LICENSE": (f"Disposable {operating_system}/{architecture} integration fixture.\n".encode(), 0o644),
        })
        platforms.append({"os": operating_system, "arch": architecture, "archive": artifact(filename, archive)})
        files[filename] = archive
    sums_filename = f"terraform-provider-fixture_{version}_SHA256SUMS"
    sums = "".join(f"{digest(body)}  {name}\n" for name, body in sorted(files.items())).encode()
    (directory / sums_filename).write_bytes(sums)
    signature_filename = f"{sums_filename}.sig"
    run_tool("gpg", gpg + [
        "--passphrase", "", "--local-user", fingerprint,
        "--digest-algo", "SHA256", "--output", signature_filename, "--detach-sign", sums_filename,
    ], directory)
    signature = (directory / signature_filename).read_bytes()
    files[sums_filename] = sums
    files[signature_filename] = signature
    manifest = {
        "kind": "provider", "namespace": "providers", "name": "fixture",
        "version": version, "protocols": ["5.0"], "platforms": platforms,
        "checksums": artifact(sums_filename, sums), "signature": artifact(signature_filename, signature),
        "signing_key": {"ascii_armor": public},
    }
    return Provider(manifest, files, fingerprint, executable)


def raw_urlsafe(body: bytes) -> str:
    return base64.urlsafe_b64encode(body).decode().rstrip("=")


@dataclass(frozen=True)
class EvidenceSigner:
    directory: Path
    public_key: str

    def sign(self, evidence: dict, workflow: str = "preview-ci") -> dict:
        # Construct the public wire statement independently of the Go
        # implementation. Fixture timestamps are UTC RFC 3339 whole seconds.
        fields = (
            "release_id", "observed_sha256", "workflow", "profile", "candidate_sha256", "prior_sha256",
            "lock_sha256", "fixture_sha256", "engine", "engine_version", "target", "test_kind",
            "run_id", "result", "observed_at", "expires_at",
        )
        statement = {field: workflow if field == "workflow" else evidence[field] for field in fields}
        payload = json.dumps(statement, separators=(",", ":"), ensure_ascii=False).encode()
        message = self.directory / "statement.json"
        message.write_bytes(b"infracairn:compatibility-evidence:v1\n" + payload)
        signature = run_tool("openssl", [
            "pkeyutl", "-sign", "-rawin", "-inkey", "evidence.key", "-in", "statement.json",
        ], self.directory)
        if len(signature) != 64:
            raise RuntimeError("expected an Ed25519 evidence signature")
        return {**evidence, "signature": raw_urlsafe(signature)}


def issue_evidence_signer(directory: Path) -> EvidenceSigner:
    directory.mkdir(mode=0o700)
    run_tool("openssl", ["genpkey", "-algorithm", "ED25519", "-out", "evidence.key"], directory)
    (directory / "evidence.key").chmod(0o600)
    key = run_tool("openssl", ["pkey", "-in", "evidence.key", "-pubout", "-outform", "DER"], directory)
    # SubjectPublicKeyInfo contains the Ed25519 OID and 32 raw public bytes.
    header = bytes.fromhex("302a300506032b6570032100")
    if len(key) != len(header) + 32 or not key.startswith(header):
        raise RuntimeError("expected an Ed25519 evidence public key")
    return EvidenceSigner(directory, raw_urlsafe(key[len(header):]))
