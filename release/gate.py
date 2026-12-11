"""Verify release bytes, then evaluate independently signed qualification evidence."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
import re
import struct
import subprocess
import tarfile
import tempfile
import tomllib

from build import PREDICATE, PREFIX
from common import (
    IDENTITY, MATRIX_FILE, MAX_JSON, NAMESPACE, REVISION, SHA, VERSION, exact, filename, local_file, matrix,
    need, parse_json, read_json, revision, run, sha_bytes, sha_file, signature_path, valid,
)
from oci import inspect_oci

SIGNATURES = ("checksums", "provenance", "receipt", "qualification")
CHECKSUMS = "SHA256SUMS"
PROVENANCE = "provenance.json"
TRUST_SCHEMA = "infracairn.release-trust/v1"
RECEIPT_SCHEMA = "infracairn.release-receipt/v1"
QUALIFICATION_SCHEMA = "infracairn.release-qualification/v1"
CONTEXT = {"revision", "version", "matrix_sha256", "provenance_sha256"}
PUBLIC_KEY = re.compile(r"ssh-ed25519 [A-Za-z0-9+/]+={0,2}")
FORMAL_REQUIRED = {"release-ledger", "release-boundary", "release-reachable", "snapshot-closure",
                   "snapshot-reachable", "snapshot-refusals"}
FORMAL_RESULT = re.compile(r"^(PASS|KILLED|HELD) ([a-z0-9-]+): (.+)$", re.MULTILINE)
UTC = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


def trust(path: Path) -> dict:
    value = read_json(path)
    exact(value, {"schema", "builder", "reviewer", "witnesses"}, "release trust")
    need(value["schema"] == TRUST_SCHEMA and isinstance(value["witnesses"], list) and value["witnesses"],
         "release trust requires an independent builder, reviewer, and at least one witness")
    people = [value["builder"], value["reviewer"], *value["witnesses"]]
    for person in people:
        exact(person, {"id", "public_key"}, "trusted signer")
        need(valid(IDENTITY, person["id"]) and valid(PUBLIC_KEY, person["public_key"]),
             "trusted signer requires a simple identity and a bare Ed25519 OpenSSH public key")
        key = base64.b64decode(person["public_key"].split(" ")[1], validate=True)
        need(len(key) == 51 and key.startswith(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"),
             "malformed Ed25519 OpenSSH public key")
        need(base64.b64encode(key).decode() == person["public_key"].split(" ")[1], "noncanonical public key")
    need(len({p["id"] for p in people}) == len(people) and len({p["public_key"] for p in people}) == len(people),
         "builder, reviewer and witnesses must use distinct identities and keys")
    return value


def sign(kind: str, path: Path, key: Path) -> Path:
    need(kind in SIGNATURES, "unsupported signature purpose")
    path = local_file(path.parent, path.name)
    need(path.stat().st_size <= MAX_JSON, "signed statements are limited to 2 MiB")
    signature = signature_path(path)
    need(not signature.exists() and not signature.is_symlink(), "signature already exists")
    with path.open("rb") as statement:
        result = subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(key.resolve()),
                                 "-n", f"{NAMESPACE}.{kind}", "-"], stdin=statement,
                                stdout=subprocess.PIPE, check=True, timeout=120)
    with signature.open("xb") as output:
        output.write(result.stdout)
    return signature


def verify_signature(kind: str, path: Path, signer: dict) -> bytes:
    signature = local_file(path.parent, signature_path(path).name)
    need(path.stat().st_size <= MAX_JSON and signature.stat().st_size <= 16 * 1024, "oversized signature input")
    with tempfile.TemporaryDirectory(prefix="infracairn-signers-") as directory:
        allowed = Path(directory) / "allowed_signers"
        purpose = f"{NAMESPACE}.{kind}"
        allowed.write_text(f'{signer["id"]} namespaces="{purpose}" {signer["public_key"]}\n', encoding="ascii")
        with path.open("rb") as statement:
            raw = statement.read(MAX_JSON + 1)
        need(len(raw) <= MAX_JSON, f"oversized signed statement: {path.name}")
        check = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", signer["id"],
                                "-n", purpose, "-s", str(signature.resolve())], input=raw,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        need(check.returncode == 0, f"{kind} signature refused for {path.name}")
        return raw


def archive_layout(path: Path, target: str, version: str) -> None:
    root = f"infracairn_{version}_{target}"
    binary = f"{root}/bin/infracairn"
    required = {binary, f"{root}/LICENSE", f"{root}/dependencies.json", f"{root}/web-dependencies.json",
                f"{root}/web/index.html", f"{root}/skills/infracairn/SKILL.md"}
    seen = set()
    regular = set()
    with tarfile.open(path, "r:gz") as archive:
        for member in archive:
            parts = PurePosixPath(member.name).parts
            need(parts and parts[0] == root and "\\" not in member.name and ".." not in parts and member.name == PurePosixPath(member.name).as_posix() and
                 member.name not in seen and
                 (member.isfile() or member.isdir()), f"unsafe or duplicate archive entry in {target}")
            seen.add(member.name)
            need(len(seen) <= 20000, f"archive contains too many entries: {target}")
            if not member.isfile():
                continue
            regular.add(member.name)
            need(member.mode == (0o755 if member.name == binary else 0o644) and
                 member.mtime == member.uid == member.gid == 0, f"unexpected archive mode or metadata in {target}")
            if member.name == binary:
                with archive.extractfile(member) as stream:
                    header = stream.read(20)
                if target.startswith("linux-"):
                    machine = 62 if target.endswith("-amd64") else 183
                    need(len(header) == 20 and header[:6] == b"\x7fELF\x02\x01" and
                         struct.unpack_from("<H", header, 18)[0] == machine, f"wrong ELF architecture in {target}")
                else:
                    need(len(header) == 20 and header[:8] == b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01",
                         f"wrong Mach-O architecture in {target}")
        need(required <= regular and any(name.startswith(f"{root}/licenses/go-toolchain/") for name in regular),
             f"archive is missing required distribution files: {target}")


def verify(candidate: Path, policy: dict, repository: Path, reference: str) -> dict:
    commit = revision(repository, reference)
    checksums = local_file(candidate, CHECKSUMS)
    statement = local_file(candidate, PROVENANCE)
    signed_checksums = verify_signature("checksums", checksums, policy["builder"])
    signed_provenance = verify_signature("provenance", statement, policy["builder"])
    document = parse_json(signed_provenance, statement.name)
    exact(document, {"_type", "predicateType", "subject", "predicate"}, "provenance")
    need(document["_type"] == "https://in-toto.io/Statement/v1" and document["predicateType"] == PREDICATE,
         "unexpected provenance format")
    data = document["predicate"]
    exact(data, {"version", "matrix_sha256", "sha256sums_sha256", "source", "tools", "archives", "oci"}, "build predicate")
    version = data["version"]
    need(valid(VERSION, version) and len(version) <= 64, "invalid version in provenance")
    exact(data["source"], {"repository", "revision", "tree", "archive_sha256", "source_date_epoch"}, "source identity")
    source = data["source"]
    tree, epoch = run(["git", "show", "-s", "--format=%T %ct", commit], repository).split()
    need(source == {"repository": PREFIX, "revision": commit, "tree": tree, "archive_sha256": source["archive_sha256"],
                    "source_date_epoch": int(epoch)} and valid(SHA, source["archive_sha256"]),
         "provenance differs from the requested Git revision, source tree, or commit date")
    exact(data["tools"], {"go", "node", "npm"}, "build toolchain")
    need(all(isinstance(value, str) and value for value in data["tools"].values()), "build toolchain versions are missing")
    support = matrix()
    need(data["archives"] == support["archives"] and data["matrix_sha256"] == sha_file(MATRIX_FILE),
         "candidate support matrix differs from the reviewed policy")
    need(data["sha256sums_sha256"] == sha_bytes(signed_checksums), "provenance identifies different checksum bytes")

    targets = support["archives"] + (["oci"] if data["oci"] is not None else [])
    files = {filename(version, target): target for target in targets}
    need(isinstance(document["subject"], list) and len(document["subject"]) == len(files),
         "candidate provenance omits or adds an artifact")
    digests = {}
    for subject in document["subject"]:
        exact(subject, {"name", "digest"}, "artifact subject")
        exact(subject["digest"], {"sha256"}, "artifact digest")
        name, digest = subject["name"], subject["digest"]["sha256"]
        need(isinstance(name, str) and name in files and files[name] not in digests and valid(SHA, digest),
             "unknown, duplicate or invalid artifact subject")
        file = local_file(candidate, name)
        need(sha_file(file) == digest, f"artifact digest mismatch: {name}")
        target = files[name]
        digests[target] = digest
        if target == "oci":
            need(inspect_oci(file, support["oci"], commit, version) == data["oci"], "OCI image identity differs from provenance")
        else:
            archive_layout(file, target, version)

    expected_checksums = "".join(f"{digests[files[name]]}  {name}\n" for name in sorted(files)).encode()
    need(signed_checksums == expected_checksums, "checksum file differs from the payload list")
    expected_names = set(files) | {CHECKSUMS, PROVENANCE, CHECKSUMS + ".sig", PROVENANCE + ".sig"}
    need({p.name for p in candidate.iterdir()} == expected_names, "candidate directory has unexpected files")
    return {"revision": commit, "version": version, "matrix_sha256": data["matrix_sha256"],
            "provenance_sha256": sha_bytes(signed_provenance), "artifacts": digests,
            "source_date_epoch": int(epoch), "oci": data["oci"]}


def text(value, label: str, limit: int = 1024) -> None:
    need(isinstance(value, str) and 0 < len(value.strip()) <= limit and
         all(ord(character) >= 32 for character in value), f"missing or invalid {label}")


def time_value(value, label: str, earliest: datetime, latest: datetime) -> datetime:
    need(valid(UTC, value), f"{label} must be a UTC timestamp with second precision")
    moment = datetime.fromisoformat(value[:-1] + "+00:00")
    need(earliest <= moment <= latest, f"{label} is stale, before the release revision, or in the future")
    return moment


def reference_file(directory: Path, reference, label: str) -> Path:
    exact(reference, {"file", "sha256"}, label)
    file = local_file(directory, reference["file"])
    need(file.stat().st_size > 0 and valid(SHA, reference["sha256"]) and sha_file(file) == reference["sha256"],
         f"missing or changed {label}")
    return file


def verify_context(document: dict, candidate: dict) -> None:
    for name in CONTEXT:
        need(document[name] == candidate[name], f"release evidence has a different {name}")


def verify_formal_record(record: Path, repository: Path, commit: str) -> None:
    obligations = tomllib.loads(run(["git", "show", commit + ":verification/obligations.toml"], repository))["obligation"]
    controls = tomllib.loads(run(["git", "show", commit + ":verification/controls.toml"], repository))["control"]
    required = {item["id"] for item in obligations if item.get("required")}
    need(FORMAL_REQUIRED <= required, "release revision omits a required formal law")
    need(record.stat().st_size <= 16 * 1024 * 1024, "formal verification record is oversized")
    output = record.read_text(encoding="utf-8")
    need(not re.search(r"^FAIL(?: |$)", output, re.MULTILINE), "formal record reports a failed check")
    outcomes = {}
    for status, name, result in FORMAL_RESULT.findall(output):
        need(name not in outcomes, f"duplicate formal outcome: {name}")
        outcomes[name] = (status, result)
    names = {item["id"] for item in [*obligations, *controls]}
    exact(outcomes, names, "formal outcome inventory")
    for case in obligations:
        status, result = outcomes[case["id"]]
        expected = case["required_evidence"]
        complete = re.fullmatch(r"satisfied \(finite-model-complete; [1-9][0-9]* distinct, [1-9][0-9]* generated\)", result)
        need(status == "PASS" and
             (expected == "finite-model-complete" and complete or
              expected == "finite-model-trace" and result == "satisfied (finite-model-trace)"),
             f"formal law did not produce the required bounded evidence: {case['id']}")
    evidence_types = {case["id"]: case["required_evidence"] for case in obligations}
    for control in controls:
        status, result = outcomes[control["id"]]
        if control["expect_outcome"] == "violated":
            need(status == "KILLED" and re.search(control["expect_signature"], result),
                 f"formal control failed to discriminate: {control['id']}")
        else:
            need(control["expect_outcome"] == "satisfied" and status == "HELD" and
                 result.split(";", 1)[0] == evidence_types[control["obligation"]],
                 f"valid formal alternative did not hold: {control['id']}")


def qualify(candidate: Path, evidence: Path, policy: dict, repository: Path, reference: str) -> dict:
    artifacts = verify(candidate, policy, repository, reference)
    support = matrix()
    need("-" not in artifacts["version"], "stable admission requires a final release version")
    need(artifacts["oci"] is not None, "stable admission requires an authenticated multi-architecture OCI archive")
    path = local_file(evidence, "qualification.json")
    document = parse_json(verify_signature("qualification", path, policy["reviewer"]), path.name)
    exact(document, CONTEXT | {"schema", "reviewed_at", "receipts", "issue_inventory"}, "qualification")
    need(document["schema"] == QUALIFICATION_SCHEMA, "unexpected qualification schema")
    verify_context(document, artifacts)

    now = datetime.now(timezone.utc)
    commit_time = datetime.fromtimestamp(artifacts["source_date_epoch"], timezone.utc)
    earliest = max(commit_time, now - timedelta(days=support["max_evidence_age_days"]))
    reviewed = time_value(document["reviewed_at"], "qualification review time", earliest, now)
    exact(document["receipts"], support["profiles"], "qualification profile inventory")

    witnesses = {person["id"]: person for person in policy["witnesses"]}
    last_observation = earliest
    for name, profile in support["profiles"].items():
        file = reference_file(evidence, document["receipts"][name], f"{name} receipt")
        need(file.name == name + ".json", f"unexpected receipt filename for {name}")
        receipt = read_json(file)
        exact(receipt, CONTEXT | {"schema", "profile", "artifacts", "runner", "witness", "environment",
                                  "observed_at", "checks", "record"}, f"{name} receipt")
        need(receipt["schema"] == RECEIPT_SCHEMA and receipt["profile"] == name, f"wrong receipt format for {name}")
        verify_context(receipt, artifacts)
        witness, runner = receipt["witness"], receipt["runner"]
        need(valid(IDENTITY, witness) and witness in witnesses and valid(IDENTITY, runner) and
             runner not in {witness, policy["reviewer"]["id"]}, f"{name} requires an independent witness")
        signed_receipt = verify_signature("receipt", file, witnesses[witness])
        need(sha_bytes(signed_receipt) == document["receipts"][name]["sha256"] and
             parse_json(signed_receipt, file.name) == receipt, f"{name} receipt differs from the signed review")
        need(receipt["artifacts"] == {key: artifacts["artifacts"][key] for key in profile["artifacts"]},
             f"{name} was observed against different artifact bytes")
        observed = time_value(receipt["observed_at"], f"{name} observation time", earliest, reviewed)
        last_observation = max(observed, last_observation)
        text(receipt["environment"], f"{name} recorded environment")
        exact(receipt["checks"], profile["checks"], f"{name} check inventory")
        for check, outcome in receipt["checks"].items():
            exact(outcome, {"result", "observation"}, f"{name} {check}")
            need(outcome["result"] == "pass", f"{name} check failed or was skipped: {check}")
            text(outcome["observation"], f"{name} {check} observation")
        record = reference_file(evidence, receipt["record"], f"{name} observation record")
        need(record.name == name + ".log", f"{name} requires its own raw observation record")
        if name == "formal-model-and-runtime":
            verify_formal_record(record, repository, artifacts["revision"])

    inventory = document["issue_inventory"]
    exact(inventory, {"complete", "checked_at", "source", "export", "issues"}, "known issue inventory")
    need(inventory["complete"] is True, "the release reviewer must attest a complete issue inventory")
    time_value(inventory["checked_at"], "issue inventory time", last_observation, reviewed)
    text(inventory["source"], "issue inventory source")
    export = reference_file(evidence, inventory["export"], "issue inventory export")
    need(export.name == "issues-export.json", "expected issues-export.json")
    exported = read_json(export)
    need(isinstance(exported, list) and all(valid(IDENTITY, issue) for issue in exported) and
         len(set(exported)) == len(exported), "invalid or duplicate issue IDs in the audited export")
    exact(inventory["issues"], exported, "issue disposition inventory")
    for issue, disposition in inventory["issues"].items():
        exact(disposition, {"scope", "state", "profiles", "reason", "fixed_in"}, f"disposition of {issue}")
        text(disposition["reason"], f"{issue} disposition")
        scope, state, profiles = disposition["scope"], disposition["state"], disposition["profiles"]
        need(scope in {"release", "outside"} and state in {"open", "fixed", "waived"} and
             isinstance(profiles, list) and all(isinstance(item, str) and item in support["profiles"] for item in profiles),
             f"unknown issue disposition: {issue}")
        if scope == "release" or profiles:
            need(state == "fixed" and valid(REVISION, disposition["fixed_in"]), f"known release-scope bug: {issue}")
            check = subprocess.run(["git", "merge-base", "--is-ancestor", disposition["fixed_in"], artifacts["revision"]],
                                   cwd=repository, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
            need(check.returncode == 0, f"fix for {issue} is absent from the release revision")
        elif state != "fixed":
            need(disposition["fixed_in"] is None, f"unexpected fix revision for {issue}")

    return {"status": "qualified", **artifacts, "qualified_profiles": sorted(support["profiles"])}
