"""Exercise the local admission commands with disposable Git, OCI and SSH fixtures."""
from __future__ import annotations

from datetime import datetime, timezone
from io import BytesIO
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest

from build import PREDICATE, PREFIX, pack
from common import MATRIX_FILE, filename, json_bytes, matrix, sha_bytes, sha_file, signature_path
from gate import CONTEXT, QUALIFICATION_SCHEMA, RECEIPT_SCHEMA, TRUST_SCHEMA
from oci import MANIFEST


SCRIPT = Path(__file__).with_name("release.py").resolve()


class ReleaseGateTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="infracairn-release-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.repo = self.root / "source"
        self.repo.mkdir()
        self.command("git", "init", "-q", cwd=self.repo)
        (self.repo / "source").write_text("disposable fixture\n")
        verification = self.repo / "verification"
        verification.mkdir()
        for name in ("obligations.toml", "controls.toml"):
            shutil.copyfile(SCRIPT.parent.parent / "verification" / name, verification / name)
        self.command("git", "add", "source", "verification", cwd=self.repo)
        self.command("git", "-c", "user.name=Release Fixture", "-c", "user.email=fixture@example.test",
                     "commit", "-qm", "seed fixture", cwd=self.repo)
        self.commit = self.command("git", "rev-parse", "HEAD", cwd=self.repo).strip()
        tree, timestamp = self.command("git", "show", "-s", "--format=%T %ct", "HEAD", cwd=self.repo).split()
        self.now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.version = "1.0.0"
        self.candidate = self.root / "candidate"
        self.evidence = self.root / "evidence"
        self.candidate.mkdir()
        self.evidence.mkdir()
        people = {}
        for role in ["builder", "reviewer", "witness"]:
            self.command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.root / role))
            pub = " ".join((self.root / (role + ".pub")).read_text().split()[:2])
            people[role] = {"id": role, "public_key": pub}
        self.trust = self.root / "trust.json"
        self.trust.write_bytes(json_bytes({"schema": TRUST_SCHEMA, "builder": people["builder"],
                                         "reviewer": people["reviewer"], "witnesses": [people["witness"]]}))

        support = matrix()
        self.artifacts = {}
        for target in support["archives"]:
            archive = self.candidate / filename(self.version, target)
            self.archive(archive, target)
            self.artifacts[target] = sha_file(archive)
        self.oci_path = self.candidate / filename(self.version, "oci")
        oci = self.image(self.oci_path)
        self.artifacts["oci"] = sha_file(self.oci_path)
        checksums = self.candidate / "SHA256SUMS"
        checksums.write_text("".join(sorted(
            (f"{sha}  {filename(self.version, target)}\n" for target, sha in self.artifacts.items()),
            key=lambda line: line.split("  ")[1]
        )))
        provenance = self.candidate / "provenance.json"
        provenance.write_bytes(json_bytes({
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": PREDICATE,
            "subject": [{"name": filename(self.version, target), "digest": {"sha256": sha}}
                        for target, sha in self.artifacts.items()],
            "predicate": {
                "version": self.version, "matrix_sha256": sha_file(MATRIX_FILE), "sha256sums_sha256": sha_file(checksums),
                "source": {"repository": PREFIX, "revision": self.commit, "tree": tree,
                           "archive_sha256": "a" * 64, "source_date_epoch": int(timestamp)},
                "tools": {"go": "go-fixture", "node": "node-fixture", "npm": "npm-fixture"},
                "archives": support["archives"], "oci": oci,
            },
        }))
        self.sign("checksums", checksums, "builder")
        self.sign("provenance", provenance, "builder")
        context = {"revision": self.commit, "version": self.version, "matrix_sha256": sha_file(MATRIX_FILE),
                   "provenance_sha256": sha_file(provenance)}
        self.assertEqual(set(context), CONTEXT)
        self.qualification = {
            "schema": QUALIFICATION_SCHEMA, **context, "reviewed_at": self.now, "receipts": {}, "issue_inventory": {},
        }
        for profile, spec in support["profiles"].items():
            record = self.evidence / (profile + ".log")
            record.write_text("Synthetic fixture only. This record never qualifies the product.\n")
            if profile == "formal-model-and-runtime":
                with record.open("a") as out:
                    cases = tomllib.loads((verification / "obligations.toml").read_text())["obligation"]
                    evidence_types = {case["id"]: case["required_evidence"] for case in cases}
                    for case in cases:
                        summary = case["required_evidence"]
                        if summary == "finite-model-complete":
                            summary += "; 100 distinct, 800 generated"
                        print(f"PASS {case['id']}: satisfied ({summary})", file=out)
                    for control in tomllib.loads((verification / "controls.toml").read_text())["control"]:
                        if control["expect_outcome"] == "violated":
                            print(f"KILLED {control['id']}: {control['expect_signature']}", file=out)
                        else:
                            print(f"HELD {control['id']}: {evidence_types[control['obligation']]}", file=out)
            receipt = self.evidence / (profile + ".json")
            receipt.write_bytes(json_bytes({
                "schema": RECEIPT_SCHEMA, **context, "profile": profile,
                "artifacts": {target: self.artifacts[target] for target in spec["artifacts"]},
                "runner": "fixture-runner", "witness": "witness", "environment": "ephemeral local fixture",
                "observed_at": self.now,
                "checks": {check: {"result": "pass", "observation": "synthetic gate fixture"} for check in spec["checks"]},
                "record": {"file": record.name, "sha256": sha_file(record)},
            }))
            self.sign("receipt", receipt, "witness")
            self.qualification["receipts"][profile] = {"file": receipt.name, "sha256": sha_file(receipt)}
        self.issues = self.evidence / "issues-export.json"
        self.issues.write_bytes(json_bytes([]))
        self.qualification["issue_inventory"] = {
            "complete": True, "checked_at": self.now, "source": "synthetic fixture inventory",
            "export": {"file": self.issues.name, "sha256": sha_file(self.issues)}, "issues": {},
        }
        self.write_qualification()

    def archive(self, archive: Path, target: str):
        package = self.root / target
        files = {
            "LICENSE": b"synthetic distribution fixture\n", "dependencies.json": b"{}",
            "web-dependencies.json": b"{}", "web/index.html": b"<main>fixture</main>",
            "skills/infracairn/SKILL.md": b"# Test only", "licenses/go-toolchain/LICENSE": b"test license",
        }
        if target.startswith("linux"):
            machine = 62 if target.endswith("amd64") else 183
            files["bin/infracairn"] = b"\x7fELF\x02\x01" + bytes(12) + struct.pack("<H", machine)
        else:
            files["bin/infracairn"] = b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01" + bytes(12)
        for name, value in files.items():
            path = package / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(value)
        pack(package, archive, f"infracairn_{self.version}_{target}")

    def image(self, path: Path) -> dict:
        entries = {"oci-layout": json_bytes({"imageLayoutVersion": "1.0.0"})}

        def descriptor(data: bytes, kind: str) -> dict:
            digest = sha_bytes(data)
            entries["blobs/sha256/" + digest] = data
            return {"digest": "sha256:" + digest, "mediaType": kind, "size": len(data)}

        manifests = []
        for arch in ("amd64", "arm64"):
            platform = {"os": "linux", "architecture": arch}
            config = descriptor(json_bytes({**platform, "config": {"Labels": {
                "org.opencontainers.image.revision": self.commit, "org.opencontainers.image.version": self.version,
            }}}), "application/vnd.oci.image.config.v1+json")
            layer = descriptor(arch.encode(), "application/vnd.oci.image.layer.v1.tar")
            candidate = descriptor(json_bytes({"schemaVersion": 2, "config": config, "layers": [layer]}), MANIFEST)
            manifests.append({**candidate, "platform": platform})
        entries["index.json"] = json_bytes({"schemaVersion": 2, "manifests": manifests})
        with tarfile.open(path, "w") as archive:
            for name, data in entries.items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, BytesIO(data))
        return {"index_sha256": sha_bytes(entries["index.json"]),
                "manifests": {"linux-" + item["platform"]["architecture"]: item["digest"] for item in manifests}}

    def command(self, *args, cwd=None) -> str:
        return subprocess.run(args, cwd=cwd or self.root, check=True, capture_output=True, text=True, timeout=30).stdout

    def sign(self, kind: str, file: Path, role: str):
        signature_path(file).unlink(missing_ok=True)
        self.command(sys.executable, str(SCRIPT), "sign", kind, str(file), "--key", str(self.root / role))

    def write_qualification(self):
        path = self.evidence / "qualification.json"
        path.write_bytes(json_bytes(self.qualification))
        self.sign("qualification", path, "reviewer")

    def change_receipt(self, profile: str, transform):
        file = self.evidence / (profile + ".json")
        receipt = json.loads(file.read_bytes())
        transform(receipt)
        file.write_bytes(json_bytes(receipt))
        self.sign("receipt", file, "witness")
        self.qualification["receipts"][profile]["sha256"] = sha_file(file)
        self.write_qualification()

    def gate(self, expected: str | None = None):
        result = subprocess.run([sys.executable, str(SCRIPT), "qualify", "--candidate", str(self.candidate),
                                 "--evidence", str(self.evidence), "--repository", str(self.repo), "--revision",
                                 self.commit, "--trust", str(self.trust)], capture_output=True, text=True, timeout=60)
        if expected is not None:
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertEqual(result.stdout, "")
            self.assertIn(expected, result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
            value = json.loads(result.stdout)
            self.assertEqual(value["status"], "qualified")
            self.assertEqual(value["qualified_profiles"], sorted(matrix()["profiles"]))

    def test_complete_dossier(self):
        self.gate()

    def test_omitted_azure_profile(self):
        self.qualification["receipts"].pop("kubernetes-postgres-azure-blob")
        self.write_qualification()
        self.gate("qualification profile inventory")

    def test_sibling_candidate_receipt(self):
        self.change_receipt("kubernetes-postgres-aws-s3",
                            lambda receipt: receipt["artifacts"].update({"oci": "a" * 64}))
        self.gate("observed against different artifact bytes")

    def test_formal_control_omitted_or_skipped(self):
        profile = "formal-model-and-runtime"
        self.change_receipt(profile, lambda receipt: receipt["checks"]["feasibility-witnesses"].update(result="skipped"))
        self.gate("check failed or was skipped")

    def test_formal_green_labels_without_trace_are_refused(self):
        profile = "formal-model-and-runtime"
        record = self.evidence / (profile + ".log")
        record.write_text("All checks passed.\n")
        self.change_receipt(profile, lambda receipt: receipt["record"].update(sha256=sha_file(record)))
        self.gate("formal outcome inventory")

    def test_builder_cannot_witness_own_receipt(self):
        file = self.evidence / "forge-and-workload-identity.json"
        self.sign("receipt", file, "builder")
        self.gate("receipt signature refused")

    def test_prod_artifact_byte_change(self):
        with self.oci_path.open("ab") as stream:
            stream.write(b"synthetic change")
        self.gate("artifact digest mismatch")

    def test_open_release_issue_waiver_refused(self):
        self.issues.write_bytes(json_bytes(["issue-11"]))
        inventory = self.qualification["issue_inventory"]
        inventory["export"]["sha256"] = sha_file(self.issues)
        inventory["issues"]["issue-11"] = {"scope": "outside", "state": "waived", "profiles": ["web-user-journeys"],
                                           "reason": "classified as non-blocking", "fixed_in": None}
        self.write_qualification()
        self.gate("known release-scope bug: issue-11")

    def test_issue_disposition_cannot_be_omitted(self):
        self.issues.write_bytes(json_bytes(["issue-83"]))
        self.qualification["issue_inventory"]["export"]["sha256"] = sha_file(self.issues)
        self.write_qualification()
        self.gate("issue disposition inventory")

    def test_changed_observation_record(self):
        with (self.evidence / "disconnected-signed-recovery.log").open("a") as stream:
            stream.write("new unreviewed content\n")
        self.gate("missing or changed disconnected-signed-recovery observation record")

    def test_stale_evidence_refused(self):
        self.change_receipt("archive-darwin-arm64", lambda receipt: receipt.update(observed_at="2024-01-01T00:00:00Z"))
        self.gate("observation time is stale")

    def test_archive_reproducibility_normalizes_metadata(self):
        target = "linux-amd64"
        package = self.root / target
        changed = package / "web/index.html"
        changed.chmod(0o755)
        second = self.root / "second.tar.gz"
        pack(package, second, f"infracairn_{self.version}_{target}")
        self.assertEqual(sha_file(second), self.artifacts[target])


if __name__ == "__main__":
    unittest.main()
