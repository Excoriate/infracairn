"""A missing input or a forged digest must fail the release inventory check."""

import copy
import json
import tempfile
import unittest
from pathlib import Path

from inventory import file_hash, verify_inventory


class InventoryCheck(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="infracairn-oci-inventory-test-")
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        self.archive = root / "archive"
        self.inventory = root / "inventory"
        self.licenses = root / "oci-licenses"
        for path in (self.archive, self.inventory, self.licenses):
            path.mkdir()
        (self.archive / "LICENSE").write_text("Project license")
        (self.licenses / "LICENSE").write_text("Project license")

        def notices(name):
            body = f"License terms for {name}"
            relative = f"{name}/LICENSE"
            rc = self.licenses / relative
            prior = self.archive / "licenses" / relative
            for path in (rc, prior):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(body)
            return [{"path": relative, "sha256": file_hash(rc)}]

        go_module = {"module": "example.test/widget", "version": "v1.2.3"}
        self.go_deps = [{**go_module, "sum": "h1:module-sum", "licenses": notices("go/example.test/widget")}]
        npm_package = {"path": "node_modules/widget", "package": "widget", "version": "2.0.0"}
        self.web = {"npm": [{**npm_package, "integrity": "sha512-frozen-integrity",
                             "licenses": notices("npm/widget")}]}
        self.lock = {"packages": {"node_modules/widget": {"version": "2.0.0", "integrity": "sha512-frozen-integrity"}}}
        self.binaries = {}
        linked = []
        for name, source in {"infracairn": "cmd/infracairn", "infracairn-health": "deploy/container/health"}.items():
            binary = root / name
            binary.write_bytes(name.encode())
            primary = name == "infracairn"
            info = {
                "Path": "github.com/Excoriate/infracairn/" + source,
                "GoVersion": "go1.26.12",
                "Settings": [{"Key": key, "Value": value} for key, value in
                             {"GOOS": "linux", "GOARCH": "arm64", "CGO_ENABLED": "0"}.items()],
                "Deps": [{"Path": go_module["module"], "Version": go_module["version"], "Sum": "h1:module-sum"}]
                if primary else None,
            }
            self.binaries[name] = (binary, info)
            linked.append({"name": name, "sha256": file_hash(binary), "modules": [go_module] if primary else []})
        self.go = {
            "target": "linux-arm64",
            "go_toolchain": {"version": "go1.26.12", "licenses": notices("go-toolchain")},
            "go": self.go_deps,
            "binaries": linked,
        }
        def write(path, value):
            path.write_text(json.dumps(value))
        write(self.archive / "dependencies.json", {"target": "linux-arm64", "go": [go_module]})
        write(self.archive / "web-dependencies.json", {"npm": [npm_package]})

    def verify(self, go=None, web=None):
        (self.inventory / "dependencies.json").write_text(json.dumps(go or self.go))
        (self.inventory / "web-dependencies.json").write_text(json.dumps(web or self.web))
        return verify_inventory(self.inventory, self.licenses, self.archive, self.binaries, self.lock, "linux-arm64")

    def test_exact_inventory_matches_archive_and_binaries(self):
        result = self.verify()
        self.assertEqual((result["go_modules"], result["npm_packages"], result["license_files"]), (1, 1, 3))

    def test_changed_license_is_refused_even_with_a_new_but_wrong_shared_hash(self):
        relative = "go/example.test/widget/LICENSE"
        path = self.licenses / relative
        path.write_text("changed terms")
        with self.assertRaisesRegex(RuntimeError, "published license bytes differ"):
            self.verify()
        changed = copy.deepcopy(self.go)
        changed["go"][0]["licenses"][0]["sha256"] = file_hash(path)
        with self.assertRaisesRegex(RuntimeError, "archive and image license bytes differ"):
            self.verify(go=changed)

    def test_made_up_npm_integrity_is_refused(self):
        changed = copy.deepcopy(self.web)
        changed["npm"][0]["integrity"] = "sha512-replacement"
        with self.assertRaisesRegex(RuntimeError, "exact source lock"):
            self.verify(web=changed)

    def test_inventory_must_cover_both_shipped_processes_and_all_linked_modules(self):
        changed = copy.deepcopy(self.go)
        changed["binaries"].pop()
        with self.assertRaisesRegex(RuntimeError, "omits a shipped executable"):
            self.verify(go=changed)
        changed = copy.deepcopy(self.go)
        changed["binaries"][0]["modules"] = []
        with self.assertRaisesRegex(RuntimeError, "link metadata"):
            self.verify(go=changed)


if __name__ == "__main__":
    unittest.main()
