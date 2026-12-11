#!/usr/bin/env python3
"""Exercise and sign the outcome of an exact old-state module upgrade."""

import argparse
import json
import os
import secrets
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fixtures import digest, issue_evidence_signer, module, private_file, release_id
from run import CheckFailed, Client, Registry, isolated_env, loopback_port, require


STOCK_CLIENTS = {"terraform": ("terraform", "1.17.3"), "tofu": ("opentofu", "1.13.11")}
PRIOR = "1.0.0"
CANDIDATE = "1.1.0"
RESOURCE = "module.network.terraform_data.fixture"
PROVIDER = "terraform.io/builtin/terraform"
LOCK_BYTES = b"# The fixture uses only the engine's built-in terraform provider.\n"
NAMESPACE = "/api/v1/namespaces/modules"


def pin(origin: str, version: str) -> bytes:
    return f'''module "network" {{
  source  = "{origin}/modules/network/test"
  version = "={version}"
}}
'''.encode()


def source(marker: str) -> str:
    return f'''resource "terraform_data" "fixture" {{
  input            = "local-state-only fixture"
  triggers_replace = "{marker}"
}}
'''


@dataclass(frozen=True)
class StockRun:
    client: Client
    directory: Path
    environment: dict[str, str]

    def stock(self, operation: str, *arguments: str, code: int = 0) -> bytes:
        result = subprocess.run(
            [self.client.executable, operation, *arguments],
            env=self.environment, cwd=self.directory, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=100, check=False,
        )
        # Output can include private download capabilities or a plan. Never
        # include either subprocess stream in the public fixture report.
        require(result.returncode == code,
                f"{self.client.name} {operation} returned {result.returncode}, expected {code}")
        return result.stdout

    def init(self, version: str, expected_source: str, upgrade: bool = False) -> None:
        options = ["-backend=false", "-input=false", "-no-color"]
        if upgrade:
            options.append("-upgrade")
        self.stock("init", *options)
        lock = self.directory / ".terraform.lock.hcl"
        require(lock.is_file() and lock.read_bytes() == LOCK_BYTES,
                f"{self.client.name} changed the built-in-only provider lock")
        installed = self.directory / ".terraform" / "modules" / "modules.json"
        modules = json.loads(installed.read_bytes())["Modules"]
        indexed = {record["Key"]: record for record in modules}
        selection = indexed["network"]
        require(set(indexed) == {"", "network"} and selection["Version"] == version,
                f"{self.client.name} selected an unexpected module tree or release")
        module_dir = (self.directory / selection["Dir"]).resolve()
        require(module_dir.is_relative_to(self.directory) and
                (module_dir / "main.tf").read_text() == expected_source,
                f"{self.client.name} installed source different from the exact published archive")
        metadata = json.loads(self.stock("version", "-json"))
        require(not metadata.get("provider_selections"), f"{self.client.name} discovered an external provider")

    def plan(self, label: str, code: int) -> dict:
        saved = self.directory / f"{label}.tfplan"
        self.stock("plan", "-input=false", "-no-color", "-detailed-exitcode", f"-out={saved}", code=code)
        return json.loads(self.stock("show", "-json", str(saved)))


def configure(client: Client, directory: Path, registry: Registry,
              identity: str, config: bytes) -> StockRun:
    directory.mkdir(mode=0o700)
    home, mirror = directory / "home", directory / "empty-provider-mirror"
    home.mkdir(mode=0o700)
    mirror.mkdir(mode=0o700)
    private_file(home / "settings.tfrc", f'''disable_checkpoint = true
credentials "{registry.address}" {{
  token = "{registry.tokens[identity]}"
}}
provider_installation {{
  filesystem_mirror {{
    path = "{mirror}"
  }}
}}
''')
    (directory / "main.tf").write_bytes(config)
    (directory / ".terraform.lock.hcl").write_bytes(LOCK_BYTES)
    environment = {
        **isolated_env(home), "TF_CLI_CONFIG_FILE": str(home / "settings.tfrc"),
        "SSL_CERT_FILE": str(registry.tls.root_certificate),
    }
    return StockRun(client, directory, environment)


def require_fixture_plan(plan: dict, phase: str, before: str | None, after: str,
                         actions: list[str], replacement: bool = False) -> list[str]:
    require(plan.get("errored") is not True and str(plan.get("format_version", "")).startswith("1."),
            f"{phase} did not yield a successful, supported plan")
    changes = plan.get("resource_changes")
    require(isinstance(changes, list) and len(changes) == 1, f"{phase} must affect exactly the fixture resource")
    resource = changes[0]
    change = resource["change"]
    require(resource["address"] == RESOURCE and resource["type"] == "terraform_data"
            and resource["provider_name"] == PROVIDER, f"{phase} selected a different resource or provider")
    require(change["actions"] == actions, f"{phase} did not produce the expected action sequence")
    prior = change["before"]
    require((prior is None if before is None else isinstance(prior, dict) and prior["triggers_replace"] == before)
            and change["after"]["triggers_replace"] == after, f"{phase} has the wrong starting state or replacement marker")
    requires_replacement = bool(change.get("replace_paths"))
    require(requires_replacement == replacement and
            (not replacement or ["triggers_replace"] in change["replace_paths"]),
            f"{phase} does not prove replacement caused by the fixture trigger")
    return change["actions"]


def mount_grants(registry: Registry, candidate_id: str) -> None:
    # Preserve the shared fixture identities. Add only exact-candidate,
    # distinct profile grants for the two stateful fixture workflows.
    grants = json.loads(registry.credential_file.read_bytes())
    for _, (engine, _) in STOCK_CLIENTS.items():
        identity, profile = f"{engine}-upgrade-ci", f"{engine}-old-state"
        token = secrets.token_urlsafe(36)
        registry.tokens[identity] = token
        grants.append({
            "id": identity, "actor": identity, "token_sha256": digest(token.encode()),
            "roles": ["reader", "evidence"], "namespaces": ["modules"],
            "preview": [candidate_id], "profiles": [profile],
        })
    registry.credential_file.write_text(json.dumps(grants))


def version_read(registry: Registry, identity: str) -> set[str]:
    path = "/v1/modules/modules/network/test/versions"
    rows = registry.json("GET", path, 200, identity)["modules"][0]["versions"]
    return {row["version"] for row in rows}


def observe(client: Client, registry: Registry, archive_sha: str,
            old_zip: bytes, next_zip: bytes) -> tuple[dict, str, dict]:
    engine, _ = STOCK_CLIENTS[client.name]
    identity = f"{engine}-upgrade-ci"
    old_source, candidate_source = source("baseline"), source("candidate")
    old_config, next_config = pin(registry.address, PRIOR), pin(registry.address, CANDIDATE)
    for version, claimant, archive in (
        (PRIOR, "module-reader", old_zip), (CANDIDATE, identity, next_zip),
    ):
        ticket = registry.download_module("network", version, claimant)
        registry.check_bytes(ticket, archive)
    require(version_read(registry, identity) == {PRIOR, CANDIDATE}, "engine's preview cannot resolve both exact versions")
    target = f"{client.os}_{client.architecture}"
    baseline = configure(client, registry.directory / f"{engine}-old-state", registry, identity, old_config)
    baseline.init(PRIOR, old_source)
    prior_config_sha = digest((baseline.directory / "main.tf").read_bytes())
    require_fixture_plan(baseline.plan("old-apply", 2), "baseline initial apply", None, "baseline", ["create"])
    baseline.stock("apply", "-input=false", "-no-color", "old-apply.tfplan")
    state_path = baseline.directory / "terraform.tfstate"
    state_digest = digest(state_path.read_bytes())
    stable = require_fixture_plan(baseline.plan("baseline-noop", 0), "baseline", "baseline", "baseline", ["no-op"])

    fresh = configure(client, registry.directory / f"{engine}-new-state", registry, identity, next_config)
    fresh.init(CANDIDATE, candidate_source)
    installed = require_fixture_plan(fresh.plan("fresh-candidate", 2), "fresh candidate", None, "candidate", ["create"])
    require(not (fresh.directory / "terraform.tfstate").exists(), "the fresh candidate produced state without approval")

    (baseline.directory / "main.tf").write_bytes(next_config)
    baseline.init(CANDIDATE, candidate_source, upgrade=True)
    upgraded = require_fixture_plan(baseline.plan("old-state-candidate", 2), "old-state candidate",
                                    "baseline", "candidate", ["delete", "create"], replacement=True)
    require(digest(state_path.read_bytes()) == state_digest,
            "the candidate plan changed disposable baseline state instead of leaving it untouched")

    # Bind the actual caller configurations and stable decision criterion. The
    # artifact identity and dependency lock are independent signed fields.
    fixture = {
        "suite": "exact-old-state-upgrade/v1", "baseline": prior_config_sha,
        "candidate": digest((baseline.directory / "main.tf").read_bytes()),
        "resource": RESOURCE, "compatibility": "zero_replacements",
    }
    policy_scope = {
        "profile": f"{engine}-old-state", "prior_sha256": digest(old_zip),
        "lock_sha256": digest((baseline.directory / ".terraform.lock.hcl").read_bytes()),
        "fixture_sha256": digest(json.dumps(fixture, sort_keys=True, separators=(",", ":")).encode()),
        "engine": engine, "engine_version": client.version, "target": target, "test_kind": "stateful",
    }
    observed = datetime.now(timezone.utc).replace(microsecond=0)
    result = "fail" if {"delete", "create"} <= set(upgraded) else "pass"
    report = {
        **policy_scope, "observed_sha256": digest(next_zip), "candidate_sha256": archive_sha,
        "run_id": f"{engine}-stateful-example", "result": result,
        "observed_at": observed.isoformat().replace("+00:00", "Z"),
        "expires_at": (observed + timedelta(minutes=10)).isoformat().replace("+00:00", "Z"),
    }
    actions = {"old_pinned_plan": stable, "fresh_candidate_plan": installed, "old_state_candidate_plan": upgraded}
    return report, identity, actions


def exercise(directory: Path, binary: Path) -> dict:
    clients = [Client.find(executable, directory) for executable in STOCK_CLIENTS]
    for client in clients:
        _, required_version = STOCK_CLIENTS[client.name]
        require((client.version, client.os, client.architecture) == (required_version, "linux", "amd64"),
                f"expected pinned {client.name} {required_version} linux_amd64")
    old_manifest, old_files = module("network", PRIOR, source("baseline"))
    new_manifest, new_files = module("network", CANDIDATE, source("candidate"))
    old_zip = old_files[old_manifest["archive"]["filename"]]
    next_zip = new_files[new_manifest["archive"]["filename"]]
    registry = Registry(directory, binary, "0" * 40, loopback_port())
    expected_id = release_id("module", "", "modules", "network", "test", CANDIDATE)
    mount_grants(registry, expected_id)
    signer = issue_evidence_signer(directory / "evidence-signing")
    with registry.run():
        registry.tls_checks()
        registry.json("PUT", NAMESPACE, 200, "operator", {"name": "modules", "public": False})
        old = registry.decide(registry.stage(old_manifest, old_files, 201, "module-publisher").json(),
                              "promote", credential="module-approver")
        candidate = registry.stage(new_manifest, new_files, 201, "module-publisher").json()
        require(candidate["id"] == expected_id and candidate["state"] == "candidate" and
                candidate["manifest"]["archive"]["sha256"] == digest(next_zip) and
                old["manifest"]["archive"]["sha256"] == digest(old_zip), "registry staged a different version or artifact")
        route = f"/api/v1/releases/{candidate['id']}"
        registry.json("GET", route, 404, "module-reader", code="not_found")
        require(version_read(registry, "module-reader") == {PRIOR}, "normal versions included a preview candidate")
        observations = [observe(client, registry, candidate["manifest"]["archive"]["sha256"], old_zip, next_zip)
                        for client in clients]
        scope_keys = {"profile", "prior_sha256", "lock_sha256", "fixture_sha256",
                      "engine", "engine_version", "target", "test_kind"}
        policies = [{**{key: report[key] for key in scope_keys}, "workflow": identity,
                     "ed25519_public_key": signer.public_key, "max_age_seconds": 600}
                    for report, identity, _ in observations]
        registry.json("PUT", NAMESPACE, 200, "operator", {
            "name": "modules", "public": False,
            "required_profiles": [report["profile"] for report, _, _ in observations],
            "evidence_policies": policies,
        })
        evidence_path = route + "/evidence"
        registry.decide(candidate, "promote", 422, "module-approver", "evidence_required")
        for report, identity, _ in observations:
            report["release_id"] = candidate["id"]
            valid = signer.sign(report, identity)
            invalids = (
                {**valid, "result": "pass"},
                signer.sign({**report, "candidate_sha256": digest(old_zip)}, identity),
                signer.sign({**report, "prior_sha256": digest(next_zip)}, identity),
                signer.sign({**report, "observed_sha256": digest(old_zip)}, identity),
                signer.sign({**report, "lock_sha256": digest(b"wrong lock")}, identity),
                signer.sign({**report, "fixture_sha256": digest(b"wrong consumer fixture")}, identity),
                signer.sign({**report, "target": "linux_arm64"}, identity),
                signer.sign({**report, "engine_version": "0.0.0"}, identity),
                signer.sign(report, "another-workflow"),
            )
            for invalid in invalids:
                registry.json("POST", evidence_path, 422, identity, invalid, "evidence_required")
            require(registry.json("POST", evidence_path, 201, identity, valid) == {"recorded": True},
                    "registry did not record the actual signed failure observation")
            require(registry.json("POST", evidence_path, 200, identity, valid) == {"recorded": False},
                    "identical evidence did not reconcile idempotently")
            visible = registry.json("GET", route, 200, identity)["evidence"]
            expected = {**report, "workflow": identity}
            require(len(visible) == 1 and all(visible[0].get(key) == value for key, value in expected.items()),
                    "readback did not match the caller's exact signed evidence scope")
        registry.decide(candidate, "promote", 422, "module-approver", "evidence_required")
        final = registry.json("GET", route, 200, "module-approver")
        stored = {e["engine"]: e["result"] for e in final["evidence"]}
        require(final["state"] == "candidate" and stored == {"terraform": "fail", "opentofu": "fail"},
                "recorded fail evidence did not preserve the candidate state and its two receipts")
        require(version_read(registry, "module-reader") == {PRIOR}, "a failed candidate became normally installable")
    return {
        "package": "modules/network/test", "prior": PRIOR, "candidate": CANDIDATE,
        "prior_sha256": digest(old_zip), "candidate_sha256": digest(next_zip),
        "engine_results": [
            {"name": report["engine"], "version": report["engine_version"], "target": report["target"],
             **actions, "replacement_path": "triggers_replace", "recorded": report["result"]}
            for report, _, actions in observations
        ],
        "controls": ["changed signed result", "wrong candidate digest", "wrong baseline digest",
                     "wrong observed archive", "wrong lock digest", "wrong fixture digest",
                     "wrong target", "wrong engine version", "wrong workflow"],
        "promotion": "evidence_required", "ordinary_versions": [PRIOR],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="infracairn-stateful-upgrade-") as scratch:
        try:
            print(json.dumps(exercise(Path(scratch), args.binary.resolve()), indent=2))
        except CheckFailed as error:
            sys.exit(f"Stateful upgrade gate failed: {error}")
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
            sys.exit(f"Stateful upgrade gate could not complete ({type(error).__name__})")


if __name__ == "__main__":
    main()
