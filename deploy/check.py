#!/usr/bin/env python3
"""Exercise the deployment profiles or the clean Compose startup path."""

import argparse
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from urllib.error import HTTPError
from urllib.parse import urljoin, urlsplit
from urllib.request import Request, urlopen
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "deploy/helm/infracairn"
INIT = ROOT / "deploy/local/init.py"
CHECK_VALUES = {
    "image": {
        "repository": "example.invalid/infracairn",
        "digest": "sha256:" + ("a" * 64),
    },
    "publicURL": "https://registry.example.invalid",
    "secret": {"name": "registry-secrets"},
    "storage": {"backend": "s3", "s3": {"bucket": "registry-packages", "region": "us-east-1"}},
}


def command(args, **kwargs):
    return subprocess.run(args, cwd=ROOT, text=True, capture_output=True, **kwargs)


def checked(args, **kwargs):
    result = command(args, **kwargs)
    if result.returncode:
        # The commands called here receive paths and fixture values, never credentials.
        raise RuntimeError(f"{' '.join(map(str, args))} failed\n{result.stdout}{result.stderr}")
    return result.stdout


def helm(args, values, extra=()):
    return command(
        ["helm", *args, CHART, "--values", "-", *extra],
        input=json.dumps(values),
    )


class ProfileTests(unittest.TestCase):
    def assert_valid(self, values):
        lint = helm(["lint"], values, ["--strict"])
        self.assertEqual(lint.returncode, 0, lint.stdout + lint.stderr)
        rendered = helm(["template", "registry", "--kube-version", "1.32.11"], values)
        self.assertEqual(rendered.returncode, 0, rendered.stdout + rendered.stderr)
        return rendered.stdout

    def assert_refused(self, values, diagnostic):
        rendered = helm(["template", "registry"], values)
        self.assertNotEqual(rendered.returncode, 0)
        self.assertIn(diagnostic, rendered.stderr)

    def test_optional_modules_use_matching_projected_secret_paths(self):
        values = copy.deepcopy(CHECK_VALUES)
        values["githubAppID"] = "1900"
        values["secret"].update({
            "federationKey": "oidc-policy",
            "mirrorIntentsKey": "mirror-policy",
            "githubPrivateKey": "app-key",
            "githubWebhookKey": "app-hook",
            "githubBindingsKey": "app-bindings",
            "artifactAttestationsKey": "attestation-keys",
            "deploymentObservationsKey": "deployment-policy",
        })
        rendered = self.assert_valid(values)
        for env, path, key in (
            ("INFRACAIRN_IDENTITY_FILE", "identity.json", "oidc-policy"),
            ("INFRACAIRN_MIRROR_INTENTS_FILE", "mirror-intents.json", "mirror-policy"),
            ("INFRACAIRN_GITHUB_PRIVATE_KEY_FILE", "github.pem", "app-key"),
            ("INFRACAIRN_GITHUB_WEBHOOK_SECRET_FILE", "github-webhook", "app-hook"),
            ("INFRACAIRN_GITHUB_BINDINGS_FILE", "github-bindings.json", "app-bindings"),
            ("INFRACAIRN_ATTESTATION_KEYS_FILE", "artifact-attestation-keys.json", "attestation-keys"),
            ("INFRACAIRN_ADOPTION_POLICIES_FILE", "deployment-observation-policies.json", "deployment-policy"),
        ):
            self.assertIn(f'name: {env}\n              value: "/run/secrets/infracairn/{path}"', rendered)
            self.assertIn(f'key: "{key}"\n                path: {path}', rendered)
        self.assertIn('name: INFRACAIRN_GITHUB_APP_ID\n              value: "1900"', rendered)
        values["secret"]["recoveryTrustKey"] = "policy-trust"
        self.assert_refused(values, "disables GitHub App ingestion and upstream mirror sync")
        del values["githubAppID"]
        self.assert_refused(values, "GitHub App ingestion requires githubAppID")
        for key in ("githubPrivateKey", "githubWebhookKey", "githubBindingsKey", "mirrorIntentsKey"):
            del values["secret"][key]
        rendered = self.assert_valid(values)
        self.assertIn('name: INFRACAIRN_RECOVERY_TRUST_FILE\n              value: "/run/secrets/infracairn/recovery-trust.json"', rendered)
        self.assertIn('key: "policy-trust"\n                path: recovery-trust.json', rendered)

    def test_s3_default_has_private_service_and_distinct_probes(self):
        values = copy.deepcopy(CHECK_VALUES)
        values["identity"] = {"awsRoleArn": "arn:aws:iam::111122223333:role/registry"}
        values["secret"]["trustedKeysKey"] = "provider-signers"
        rendered = self.assert_valid(values)
        for expected in (
            "replicas: 2",
            "kind: PodDisruptionBudget",
            "type: ClusterIP",
            "runAsNonRoot: true",
            "readOnlyRootFilesystem: true",
            "automountServiceAccountToken: false",
            "eks.amazonaws.com/role-arn: arn:aws:iam::111122223333:role/registry",
            "INFRACAIRN_DATABASE_URL_FILE",
            "INFRACAIRN_S3_BUCKET",
            "INFRACAIRN_TRUSTED_KEYS_FILE",
            'key: "provider-signers"',
            "path: /healthz",
            "path: /readyz",
        ):
            self.assertIn(expected, rendered)
        self.assertNotIn("kind: Ingress", rendered)
        self.assertNotIn("INFRACAIRN_AZURE_ENDPOINT", rendered)

    def test_azure_federated_identity_ingress_and_network_policy(self):
        values = copy.deepcopy(CHECK_VALUES)
        values["storage"] = {
            "backend": "azure",
            "azure": {"container": "registry", "endpoint": "https://registry.blob.core.windows.net"},
        }
        values["identity"] = {"azureClientID": "11111111-2222-4333-8444-555555555555"}
        values["ingress"] = {
            "enabled": True,
            "host": "registry.example.invalid",
            "className": "private",
            "tlsSecretName": "registry-tls",
        }
        values["networkPolicy"] = {
            "enabled": True,
            "ingressFrom": [
                {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "private-ingress"}}}
            ],
        }
        rendered = self.assert_valid(values)
        for expected in (
            "azure.workload.identity/use: \"true\"",
            "azure.workload.identity/client-id: 11111111-2222-4333-8444-555555555555",
            "INFRACAIRN_AZURE_ENDPOINT",
            "kind: Ingress",
            "kind: NetworkPolicy",
            "secretName: \"registry-tls\"",
        ):
            self.assertIn(expected, rendered)
        self.assertNotIn("INFRACAIRN_S3_BUCKET", rendered)
        self.assertNotIn("INFRACAIRN_AZURE_CONNECTION_STRING_FILE", rendered)

    def test_azure_secret_mode_does_not_inject_federated_identity(self):
        values = copy.deepcopy(CHECK_VALUES)
        values["storage"] = {"backend": "azure", "azure": {"container": "registry"}}
        values["secret"]["azureConnectionStringKey"] = "blob-connection"
        rendered = self.assert_valid(values)
        self.assertIn("INFRACAIRN_AZURE_CONNECTION_STRING_FILE", rendered)
        self.assertIn('key: "blob-connection"', rendered)
        self.assertNotIn("INFRACAIRN_TRUSTED_KEYS_FILE", rendered)
        self.assertNotIn("azure.workload.identity/use", rendered)

    def test_rejects_misconfigured_profiles(self):
        controls = [
            ({"publicURL": "http://registry.example.invalid"}, "canonical HTTPS origin"),
            ({"publicURL": "https://registry.example.invalid/prefix"}, "canonical HTTPS origin"),
            ({"secret": {"name": ""}}, "existing Kubernetes Secret"),
            ({"storage": {"backend": "s3", "s3": {"bucket": "", "region": ""}}}, "S3 requires"),
            ({"storage": {"backend": "s3", "s3": {"bucket": "packages", "region": "us-east-1", "endpoint": "http://s3:9000"}}}, "must use HTTPS"),
            ({"storage": {"backend": "azure", "azure": {"container": "registry", "endpoint": "https://registry.blob.core.windows.net"}}}, "identity.azureClientID"),
            ({"storage": {"backend": "azure", "azure": {"container": "registry", "endpoint": "https://registry.blob.core.windows.net"}}, "identity": {"awsRoleArn": "wrong-backend"}}, "requires the s3 backend"),
            ({"image": {"repository": "example.invalid/infracairn", "digest": "", "tag": "latest"}}, "image.digest is required"),
            ({"ingress": {"enabled": True, "host": "wrong.example.invalid", "className": "private", "tlsSecretName": "registry-tls"}}, "must match the TLS ingress hostname"),
            ({"networkPolicy": {"enabled": True, "ingressFrom": [{}]}}, "allowed NetworkPolicy peer"),
            ({"networkPolicy": {"enabled": True, "ingressFrom": [{"namespaceSelector": {}}]}}, "empty namespace selector"),
        ]
        for override, diagnostic in controls:
            with self.subTest(diagnostic=diagnostic):
                values = copy.deepcopy(CHECK_VALUES)
                for key, value in override.items():
                    values[key] = value
                self.assert_refused(values, diagnostic)

    def test_local_bootstrap_creates_scoped_files_and_preserves_a_retry(self):
        with tempfile.TemporaryDirectory(prefix="infracairn-bootstrap-") as work:
            path = Path(work) / "secrets"
            checked([sys.executable, INIT, "--directory", path])
            token = (path / "admin-token").read_text().strip()
            digest = hashlib.sha256(token.encode("ascii")).hexdigest()
            credentials = json.loads((path / "credentials.json").read_text())
            self.assertEqual(credentials[0]["token_sha256"], digest)
            self.assertEqual(credentials[0]["roles"], ["admin"])
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((path / "admin-token").stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((path / "ticket-key").stat().st_mode), 0o444)
            unchanged = {entry.name: hashlib.sha256(entry.read_bytes()).digest() for entry in path.iterdir()}
            retry = command([sys.executable, INIT, "--directory", path])
            self.assertNotEqual(retry.returncode, 0)
            self.assertIn("Preserved", retry.stderr)
            for entry in path.iterdir():
                self.assertEqual(hashlib.sha256(entry.read_bytes()).digest(), unchanged[entry.name])


def require(condition, diagnostic):
    if not condition:
        raise RuntimeError(diagnostic)


def inspect_registry(url, token_path):
    with urlopen(f"{url}/healthz", timeout=5) as response:
        require(response.status == 200, "process liveness did not reach HTTP 200")
    with urlopen(f"{url}/readyz", timeout=5) as response:
        require(response.status == 200, "backend readiness did not reach HTTP 200")
    with urlopen(f"{url}/.well-known/terraform.json", timeout=5) as response:
        discovery = json.load(response)
    require({"modules.v1", "providers.v1"} <= discovery.keys(), "native discovery services are missing")
    with urlopen(url, timeout=5) as response:
        page = response.read().decode("utf-8")
    bundle = re.search(r'<script[^>]+src="(/[a-zA-Z0-9_./-]+\.js)"', page)
    require("InfraCairn" in page and bundle, "the running service must deliver a built web page")
    with urlopen(url + bundle.group(1), timeout=5) as response:
        require(response.status == 200 and len(response.read()) > 1024, "compiled browser bundle unavailable")
    token = token_path.read_text().strip()
    req = Request(f"{url}/api/v1/whoami", headers={"Authorization": f"Bearer {token}"})
    with urlopen(req, timeout=5) as response:
        profile = json.load(response)
    require(profile["actor"] == "local-admin" and "admin" in profile["roles"], "local identity differs from bootstrap")
    # A neighboring credential must never receive the same principal.
    invalid = Request(f"{url}/api/v1/whoami", headers={"Authorization": "Bearer " + ("x" * 43)})
    try:
        with urlopen(invalid, timeout=5) as response:
            result = json.load(response)
        require(result.get("actor") != "local-admin", "invalid credential was assigned the administrator identity")
    except HTTPError as error:
        require(error.code in (401, 403), "invalid credential produced an unexpected HTTP response")
    return {"Authorization": f"Bearer {token}"}


def seed_local_package(url, credential):
    namespace = "compose-check"
    request = Request(f"{url}/api/v1/namespaces/{namespace}", method="PUT",
                      headers=credential | {"Content-Type": "application/json"},
                      data=json.dumps({"name": namespace, "public": False}).encode())
    with urlopen(request, timeout=5) as response:
        require(response.status == 200, "disposable namespace could not be configured")
    content = io.BytesIO()
    with zipfile.ZipFile(content, "w", compression=zipfile.ZIP_DEFLATED) as fixture:
        fixture.writestr("main.tf", 'variable "network_name" { type = string }\n')
    package = content.getvalue()
    coordinate = {"kind": "module", "namespace": namespace, "name": "network", "system": "aws", "version": "1.2.3"}
    digest = hashlib.sha256(package).hexdigest()
    manifest = coordinate | {"archive": {"filename": "network.zip", "sha256": digest, "size": len(package)}}
    boundary = "infracairn-compose-" + uuid.uuid4().hex
    start = f"--{boundary}\r\n"
    body = (
        start.encode() + b'Content-Disposition: form-data; name="manifest"\r\n\r\n'
        + json.dumps(manifest).encode() + b"\r\n" + start.encode()
        + b'Content-Disposition: form-data; name="artifact"; filename="network.zip"\r\n'
        + b"Content-Type: application/zip\r\n\r\n" + package
        + f"\r\n--{boundary}--\r\n".encode()
    )
    request = Request(f"{url}/api/v1/releases", method="POST",
                      headers=credential | {"Content-Type": f"multipart/form-data; boundary={boundary}"}, data=body)
    with urlopen(request, timeout=5) as response:
        candidate = json.load(response)
        require(response.status == 201 and candidate["state"] == "candidate", "package upload did not create an unpublished candidate")
    versions = f"{url}/v1/modules/{namespace}/network/aws/versions"
    try:
        with urlopen(Request(versions, headers=credential), timeout=5):
            raise RuntimeError("an ordinary installer resolved an unpublished candidate")
    except HTTPError as error:
        require(error.code == 404, "candidate lookup produced an unexpected HTTP error")
    request = Request(f"{url}/api/v1/releases/{candidate['id']}/promote", method="POST",
                      headers=credential | {"Content-Type": "application/json"}, data=b'{"reason":"Compose qualification"}')
    with urlopen(request, timeout=5) as response:
        released = json.load(response)
    require(released["state"] == "active" and released["manifest_sha256"] == candidate["manifest_sha256"], "promotion changed the candidate manifest")
    return digest


def inspect_local_package(url, credential, digest):
    endpoint = url + "/v1/modules/compose-check/network/aws"
    try:
        with urlopen(endpoint + "/versions", timeout=5):
            raise RuntimeError("anonymous reader learned a private module version")
    except HTTPError as error:
        require(error.code in (401, 403, 404), "anonymous version lookup produced an unexpected error")
    request = Request(endpoint + "/versions", headers=credential)
    with urlopen(request, timeout=5) as response:
        results = json.load(response)
    versions = [v["version"] for group in results["modules"] for v in group["versions"]]
    require(versions == ["1.2.3"], "qualified client cannot resolve the single promoted version")
    request = Request(endpoint + "/1.2.3/download", headers=credential)
    with urlopen(request, timeout=5) as response:
        location = response.headers.get("X-Terraform-Get", "")
        destination = urljoin(endpoint + "/1.2.3/download", location)
        target = urlsplit(destination)
        require(
            response.status == 204 and location and target[:2] == urlsplit(url)[:2]
            and target.path.startswith("/downloads/"),
            "native download did not issue a same-origin capability",
        )
    with urlopen(destination, timeout=5) as response:
        require(hashlib.sha256(response.read()).hexdigest() == digest, "downloaded bytes differ from the staged artifact")

def exercise_compose(image=None):
    project = "infracairncheck" + uuid.uuid4().hex[:8]
    with tempfile.TemporaryDirectory(prefix="infracairn-compose-") as work:
        secret_dir = Path(work).resolve() / "secrets"
        checked([sys.executable, INIT, "--directory", secret_dir])
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        env = os.environ | {
            "INFRACAIRN_IMAGE": image or f"infracairn:{project}",
            "INFRACAIRN_DEV_PORT": str(port),
            "INFRACAIRN_LOCAL_SECRETS_DIR": str(secret_dir),
        }
        compose = ["docker", "compose", "--project-name", project]
        started = False
        try:
            checked([*compose, "config", "--quiet"], env=env)
            started = True
            checked([*compose, "up", "--wait", "--wait-timeout", "180", "--no-build" if image else "--build"], env=env)
            endpoint = f"http://127.0.0.1:{port}"
            credential = inspect_registry(endpoint, secret_dir / "admin-token")
            digest = seed_local_package(endpoint, credential)
            inspect_local_package(endpoint, credential, digest)
            checked([*compose, "restart", "registry"], env=env)
            checked([*compose, "up", "--wait", "--wait-timeout", "180", "--no-build"], env=env)
            credential = inspect_registry(endpoint, secret_dir / "admin-token")
            inspect_local_package(endpoint, credential, digest)
            print("Compose startup and restart passed: both HTTP probes, compiled browser assets, authenticated module publication and digest-pinned download, and private isolation.")
        finally:
            if started:
                checked([*compose, "down", "--volumes", "--remove-orphans"], env=env)


def exercise_kind_admission():
    name = "infracairn-" + uuid.uuid4().hex[:8]
    node = "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
    profiles = [copy.deepcopy(CHECK_VALUES), copy.deepcopy(CHECK_VALUES)]
    profiles[1]["storage"] = {
        "backend": "azure",
        "azure": {"container": "registry", "endpoint": "https://registry.blob.core.windows.net"},
    }
    profiles[1]["identity"] = {"azureClientID": "11111111-2222-4333-8444-555555555555"}
    with tempfile.TemporaryDirectory(prefix="infracairn-kind-") as work:
        kubeconfig = Path(work) / "kubeconfig"
        if name in checked(["kind", "get", "clusters"]).splitlines():
            raise RuntimeError("refusing to reuse a local Kind cluster")
        try:
            checked([
                "kind", "create", "cluster", "--name", name, "--kubeconfig", kubeconfig,
                "--image", node, "--wait", "180s",
            ])
            k = ["kubectl", "--kubeconfig", kubeconfig, "--context", f"kind-{name}"]
            for values in profiles:
                namespace = f"check-{values['storage']['backend']}"
                checked([*k, "create", "namespace", namespace])
                checked([*k, "label", "namespace", namespace, "pod-security.kubernetes.io/enforce=restricted"])
                render = helm(["template", "registry"], values, ["--namespace", namespace, "--kube-version", "1.37.0"])
                if render.returncode:
                    raise RuntimeError(render.stderr)
                admitted = checked([*k, "--namespace", namespace, "create", "--dry-run=server", "-f", "-"], input=render.stdout)
                if "deployment.apps/registry-infracairn created (server dry run)" not in admitted:
                    raise RuntimeError("API server did not admit expected registry deployment")
                serviceaccount = helm(
                    ["template", "registry"], values,
                    ["--namespace", namespace, "--show-only", "templates/serviceaccount.yaml"],
                )
                checked([*k, "--namespace", namespace, "create", "-f", "-"], input=serviceaccount.stdout)
                deployment = helm(
                    ["template", "registry"], values,
                    ["--namespace", namespace, "--show-only", "templates/deployment.yaml"],
                )
                actual = json.loads(checked(
                    [*k, "--namespace", namespace, "create", "--dry-run=server", "-o", "json", "-f", "-"],
                    input=deployment.stdout,
                ))
                pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "registry-probe"},
                       "spec": actual["spec"]["template"]["spec"]}
                pod_args = [*k, "--namespace", namespace, "create", "--dry-run=server", "-f", "-"]
                checked(pod_args, input=json.dumps(pod))
                mutated = copy.deepcopy(pod)
                mutated["spec"]["containers"][0]["securityContext"]["allowPrivilegeEscalation"] = True
                refusal = command(pod_args, input=json.dumps(mutated))
                if refusal.returncode == 0 or "allowPrivilegeEscalation" not in refusal.stderr:
                    raise RuntimeError("restricted admission did not refuse the negative pod control")
            print("Kind server admission accepted the chart and restricted pods for S3 and Azure. Both privilege-escalation controls were refused.")
        finally:
            if name in checked(["kind", "get", "clusters"]).splitlines():
                checked(["kind", "delete", "cluster", "--name", name, "--kubeconfig", kubeconfig])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--compose", action="store_true", help="build and exercise the real container via Docker Compose")
    modes.add_argument("--kind-admission", action="store_true", help="exercise server-side admission in a disposable local Kind cluster")
    parser.add_argument("--image", help="when running --compose, use an already-built local image")
    args = parser.parse_args()
    if args.image and not args.compose:
        parser.error("--image requires --compose")
    if args.compose:
        exercise_compose(args.image)
        return
    if args.kind_admission:
        exercise_kind_admission()
        return
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ProfileTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        sys.exit(1)


if __name__ == "__main__":
    main()
