"""Exercise a running artifact without printing credentials or download capabilities."""

import argparse
from contextlib import closing
import hashlib
import http.client
import json
import re
import ssl
import time
from pathlib import Path
from urllib.parse import urlsplit


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def consume(fixture: Path, port: int, tls: bool) -> dict:
    token = json.loads((fixture / "tokens.json").read_text())
    manifest = json.loads((fixture / "manifest.json").read_text())
    archive = (fixture / "fixture.zip").read_bytes()
    scheme = "https" if tls else "http"
    context = ssl.create_default_context(cafile=str(fixture / "tls" / "ca.crt")) if tls else None

    def request(method, path, status, credential="", body=None, content_type=None):
        headers = {}
        if credential:
            headers["Authorization"] = "Bearer " + token[credential]
        if content_type:
            headers["Content-Type"] = content_type
        target = urlsplit(path)
        if target.scheme:
            require(target.scheme == scheme and target.hostname == "127.0.0.1" and target.port == port,
                    "download capability did not stay on the fixture server")
            path = target.path + ("?" + target.query if target.query else "")
        if tls:
            connection = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=5)
        else:
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        with closing(connection):
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            safe_path = "/downloads/{capability}" if path.startswith("/downloads/") else path
            require(response.status == status, f"{method} {safe_path} returned {response.status}, expected {status}")
            return response.read(), dict(response.getheaders())

    def send(method, path, status, credential, payload):
        return json.loads(request(method, path, status, credential, json.dumps(payload).encode(),
                                  "application/json")[0])

    for _ in range(120):
        try:
            request("GET", "/readyz", 200)
            break
        except OSError:
            time.sleep(0.1)
    else:
        raise RuntimeError("artifact never served readiness")

    if tls:
        with closing(http.client.HTTPSConnection("127.0.0.1", port, timeout=5)) as untrusted:
            try:
                untrusted.request("GET", "/readyz")
            except ssl.SSLCertVerificationError:
                pass
            else:
                raise RuntimeError("system trust accepted the disposable fixture CA")
    request("GET", "/healthz", 200)
    discovery, _ = request("GET", "/.well-known/terraform.json", 200)
    require(json.loads(discovery).get("modules.v1") == "/v1/modules/", "native discovery omitted modules")

    page, _ = request("GET", "/", 200)
    require(b"<title>InfraCairn" in page and b'id="root"' in page, "packaged web entry point was not served")
    assets = sorted(set(re.findall(rb'(?:src|href)="(/(?:assets/[^"]+|mark\.webp))"', page)))
    require(any(asset.endswith(b".js") for asset in assets) and any(asset.endswith(b".css") for asset in assets)
            and b"/mark.webp" in assets, "packaged page does not reference its JS, CSS and icon assets")
    hashes = {}
    for asset in assets:
        path = asset.decode("ascii")
        content, _ = request("GET", path, 200)
        require(content and content != page, "asset route returned empty bytes or the SPA document")
        hashes[path] = hashlib.sha256(content).hexdigest()

    send("PUT", "/api/v1/namespaces/modules", 200, "operator", {"name": "modules", "public": False})
    boundary = "infracairn-artifact-probe"
    body = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="manifest"\r\n\r\n'.encode() +
        json.dumps(manifest).encode() + b"\r\n" +
        f'--{boundary}\r\nContent-Disposition: form-data; name="artifact"; filename="{manifest["archive"]["filename"]}"\r\n'.encode() +
        b"Content-Type: application/octet-stream\r\n\r\n" + archive + f"\r\n--{boundary}--\r\n".encode()
    )
    staged = json.loads(request("POST", "/api/v1/releases", 201, "module-publisher", body,
                                f"multipart/form-data; boundary={boundary}")[0])
    require(staged["state"] == "candidate" and staged["manifest"]["archive"] == manifest["archive"],
            "stage did not retain the exact fixture manifest")
    route = f"/api/v1/releases/{staged['id']}"
    request("GET", route, 404, "module-reader")
    published = send("POST", route + "/promote", 200, "module-approver", {"reason": "Disposable artifact review"})
    require(published["state"] == "active" and published["manifest_sha256"] == staged["manifest_sha256"],
            "approval changed the release manifest")
    _, headers = request("GET", "/v1/modules/modules/network/test/1.0.0/download", 204, "module-reader")
    capabilities = {key.lower(): value for key, value in headers.items()}
    content, _ = request("GET", capabilities["x-terraform-get"], 200)
    require(content == archive, "native download differs from the submitted bytes")
    request("GET", "/v1/modules/modules/network/test/1.0.0/download", 404)
    return {
        "transport": scheme, "readiness": "200", "health_endpoint": "200",
        "web_entry_sha256": hashlib.sha256(page).hexdigest(), "assets": hashes,
        "release_lifecycle": ["candidate", "active", "matching-native-download"],
        "fixture_archive_sha256": hashlib.sha256(content).hexdigest(),
    }


if __name__ == "__main__":
    arguments = argparse.ArgumentParser(description=__doc__)
    arguments.add_argument("fixture", type=Path)
    arguments.add_argument("port", type=int)
    arguments.add_argument("--tls", action="store_true")
    args = arguments.parse_args()
    print(json.dumps(consume(args.fixture, args.port, args.tls)))
