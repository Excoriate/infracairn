"""Disposable PostgreSQL, S3, and optional Azure fixture services."""
from __future__ import annotations

import base64
from contextlib import ExitStack
from dataclasses import dataclass
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time
from urllib.parse import urlsplit


POSTGRES = "docker.io/library/postgres@sha256:160c9d77c84f677c94b26bd4756374f9e5a482a2d225b727776e4d8ad864bf58"
SEAWEED = "docker.io/chrislusf/seaweedfs@sha256:ac75168c58bd25cb9a01ae7e41647373c53a20894ed5696f3aa2d17f12a29e6f"
AZURITE = "mcr.microsoft.com/azure-storage/azurite@sha256:c26024d62bf4a5b88a40968afd217234c00e1fc9a4790dc6105d1ca7979f6eec"
LABEL = "io.infracairn.ha-fixture"


class Failure(RuntimeError):
    pass


def require(condition, message: str) -> None:
    if not condition:
        raise Failure(message)


def wait_until(description: str, action, seconds: float = 25) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if action():
            return
        time.sleep(0.15)
    raise Failure(f"{description} did not become ready")


def command(args: list[str], *, env: dict | None = None, timeout: int = 25,
            check: bool = True) -> subprocess.CompletedProcess:
    result = subprocess.run(args, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    if check and result.returncode:
        # Docker or SDK error output can contain fixture endpoints or credentials.
        raise Failure(f"{Path(args[0]).name} fixture operation failed with code {result.returncode}")
    return result


class Docker:
    def __init__(self) -> None:
        context = command(["docker", "context", "show"]).stdout.decode().strip()
        address = command(["docker", "context", "inspect", context,
                           "--format", "{{.Endpoints.docker.Host}}"]).stdout.decode().strip()
        require(urlsplit(address).scheme == "unix" and
                os.environ.get("DOCKER_HOST", address) == address, "use a local Unix-socket Docker context")
        self.base = ["docker", "--context", context]
        self.owner = secrets.token_hex(8)

    def cli(self, *args: str, **kwargs) -> subprocess.CompletedProcess:
        return command([*self.base, *args], **kwargs)

    def start(self, cleanup: ExitStack, name: str, image: str, port: int,
              environment: dict, arguments: list[str]) -> tuple[str, str]:
        resource = f"infracairn-ha-{self.owner}-{name}"
        cleanup.callback(self.remove_owned, resource)
        flags = [item for key in environment for item in ("--env", key)]
        self.cli("run", "--detach", "--name", resource, "--label", f"{LABEL}={self.owner}",
                 "--publish", f"127.0.0.1::{port}", *flags, image, *arguments,
                 env=os.environ | environment, timeout=180)
        published = self.cli("port", resource, f"{port}/tcp").stdout.decode().strip()
        require(re.fullmatch(r"127\.0\.0\.1:[1-9][0-9]{0,4}", published),
                f"{name} must publish exactly one IPv4 loopback endpoint")
        return resource, published

    def assert_clean(self) -> None:
        remaining = self.cli("ps", "--all", "--quiet", "--filter", f"label={LABEL}={self.owner}")
        require(not remaining.stdout.strip(), "one or more owned fixture containers remained after cleanup")

    def remove_owned(self, name: str) -> None:
        lookup = self.cli("inspect", "--format", '{{index .Config.Labels "' + LABEL + '"}}', name, check=False)
        if lookup.returncode:
            return
        require(lookup.stdout.decode().strip() == self.owner, "refusing to remove an unowned fixture container")
        self.cli("rm", "--force", "--volumes", name)


def postgres(docker: Docker, cleanup: ExitStack) -> tuple[str, str]:
    user, database = "fixture_registry", "fixture_registry"
    password = secrets.token_urlsafe(34)
    name, address = docker.start(cleanup, "postgres", POSTGRES, 5432,
                                 {"POSTGRES_USER": user, "POSTGRES_DB": database, "POSTGRES_PASSWORD": password}, [])
    wait_until("PostgreSQL", lambda: docker.cli("exec", name, "pg_isready", "-h", "127.0.0.1", "-U", user,
                                               "-d", database, check=False).returncode == 0)
    version = docker.cli("exec", name, "postgres", "--version").stdout.decode().strip()
    return f"postgresql://{user}:{password}@{address}/{database}?sslmode=disable", version


def wait_http(name: str, address: str) -> None:
    host, port = address.split(":")

    def responds():
        connection = HTTPConnection(host, int(port), timeout=1)
        try:
            connection.request("GET", "/")
            return connection.getresponse().status < 500
        except (OSError, HTTPException):
            return False
        finally:
            connection.close()

    wait_until(name, responds)


@dataclass(frozen=True)
class Backend:
    name: str
    operator_config: Path
    environment: dict[str, str]


class S3:
    def __init__(self, docker: Docker, cleanup: ExitStack, directory: Path, base_env: dict) -> None:
        keys = {"AWS_ACCESS_KEY_ID": "fixture-ha", "AWS_SECRET_ACCESS_KEY": secrets.token_urlsafe(34)}
        _, address = docker.start(cleanup, "s3", SEAWEED, 8333, keys,
                                  ["mini", "-dir=/tmp/infracairn", "-ip.bind=0.0.0.0"])
        wait_http("SeaweedFS S3", address)
        self.endpoint = "http://" + address
        self.directory = directory
        self.env = base_env | keys | {
            "AWS_REGION": "us-east-1", "AWS_DEFAULT_REGION": "us-east-1",
            "AWS_EC2_METADATA_DISABLED": "true", "AWS_CONFIG_FILE": os.devnull,
            "AWS_SHARED_CREDENTIALS_FILE": os.devnull, "AWS_MAX_ATTEMPTS": "1",
        }

    def aws(self, *args: str) -> subprocess.CompletedProcess:
        return command(["aws", "--no-cli-pager", "--endpoint-url", self.endpoint, "s3api", *args], env=self.env)

    def bucket(self, name: str) -> Backend:
        self.aws("create-bucket", "--bucket", name)
        file = self.directory / f"{name}.json"
        file.write_text(json.dumps({"backend": "s3", "bucket": name, "region": "us-east-1",
                                   "endpoint": self.endpoint, "use_path_style": True}), encoding="utf-8")
        env = self.env | {"INFRACAIRN_STORAGE": "s3", "INFRACAIRN_S3_ENDPOINT": self.endpoint,
                          "INFRACAIRN_S3_BUCKET": name, "INFRACAIRN_S3_REGION": "us-east-1",
                          "INFRACAIRN_S3_USE_PATH_STYLE": "true"}
        return Backend(name, file, env)

    def read_object(self, bucket: Backend, sha: str, path: Path) -> bytes:
        self.aws("get-object", "--bucket", bucket.name, "--key", f"sha256/{sha[:2]}/{sha}", str(path))
        return path.read_bytes()


def azure(docker: Docker, cleanup: ExitStack, directory: Path, environment: dict) -> Backend:
    account, container = "infracairnha", "destination"
    key = base64.b64encode(secrets.token_bytes(64)).decode()
    _, address = docker.start(cleanup, "azure", AZURITE, 10000, {"AZURITE_ACCOUNTS": f"{account}:{key}"}, [
        "azurite-blob", "--blobHost", "0.0.0.0", "--disableTelemetry", "--inMemoryPersistence",
        "--extentMemoryLimit", "512", "--skipApiVersionCheck", "--silent",
    ])
    wait_http("Azurite Blob", address)
    connection = (f"DefaultEndpointsProtocol=http;AccountName={account};AccountKey={key};"
                  f"BlobEndpoint=http://{address}/{account}")
    az_env = environment | {"AZURE_CONFIG_DIR": str(directory / "az-cli"), "AZURE_CORE_COLLECT_TELEMETRY": "no",
                            "AZURE_EXTENSION_USE_DYNAMIC_INSTALL": "no", "AZURE_STORAGE_CONNECTION_STRING": connection}
    command(["az", "storage", "container", "create", "--name", container, "--only-show-errors", "--output", "none"],
            env=az_env, timeout=60)
    secrets_file = directory / "azure-connection"
    with os.fdopen(os.open(secrets_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as stream:
        stream.write(connection)
    config = directory / "azure.json"
    config.write_text(json.dumps({"backend": "azure", "container": container,
                                  "connection_string_file": str(secrets_file)}), encoding="utf-8")
    return Backend(container, config, environment | {"INFRACAIRN_STORAGE": "azure",
                   "INFRACAIRN_AZURE_CONTAINER": container, "INFRACAIRN_AZURE_CONNECTION_STRING_FILE": str(secrets_file)})
