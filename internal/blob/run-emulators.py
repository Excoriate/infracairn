#!/usr/bin/env python3
"""Run the storage integration suite against pinned, disposable loopback services."""

import base64
from contextlib import ExitStack
from http.client import HTTPConnection, HTTPException
import os
from pathlib import Path
import secrets
import subprocess
import time
from urllib.parse import urlparse


SEAWEED_IMAGE = "docker.io/chrislusf/seaweedfs@sha256:ac75168c58bd25cb9a01ae7e41647373c53a20894ed5696f3aa2d17f12a29e6f"
AZURITE_IMAGE = "mcr.microsoft.com/azure-storage/azurite@sha256:c26024d62bf4a5b88a40968afd217234c00e1fc9a4790dc6105d1ca7979f6eec"
REPO_ROOT = Path(__file__).resolve().parents[2]


def docker_output(*args, env=None, timeout=30):
    return subprocess.check_output(
        ["docker", *args], env=env, text=True, timeout=timeout
    ).strip()


def start_service(cleanup, image, port, credentials, arguments):
    args = ["run", "--rm", "-d", "-p", f"127.0.0.1::{port}"]
    for key in credentials:
        args += ["-e", key]
    container = docker_output(
        *args, image, *arguments, env=os.environ | credentials, timeout=120
    )
    cleanup.callback(
        subprocess.run,
        ["docker", "stop", "-t", "2", container],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=10,
    )
    endpoint = "http://" + docker_output("port", container, f"{port}/tcp")
    return container, endpoint


def wait_ready(name, container, endpoint):
    url = urlparse(endpoint)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        connection = HTTPConnection(url.hostname, url.port, timeout=1)
        try:
            connection.request("GET", "/")
            response = connection.getresponse()
            # Anonymous root requests can be rejected. A terminal HTTP
            # response confirms the service listener, unlike a TCP probe of
            # Docker's port forwarding proxy.
            if 200 <= response.status < 500:
                return
        except (OSError, HTTPException):
            state = docker_output("inspect", "--format", "{{.State.Running}}", container)
            if state != "true":
                raise RuntimeError(f"{name} exited before readiness") from None
        finally:
            connection.close()
        time.sleep(0.25)
    raise RuntimeError(f"{name} did not respond on its published loopback port")


def main():
    aws_credentials = {
        "AWS_ACCESS_KEY_ID": "fixture-admin",
        "AWS_SECRET_ACCESS_KEY": secrets.token_urlsafe(32),
    }
    azure_account = "infracairnfixture"
    azure_key = base64.b64encode(secrets.token_bytes(64)).decode()
    with ExitStack() as cleanup:
        seaweed, seaweed_url = start_service(
            cleanup,
            SEAWEED_IMAGE,
            8333,
            aws_credentials,
            ["mini", "-dir=/tmp/infracairn", "-ip.bind=0.0.0.0"],
        )
        azurite, azurite_url = start_service(
            cleanup,
            AZURITE_IMAGE,
            10000,
            {"AZURITE_ACCOUNTS": f"{azure_account}:{azure_key}"},
            [
                "azurite-blob", "--blobHost", "0.0.0.0", "--disableTelemetry",
                "--inMemoryPersistence", "--extentMemoryLimit", "512",
                # The Go SDK's service-version header can lead the emulator.
                # This setting does not qualify availability on Azure itself.
                "--skipApiVersionCheck", "--silent",
            ],
        )
        wait_ready("SeaweedFS", seaweed, seaweed_url)
        wait_ready("Azurite", azurite, azurite_url)
        env = os.environ | aws_credentials | {
            "AWS_EC2_METADATA_DISABLED": "true",
            "AWS_CONFIG_FILE": "/dev/null",
            "AWS_SHARED_CREDENTIALS_FILE": "/dev/null",
            "AWS_SESSION_TOKEN": "",
            "AWS_PROFILE": "",
            "AWS_REGION": "us-east-1",
            "INFRACAIRN_TEST_S3_ENDPOINT": seaweed_url,
            "INFRACAIRN_TEST_AZURE_CONNECTION_STRING":
                f"DefaultEndpointsProtocol=http;AccountName={azure_account};"
                f"AccountKey={azure_key};BlobEndpoint={azurite_url}/{azure_account}",
        }
        subprocess.run(
            ["go", "test", "-race", "-v", "-count=1", "./internal/blob"],
            cwd=REPO_ROOT, env=env, check=True, timeout=180,
        )


if __name__ == "__main__":
    main()
