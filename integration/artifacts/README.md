# Smoke-test release artifacts

Use an Apple Silicon Mac with Python 3.12+, OpenSSH, OpenSSL, and a local
Docker Linux engine with the containerd image store and support for
Linux amd64 and arm64. The smoke test needs the candidate directory,
independent verification roots and expected source revision.

```sh
python3 -B integration/artifacts/run.py \
  --candidate "$CANDIDATE" \
  --trust "$TRUST" \
  --revision "$REVISION"
```

The test client uses this preloaded Docker image on the daemon's platform.

```sh
docker pull python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
```

The runner independently verifies the signed candidate and matches each
archive, executable architecture, packaged version and OCI manifest digest.
All three archives are unpacked. Darwin arm64 runs on the host. Each Linux
archive runs its own binary and packaged web tree in a matching platform
container. The machine report discloses emulation when the container platform
differs from the Docker Linux host. The server and its client share a Linux
loopback namespace with networking disabled. Both OCI platforms run from the
verified tar and retain the image's configured nonroot user.

For each artifact, the probe checks readiness, liveness, native discovery and
the bundled web entry point, JavaScript, CSS and icon. A private module is
staged, hidden from an ordinary reader, promoted and downloaded byte-for-byte
through the native protocol. Anonymous native installation is refused.
Archive tests use trusted HTTPS and verify that the system trust store refuses
the disposable CA. OCI tests use the documented loopback HTTP mode and
require the built-in Docker healthcheck to become healthy.

The report includes the shipped archive dependency inventory counts and the
OCI application license files. Set `--oci-direct-tls` to additionally start the
matching OCI variant with direct HTTPS and record the shipped health program's
actual exit status.

Candidate bytes stay unchanged. The runner removes its labeled fixture
containers and temporary files. It leaves loaded OCI image bytes in the local
Docker image cache, where they may be in use by another review. The JSON
observation is unsigned. Independent rebuild equality, native amd64 hardware,
deployment-specific ingress and the other stable qualification profiles
require separate receipts. [Release qualification](../../docs/release-artifacts.md)
