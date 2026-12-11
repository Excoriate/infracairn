# Stock client integration

Run the isolated Linux gate from a clean clone on macOS or Linux. It requires Python 3.11 or newer and a running local Linux Docker engine with Buildx and Linux/amd64 support, which may be emulated on Arm hosts.

```sh
make integration-linux
```

The direct entry point is `python3 integration/linux.py`. Preparation fetches Terraform 1.17.3 and OpenTofu 1.13.11, verifies the same archive SHA-256 digests as CI, and builds the registry from the checkout. The build pins the Go and Python base images by digest and installs OpenSSL and GnuPG from the base image's signed Debian repositories. The suite then runs with Docker network mode `none`, a read-only container filesystem, a temporary writable directory, and an unprivileged user. The host trust store stays untouched. The runner removes its labeled image and container. Docker's base image layers and build cache may remain.

On Linux with Python 3.11 or newer, OpenSSL, GnuPG, Terraform, and OpenTofu already available, run the same suite directly. Put standalone CLI binaries on `PATH` so they can run with a fresh `HOME`. The GitHub workflow selects exact engine versions and verifies their archive SHA-256 digests.

```sh
make integration
```

The equivalent direct entry point is `python3 integration/run.py build/infracairn`. The suite exits nonzero when a required binary, fixture, or product check fails. It keeps Terraform configuration and TLS trust in a temporary directory.

## What executes

The test starts the supplied server binary on loopback with a disposable CA, real HTTPS discovery, hashed temporary credentials, and the filesystem plus SQLite deployment. The following observations are required:

- A client with the test CA discovers the registry. A client without that CA rejects it.
- A stock CLI can initialize and validate the privately scoped candidate through trusted HTTPS. The suite independently signs the result and binds it to the downloaded digest and observed fixture. Ordinary readers cannot resolve the candidate before approval. A foreign namespace, expired credential, wrong workflow, different target or digest, or missing evidence cannot stand in for the authorized result.
- The InfraCairn CLI stages a module from local files, inspects the final manifest, and returns a source-linked record of an added input. Identical retries preserve the manifest. Concurrent conflicting uploads yield one candidate and one conflict.
- Fresh Terraform and OpenTofu workspaces install the intended version within a constraint, validate a declared package subdirectory, and resolve an exact nested registry dependency. Installed source is compared with the fixture. The registry refuses coordinate spellings that the clients reject, and both clients accept the supported mixed-case module coordinate.
- Both engines install an inert provider archive through the native signed distribution path and record its expected archive digest. Both install an upstream-addressed provider through the network mirror while preserving its readonly lock. The mirror configuration contains no direct fallback.
- The registry rejects an invalid signature at publication and refuses to serve an artifact after its stored bytes change. A deprecation persists across restart and still permits delivery. Once revoked, an earlier download capability fails, the release cannot be promoted again, and the audit contains the supervised release transitions.

Each CLI uses a fresh temporary working directory and configuration. Only module-only configurations reach `validate`. The provider archives are signed throwaway fixtures, and the suite never runs them or applies infrastructure. The test removes its private keys, data directories, and credentials on completion.

## Evidence boundary

The gate covers an actual registry process, one filesystem plus SQLite installation, and the reported client versions on the platform where it runs. Restore, cloud identity, replication, web accessibility, throughput, and broader engine compatibility require separate checks. The native run routes ordinary external HTTP destinations through a closed proxy. The Docker gate also disables external networking for the test process and its subprocesses.
