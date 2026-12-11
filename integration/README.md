# Stock client integration

Run the stock-client wire suite and cold restore gate from a clean clone on macOS or Linux. They require Python 3.11 or newer and a running local Linux Docker engine with Buildx and Linux/amd64 support, which may be emulated on Arm hosts.

```sh
just integration-linux
```

The direct entry point is `python3 integration/linux.py`. Preparation fetches Terraform 1.17.3 and OpenTofu 1.13.11, verifies the pinned archive SHA-256 digests, and builds the registry and cold restore test from the checkout. The build pins the Go and Python base images by digest and installs OpenSSL and GnuPG from the base image's signed Debian repositories.

The wire suite runs first. The runner then starts a fresh container for `TestBundleColdRestoreClients` and requires an explicit pass for that test. Both containers run as UID and GID 65534 with all capabilities dropped, Docker network mode `none`, a read-only filesystem, and a writable temporary directory. The restore container maps its two fixture hostnames to loopback and allows the unprivileged test server to bind HTTPS port 443 within its own network namespace. The host trust store stays untouched. The runner removes the containers and image it labeled for the run. Docker's base image layers and build cache may remain.

On Linux with Python 3.11 or newer, OpenSSL, GnuPG, Terraform, and OpenTofu already available, run the wire suite and engine constraint check directly. Put standalone CLI binaries on `PATH` so they can run with a fresh `HOME`.

```sh
just integration
```

The equivalent direct entry point is `python3 integration/run.py build/infracairn`. The suite exits nonzero when a required binary, fixture, or product check fails. It keeps Terraform configuration and TLS trust in a temporary directory.

## Check an exact OCI candidate

Run the stock wire suite against the executable in a verified Linux/amd64 OCI candidate. Use the archive SHA-256 and Linux/amd64 manifest digest reported by the signed release verification. See the [release verification commands](../docs/release-artifacts.md#sign-and-verify).

```sh
python3 -B integration/oci_wire.py \
  --oci "$OCI_TAR" \
  --oci-sha256 "$OCI_TAR_SHA256" \
  --manifest-digest "$LINUX_AMD64_MANIFEST_DIGEST"
```

The test selects the candidate’s exact amd64 manifest and registry executable, verifies the layer descriptors, checks the executable SHA-256 again inside the test container, and runs the same trusted HTTPS and stock-client checks. It builds the client harness without compiling a registry and starts that registry executable with Docker network mode `none`. Client preparation uses the same checksum-pinned downloads. Tests of the packaged image configuration and health probe use the [artifact consumer gate](artifacts/README.md). The source-based cold restore remains part of `just integration-linux`.

Run the local refusal controls with `python3 -B -m unittest discover -s integration -p 'test_oci_wire.py'`. These exercise a substituted archive, selected manifest, layer, or executable, plus shadowed paths.

## What executes

The test starts the supplied server binary on loopback with a disposable CA, real HTTPS discovery, hashed temporary credentials, and the filesystem plus SQLite deployment. The following observations are required:

- A client with the test CA discovers the registry. A client without that CA rejects it.
- A stock CLI can initialize and validate the privately scoped candidate through trusted HTTPS. The suite independently signs the result and binds it to the downloaded digest and observed fixture. Ordinary readers cannot resolve the candidate before approval. A foreign namespace, expired credential, wrong workflow, different target or digest, or missing evidence cannot stand in for the authorized result.
- The InfraCairn CLI stages a module from local files, inspects the final manifest, and returns a source-linked record of an added input. Identical retries preserve the manifest. Concurrent conflicting uploads yield one candidate and one conflict.
- Fresh Terraform and OpenTofu workspaces install the intended version within a constraint, validate a declared package subdirectory, and resolve an exact nested registry dependency. Installed source is compared with the fixture. The registry refuses coordinate spellings that the clients reject, and both clients accept the supported mixed-case module coordinate.
- Both engines install an inert provider archive through the native signed distribution path and record its expected archive digest. Both install an upstream-addressed provider through the network mirror while preserving its readonly lock. The mirror configuration contains no direct fallback.
- The registry rejects an invalid signature at publication and refuses to serve an artifact after its stored bytes change. A deprecation persists across restart and still permits delivery. Once revoked, an earlier download capability fails, the release cannot be promoted again, and the audit contains the supervised release transitions.

The cold restore gate exports an exact install set, verifies it against independent checkpoint trust, imports it into a fresh sealed registry, and shuts down the source before installation. Both stock clients resolve the intended root and exact nested modules over the retained HTTPS origin. Each client also generates a provider lock at a separate native provider origin, then installs through the recovered mirror with `-lockfile=readonly` and no direct fallback. It verifies the original provider address, signed archive checksum, installed executable bytes, and exact original lock bytes after installation.

Each CLI uses a fresh temporary working directory and configuration. Only module-only configurations reach `validate`. The provider archives are signed throwaway fixtures used to qualify installation. The tests remove their private keys, data directories, and credentials on completion.

## Evidence boundary

The Docker gates cover actual registry processes, filesystem plus SQLite storage, and the reported stock client versions on Linux amd64. Cloud-backed restore, provider runtime, cloud identity, replication, web accessibility, throughput, and broader engine compatibility require separate checks. The direct wire suite routes ordinary external HTTP destinations through a closed proxy. The Docker gates disable external networking for the test processes and their subprocesses.
