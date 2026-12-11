# Two-replica registry and storage cutover

This harness exercises the registry over trusted loopback HTTPS against a real
PostgreSQL database and disposable object stores. Two registry processes use
separate local data directories, one canonical registry origin, and the same
catalog, artifact storage, access grants, and capability-signing key.

## Run locally

Use a local Docker Engine on a Unix socket, Python 3.11+, Go, OpenSSL, and the
AWS CLI. The Azure destination also requires Azure CLI. The harness pins its
PostgreSQL, SeaweedFS and Azurite images by digest and may pull missing images.
It creates loopback listeners and fixture credentials and removes its owned
processes and containers on exit.

```sh
python3 -B integration/ha/run.py --destination s3
python3 -B integration/ha/run.py --destination azure
```

Pass `--binary /absolute/path/to/infracairn` to check a particular executable.
The harness takes a private copy and records its SHA-256 and embedded build
metadata. Without that flag it builds the current checkout using the pinned Go
toolchain. The JSON result is written to standard output only after the
assertions and cleanup complete.

## What the fixture observes

1. A replica with a healthy but different storage location refuses startup.
   The two correctly configured replicas reach PostgreSQL and S3 readiness.
2. The first replica stages a private module through the publication API. The
   second promotes it through the approval API. Both expose the same exact
   version to a reader in the permitted namespace, while unscoped callers are
   denied. The second replica redeems the ticket issued by the first.
3. The harness sends SIGKILL to its first registry process and observes that it
   exits. The surviving listener serves the exact original bytes using the
   already-issued ticket and a newly-issued ticket. A replacement with an empty
   local data directory serves the same release and accepts the original ticket.
4. The storage CLI holds the publication fence, plans the archive and readiness
   object, and refuses cutover before the destination is populated. Reads from
   the source continue while a real artifact upload is refused. Copy verifies
   both objects, and a repeated copy verifies and reuses them.
5. The storage CLI cuts over to the verified destination. Both old replicas are
   still live and the original S3 archive is independently readable by digest.
   Both old replicas return `storage_target_changed` for readiness, ticket
   issuance, and redemption. Two destination replicas accept the held ticket,
   serve the same bytes, and accept a new release after publication is thawed.

## Recorded runs

The [S3](observed-s3.json) and [Azure Blob](observed-azure.json) results used
PostgreSQL 18.7 and the same Darwin arm64 development binary. They record its
digest and mark its source tree as modified. Both runs verified the same
private module archive and removed all fixture containers. A separate control
gave the second replica a different capability-signing key. The cross-replica
redemption check then failed with HTTP 404.

Peer selection in this harness is explicit. The surviving-read measurement
covers one request sent directly to the second replica after the first
process exits. Kubernetes ingress routing, automated failover timing, real
AWS and Azure data planes, production workload identity, and release-artifact
qualification require separate evidence.
[Storage migration protocol](../../docs/storage-migration.md) ·
[Release qualification](../../RELEASE.md)
