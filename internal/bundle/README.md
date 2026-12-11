# Verified registry bundles

Version 1 moves an authenticated cut of active releases. Each release carries its manifest digest, immutable artifacts, namespace and optional historical compatibility evidence. An optional install set adds a bounded, source-checked deployment selection.

## Wire format

The exporter writes an uncompressed USTAR stream. Entries are regular files in this order.

1. `manifest.json` contains canonical UTF-8 JSON with schema version, registry, scope, retained HTTPS origin, checkpoint, namespace policies, releases and optional evidence and install set.
2. `manifest.ed25519.json` identifies the signing key and contains the Base64 Ed25519 signature. The signed message begins with `infracairn-bundle-v1` and a NUL byte, followed by the exact manifest bytes.
3. `blobs/<sha256>` holds each distinct referenced object, ordered by digest. The blob body has the declared length and SHA-256 from the release inventory.

Canonical records use USTAR regular entries with mode `0600`, zero padding and a two-block end marker. The reader accounts for the complete stream through EOF. Limits are 16 MiB for the manifest, 4,096 objects, 1 GiB per object and 64 GiB of object payload. Module inspection also applies the ingestion limits. The bundle contains readable artifacts and metadata. Use an appropriately protected transfer channel.

## Trust and restore

The receiver independently provisions trusted Ed25519 public keys, the expected registry, scope and origin, the exact checkpoint digest, the persisted minimum epoch and a trusted clock. Use `CheckpointDigest` on a checkpoint obtained through the trusted channel and `NamespacePolicyDigest` for the canonical namespace-policy digest. The checkpoint binds the scope to the cutoff, expiry, policy and audit high-water digests and revoked release IDs. A valid transfer is authority as of that cutoff. A newer denial known to an origin becomes enforceable on the isolated receiver after authenticated delivery. The receiver fails closed at the configured age ceiling or lease expiry, whichever is earlier. The default age ceiling is 24 hours and the format caps leases at seven days.

`Verify` reads and authenticates the complete transfer. `Import` also stages the verified bytes in the destination blob store. On failure it returns no eligible manifest. Immutable content that reached storage can survive as unreferenced objects for retry or isolated collection. Store private keys and principal credentials through the normal secret infrastructure.

The operator CLI exposes `bundle keygen`, `bundle export`, `bundle verify`, `bundle import` and `bundle status`. Run `infracairn bundle help` for their flags. Export requires an explicit namespace scope. Import requires explicit `--data-only` for a transfer whose dependency closure was outside the export scope. Verify and import require an independently provisioned trust JSON file.

The receiver rechecks the lease at admission, persists the maximum admitted epoch, and activates the signed namespace, release and evidence projection in a single transaction. Ordinary writes are disabled on sealed catalogs. Serve the receiver with `INFRACAIRN_RECOVERY_TRUST_FILE` pointing to its current trusted policy file. Delivery fails closed when the policy pin changes, the admitted signing key is removed or replaced, or the lease expires. Configure the retained HTTPS origin and receiver credentials as part of deployment.

The transferred audit digest identifies the source audit history at the cutoff. The receiver writes its own activation events. Keep the source audit event stream, user credentials and identity configuration under their existing backup and recovery controls.

## Install-set boundary

The checker extracts metadata again from the exact module archive and compares it with the signed contract. An install set has declared root modules, one engine and version, target architectures, one selection per fully qualified provider address, and complete module closure determined from those exact source facts. Nested calls require a fully qualified module source at the retained origin and an exact version. Local submodule paths, external source strings, unresolved expressions and ranged child versions require a separately verified projection and are refused as v1 install sets. A transfer without an install set can still preserve data for recovery. Provider archive identity and checksums remain attached to their original source addresses, including mirrored origins.

Prove the installed result with cold Terraform and OpenTofu runs in the target network scope. Supply exact root pins, matching provider lock files, mirror configuration for mirrored provider addresses, restricted egress and no direct fallback. The Linux cold-restore test obtains a lock directly from a disposable native provider origin, then shuts down that origin and installs through the recovered mirror with `-lockfile=readonly`. It checks the original fully qualified provider address, signed archive checksum, installed executable bytes and unchanged lock. The test provider qualifies package installation. Provider runtime and operational behavior require separate evidence. [Terraform dependency lock](https://developer.hashicorp.com/terraform/language/files/dependency-lock) · [Terraform built-in provider](https://developer.hashicorp.com/terraform/language/providers/requirements#built-in-providers) · [OpenTofu built-in provider](https://opentofu.org/docs/language/providers/builtin/)

## Proposed source audit backup profile

Export a complete, explicitly scoped audit snapshot from the same consistent database transaction as its cutoff. Stream the existing canonical audit events as JSON Lines in namespace, recorded time and event ID order. A signed manifest records the source registry, scope, cutoff, event count and stream SHA-256. For a backup paired with an install bundle, require that the stream digest equals the independently trusted audit digest in its checkpoint.

On recovery, verify the signature, scope, count and digest before exposing history. Preserve original event IDs and timestamps. Apply the verified snapshot atomically to a read-only historical audit store keyed by source registry and event ID. Treat byte-identical retries as successful and reject conflicts. Keep original backup retention and access controls in force for the event stream. This profile starts with full snapshots. Incremental backup requires a monotonic commit cursor with gaps detectable at the receiver.
