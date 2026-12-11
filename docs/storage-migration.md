# Move registry artifacts to another backend

Use the same catalog and canonical HTTPS URL when switching among the filesystem, AWS S3, and Azure Blob. A migration copies the registry-owned objects referenced by the catalog, with their original SHA-256 digests and byte lengths. The catalog keeps the release identities, history, approvals, and references it already holds. Keep the existing identity and ticket-signing configuration at cutover. For a database move or independent recovery, follow the corresponding backup and restore procedure. [Self-hosting guide](../deploy/README.md)

## Identify the authoritative stores and catalog

| Input | Authority |
| --- | --- |
| Catalog generation and object references | A consistent snapshot of the live catalog, with a generation identifying the checked state |
| Source | The deployment configuration currently serving that catalog, confirmed against the real backend and its scope |
| Destination | An independently configured, private backend confirmed by the operator who owns it |
| Freeze | The catalog's persisted `fence_id`, plus operator control of direct storage changes and deployment traffic |

Provision destination credentials for its normal registry workload. For the copy itself, the source needs read access and the destination needs read and conditional write access. Verify that neither store has a policy scheduled to expire referenced objects during migration or rollback. Use a disposable target to check credential and backend behavior before touching the intended destination. Keep the plan and work logs private if they disclose internal artifact identities. Opaque storage IDs and fence IDs carry no credential material.

## Configure two filesystem locations

This example uses an existing SQLite registry, with both object directories accessible to the operator. Start the registry on its current storage with a build that supports migration so it records the active backend. Replace the three paths with your deployment paths. You can run the transfer without Internet access. The catalog stays in `INFRACAIRN_DATA_DIR` on both sides of the switch.

```sh
export INFRACAIRN_DATABASE=sqlite
export INFRACAIRN_DATA_DIR=/srv/infracairn/data
source_objects=/srv/infracairn/data/objects
target_objects=/mnt/infracairn/objects

umask 077
work=$(mktemp -d)
python3 - "$source_objects" "$target_objects" "$work" <<'PY'
import json
import sys
from pathlib import Path

source, target, work = sys.argv[1:]
for name, directory in (("source", source), ("target", target)):
    (Path(work) / f"{name}.json").write_text(json.dumps({
        "backend": "filesystem", "directory": directory,
    }))
PY

source_cfg=$work/source.json
target_cfg=$work/target.json
infracairn storage status
```

For AWS S3, use `{"backend":"s3","bucket":"registry-artifacts","region":"us-east-1"}` with the operator's AWS identity. For Azure Blob, use `{"backend":"azure","container":"registry","endpoint":"https://ACCOUNT.blob.core.windows.net"}` with the operator's Azure identity. To use a supplied Azure connection string, replace `endpoint` with `connection_string_file` pointing to an owner-only regular file. Use the same backend locations in the runtime deployment. [Shared deployment settings](../deploy/README.md#kubernetes)

## Preview and resume

```sh
infracairn storage plan --source "$source_cfg" --destination "$target_cfg" > "$work/preview.json"
infracairn storage copy --source "$source_cfg" --destination "$target_cfg" --plan "$work/preview.json"
```

`plan` reads the catalog generation and referenced artifacts, including historical releases and the readiness sentinel. It calculates the store identities from the backend configurations and emits a versioned, checksummed inventory. The checksum detects corruption. The operator establishes the authority of the source catalog and backend locations.

The preview copy is optional. It can transfer most artifacts while the old backend serves requests. A missing object is copied and verified by reading its length and SHA-256 from the destination. An existing object is reused after the same checks. A failure leaves already transferred objects in place, so re-run `copy` with the same plan to resume. Keep enough scratch capacity for verified reads and uploads. The tool leaves conflicting destination data untouched.

## Freeze, verify, and switch

Run only registry builds that enforce the migration fence during the change. Suspend out-of-band object updates, expiry, and writers outside that catalog. Drain in-flight jobs or keep publishers paused for a predictable maintenance window. The catalog serializes freeze with ordinary write transactions and recovery admission. Replicas using the current source can keep serving eligible reads until the switch.

```sh
infracairn storage freeze --source "$source_cfg" --destination "$target_cfg" > "$work/freeze.json"
fence=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["fence_id"])' "$work/freeze.json")

infracairn storage plan --source "$source_cfg" --destination "$target_cfg" > "$work/final.json"
infracairn storage copy --source "$source_cfg" --destination "$target_cfg" --plan "$work/final.json"
infracairn storage cutover --source "$source_cfg" --destination "$target_cfg" --plan "$work/final.json" --fence "$fence"
```

Re-planning under the fence accounts for changes since the preview. `cutover` rereads every destination object, observes the same fence before and after readback, and checks the exact inventory again in the catalog transaction. A changed generation, lost fence, or failed verification blocks the switch. On an ambiguous operation response, run `infracairn storage status` to confirm the persisted state before continuing.

Redeploy with the original catalog, HTTPS hostname, identity configuration, and ticket-signing material. For the filesystem example, set `INFRACAIRN_STORAGE=filesystem` and `INFRACAIRN_OBJECT_DIR` to the `target_objects` path in the service's environment. Keep the fence held. Check readiness and discovery over trusted HTTPS. From empty caches, install approved exact module and provider releases, compare their artifact digests, and confirm a scoped denial still holds. Route traffic to the verified configuration and remove the old instances before enabling writes.

```sh
infracairn storage thaw --active "$target_cfg" --fence "$fence"
infracairn storage status
```

Record the plan checksum, observed fence, verification results, active backend, and thaw time. Retain the source until the rollback retention period and the destination backup checks are complete.

## Rollback boundary

You can switch back to the original backend while the original fence is continuously held and the catalog generation still matches. `rollback` verifies the original source objects against the same frozen plan before rebinding the catalog. Restore the original deployment config and repeat the readiness and install checks while the fence remains held.

```sh
infracairn storage rollback --source "$source_cfg" --destination "$target_cfg" --plan "$work/final.json" --fence "$fence"
# Redeploy the original backend and run the smoke reads while the fence is held.
infracairn storage thaw --active "$source_cfg" --fence "$fence"
```

If the catalog is still bound to the source and you decide to abandon the switch, thaw directly with `--active "$source_cfg"` and the current fence.

After mutations resume, treat the active destination as the source of a new migration. Stop writes again, generate a fresh plan from the current catalog, copy and verify it against the intended rollback store, then run the same cutover checks. Flipping the old configuration at that point can make current releases unavailable. A failed transfer or verification does not delete anything from either backend.

Filesystem, fault-injection, and concurrent-copy tests cover the transfer and verification package. A deployed AWS or Azure cutover still needs an observed rehearsal with the actual workload identity, API endpoint, route controls, and recovery procedures. [Stable release gates](../RELEASE.md)
