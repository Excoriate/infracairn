# Back up and inspect registry audit history

`infracairn audit-copy` preserves a complete, explicitly scoped catalog audit snapshot for offline use. The archive retains the source event IDs, timestamps, actors, actions, release references, and reasons. Export reads the selected events from one catalog transaction. Import writes an owner-readable archive file. Use the [registry bundle workflow](../internal/bundle/README.md) to recover release artifacts and policy.

## Export at the source

Create an audit signing key once, in a directory restricted to the operator. Give the backup receiver the public key through your trusted key distribution channel. Keep the private key in its owner-only regular file at the source. It uses the same local key format as a registry bundle signer.

```sh
umask 077
infracairn bundle keygen --key-id audit-2026 --out ./audit-signing.json > ./audit-public.json
```

Export the exact namespaces that the backup receiver is authorized to see. Add `--system` for registry-wide events such as storage migration. The `--system` flag can also select system events on its own. The command emits a receipt containing the signed manifest and `checkpoint_sha256`.

```sh
infracairn audit-copy export --registry engineering --namespaces app,infra --system \
  --signer ./audit-signing.json --out ./audit-2026-12-11.arc \
  > ./audit-2026-12-11.receipt.json
```

Use the running registry's `INFRACAIRN_DATABASE` and database location. For SQLite, `--data-dir` selects the directory containing the existing catalog. For PostgreSQL, supply the existing database connection through the normal operator secret configuration. The source holds the catalog writer lock during the snapshot, so schedule large exports during a low-write window. Keep backups for different audiences in their own restricted directories.

## Provision independent trust

Authenticate the source receipt before recording its checkpoint. Give the receiver the expected registry name, exact scope, trusted public keys, and checkpoint through a trusted channel independent of archive delivery. Use an empty namespace string to include system events. The `public_key` from key generation is the base64 value in `keys`.

```json
{
  "registry": "engineering",
  "namespaces": ["", "app", "infra"],
  "checkpoint_sha256": "REPLACE_WITH_THE_INDEPENDENTLY_AUTHENTICATED_RECEIPT_VALUE",
  "keys": {
    "audit-2026": "REPLACE_WITH_THE_TRUSTED_ED25519_PUBLIC_KEY"
  }
}
```

The checkpoint pins one snapshot, including its scope, cutoff, event count, and stream digest. A correctly signed older snapshot fails verification against a newer checkpoint. Keep the checkpoint you intend to verify in the receiver's trust configuration. For an audit archive paired with a recovery bundle, compare the snapshot scope and cutoff and match `events_sha256` against the audit digest in the independently authenticated recovery checkpoint.

## Verify, retain, and inspect offline

With the trust file provisioned, run these operations from the backup receiver:

```sh
infracairn audit-copy verify --in ./audit-2026-12-11.arc --trust ./audit-trust.json
infracairn audit-copy import --in ./audit-2026-12-11.arc --trust ./audit-trust.json \
  --out ./preserved-2026-12-11.arc
infracairn audit-copy inspect --in ./preserved-2026-12-11.arc --trust ./audit-trust.json \
  --out ./events-2026-12-11.jsonl
```

Import accepts a byte-identical verified retry at the same path and refuses to replace other contents. Inspection verifies the complete archive before emitting any events and publishes the JSON Lines output at a fresh path. Keep both files private. A signed archive can still contain private namespace names, actor identities, and recorded reasons in readable text. Apply your existing storage encryption, access rules, and retention to the archive, the inspection output, and trusted checkpoint receipts.

## Format and limits

Schema 1 begins with one canonical JSON line containing `manifest` and the base64 Ed25519 `signature`. The signature signs the compact manifest JSON preceded by `infracairn-audit-backup-v1` and a NUL byte. The remaining lines contain the original catalog event fields in ascending namespace, UTC timestamp, and event-ID order. The stream SHA-256 covers those exact event lines through their final newline. The signed cutoff, unique IDs, count, scope, and complete end of input are verified before the archive is admitted.

Each snapshot supports up to 256 explicit scopes, one million events, and 1 GiB of event data. Individual event lines are limited to 16 KiB, and the header to 64 KiB. Export and inspection spool data in private temporary files. Export covers complete selected scopes through the cutoff. The format has no incremental cursor. Snapshots fetched at different cutoffs are separate historical records, and the archive can be inspected with the key and checkpoint that authorize that record.
