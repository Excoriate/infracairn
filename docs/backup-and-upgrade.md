# Back up and upgrade a single-node registry

This procedure covers a Linux registry with SQLite, filesystem artifact
storage at `$DATA_DIR/objects`, and one stable HTTPS origin. It preserves
the ordinary writable catalog, including historic release records, approval
and revocation decisions, and the complete audit history in that database.
The backup is a point-in-time recovery copy. The signed install-set workflow
has its own trust and admission rules. [Disconnected install sets](../internal/bundle/README.md)

## Prepare the maintenance window

- Identify every registry writer and the configured absolute data directory.
  The executable, database, artifact store, and HTTPS address must match the
  running deployment. Record the current and target executable digests.
- Record the exact versions of the registry credential map, capability-signing
  key, TLS certificate and key, and provider verification configuration in
  your secret store. Keep that information with the operator recovery record.
  Retain the applicable client trust roots separately.
- Stop the registry and any separate service, job, or tool that can update
  the catalog or artifact store. Wait for in-flight work to finish. Keep the
  writer pause through backup and the isolated upgrade rehearsal.

SQLite's backup API takes a transactional database snapshot, including
committed data in the write-ahead log. The writer pause also keeps the
referenced artifact bytes consistent with that catalog snapshot.
[SQLite Backup API](https://sqlite.org/backup.html) · [Python SQLite backup](https://docs.python.org/3/library/sqlite3.html#sqlite3.Connection.backup)

## Capture the catalog and its referenced objects

Prepare an operator-only binding file. The file names contain paths to
independently provisioned credentials and trust material. Use an empty object
in `provider-keys.json` for a deployment with no provider signer grants.

```json
{
  "origin": "https://registry.example.com",
  "files": {
    "credentials": "/run/secrets/infracairn/credentials.json",
    "provider_keys": "/run/secrets/infracairn/provider-keys.json",
    "ticket_key": "/run/secrets/infracairn/ticket-key",
    "tls_certificate": "/run/secrets/infracairn/tls.crt",
    "tls_key": "/run/secrets/infracairn/tls.key"
  }
}
```

Set `DATA_DIR` to the canonical absolute path, `BINDINGS` to that binding
file, `BACKUP` to a new directory outside the data tree, and
`REGISTRY_BINARY` to a verified executable with the `storage` commands.

```sh
umask 077
python3 integration/backup/snapshot.py capture --quiesced \
  --registry-binary "$REGISTRY_BINARY" --data-dir "$DATA_DIR" \
  --bindings "$BINDINGS" --output "$BACKUP"
```

The command creates a standalone `catalog.db`, validates it, and plans
object transfer against a private copy of that snapshot. This lets a newer
tool inspect an older catalog without upgrading the recovery copy. The
registry's storage commands copy and verify the referenced objects, including
historic releases and the readiness sentinel. The final directory contains
`catalog.db`, `objects/`, and `manifest.json`. The external bindings remain
in the separately managed secret store. [Storage planning and verification](storage-migration.md)

Record `manifest_sha256` in the protected, independently retrieved backup
record. Encrypt and restrict the backup as production data. The manifest
ties the original origin and storage path to the catalog digest and object
inventory. Verify the copied backup with the digest from the protected
record.

```sh
python3 integration/backup/snapshot.py verify --backup "$BACKUP" \
  --manifest-sha256 "$MANIFEST_SHA256" --bindings "$BINDINGS"
```

## Restore and exercise the upgrade

1. Use an isolated host or a disposable volume. Prepare the same logical
   `DATA_DIR` path and independently provision the recorded bindings on that
   host. Keep the existing deployment and its data available for recovery.
   The restore command expects a fresh directory at the original absolute path.
2. Keep the canonical HTTPS origin. Route only the test clients to the isolated
   instance and give them the intended trust roots. Prevent other publishers
   and UI operators from reaching the isolated instance during verification.
3. Restore the pinned backup.

   ```sh
   python3 integration/backup/snapshot.py restore --backup "$BACKUP" \
     --manifest-sha256 "$MANIFEST_SHA256" --bindings "$BINDINGS" --data-dir "$DATA_DIR"
   ```

4. Configure the target executable with `INFRACAIRN_DATABASE=sqlite`,
   `INFRACAIRN_STORAGE=filesystem`, `INFRACAIRN_DATA_DIR`,
   `INFRACAIRN_PUBLIC_URL`, and the restored
   `INFRACAIRN_CREDENTIALS_FILE`, `INFRACAIRN_TICKET_KEY_FILE`,
   `INFRACAIRN_TRUSTED_KEYS_FILE`, `INFRACAIRN_TLS_CERT_FILE`, and
   `INFRACAIRN_TLS_KEY_FILE` bindings. Start it with the original storage
   layout. Inspect readiness and discovery over trusted HTTPS.
5. On empty Terraform and OpenTofu caches, install a known permitted version
   and compare the installed source and archive digests. Check that the
   corresponding revoked version and any held revoked capability are denied.
   Compare prior audit events and check a known namespace access denial.
6. Move production traffic only after the agreed checks pass on the target
   artifact. Keep writers paused until the operator explicitly enables
   publication and records the cutover time.

If the intended upgrade also changes the artifact path, stage the original
layout first and follow the storage migration procedure under its own fence.
Restore validates and stages its complete object set before placing the new
data directory at its final path. Missing bytes, mismatched hashes, incomplete
bindings, a wrong origin, or a different storage path fail before placement.
[Storage migration procedure](storage-migration.md)

## Roll back before publication resumes

Stop the upgraded process. Retain its volume for diagnosis and put a fresh
copy of the pinned pre-upgrade backup at the original path. Start the prior
executable with the original HTTPS and identity settings. Repeat readiness,
native installation, authorization, revoked-ticket denial and audit checks
before returning traffic. Keep the original backup available through the
rollback retention window.

Once the upgraded catalog accepts new writes, a backup taken before cutover
omits those changes. Reconcile subsequent releases, revocations and audit
history before choosing a recovery point. Use a fresh backup and a verified
migration path where the newer catalog has become authoritative.

## Rehearsal evidence

The [ordinary backup rehearsal](../integration/backup/rehearse.py) starts two
actual executable revisions in sequence inside a Linux network namespace
with loopback as its only interface. Both stock clients install into empty
caches on the source, after upgrade, and after rollback. The fixture withholds
one source artifact, removes an object from a backup copy, and tries incomplete
credential bindings and changed origin and storage paths. Its [receipt](../integration/backup/observed.json)
records exact binary and archive digests, the catalog changes, and unchanged
native installation results.

To repeat the rehearsal with a local Docker Engine, build the small tools
image and run the test. The wrapper fetches stock client archives by pinned
digest before it starts the loopback-only container. Pass
`--client-dir /path/to/linux-amd64-tools` to use prepared executables.

```sh
docker build --platform linux/amd64 --tag infracairn-backup-tools:local \
  --file integration/backup/Dockerfile integration/backup
python3 -B integration/backup/linux.py --tools-image infracairn-backup-tools:local
python3 -B -m unittest discover -s integration/backup
```

This procedure covers one stopped SQLite/filesystem node. Live cloud identity,
replica-coordinated backups, PostgreSQL recovery, and rollback after new writes
require separate operator procedures and release evidence.
[Release policy](../RELEASE.md)

## Ordinary PostgreSQL and filesystem backup

Use this profile for a dedicated PostgreSQL catalog and a filesystem object
store when all registry writers can be stopped. It preserves the ordinary
database with its releases, policy decisions, revocations and audit rows.
It copies only referenced objects, including historic release objects and
the storage readiness sentinel. S3 and Azure Blob backups and live workload
identities require their own recovery rehearsals.

### Prepare and capture

1. Stop every registry instance, worker and operator tool that can write to
   the catalog or object store. Wait for in-flight work to finish and pause
   direct object maintenance. Keep the pause through capture. Finish any
   storage migration first. The tool checks for a bound ordinary catalog
   without a persisted migration fence.
2. Keep the original HTTPS origin, trust roots, credential and provider
   verification files, capability signing key and TLS bindings as described
   above. Record their versions through your secret store. The backup contains
   catalog and artifact bytes. Provision the bindings separately on the
   isolated receiver.
3. Put the source PostgreSQL URL in an owner-only file and retain it outside
   the backup. The tool accepts one TCP `postgresql://` or `postgres://` URL
   with an explicit database, login, password and `sslmode`. Use a trusted
   server certificate via `sslmode=verify-full` and, when needed, an absolute
   `sslrootcert` path. Use Python 3.11 or later and PostgreSQL client tools
   compatible with the source server. The helper supplies authentication to
   libpq through a private temporary password file. [PostgreSQL connection parameters](https://www.postgresql.org/docs/18/libpq-connect.html#LIBPQ-PARAMKEYWORDS) · [Password file](https://www.postgresql.org/docs/18/libpq-pgpass.html)
4. Provision a separate empty planning database with its own non-superuser
   owner and owner-only URL file. The tool can initialize catalog schema in
   this disposable database without opening the source through a different
   registry version. Retain the planning database offline through capture
   and remove it through your normal database procedure afterward. Each
   capture attempt requires a fresh planning database.
5. Choose a new backup directory outside the canonical source object
   directory. Use the `INFRACAIRN_OBJECT_DIR` from the deployment, or its
   default `<data-dir>/objects` when no override is set.

```sh
umask 077
python3 -B integration/backup/postgres_snapshot.py capture --quiesced \
  --registry-binary "$REGISTRY_BINARY" --database-url-file "$SOURCE_DB_URL_FILE" \
  --planning-database-url-file "$PLAN_DB_URL_FILE" \
  --object-dir "$OBJECT_DIR" --bindings "$BINDINGS" --output "$BACKUP"
```

`pg_dump` takes a consistent custom-format database snapshot from the stopped
source. InfraCairn loads that dump into the planning database, derives the
inventory, and checks that the snapshot generation and inventory remain
unchanged through exact object copy. The pause provides consistency across
the source database and filesystem. The resulting
directory contains `catalog.pgdump`, `objects/`, and `manifest.json`. Record
`manifest_sha256` through an independently protected backup record. Protect
the backup and that record with your existing storage and retention controls.
[PostgreSQL pg_dump](https://www.postgresql.org/docs/18/app-pgdump.html)

### Verify and restore while isolated

```sh
python3 -B integration/backup/postgres_snapshot.py verify --backup "$BACKUP" \
  --manifest-sha256 "$MANIFEST_SHA256" --bindings "$BINDINGS"
```

Verify the pin, origin, catalog digest and complete object inventory before
restoring. Provision a fresh, empty PostgreSQL database with a dedicated
non-superuser owner and no application traffic. Use the database layout from
an ordinary, dedicated catalog. The restore provisions schema objects under
the target owner, so configure its connection privileges independently. Use
an owner-only file for the target URL. Restore only a dump from a trusted
source. PostgreSQL dump files can define executable database objects.
[PostgreSQL pg_restore](https://www.postgresql.org/docs/18/app-pgrestore.html)

On the isolated receiver, use the same canonical absolute object path as the
source, with that directory absent before restore. Use the recorded bindings
and original HTTPS origin. Retain the source deployment for rollback.

```sh
python3 -B integration/backup/postgres_snapshot.py restore \
  --registry-binary "$REGISTRY_BINARY" --database-url-file "$TARGET_DB_URL_FILE" \
  --object-dir "$OBJECT_DIR" --bindings "$BINDINGS" --backup "$BACKUP" \
  --manifest-sha256 "$MANIFEST_SHA256"
```

The helper stages and verifies the files, runs `pg_restore` in one
transaction, and checks the restored catalog's generation and object
references against the pinned manifest. An incomplete backup fails before
any database restore. If a check fails after the database transaction has
committed, keep the target isolated and inspect or reprovision the new
database before retrying. The helper never drops or replaces a database.

Start the isolated registry with `INFRACAIRN_DATABASE=postgres`,
`INFRACAIRN_DATABASE_URL_FILE` pointing to the target URL file,
`INFRACAIRN_STORAGE=filesystem`, the recorded object path and original
identity settings. Verify HTTPS readiness and discovery. Check an active
module's exact archive bytes, the denial of an older revoked capability,
namespace isolation and preserved audit history. Run cold Terraform and
OpenTofu installs appropriate to the deployment before switching traffic.
Keep writers paused until the smoke checks pass. To roll back before new
writes, return traffic to the retained source and repeat the same checks.

### Rehearse on a disposable cluster

Use a local Docker Engine, OpenSSL and a built registry binary. Preload the
PostgreSQL image pinned to the rehearsal.

```sh
docker pull docker.io/library/postgres@sha256:160c9d77c84f677c94b26bd4756374f9e5a482a2d225b727776e4d8ad864bf58
python3 -B integration/backup/postgres_rehearse.py --registry-binary "$REGISTRY_BINARY"
```

The runner creates a temporary cluster on loopback with separate restricted
database owners, starts the registry over trusted fixture HTTPS, and runs its
packaged `pg_dump` and `pg_restore` tools. It checks continued active and
revoked behavior, identical audit history, scoped denial, and a new authorized
write on the restored target. The negative controls withhold a referenced
source artifact, remove an object from a backup copy, truncate a database
dump, and try planning and restoration against the populated source
database. This local rehearsal exercises native registry HTTPS requests and
exact archive retrieval. It leaves no database or fixture credentials behind.
[PostgreSQL 18.7 rehearsal receipt](../integration/backup/postgres-observed.json)
