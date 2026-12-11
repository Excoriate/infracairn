# Release artifacts

InfraCairn's release tools build an exact Git revision, authenticate its
distribution files, and check eligibility for a stable release. The
[support matrix](../release/support-matrix.json) lists the evidence each
candidate must provide. Each listed profile remains a qualification target
until the same artifacts pass its checks. [Release policy](../RELEASE.md)

## Build a candidate

Use Python 3.12+, Git, OpenSSH with SSHSIG support, and the Go and Node versions
pinned by the source revision. The build downloads locked Go and npm dependencies
when they are absent from local caches. It exports the chosen commit with
`git archive` and builds from that export. Commit any intended source updates
before building the candidate.

Set `REVISION` to an exact commit and `VERSION` to the intended SemVer version.
Choose an unused `OUT` directory under an existing parent.

```sh
python3 release/release.py build --revision "$REVISION" --version "$VERSION" --output "$OUT"
```

The build produces portable archives for Linux amd64, Linux arm64, and Darwin
arm64. Each archive contains one target-specific binary, the built web
application, dependency inventories and license notices, and the shipped agent
skill.

```text
infracairn_<version>_<target>/
  bin/infracairn
  web/index.html
  web/assets/
  skills/infracairn/
  licenses/
  LICENSE
  dependencies.json
  web-dependencies.json
```

Run the packaged binary with the packaged web root. The
[self-hosting guide](../deploy/README.md) covers HTTPS, credentials, database,
storage and recovery configuration.

```sh
./bin/infracairn version
INFRACAIRN_ALLOW_HTTP_LOOPBACK=true INFRACAIRN_WEB_ROOT="$PWD/web" \
  ./bin/infracairn serve --public-url http://127.0.0.1:8080
```

Archives use normalized permissions, file order, timestamps and compression
headers. A reproducibility check compares archives built independently for the
same source export, version and toolchain. Generated provenance records the
actual Go, Node and npm versions. Verify both the independently built archive
digests and the installed behavior on each named target.

### Include multi-architecture images

For a stable candidate, first export an uncompressed OCI image archive for Linux
amd64 and arm64 from the same commit, using a local Buildx builder that supports
the OCI exporter. Store `IMAGE_TAR` outside the Git checkout. Run this in a shell
with pipeline failure reporting enabled.

```sh
git archive --format=tar "$REVISION" | docker buildx build \
  --platform linux/amd64,linux/arm64 \
  --provenance=false --sbom=false \
  --build-arg "VERSION=$VERSION" \
  --label "org.opencontainers.image.revision=$REVISION" \
  --output type=oci,dest=- - > "$IMAGE_TAR"

python3 release/release.py build --revision "$REVISION" --version "$VERSION" \
  --output "$OUT" --oci "$IMAGE_TAR"
```

The candidate binds the raw tar digest, the index hash, both platform manifest
digests, and the expected revision and version labels. Verification follows and
hashes the manifest, config, and layer descriptors. For image-based evidence,
record the exact platform manifest run by each test. The OCI archive also remains
subject to its independent runtime and license checks.
[Docker OCI exporter](https://docs.docker.com/build/exporters/oci-docker/)

## Sign and verify

Keep the builder, qualification reviewer, and independent witnesses on distinct
Ed25519 keys. Configure the trust file out of band and keep private keys outside
the candidate and evidence directories. Each public key value consists of the
two fields `ssh-ed25519` and the base64 key, without the comment. The trust
schema has these fields.

| Field | Value |
| --- | --- |
| `schema` | `infracairn.release-trust/v1` |
| `builder` | Object with `id` and `public_key` |
| `reviewer` | Object with `id` and `public_key` |
| `witnesses` | Array of one or more objects with `id` and `public_key` |

```sh
python3 release/release.py sign checksums "$OUT/SHA256SUMS" --key "$BUILDER_KEY"
python3 release/release.py sign provenance "$OUT/provenance.json" --key "$BUILDER_KEY"

python3 release/release.py verify --candidate "$OUT" --revision "$REVISION" --trust "$TRUST"
```

The detached `.sig` files use purpose-specific SSH signature namespaces. The
in-toto Statement identifies every file by SHA-256 and records the source commit
and tree, source archive hash, support matrix, checksum file and build tools.
Its predicate is specific to InfraCairn. The signatures authenticate the builder's
statements. The checkout must contain the expected commit so the verifier can
compare the Git identity. [OpenSSH signature commands](https://man.openbsd.org/ssh-keygen)
· [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md)

## Qualify the exact candidate

Use the version number that will ship for a stable attempt. A later change to
the version, Git commit, support matrix, provenance, image or archive requires
evidence for the new candidate. Keep the candidate directory limited to its
signed provenance, signed checksums, and payloads.

```sh
python3 release/release.py matrix
python3 release/release.py qualify --candidate "$OUT" --evidence "$EVIDENCE" \
  --revision "$REVISION" --trust "$TRUST"
```

The dossier contains a signed `qualification.json` and one independently
signed receipt and raw log for each listed profile. Both JSON statement types
copy `revision`, `version`, `matrix_sha256` and `provenance_sha256` from
`verify` exactly. A file reference uses `{"file":"name.ext","sha256":"…"}`
with the SHA-256 of the referenced file.

| Receipt field | Value |
| --- | --- |
| `schema` | `infracairn.release-receipt/v1` |
| `profile` | Exact matrix profile name. The receipt must be named `<profile>.json`. |
| `artifacts` | Map from the profile's required target names to exact SHA-256 values from `verify`. |
| `runner`, `witness` | Named executor and the independently trusted witness who reviewed the result. The witness signs the receipt. |
| `environment` | Actual host, versions, identity boundary and relevant configuration. |
| `observed_at` | UTC time in `YYYY-MM-DDTHH:MM:SSZ`. |
| `checks` | Every check name for that profile with `{"result":"pass","observation":"…"}`. Record what was actually observed, including expected refusals. |
| `record` | Reference to the profile's nonempty `<profile>.log`, including commands and raw results. |

For the formal profile, include the verbatim `make verify` summaries in the
raw log. The gate checks their required laws, witnessed traces and mutation
control results against the commit's verification manifest. The same receipt
must also link separate runtime correspondence and fault observations.

| Qualification field | Value |
| --- | --- |
| `schema` | `infracairn.release-qualification/v1` |
| `reviewed_at` | UTC time of the independent qualification review. |
| `receipts` | Map from every matrix profile to a reference for its receipt, with matching detached signature. |
| `issue_inventory` | The current complete issue snapshot and the disposition of every ID in it. |

For the issue inventory, set `complete` to `true` after review, record the
tracker query or audit procedure in `source`, and record `checked_at` on or
after the last observation. Under `export`, reference a file named
`issues-export.json` containing the complete audited array of issue IDs. Under
`issues`, account for each ID with `scope` (`release` or `outside`), `state`
(`open`, `fixed` or `waived`), `profiles` (affected matrix profiles),
`reason`, and `fixed_in` (a commit or `null`). An issue in scope or affecting a
matrix profile blocks a release unless the fix is in the candidate's Git history.

```sh
python3 release/release.py sign receipt "$EVIDENCE/<profile>.json" --key "$WITNESS_KEY"
python3 release/release.py sign qualification "$EVIDENCE/qualification.json" --key "$REVIEWER_KEY"
```

The admission command checks signed records within the matrix's evidence window
and refuses omitted, mismatched, expired, failed, or skipped checks. It relies
on independent witnesses to inspect the substantive test results and on the
reviewer to attest that the issue export covers the relevant trackers. Preserve
their reviewed files and logs outside the publishable candidate. The command
emits a local decision.

## Publish the qualified release

Use GitHub CLI and curl on the publisher host. The authorized release
credential needs release write access and permission to read the public
repository's immutability setting and Actions results. Keep that credential
separate from verification jobs. The maintainer provides an existing
protected tag named `v<version>` at the exact qualified commit and enables
GitHub's immutable release setting through the repository's release process.
Serialize publication for that tag through one operator and one durable journal. [Release policy](../RELEASE.md) · [GitHub release immutability](https://docs.github.com/en/rest/repos/repos?apiVersion=2026-03-10#check-if-immutable-releases-are-enabled-for-a-repository)

Use the full commit SHA present in the local repository and supply the
reviewed public release notes. Use an owner-only local directory for the
journal, for example one created with `mkdir -m 700`. The current publisher
must own that directory, which must be outside the candidate and evidence
directories.

```sh
python3 release/release.py publish --repo Excoriate/infracairn \
  --revision "$REVISION" --candidate "$OUT" --evidence "$EVIDENCE" \
  --trust "$TRUST" --notes-file "$NOTES" --journal "$JOURNAL"
```

This command runs a read-only GitHub preflight by default. It qualifies a
private copy of the exact candidate and dossier, checks the public
repository and tag, and verifies the latest hosted push run and its
`CI required` job for the commit. It also checks for a draft or published
release at that tag.
[GitHub Actions run API](https://docs.github.com/en/rest/actions/workflow-runs#list-workflow-runs-for-a-workflow)
· [GitHub CLI tag verification](https://cli.github.com/manual/gh_release_create)

When the release authority is ready to publish, run the same command with
`--execute`. It creates a draft, uploads assets to the journaled numeric
release ID, and checks each reported GitHub SHA-256 and length against the
qualified file. Immediately before promotion it rechecks the dossier,
public repository identity, default branch, hosted CI, immutability, tag,
and complete draft inventory. It then verifies the immutable release
record and independently rehashes each asset from the public download URL.
That readback uses curl without credentials, proxies, or user configuration
and follows only allowlisted GitHub HTTPS download hosts. The successful
result is `published-verified`. [GitHub release assets](https://docs.github.com/en/rest/releases/assets)
· [curl configuration and redirects](https://curl.se/docs/manpage.html)

Only the candidate archives, checksum file, provenance statement, and their
detached signatures are uploaded. The supervised dossier, raw logs, and
credentials stay in their private locations. The release notes carry the
revision, provenance digest and dossier digest for traceability. This path
publishes GitHub release assets. Registry-side OCI distribution follows
its own release procedure.

### Recover from an ambiguous GitHub response

Keep the original journal, candidate, dossier, notes and revision together.
The command records each draft creation, upload and promotion before making
the request. Run the preflight again with those exact inputs and the same
journal to inspect provider state. A visible result with the expected
identity and digest allows continuation with `--execute`. An effect that
remains absent or unclear stops the command. Inspect GitHub before any
manual resolution and keep the original journal as the decision record.
If promotion was already attempted, the same command with
`--verify-published` can verify an immutable public result after the
qualification evidence window expires. Supply the original trusted
inputs and journal. The result `published-readback-verified` confirms
the historical artifact bytes and leaves the journal unchanged. It
provides no authority to finish a draft or issue another remote write.

Keep repository visibility, immutable-release policy, release-tag
protection and the private journal under the single publisher's control.
GitHub handles checks, uploads, and promotion as separate requests.
Changes made by another actor between the final reads and the promotion
request are outside the command's atomicity boundary.
[GitHub CLI release request boundaries](https://cli.github.com/manual/gh_release_create)

## Test the admission and publication tools

Run `python3 -B -m unittest discover -s release` from the repository root.
The suite uses disposable Git, signing and OCI fixtures. It checks that a
complete dossier is accepted and that omitted profiles, a sibling artifact,
insufficient formal evidence and known release-scope bugs are refused.
The publication tests use local GitHub CLI and curl doubles and disposable
signing keys. They exercise late CI and visibility failures, replacement
drafts, anonymous readback, mismatched asset digests, and reconciliation
after ambiguous remote writes.
