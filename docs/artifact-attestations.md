# Attach provenance and SBOMs to an exact release

Attach build provenance or a software bill of materials to a module archive or a provider platform package. InfraCairn retains the original JSON bytes, their SHA-256 digest, the namespace signing key ID and fingerprint, and the authenticated publisher who recorded the document. Each receipt carries `publisher-submitted` status. The signature authenticates the submitted statement and its artifact binding. Independent build verification, scanner completeness, and policy decisions require their own evidence.

Artifact attestations are optional. A release follows its ordinary publication and approval policy when an attestation is absent.

## Configure a namespace signing key

Assign an Ed25519 public key to the exact namespace that can submit with it. Hold the private signing file in the publisher’s protected CI or local signing environment. Give the registry only its public key. Native provider OpenPGP signatures and consumer compatibility evidence have their own distinct trust configuration.

```sh
umask 077
infracairn bundle keygen --key-id release-ci --out ./release-signing.json > ./release-public.json
```

Set `INFRACAIRN_ATTESTATION_KEYS_FILE` on the registry to an operator-managed JSON file. Its values are the Base64 Ed25519 `public_key` fields emitted by key generation. For example:

```json
{
  "infra": {
    "release-ci": "REPLACE_WITH_THE_NAMESPACE_ED25519_PUBLIC_KEY"
  }
}
```

The registry uses the configured namespace and key ID at admission. Historical receipts retain the key fingerprint from admission, including after a configured key rotation. Publishers also need the registry's normal permission to write to the release namespace.

## Sign and record the original document

Read `release_id` and the `archive_sha256` for the intended package from the release manifest. Stage a release before recording its documents. This example uses a module and the exact SBOM document from CI.

```sh
release_id=REPLACE_WITH_RELEASE_ID
archive_digest=REPLACE_WITH_ARCHIVE_SHA256

infracairn attest sign \
  --namespace infra --release-id "$release_id" --archive-sha256 "$archive_digest" \
  --format cyclonedx --document ./module.cdx.json --key-file ./release-signing.json \
  > ./module-submission.json

infracairn attest record --file ./module-submission.json "$release_id"
infracairn attest list "$release_id"
```

For a provider archive, add `--os` and `--arch` when signing. Use the digest of that platform ZIP from the admitted manifest. Every signed receipt identifies one exact release, format, and artifact, even if an archive with identical bytes appears under a different release or platform. The registry refuses a changed document, a missing SLSA subject, an invalid signature, or a signer from another namespace.

Use the record ID from `attest list` to retrieve the stored document and signature:

```sh
infracairn attest show "$release_id" REPLACE_WITH_RECORD_ID
```

These commands use the registry's usual URL and credential settings. The corresponding API is `GET` and `POST` on `/api/v1/releases/{id}/attestations`, and `GET` on `/api/v1/releases/{id}/attestations/{record-id}`. Reads follow the release's visibility. The envelope carries `document` and `signature` as standard Base64 strings. Formatting or reserializing the original JSON before signing produces a different digest.

## Document profiles

| Format flag | Accepted input |
| --- | --- |
| `slsa-provenance` | An in-toto Statement v1 with the SLSA provenance v1 predicate, build definition and runner identity. At least one subject must contain the admitted archive SHA-256. A build may report more than one artifact. [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) · [SLSA Build Provenance](https://slsa.dev/spec/v1.2/build-provenance) |
| `spdx` | SPDX 2.3 JSON with document creation information and the standard document ID and data license. [SPDX 2.3 JSON schema](https://github.com/spdx/spdx-spec/blob/v2.3/schemas/spdx-schema.json) |
| `cyclonedx` | CycloneDX 1.4 through 1.7 JSON with `bomFormat` and `specVersion`. [CycloneDX JSON reference](https://cyclonedx.org/docs/1.7/json/) |

The document profiles check supported top-level fields, required identifiers, and bounded JSON structure. Use your existing tools for full schema validation and policy checks. For SBOMs, the exact archive binding comes from the signed InfraCairn receipt. The registry handles document fields and links as data, and accepts a raw in-toto statement as the provenance payload. It uses its own detached signature for registry admission.

Each payload can contain up to 4 MiB of UTF-8 JSON with 32 levels of nesting. Duplicate object keys and unsupported formats are refused. Each release can retain up to 256 records. Repeat an identical submission to obtain the existing receipt. Keep documents free of secrets, since the registry retains the supplied bytes and grants document reads according to release visibility.

The detached Ed25519 signature covers the ordered JSON fields `namespace`, `release_id`, `archive_sha256`, optional `os` and `arch`, `format`, `document_sha256`, and `key_id`. The message begins with `infracairn-artifact-attestation-v1` followed by a NUL byte. The summary’s document digest is computed from the exact decoded bytes.

Release recovery bundles do not yet transfer these documents. A sealed recovery projection has no attached evidence to display. Retain the original signed documents and receipts separately when they are required for an investigation or external policy review. [Recovery bundle scope](../internal/bundle/README.md)
