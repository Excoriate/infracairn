# Inspect and compare provider schemas

Attach a Terraform or OpenTofu schema observation to an exact provider
release. InfraCairn ties the observation to its source address, platform,
archive SHA-256, engine and engine version. Compare two releases in that same
scope to see what changed in the declared interface.

## Collect on the publisher's runner

Use a clean fixture with one fully qualified provider source and an exact
version pin. For a hosted release, this source uses the registry's configured
host. For a mirrored release, use its upstream host exactly. The mirror
delivers bytes under the upstream provider's identity.

```hcl
terraform {
  required_providers {
    widget = {
      source  = "registry.example.com/example/widget"
      version = "= 1.4.0"
    }
  }
}
```

Obtain the admitted platform archive and verify that its SHA-256 matches the
registry manifest. Put that unchanged ZIP in an isolated filesystem mirror
under `SOURCE/terraform-provider-TYPE_VERSION_OS_ARCH.zip`. Configure the
runner to use only that mirror. This binds the collection workflow to the
archive you intend to describe.

```hcl
provider_installation {
  filesystem_mirror {
    path    = "/absolute/path/to/fixture/mirror"
    include = ["registry.example.com/example/widget"]
  }
}
```

Set `TF_CLI_CONFIG_FILE` to the isolated config. Use `terraform` or `tofu`
to initialize the fixture and capture the schema. Run the collector in the
publisher or authorized CI environment. The stock CLI loads the provider
there. InfraCairn consumes JSON on the server.

```sh
terraform init -backend=false -input=false
terraform version -json > engine.json
terraform providers schema -json > provider-schema.json
```

[Terraform schema command](https://developer.hashicorp.com/terraform/cli/commands/providers/schema) · [Terraform filesystem mirror](https://developer.hashicorp.com/terraform/cli/config/config-file#explicit-installation-method-configuration) · [OpenTofu filesystem mirror](https://opentofu.org/docs/cli/config/config-file/#explicit-installation-method-configuration)

## Prepare a submission

Supply the fully qualified `SOURCE`, the verified archive digest in
`ARCHIVE_SHA256`, and the engine name in `ENGINE`. Use `terraform` for
Terraform or `opentofu` for OpenTofu. Both engines use
`terraform_version` in the version JSON consumed below.

```sh
ENGINE_VERSION=$(jq -er '.terraform_version' engine.json)
PLATFORM=$(jq -er '.platform' engine.json)
OS="${PLATFORM%%_*}"
ARCH="${PLATFORM#*_}"

jq -n \
  --arg source "$SOURCE" \
  --arg os "$OS" \
  --arg arch "$ARCH" \
  --arg archive_sha256 "$ARCHIVE_SHA256" \
  --arg engine "$ENGINE" \
  --arg engine_version "$ENGINE_VERSION" \
  --slurpfile schema provider-schema.json \
  '{source:$source, os:$os, arch:$arch, archive_sha256:$archive_sha256,
    engine:$engine, engine_version:$engine_version, schema:$schema[0]}' \
  > provider-schema-submission.json
```

The registry accepts CLI format major version `1`. Its own allowlisted output
declares `projection_version: 1` independently of the recorded engine format.
It selects the exact `provider_schemas` key and validates the requested archive
against the admitted release. The receipt hashes the `schema` JSON value in
the submitted envelope.
The raw schema is bounded to 32 MiB. The projection preserves attribute
definitions and documentation. Configuration, plans, credentials and provider
binaries do not belong in this payload.

An accepted projection records an authorized publisher's claim about the
archive. The schema digest identifies the submitted document. The archive
digest identifies the admitted candidate bytes. A trusted collector and its
workflow records establish how those two artifacts were linked.

## Record, inspect and compare

Use the publisher identity authorized for the exact release to record the
observation. Use a reader identity for inspection and comparison.

```sh
infracairn provider record-schema --file provider-schema-submission.json "$RELEASE_ID"
infracairn provider schema --id "$RELEASE_ID"
infracairn provider schema --id "$RELEASE_ID" \
  --os "$OS" --arch "$ARCH" --engine "$ENGINE" --engine-version "$ENGINE_VERSION"
infracairn provider compare \
  --os "$OS" --arch "$ARCH" --engine "$ENGINE" --engine-version "$ENGINE_VERSION" \
  "$BEFORE_ID" "$AFTER_ID"
```

Set `OS` and `ARCH` from the exact selected platform, such as `linux` and
`amd64`. The first schema read lists available scopes. The second selects
one scope and returns its projected interface. Grab the scope before deciding
whether two release captures support a comparison.

| Management API | Result |
| --- | --- |
| `POST /api/v1/releases/{id}/provider-schema` | `201` with `recorded: true`, release ID and schema digest. Identical replay returns `200` with `recorded: false`. A conflicting document for the same scope returns `409`. |
| `GET /api/v1/releases/{id}/provider-schema` | `schemas` metadata for the exact release. Add all four selectors `os`, `arch`, `engine`, `engine_version` to receive its projection or an empty array if missing. |
| `GET /api/v1/provider-schema/compare` | Add `before`, `after` and the four selectors. Missing observations or incompatible releases return `422`. |

Missing releases and releases outside the caller's visibility return `404`.
An incomplete selector set returns `400`. A well-formed submission whose
schema or archive binding fails verification returns `422` with
`provider_schema_unverified`.

## Use the interface and understand its coverage

| Surface | Shown |
| --- | --- |
| Provider configuration | Declared input attributes, types and documentation |
| Resources, data sources and ephemeral resources | Schema versions, attribute and nested block trees, declared block cardinality |
| Attribute semantics | Required, optional, computed, sensitive, write-only and deprecation information when emitted |
| Types | Primitive, dynamic, element collections, object fields and tuple elements |

An omitted section is unavailable. An explicit empty section was observed
and contains no declared entries. A dynamic type is affirmative source
metadata. An absent type or an unknown future type constructor leaves its
shape unresolved. Known CLI boolean flags omitted by the emitter have their
usual false meaning for comparison. Their absence is still visible in the
projection.

Schema comparisons use the same provider source, OS, architecture,
engine family and exact engine version. The report names each change by JSON
Pointer. A breaking classification covers such changes as a removed resource,
a new required input, a removed attribute or a tightened block cardinality.
Changes to schema versions, computed or sensitive semantics, and dynamic types
can require follow-up. Unavailable or unprojected sections appear as unknown
coverage. If a comparison contains no static changes, check its unknown
coverage before using it as upgrade evidence.

The projection covers the listed interface. Functions, list resources,
actions, resource identity and other out-of-profile sections may be present
in provider output. Their names appear under unprojected coverage when
emitted. Runtime validation, defaults that appear only during planning,
replacement behavior and the success of a state migration need separate
evidence. The CLI's JSON contract and the provider protocol are distinct
interfaces, so textual protocol extensions remain outside this projection.

[Engine output and versioning](https://developer.hashicorp.com/terraform/cli/commands/providers/schema#format-summary) · [OpenTofu JSON schema emitter](https://github.com/opentofu/opentofu/tree/v1.13.9/internal/command/jsonprovider) · [Terraform provider state upgrades](https://developer.hashicorp.com/terraform/plugin/framework/resources/state-upgrade)
