---
name: cli-operations
description: InfraCairn machine command syntax, write boundaries, and recovery signals.
---

# CLI operations

Read this when staging artifacts, submitting consumer evidence, changing a release
or recovering from an ambiguous write. It describes the first CLI surface. Check
the installed CLI's help rather than guessing unsupported commands.

## Read the right scope

```sh
infracairn whoami
infracairn search network
infracairn versions --kind module --namespace platform --name network --system aws
infracairn show "$RELEASE_ID"
infracairn compare "$BEFORE_ID" "$AFTER_ID"
```

Set `INFRACAIRN_URL` using the established registry origin, or put `--url` before
the command. Use the caller's existing scoped token through the environment or
`--token-file`. The token file must be private and regular. Never pass a token
as a CLI argument or dump the environment. `--allow-http-loopback` is for an
explicit local development test on a literal loopback IP. HTTPS is required
for the normal path.

Get release IDs through the registry's visible read path. A release ID is
neither its archive hash nor its manifest hash. Use the right digest field for
the claim you are making. The CLI supports module, provider and mirror versions.
The installed compare endpoint accepts two releases of one module. A native
mirror retains the upstream provider's identity.

## Stage an authorized artifact

```sh
infracairn publish --manifest ./manifest.json --artifact-dir ./dist
infracairn show "$STAGED_RELEASE_ID"
```

The manifest names one exact version and its agreed artifacts. For a module,
provide `kind: module`, namespace, name, system, version and an archive
filename. For a provider, use the supported signed package form with the
declared platforms, checksum file, detached signature and authorized signing
key. The CLI works with the named local files. Check the command's returned
archive hashes against those intended for this step. If an exact replay
returns a candidate or existing state, describe that state and do not infer
a fresh mutation. A matching coordinate with different bytes is a conflict
that requires investigation.

The following commands are distinct decisions. Invoke one only when the user's
authority and registry role cover that action and exact release.

```sh
infracairn promote --reason 'Approved the verified candidate' "$STAGED_RELEASE_ID"
infracairn deprecate --reason 'Migrate to the declared replacement' "$RELEASE_ID"
infracairn revoke --reason 'Artifact withdrawn under registry policy' "$RELEASE_ID"
```

Check result and readback after a mutation. If privacy causes a revoked release
to disappear for an ordinary reader, that observation establishes the effect on
that reader only. An authorized namespace audit provides the decision record.
An audit record does not retrieve previously delivered copies. Namespace
configuration and health diagnostics are operator actions. Do not use them to
broaden an agent's permissions.

## Use workload identity in CI

Obtain the issuer's token through the CI platform for the registry audience
and save it to a new private file. The registry must have the workload binding
preconfigured. Exchange the token and then inspect the granted identity.

```sh
infracairn auth workload --subject-token-file "$ISSUER_TOKEN_FILE" --out "$REGISTRY_TOKEN_FILE"
infracairn --token-file "$REGISTRY_TOKEN_FILE" whoami
```

The exchange prints expiry and type. Pass the file to subsequent commands and
clear the temporary files through the CI job's cleanup. Keep tokens out of
logs, tool output, environment transcripts, and issue attachments.

## Submit only observed consumer evidence

```sh
infracairn evidence submit --file ./result.json "$CANDIDATE_ID"
```

Use the schema supported by the installed version. Its minimal evidence fields
include the authorization-scoped profile, candidate digest, prior digest where
applicable, dependency-lock and fixture digests, engine and version, target, test
kind, workflow run reference, result and observation and expiry timestamps. Where
the profile requires signed evidence, use the authorized CI signer and submit
the signature over the versioned evidence statement. When the version-matched
CLI supports local signing, bind the report to the fetched archive explicitly.

```sh
infracairn evidence sign --file ./result.json --artifact ./candidate.zip \
  --key-file "$AUTHORIZED_KEY_FILE" --workflow "$CREDENTIAL_ID" \
  "$CANDIDATE_ID" > ./signed-result.json
infracairn evidence submit --file ./signed-result.json "$CANDIDATE_ID"
```

Use the evidence credential's `credential_id` from `infracairn whoami`. The
registry verifies that the signature binds to that workflow identity. The artifact tested must
match the claimed digest. Submit summaries only. No raw plan or state, test logs
with environment values, credentials, or guessed outputs belong in the payload.
A `recorded` acknowledgement establishes receipt, not compatibility, deployment,
or an approval decision.

## Inspect provider interfaces and asynchronous publication

Run `infracairn provider schema --id "$RELEASE_ID"` to enumerate recorded
provider schema contexts. Compare exact releases with the same platform,
engine, and engine version. Check the stored provider source and the selected
archive SHA-256 before reporting any differences.

Use `infracairn mirror status "$INTENT_ID"` to distinguish a suppressed intent,
an intent without a staged release, and an existing release. If a sync
response is ambiguous, read that status before considering another sync.
Use `infracairn vcs jobs "$JOB_ID"` for GitHub tag receipts where authorized,
then verify the referenced release and manifest digest separately.

## Classify failure before choosing another action

| Exit | Meaning | Next observation |
| --- | --- | --- |
| 0 | This operation returned validated JSON | Inspect the action-specific fields. Read back writes. |
| 1 | Unexpected server response | Read again for inspection. Reconcile any mutation marked unknown. |
| 2 | Usage or local input | Check help, manifest, input files or the approved origin. |
| 3 | Authorization refused | Confirm the scoped identity through the authorized channel. |
| 4 | Resource unavailable to the current identity | Treat existence as unresolved outside that scope. |
| 5 | Conflicting state | Read the exact release and its current digest. |
| 6 | Transport or availability failure, or unknown mutation | Use the scoped recovery readback when supplied. |
| 7 | Input or policy rejected | Resolve the named precondition under the current authority. |

Success emits a single JSON value on stdout. Errors emit a machine-readable
object on stderr. Help is plain text. A lost response is not a negative write
receipt. Use the CLI's recovery guidance and the release read path. A healthy
read of the expected candidate after an ambiguous stage confirms that the
candidate is present. If the observation cannot distinguish committed and
uncommitted outcomes, stop that mutation and report what would settle it.
