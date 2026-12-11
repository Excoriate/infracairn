# Deployment observations

A deployment observation is a private, signed summary from an enrolled consumer workflow. It records that workflow's reported outcome for one exact published release. The registry authenticates the workflow and package identity. The report remains a statement from the consumer, independent of compatibility tests, promotion decisions and release availability.

## Enroll a workflow

Give the workflow a short-lived or scoped registry credential with the `deployment_reporter` role. Bind its exact authenticated principal ID to a consumer profile, workflow label, registry origin, namespace and target. Place the trusted public key and scope in the JSON array configured by `INFRACAIRN_ADOPTION_POLICIES_FILE`.

- Set `origin`, `namespace`, `principal_id`, `workflow`, `profile` and `target` to the exact permitted values. Use non-sensitive labels for the workflow and consumer profile.
- Set `ed25519_public_key` to the workflow's Ed25519 public key encoded in base64url without padding.
- Set `max_age_seconds` to the reporting window, from one second to seven days. Set `retention_seconds` to at least that window and at most 90 days. Both windows start at the observed time.

Use `infracairn bundle keygen --key-id ci-deploy --out private-signing-key.json` to generate a dedicated workflow key in the local signer format. Convert the receipt's standard Base64 public key to unpadded base64url when provisioning the policy.

A reporter can read its own submitted observations. Namespace approvers and namespace administrators can review scoped reports. Public artifact visibility is independent of permission to read deployment observations.

## Submit an observation

The workflow prepares one allowlisted JSON report at the point it observes an outcome. Set `schema_version` to `1`. Include the enrolled origin, namespace, workflow, profile and target, the engine and engine version, and these fields.

- `release` includes `release_id`, `manifest_sha256` and `archive_sha256`. Use the archive digest for the selected target if the release is a provider.
- Optional `prior` contains the same exact identities for a previously published version of the same package.
- `lock_sha256` records the dependency lock digest. `workflow_run_sha256` carries a stable, opaque run digest. A workflow can use HMAC-SHA-256 of its run and attempt IDs with a workflow-owned key to keep internal identifiers private and stable across retries.
- `observed_at` is an RFC 3339 timestamp for the installation attempt. Set `result` to `deployed`, `failed` or `unknown`.

Pass the unsigned JSON to the local signer, then submit and review it with a scoped credential.

```sh
infracairn deployment sign --file unsigned.json --principal-id workflow-credential \
  --key-file private-signing-key.json > signed.json
infracairn deployment record --file signed.json "$RELEASE_ID"
infracairn deployment list "$RELEASE_ID"
```

The signed transport is available at `POST /api/v1/releases/{id}/deployments`. An authorized reader can query `GET /api/v1/releases/{id}/deployments`. The registry accepts a bounded JSON object with exact field names. State, plans, raw logs, environment values and arbitrary metadata fall outside the submission schema. Workflow enrolment and submission are explicit.

## Verify and retain

The Ed25519 statement binds the authenticated principal ID and normalized report fields using the versioned domain `infracairn:deployment-observation:v1`, followed by a newline and the canonical JSON statement. The exact publication state, manifest digest, platform archive digest and observation time are checked against the catalog when a report is admitted. The registry records its acceptance time and signature identity separately from the reported observation time.

The same scoped workflow run can report distinct packages. For one package, an identical statement can be retried while it remains fresh and preserves the original receipt. A change to the committed release, prior, time or outcome for that run conflicts. Expired signed statements cannot be ingested again.

Expired records disappear from review at the retention deadline. Authorized writes sweep expired rows in bounded batches. A running registry also prunes a bounded batch every 15 minutes. A separate lifecycle governs audit retention. The audit event stores the admission statement digest as its reason. The registry can associate that event with the authorized release and actor without storing the report body in the audit stream.
