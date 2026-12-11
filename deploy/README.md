# Self-host InfraCairn

InfraCairn serves the web application and Terraform/OpenTofu discovery APIs from one stable registry origin. Keep that origin when replacing an instance or changing its storage backend. Client dependency addresses include the registry hostname.

| Profile | Metadata | Artifact storage | Access |
| --- | --- | --- | --- |
| [Local Compose](#local-compose) | SQLite in a named volume | Filesystem in the same volume | IPv4 loopback, explicit development HTTP |
| [Kubernetes](#kubernetes) | Operator-provided PostgreSQL | Private AWS S3 or Azure Blob container | Operator-provided HTTPS endpoint |

## Local Compose

From the repository root, with Docker Compose and Python 3 installed:

```sh
python3 deploy/local/init.py
docker compose up --build --wait
```

Open [the local registry](http://127.0.0.1:8080). The generated token file is `deploy/local/secrets/admin-token`. Pass it to the CLI with `--token-file`. The registry mounts the token digest, ticket signing key and provider trust configuration. Run bootstrap once per private secret directory. A repeated bootstrap refuses to replace existing credentials. To qualify provider publishing, put the intended namespace's allowed OpenPGP fingerprints in the generated `trusted-keys.json` map and restart the service.

```sh
docker compose exec registry /usr/local/bin/infracairn version
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8080/readyz
curl -fsS http://127.0.0.1:8080/.well-known/terraform.json
```

`docker compose down` stops the project and retains its data. Compose publishes the port only on the host's loopback interface. Set `INFRACAIRN_DEV_PORT` when the default is occupied. Build the CLI from the repository root and authenticate with the token file:

```sh
just build
./build/infracairn --url http://127.0.0.1:8080 --allow-http-loopback \
  --token-file deploy/local/secrets/admin-token whoami
```

The registry's Compose healthcheck calls readiness from the container itself. HTTP loopback is useful for developing the UI and management API. Stock Terraform and OpenTofu discovery qualification uses trusted HTTPS. See the [product verification criteria](../.ai/PRD.md#10-quality).

Use the [storage migration guide](../docs/storage-migration.md) to move a
running catalog's artifacts between backends. It includes a two-filesystem
rehearsal with `INFRACAIRN_OBJECT_DIR`.

The [backup and upgrade guide](../docs/backup-and-upgrade.md) covers a stopped
single-node SQLite and filesystem registry. [Signed audit backups](../docs/audit-backup.md)
can preserve selected audit scopes for offline review.

For private HTTPS, the management CLI accepts an additional PEM trust bundle
through `--ca-file` or `INFRACAIRN_CA_FILE`. Native Terraform and OpenTofu
clients need the private root in the trust store used by that client.

When the container terminates TLS itself, mount the certificate and key
through `INFRACAIRN_TLS_CERT_FILE` and `INFRACAIRN_TLS_KEY_FILE`. Set
`INFRACAIRN_PUBLIC_URL` to the canonical HTTPS origin on the certificate.
The container healthcheck reads the port from `INFRACAIRN_LISTEN` (8080 by
default), connects on loopback, and verifies that hostname. In direct-TLS mode
`INFRACAIRN_HEALTH_CA_FILE` adds a private PEM bundle to the system roots.
When an ingress terminates TLS, the registry healthcheck uses loopback HTTP.

Grant `namespace_admin` with explicit namespace names to delegate policy and
audit access for existing namespaces. An instance administrator creates
namespaces and controls public visibility. Publishing, approval and reading
private packages have their own permissions. Inspect effective settings with
`infracairn namespace show <namespace>`.

## Kubernetes

Use the [Helm chart](helm/infracairn/) with an existing PostgreSQL database, an existing private bucket or container, an HTTPS endpoint, and an image digest you have verified. The chart uses two replicas, one ClusterIP service, and an optional TLS Ingress. The server pods use disposable scratch storage. PostgreSQL and the configured object store hold durable data.

1. Choose the canonical address, such as `https://registry.example.com`. Provision the DNS name and a certificate that clients trust. Supply the ingress class and TLS Secret if the chart should manage the Ingress.
2. Create an existing Secret in the registry namespace. Supply `database-url` with the least-privilege PostgreSQL connection URL, `credentials.json` with the credential grants, and `ticket-key` with the unpadded base64url encoding of at least 32 random bytes. Use the same key and credential definitions for all replicas. Keep the Secret out of Git and pass its reference in Helm values. Where provider publishing is enabled, set `secret.trustedKeysKey` to an existing Secret item containing the map from namespace to allowed OpenPGP signing fingerprints.
3. Configure the backend and workload identity. Allocate enough ephemeral scratch space per replica for concurrent staging and verified downloads. Adjust `scratchSizeLimit` and the pod's ephemeral storage requests and limits together.
4. Save the selected non-secret values and render them before applying them to the intended namespace.

Optional startup configuration also references existing Secret entries. Use
`secret.federationKey` for [OIDC and workload bindings](../internal/identity/README.md),
`secret.mirrorIntentsKey` for [mirror intents](../docs/mirror-sync.md), and
`githubAppID` together with `secret.githubPrivateKey`, `secret.githubWebhookKey`,
and `secret.githubBindingsKey` for [GitHub App publication](../docs/github-app.md).
An isolated deployment can mount the independent material with `secret.recoveryTrustKey`
and use local credentials. [Bundle recovery](../internal/bundle/README.md)

The chart accepts `secret.artifactAttestationsKey` for
[artifact attestation trust](../docs/artifact-attestations.md) and
`secret.deploymentObservationsKey` for opted-in
[deployment observation policies](../docs/deployment-observations.md).
CI publishing can use [short-lived workload credentials](../docs/ci-publishing.md).

Use `infracairn discovery` to verify the discovery response at the client
origin and `infracairn whoami` to check the effective identity. The
`delivery check` command reads back the selected release artifacts from the
active store under a publisher or approver credential. Pass `--os` and
`--arch` for a provider package.

```sh
helm lint deploy/helm/infracairn --strict --values registry-values.yaml
helm template infracairn deploy/helm/infracairn \
  --namespace registry --values registry-values.yaml
helm upgrade --install infracairn deploy/helm/infracairn \
  --namespace registry --values registry-values.yaml --wait
```

A values file for AWS S3 starts with:

```yaml
image:
  repository: ghcr.io/excoriate/infracairn
  digest: sha256:REPLACE_WITH_VERIFIED_IMAGE_DIGEST
publicURL: https://registry.example.com
secret:
  name: infracairn-runtime
storage:
  backend: s3
  s3:
    bucket: registry-artifacts
    region: us-east-1
identity:
  awsRoleArn: arn:aws:iam::111122223333:role/infracairn
ingress:
  enabled: true
  className: private
  host: registry.example.com
  tlsSecretName: registry-tls
```

On EKS, the role's trust policy must match the cluster OIDC provider and the registry ServiceAccount. Use the namespace and service account name from the rendered deployment. For the normal data path, scope `s3:GetObject`, `s3:PutObject` and `s3:AbortMultipartUpload` to the artifact bucket's `sha256/*` object keys. Apply the key-policy permissions required by your encryption setup when using SSE-KMS. The chart supplies the role annotation. [EKS service account roles](https://docs.aws.amazon.com/eks/latest/userguide/associate-service-account-role.html) · [S3 API permissions](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html)

For Azure, replace the `storage` and `identity` sections with:

```yaml
storage:
  backend: azure
  azure:
    endpoint: https://ACCOUNT.blob.core.windows.net
    container: registry
identity:
  azureClientID: REPLACE_WITH_IDENTITY_CLIENT_ID
```

On AKS, enable workload identity and federate the client identity with the chart's ServiceAccount. Scope its blob data read and write permissions to the private container. The registry expects the container to exist. The chart supplies the ServiceAccount annotation and the pod's workload-identity label. An explicitly provisioned connection-string Secret key can select Azure secret-based access for a controlled qualification environment. [AKS Workload ID](https://learn.microsoft.com/en-us/azure/aks/workload-identity-overview) · [Azure blob roles and container scope](https://learn.microsoft.com/en-us/azure/storage/blobs/assign-azure-role-data-access)

With an externally managed ServiceAccount, set `serviceAccount.create: false` and `serviceAccount.name`, then configure identity annotations on that account. The optional ingress NetworkPolicy accepts an explicit list of permitted peers. Test its enforcement with the cluster's CNI. PostgreSQL, storage, and identity egress are operator-managed.

### Check the running deployment

- Confirm both replicas reach `/readyz` and the HTTPS endpoint serves the chosen hostname's `/.well-known/terraform.json`.
- Check that the signed-in registry can stage, approve and deliver a known package. Initialize it from clean Terraform and OpenTofu workdirs against the deployed URL.
- Replace a replica and repeat resolution during the rollout. Test an unwritable or unreachable backend in a disposable deployment to confirm the published failure behavior.
- When rotating startup-loaded credentials, update `configurationRevision` to trigger a rollout. Keep compatible ticket keys through normal overlap. Plan an explicit cutover to invalidate old ticket signatures, and verify both old and newly minted capabilities against observed behavior.
- Before an upgrade or restore, treat database metadata, its referenced blobs, signing material and revocation checkpoints as one recovery boundary. Validate in a fresh deployment before changing traffic. Run the [release gates](../RELEASE.md) for retention, migration and isolated use.

## Local checks

```sh
python3 deploy/check.py
docker buildx build --check .
python3 deploy/check.py --compose
python3 deploy/check.py --kind-admission
```

The Helm and bootstrap check renders both cloud profiles and rejects missing or conflicting settings. The Compose check uses an isolated name, port, secret directory and volume. It exercises private package upload, promotion and byte-exact download before and after restart, along with readiness, the built web app and discovery. The Kind check requires `kind` and `kubectl`. It admits both generated profiles against a disposable Kubernetes API server and verifies Restricted PodSecurity admits the real pod specs and refuses a weakened security context. Cloud workload identity, live cluster operation, native client matrices and isolated restore each require separate runtime evidence.
