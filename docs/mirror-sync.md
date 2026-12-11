# Sync an upstream provider

InfraCairn can import one exact upstream provider version and its specified platforms as a mirror candidate. Clients keep the provider’s original address in their Terraform or OpenTofu configuration and use InfraCairn as the installation mirror. The archive bytes and the original signed checksum list are preserved. [Terraform network mirror protocol](https://developer.hashicorp.com/terraform/internals/provider-network-mirror-protocol), [OpenTofu network mirror protocol](https://opentofu.org/docs/internals/provider-network-mirror-protocol/)

## Configure the source

Set `INFRACAIRN_MIRROR_INTENTS_FILE` on the registry server to an operator-managed JSON file. Each intent chooses an original provider address, one version, the required platforms, approved HTTPS locations, and the full primary OpenPGP fingerprints permitted to sign the release. Authorize the artifact repository path and each redirect destination used by that repository. Obtain the fingerprints from a source you trust independently of the download response.

The following intent uses example hostnames and a placeholder fingerprint. Replace them with the origin and signing policy for your provider.

```json
[
  {
    "id": "network-provider-1-2-3",
    "origin": "registry.example.com",
    "namespace": "platform",
    "name": "network",
    "version": "1.2.3",
    "platforms": [
      {"os": "linux", "arch": "amd64"},
      {"os": "darwin", "arch": "arm64"}
    ],
    "registry_endpoints": [
      {"origin": "https://registry.example.com", "path_prefix": "/v1/providers/"}
    ],
    "artifact_endpoints": [
      {"origin": "https://downloads.example.com", "path_prefix": "/platform/network/releases/1.2.3/"}
    ],
    "signer_fingerprints": [
      "0123456789ABCDEF0123456789ABCDEF01234567"
    ],
    "suppressed": false
  }
]
```

InfraCairn starts at the configured origin’s HTTPS discovery document and reads the `providers.v1` endpoint. It looks up the exact version and verifies that the metadata for each requested package matches its platform and filename. The ZIP must match both the metadata digest and the checksum list signed by an allowed key. The selected platforms must advertise one release-wide checksum list and detached binary signature using SHA-256, SHA-384, or SHA-512. [Terraform remote service discovery](https://developer.hashicorp.com/terraform/internals/remote-service-discovery), [Terraform provider registry protocol](https://developer.hashicorp.com/terraform/internals/provider-registry-protocol), [OpenTofu provider registry protocol](https://opentofu.org/docs/internals/provider-registry-protocol/)

HTTPS endpoints use a public DNS name on the standard port and an explicit directory below the host root. The sync service checks each URL and redirect against its configured scope and checks resolved addresses before dialing. It uses standard certificate verification and direct connections without ambient proxy settings or origin credentials. Use the manual publication workflow for private-address origins and authenticated upstreams. Public endpoints using signed CDN query parameters are supported when their HTTPS destination is in scope.

## Import and approve

Make sure the registry namespace exists and that the caller has publisher access to it. A publisher can request the import, and the namespace’s approvers can inspect the status and apply the existing approval and evidence rules.

```sh
infracairn mirror list
infracairn --timeout 5m mirror sync network-provider-1-2-3
infracairn mirror status network-provider-1-2-3
```

The sync response reports whether it created a candidate. Repeating the same verified manifest and artifacts returns the current release record. A different manifest under the same coordinate returns a conflict. The status shows the current catalog record at that coordinate if one exists, including its release ID, manifest digest, and lifecycle state. Use that release ID for the normal approval workflow. If a timeout or transport failure leaves the result uncertain, read the status before retrying.

Set `suppressed` to `true` in the operator configuration to block future sync requests for an intent. Use the existing release revocation workflow to withdraw a version that clients already resolve. The service uses the same content-addressed storage and lifecycle as other mirror releases, including filesystem, S3, or Azure Blob Storage.

## Read operational outcomes

| Result | Operator action |
| --- | --- |
| Candidate staged | Inspect the candidate and collect its required promotion evidence. |
| Existing release | Inspect the recorded state and manifest digest. |
| Content conflict | Compare the established release with the source. Keep every changed artifact under a new upstream version. |
| Upstream release missing | Confirm that the exact version and configured platforms exist at the origin. |
| Upstream verification failed | Check the allowed HTTPS paths, redirect destinations, signing fingerprints, and origin metadata. |
| Upstream unavailable | Read the intent status, then retry after the source or connection recovers. |
| Sync suppressed | Inspect operator policy for the intent. |

A sync uses a five-minute deadline and supports up to 16 selected platforms, 1 GiB per ZIP, and 2 GiB across the import. The service runs at most two sync operations concurrently per registry process. Each instance needs temporary space for its configured import sizes and artifact verification. Other instances can process syncs against the same immutable catalog and blob coordinates. Promotion is a separate operation.
