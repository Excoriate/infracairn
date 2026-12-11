# Stage modules from GitHub tags

An InfraCairn GitHub App binding maps one repository and tag prefix to one
Terraform or OpenTofu module. Create a version tag to stage the module's source
from its exact commit. The resulting candidate follows the same registry
approval and evidence rules as a candidate uploaded through the CLI.

## Register the app

1. Set the webhook URL to `https://REGISTRY_HOST/hooks/github` and configure a
   high-entropy webhook secret of at least 32 bytes. Keep certificate
   verification enabled.
2. Grant the app **Contents: Read-only** and subscribe to **Push**. Install it
   only on repositories that publish modules. Record the app ID, installation
   ID and immutable numeric repository ID.
3. Put the app's RSA private key and webhook secret in files readable only by
   the registry process. Set the following registry variables, then start or
   restart all replicas with the same bindings.

| Variable | Value |
| --- | --- |
| `INFRACAIRN_GITHUB_APP_ID` | GitHub App ID or client ID |
| `INFRACAIRN_GITHUB_PRIVATE_KEY_FILE` | Mounted app private key in PEM format |
| `INFRACAIRN_GITHUB_WEBHOOK_SECRET_FILE` | Mounted webhook secret |
| `INFRACAIRN_GITHUB_BINDINGS_FILE` | Operator-owned JSON file containing the module bindings |

[GitHub App registration](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app) · [Webhook signature validation](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries)

## Bind a monorepo module

Create the destination namespace in the registry first. This example maps tags
like `network/v1.4.0` to `platform/network/aws` version `1.4.0`, using
`modules/network` as the root of the delivered ZIP. Use `module_path: "."` to
ship the repository root. Add a binding per destination module.

```json
[
  {
    "installation_id": 176503,
    "repository_id": 9182046,
    "repository": "your-org/infra-modules",
    "tag_prefix": "network/v",
    "module_path": "modules/network",
    "namespace": "platform",
    "name": "network",
    "system": "aws"
  }
]
```

A private repository can feed a public registry namespace. Check the
destination namespace and the selected subtree before tagging. Files tracked
inside that subtree are eligible for delivery after approval, while other
monorepo directories are excluded. Keep local module dependencies within the
selected subtree. For dependencies that cross that boundary, package the
intended layout in CI and publish it with the InfraCairn CLI.

Protect release tags with a repository ruleset that restricts who can create,
update or delete them. The integration accepts newly created tag refs whose
version is a complete SemVer without a build suffix. Annotated and lightweight
tags are supported. GitHub may omit push events when more than three tags are
pushed at once. Push release tags individually.

```sh
git tag -a network/v1.4.0 -m 'Network module 1.4.0'
git push origin refs/tags/network/v1.4.0
```

[GitHub push event and tag delivery limits](https://docs.github.com/en/webhooks/webhook-events-and-payloads#push) · [GitHub rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets)

## Follow the release

A signed delivery can return `202` and a list of job IDs. This means the
request was durably queued. An instance administrator can inspect recent jobs
at `GET /api/v1/vcs/jobs` and retrieve one by ID at
`GET /api/v1/vcs/jobs/{id}`. These endpoints use normal registry
authentication. The list returns the latest 50 receipts.

| Job state | Meaning |
| --- | --- |
| `queued` | The delivery has been recorded. A reason on a queued job describes the most recent retryable failure. |
| `working` | A worker holds the job lease. Commit, release ID and manifest hash appear once the verified artifact is durable. |
| `staged` | The catalog contains the exact manifest from the job. Inspect the release separately for its current approval and delivery state. |
| `failed` | The reason identifies a terminal result such as installation authorization change, tag change, an incompatible module layout, namespace unavailability or immutable coordinate conflict. |

Use the returned release ID to inspect the candidate and, when authorized,
approve it under its namespace policy.

```sh
infracairn show "$RELEASE_ID"
infracairn promote --reason 'Verified the release and its required evidence' "$RELEASE_ID"
```

GitHub's delivery ID helps locate the event on GitHub. InfraCairn deduplicates
jobs by the exact binding, tag and observed source identity, so re-sending a
delivery cannot create another stage. If a worker stops after the catalog
commits, its next lease first reads the expected manifest from the catalog. An
existing coordinate with different verified content reports a conflict. An
operator may revoke the resulting release through the ordinary lifecycle.

## Operate and recover

Jobs share the registry catalog database and use the configured blob backend.
The queue accepts up to 1,024 pending jobs. Each worker job has a 90-second
execution window and a three-minute lease. Transient processing errors back
off for at most five attempts. A job that ran out of leases after recording its
verified manifest gets one final catalog readback. Terminal receipts are
pruned after 90 days. The catalog retains immutable releases and audit events
independently.

The worker holds temporary source archives in the private `github-app`
subdirectory of the configured upload directory. A completed attempt removes
its temporary files. After a process interruption, a running worker clears
its abandoned scratch directories after 24 hours.

The ingress accepts signed JSON up to 8 MiB. Source ZIPs are bounded to 128 MiB
and 32,768 entries with a central directory of at most 16 MiB. The selected
files can expand to 112 MiB, and the published ZIP follows the registry's
standard 4,096-entry limit. Workers make no source checkout, use no Git hooks and run no
Terraform code. They request an installation token for only the bound numeric
repository and `contents: read`, confirm the live repository identity,
resolve the live tag against the signed push and request an archive by the
resulting commit SHA. A separate request follows the private archive location
only on `codeload.github.com`, with no API credential attached. In the
recorded module contract, source commit and artifact digest describe the
GitHub-generated archive transformation. Commit and tag signature enforcement
is a repository policy.

Check installation access and the exact names and IDs if ownership changes.
After changing a binding, update all registry instances. Existing pending jobs
are tied to the old binding and report `github_binding_changed`. Refrain from
moving a published tag to change existing bytes. Correct a genuinely new
version through the usual approval flow. A sealed recovery catalog stops
GitHub job processing and rejects GitHub configuration on a recovery server.

GitHub does not automatically redeliver failed webhooks. If no `202` was
recorded, use the app's Recent Deliveries screen to redeliver after checking
the endpoint and queue. A `204` means the event was ignored. The same signed
delivery remains idempotent after a terminal response. If the original
candidate needs remediation after a terminal failure, inspect the stored
reason and use the authorized CLI publication path with the verified exact
source. Generic CI publication also supports signed providers and forges
without a native webhook adapter.

[Scoped installation tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app) · [Git refs](https://docs.github.com/en/rest/git/refs#get-a-reference) · [Private ZIP archives](https://docs.github.com/en/rest/repos/contents#download-a-repository-archive-zip) · [Redelivery](https://docs.github.com/en/webhooks/testing-and-troubleshooting-webhooks/redelivering-webhooks)
