# Rehearse an upgrade against existing state

Run the opt-in fixture with Python 3.11 or later and a local Linux Docker
engine that can run Linux amd64 containers.

```sh
python3 -B integration/upgrade/linux.py
```

Preparation verifies the pinned upstream archives for Terraform 1.17.3 and
OpenTofu 1.13.11 and builds the registry from this checkout. The fixture runs
as an unprivileged user in a read-only container with Docker network mode
`none`. The real HTTPS registry and both stock CLIs communicate over
loopback. Source packages, authorization, a disposable CA and the evidence
key are generated in scratch. The container has no cloud credentials.

## What the fixture distinguishes

1. Publish baseline `1.0.0` and stage candidate `1.1.0` in a private namespace.
   Read both native download paths and verify the fetched ZIPs against the
   submitted bytes. Both stock engines check their selected module version
   and installed source.
2. Apply only the disposable baseline. An unchanged plan against that state
   contains `no-op`. A separate empty workdir using the exact candidate plans
   one creation and stays without state.
3. Switch the existing-state workdir to the exact candidate. Its updated
   `triggers_replace` value causes both engines to plan `delete` then
   `create` at `module.network.terraform_data.fixture`. The fixture reads
   that change from `show -json` and checks the replacement path and both
   markers. It never applies a candidate plan and verifies the baseline
   state bytes stay identical.
4. Sign an allowlisted `stateful` result for each engine's exact fixture,
   candidate and observed digest, prior archive, dependency lock, workflow,
   engine version and target. The test's criterion is zero replacements, so
   the measured upgrade produces a signed `fail` for both engines. There are
   no external providers. The preserved fixture lock records that boundary.

The registry refuses a result changed from `fail` to `pass` after signing.
It also refuses freshly signed claims with a wrong candidate, prior archive,
observed archive, lock or fixture digest, target, engine version, or workflow. It accepts
each authentic failure once, treats identical replay as a no-op, blocks
promotion, and keeps normal installs on the baseline. This proves the
signature and policy bindings. The registry uses the enrolled collector's
signature as the authority for the truth of its report.

The fixture prints action categories and synthetic artifact digests. Raw
plans, raw state, temporary credentials and private keys stay in the
container's scratch directory. The runner removes its labeled container and
image on exit. Docker may keep base images and build cache.

[Terraform replacement trigger](https://developer.hashicorp.com/terraform/language/resources/terraform-data) · [OpenTofu replacement trigger](https://opentofu.org/docs/language/resources/tf-data/) · [OpenTofu plan JSON](https://opentofu.org/docs/v1.13/internals/json-format/)
