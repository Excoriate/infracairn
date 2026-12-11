# Publish a candidate from CI

Use the CI issuer’s short-lived workload token to stage a release. Keep registry approval in the namespace’s existing review and evidence workflow.

## Set up workload trust

Configure `INFRACAIRN_IDENTITY_FILE` on the registry server. Set the exact HTTPS issuer and workload audience. Create a publisher binding for the target namespace and the signed claims that identify the authorized job. A generic issuer needs an exact `sub` claim. Add project, workflow, and ref claims when the issuer provides stable values. GitHub and GitLab have additional required claims. [InfraCairn identity policy](../internal/identity/README.md)

Use a dedicated workload credential for publication. Set up any evidence workflow with its own authorized profile and candidate scope. Use the existing approval workflow after the candidate and evidence are available.

## Carry the artifact through the job

1. Build or package the artifact at the intended commit. Record its filename, SHA-256, and size in the release manifest. A module manifest also identifies its namespace, name, system and exact version. A provider manifest records its platform archives, signed checksum file and signing key. Carry the original bytes from the build job to publication.
2. Obtain an ID token for the configured registry audience. With tracing disabled and `umask 077`, put the issuer token in a mode-0600 file in a private temporary directory outside the checkout. Choose a new path in that directory for the registry token. Delete both files when the job ends and leave the directory out of CI artifacts and caches.
3. Exchange the workload token and confirm the registry returned the intended publisher identity and namespace.

   ```sh
   infracairn --url "$INFRACAIRN_URL" auth workload \
     --subject-token-file "$ISSUER_TOKEN_FILE" --out "$REGISTRY_TOKEN_FILE"
   infracairn --url "$INFRACAIRN_URL" --token-file "$REGISTRY_TOKEN_FILE" whoami
   ```

4. Verify the archive digest against the manifest and stage the release. Save the returned release ID and manifest digest, then read the release back. Compare its coordinate, source commit, artifact digests, and manifest digest with the intended publication. A successful response for an already active release describes its current state. Confirm `candidate` before recording a new candidate receipt.

   ```sh
   infracairn --url "$INFRACAIRN_URL" --token-file "$REGISTRY_TOKEN_FILE" publish \
     --manifest "$MANIFEST_FILE" --artifact-dir "$ARTIFACT_DIR" > staged.json
   RELEASE_ID=$(jq -er '.id' staged.json)
   infracairn --url "$INFRACAIRN_URL" --token-file "$REGISTRY_TOKEN_FILE" show "$RELEASE_ID"
   ```

If publication returns `operation_outcome: unknown`, use the release ID in the CLI’s recovery message to run `show` with an authorized credential. Reconcile the current state and digests before deciding whether another publication attempt is appropriate. A content conflict is a reason to compare the original bytes and version. Keep automatic retries off for publication jobs.

## GitLab protected refs

The [GitLab workflow](../examples/ci/gitlab.yml) packages one committed module, transfers its archive and manifest to the publisher job, and emits `ci-output/publication.json` after readback matches. It has two routes. In GitLab, open **Run pipeline** for protected `main` and supply a new exact `INFRACAIRN_RELEASE_VERSION`, or push the exact protected tag `v1.2.3`. The branch uses the `web` pipeline source and the tag uses `push`. [GitLab job rules](https://docs.gitlab.com/ci/jobs/job_rules/)

Use GitLab 18.4 or newer for the required job project and namespace IDs. Keep the top-level CI definition in the publishing project so GitLab supplies `ci_config_ref_uri`. Match its signed value exactly, including the project path, the double slash before the configuration file, and the final branch or tag ref. Protect both refs and use an isolated runner tagged `infracairn-protected` with Git, jq, coreutils and a verified InfraCairn binary on its PATH. Keep GitLab debug tracing disabled for these jobs. [GitLab ID token claims](https://docs.gitlab.com/ci/secrets/id_token_authentication/), [GitLab protected runners](https://docs.gitlab.com/ci/runners/configure_runners/)

For this example, the GitLab project is `example/infra` with job project ID `4928` and job namespace ID `401`. Replace the issuer, audience, IDs, project path, workflow name and registry namespace with your values. Set `INFRACAIRN_MODULE_DIR` to a directory with its own module root. The YAML can serve as the top-level configuration or be included locally from a top-level file in the same project. Keep the audience in the binding identical to the job’s `id_tokens.aud` value. Add one exact tag binding and matching job rule for each additional allowed tag. [GitLab `id_tokens`](https://docs.gitlab.com/ci/yaml/#id_tokens)

```json
{
  "workloads": [
    {
      "kind": "gitlab",
      "issuer": "https://gitlab.example.test",
      "audience": "https://registry.example.test/ci",
      "max_session_seconds": 300,
      "bindings": [
        {
          "id": "network-main",
          "actor": "GitLab network module publisher",
          "claims": {
            "job_project_id": "4928",
            "job_namespace_id": "401",
            "ref_path": "refs/heads/main",
            "ref_protected": "true",
            "ci_config_ref_uri": "gitlab.example.test/example/infra//.gitlab-ci.yml@refs/heads/main",
            "pipeline_source": "web"
          },
          "roles": ["publisher"],
          "namespaces": ["networking"]
        },
        {
          "id": "network-v1-2-3",
          "actor": "GitLab network module publisher",
          "claims": {
            "job_project_id": "4928",
            "job_namespace_id": "401",
            "ref_path": "refs/tags/v1.2.3",
            "ref_protected": "true",
            "ci_config_ref_uri": "gitlab.example.test/example/infra//.gitlab-ci.yml@refs/tags/v1.2.3",
            "pipeline_source": "push"
          },
          "roles": ["publisher"],
          "namespaces": ["networking"]
        }
      ]
    }
  ]
}
```

The local identity tests exercise signed GitLab-shaped workload claims through a TLS fixture. Hosted enrollment, runner configuration, and GitLab-issued tokens require a check in your own project.
