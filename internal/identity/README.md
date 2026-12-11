# OIDC identity boundary

InfraCairn validates federation against explicit HTTPS issuer and audience configuration. Trust bindings constrain the signed identity and give it locally configured repository roles. The verifier obtains keys through discovery at a configured origin. It checks the signature, exact issuer, audience, issuer-side clock claims, permitted key algorithm, and every required identity field before applying a grant.

The package handles trust validation and browser code exchange. The HTTP application owns the public routes, cookie confidentiality and lifetime, browser-bound challenge state, local capability signing, authorization decisions, and traffic limits. Unsupported configuration fails closed.

## Workload policy example

This fixture-shaped example binds a GitHub Actions workflow on one branch to one registry namespace. Copy the actual numeric IDs, branch, workflow ref, and audience from your verified configuration.

```json
{
  "workloads": [
    {
      "kind": "github",
      "issuer": "https://token.actions.githubusercontent.com",
      "audience": "https://registry.example.test/ci",
      "max_session_seconds": 300,
      "bindings": [
        {
          "id": "network-release",
          "actor": "Network module publisher",
          "claims": {
            "repository_id": "4928",
            "repository_owner_id": "401",
            "workflow_ref": "example/infra/.github/workflows/release.yml@refs/heads/main",
            "ref": "refs/heads/main",
            "event_name": "push"
          },
          "roles": ["publisher"],
          "namespaces": ["networking"]
        }
      ]
    }
  ]
}
```

- GitHub requires repository and owner IDs, workflow ref, source ref, and event type. Publisher events are `push`, `workflow_dispatch`, `release`, and `schedule` on explicit branch or tag refs. Pin `job_workflow_ref` or `workflow_sha` as additional exact claims where trusted deployment depends on their values. [GitHub claims reference](https://docs.github.com/en/actions/reference/security/oidc)
- GitLab requires `job_project_id`, `job_namespace_id`, `ref_path`, `ref_protected=true`, `ci_config_ref_uri`, and `pipeline_source`. Current job identity fields are available from GitLab 18.4. The authorized workflow must provide its top-level same-project pipeline definition. Protected branch and tag references require an allowed `push`, `web`, or `schedule` source. [GitLab ID token claims](https://docs.gitlab.com/ci/secrets/id_token_authentication/)
- A generic issuer needs an exact `sub` claim, plus any supporting signed attributes used by its trust policy. For all issuers, every configured claim must match. Canonical string, integer and boolean claim scalars correspond to their exact policy text. An array or null does not match.
- Workloads can read, publish, and submit evidence. Approval and administration remain human or explicitly operated local credentials. A preview or evidence binding needs the exact intended release IDs and policy profile names. Overlapping bindings are rejected during configuration.
- Local credential expiry is bounded by the source token, defaults to five minutes, and may be configured up to fifteen minutes. Source token replay is bounded by its expiry and the local identity lease. Changes to a binding's claims, scope, issuer, audience, or lifetime invalidate prior local tickets when the running service loads the updated configuration.

CI can exchange its issuer token with `infracairn auth workload --subject-token-file FILE --out NEW_FILE`.
The command saves the resulting access token to a new private file. Use it with
`infracairn --token-file NEW_FILE whoami` to confirm the effective identity and scope.

## Browser policy

Configure a browser client at the chosen issuer with the registry's exact HTTPS callback, an explicit session lifetime where needed, and exact `sub` bindings. The browser client ID and workload audience must differ for a shared issuer. Browser login uses authorization code, S256 PKCE, state and nonce. The backend exchanges the code using the configured client authentication method. Supply the client secret through protected service configuration for `client_secret_basic` or `client_secret_post`. The `none` mode is for an explicitly registered public client with S256 support. [OIDC authentication and validation](https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth) · [PKCE](https://www.rfc-editor.org/rfc/rfc7636)

An authorization challenge lasts five minutes. Carry it in protected browser-bound state, clear it on any callback, and derive the next authenticated session from the returned principal. The session defaults to thirty minutes and remains bounded by the source token. A browser receiving a cookie from cross-site OIDC return needs the challenge cookie to use `SameSite=Lax`, alongside `HttpOnly` and `Secure`. Keep the main session separate.

## Provider network boundary

Discovery, key refresh and token exchange use HTTPS. Redirects are disabled. The issuer's origin is approved by default. Configure additional `allowed_origins` only for known provider endpoints. The default `algorithms` value is `["RS256"]`; explicitly allowed asymmetric algorithms are validated against the key. An unknown key can refresh the issuer keyset. Cached verification keys expire after five minutes, and a fetch failure at that boundary refuses further exchange until keys can be retrieved. Already issued registry credentials obey their own local expiry and policy. Issuer outages, clock synchronization and exchange request limits belong in the operator's readiness and incident checks.

The package tests use owned TLS issuers, actual compact signed JWTs, rotating keys, and an authorization-code token endpoint fixture. They make no claim about hosted IdP provisioning or end-to-end issuance by specific vendor tenants.
