# Harness health

The installation uses the quiet profile. Registry-specific source routes and native
wrappers are emitted. Startup and mutation hooks are inactive. Product skill discovery
at `.agents/skills/infracairn` remains a separate existing entrypoint.

Static layout, route incidence, and exact wrapper bytes are checked separately from
runtime arrival. The installed registry snapshot retains historical version and digest
leases at portable probe locations. Treat a missing executable or changed digest as stale.
The registered client ceilings describe historical tests; they do not establish loading
or obedience in the current client session.

The verification surface records a local macOS isolated observation. For another host or
after changing source declarations, regenerate it with the installed skill, execute the
selected positive and negative checks in a disposable copy, and regenerate from the new
receipt. The repository's portable formal suite is runnable through `just verify`.

With the `codebase-harness` skill available, point `HARNESS_SKILL_DIR` at its installation
and run its validator from the repository root:

```sh
CODEBASE_HARNESS_AGENT_REGISTRY="$PWD/.ai/harness/agent-registry.tsv" \
  bash "$HARNESS_SKILL_DIR/scripts/validate-harness-completeness.sh" "$PWD"
```

The validator needs Python with PyYAML. If the local tool path or source fingerprint has
changed, produce a new verification receipt before treating the catalog's earlier
`discriminating` state as current.

The generated table compares literal command strings. Its CI drift marker can differ
from recipe parity when the observed command uses an explicit binary path and
`--justfile`. Check the actual invocation in [CI](../../.github/workflows/ci.yml).
