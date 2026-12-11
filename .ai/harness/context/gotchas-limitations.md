# Known gotchas

- **Linux narrow viewport.** The provider schema grid could overflow at 320px even when the
  developer browser looked correct. Exercise the narrow browser journey and inspect child
  `min-width` handling in `web/src/styles.css` and the schema view.
- **Demo process ownership.** A signal can arrive while a child process is being created.
  The demo owns the child and temporary directory through `registry_process` in
  `demo/run.py`; keep the deterministic witness in `demo/test_run.py`.
- **Old-state upgrade.** Fresh initialization does not demonstrate upgrade behavior for
  an existing state. Use `integration/upgrade/linux.py` when an interface/state move changes.
- **Core shipment.** The model and local container smoke have explicit boundaries.
  Live cloud identity, hosted forge behavior and stable release readiness need their own evidence.
  See `verification/README.md`, `RELEASE.md` and `release/support-matrix.json`.
- **Local/example scope.** Clear ambient registry credentials for public example reads.
  Verify the repository's seeded module and release before reporting a comparison from it.
- **Policy authority in model actions.** When checking a signed receipt after a policy
  change, compare the receipt with the current policy. A predicate can be correct while
  its caller compares the receipt to itself. Use the independent promotion guard case and
  the policy-change scenario in `internal/catalog/policy_test.go`.
