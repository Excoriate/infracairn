# Change impact

| Changed surface | Direct consumer and decision |
|---|---|
| Native protocol, release visibility, or artifact bytes | Match `internal/httpapi/server.go` and native socket behavior to `integration/README.md`. Where an admission/revocation invariant shifts, review the formal obligation and controls. |
| Catalog migration, storage, or offline recovery | Check `internal/catalog/recovery.go`, `internal/bundle/transfer.go`, and the active deployment/backup runbooks. Test old state, attempted substitution and exact bytes served. |
| CLI or browser result | Update the matching example or usage reference, and exercise the real CLI or live browser journey. |
| Just, Go, Node, deploy, or releases | Check every invocation by CI, loader, scripted fixture, and contributor docs. Inspect the matching paths in `.github/workflows/ci.yml`, `Dockerfile`, and `release/`. |
| Harness rule or runtime | Change the one canonical rule or pointer owner followed by generated wrappers and the relevant validation. Update the scoped lesson only for an observed recurrence. |
