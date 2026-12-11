# Patterns in use

| Why it matters | Local anchors |
|---|---|
| Environment and dependency wiring sits at the command boundary. Pass storage, authorization, catalog, and policy into explicit owners. | `cmd/infracairn/serve.go`, `cmd/infracairn/storage_config.go`, `internal/httpapi/server.go` |
| Exact release state lives in transactional catalog operations. Delivery and restore consult what the catalog actually admitted. | `internal/catalog/lifecycle.go`, `internal/catalog/recovery.go`, `internal/httpapi/native.go` |
| Separate source-level reasoning from consuming or mutating state. Preserve interfaces and provenance at the package/ref boundary. | `internal/contracts/diff.go`, `internal/contracts/constraints.go`, `internal/bundle/transfer.go` |
| Qualifying a refusal requires proving the corresponding allowed operation. Test fixtures cover both and verify resulting state. | `internal/catalog/catalog_test.go`, `internal/bundle/bundle_test.go`, `web/tests/authenticated.spec.ts` |
| Browser route intent and pinned release identity survive ordinary navigation. Browser fixtures and authenticated live checks exercise different consumers. | `web/src/navigation.tsx`, `web/src/release.tsx`, `web/tests/fixture.spec.ts`, `web/tests/authenticated.spec.ts` |
| Align build/runtime checks with their declared consumers. Cross-package integration goes through the native Python fixture and pinned stock engines. | `integration/Dockerfile`, `integration/run.py`, `.github/workflows/ci.yml` |
