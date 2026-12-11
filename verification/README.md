# Formal verification

TLC 2.19 completed three bounded safety and boundary checks and reached three
feasibility witnesses. Twenty-six invalid variants failed for the declared
reason and six valid variants passed. The results apply to the model bounds in
[the law statements](laws.md). Runtime observations are recorded separately
below.

## Run the required suite

From the repository root, with Python 3.11+ and a Java runtime:

```sh
python3 verification/verify.py
```

The runner fetches the official v1.7.4 JAR and checks its SHA-256 before running.
For offline execution, supply the same verified bytes as an absolute
`TLA2TOOLS_JAR` path. TLC writes its temporary state outside the source tree.
The suite checks the [obligations](obligations.toml) and the predeclared
[invalid and valid variants](controls.toml). Missing, extra or changed verified
inputs fail the input lock. Each verified obligation must retain both a bad
variant the checker rejects and a valid variant it accepts.

| Obligation | Result and evidence | Executed bound |
| --- | --- | --- |
| Release ledger | Satisfied, finite-model-complete | One coordinate, two competing digests, eleven report variants, two policy epochs. 2,184 distinct states, 38,641 generated, no queued states, search depth 13. |
| Release boundary | Satisfied, finite-model-complete | Same graph, separately checked exact report, preview, and policy-at-commit boundaries. 2,184 distinct states, 38,641 generated, no queued states, search depth 13. |
| Release feasibility | Satisfied, finite-model-trace | Ten-state witness from an empty coordinate through publication, a policy advance, issuance of a gateway ticket, a competing candidate, and quarantine. |
| Offline snapshot | Satisfied, finite-model-complete | Three required objects, four checkpoint epochs, eight clock values, one recipient and one held ticket. 11,481 distinct states, 134,043 generated, no queued states, search depth 30. |
| Restore feasibility | Satisfied, finite-model-trace | Eighteen states from an empty origin to an offline redemption under checkpoint two, after the next checkpoint has revoked the provider upstream but has yet to reach the recipient. |
| Offline refusal feasibility | Satisfied, finite-model-trace | Twenty-six states through a successful restore and ticket issue, refusal of mint and redemption at the exact age limit, then refusal of the held ticket under a fresh lease that omitted an already-installed denial. |

Observed locally on 11 December 2026 using OpenJDK 19.0.1 and the pinned
v1.7.4 JAR. The repository command needs no installed skill package.
[TLA+ v1.7.4 release](https://github.com/tlaplus/tlaplus/releases/tag/v1.7.4)

An independent scratch check removed the guard against an already committed
coordinate. A weaker assertion that the coordinate held just one current value
still passed exhaustive model checking. The exact publication-history assertion
detects the rewrite at state nine. Separate negative runs also observed refusal
of a changed configuration under an old input lock and refusal of a JAR with
different bytes.

A second control replaces the active policy epoch with the evidence epoch in
both the approval and recorded authorization. The old checks accepted that
variant. The release-boundary check now rejects it against a separate observation
of the policy epoch at the actual publication transition. Later policy changes
remain valid after a correct publication.

## What qualifies the implementation

| Dependency | Failure if false | Current evidence and remaining check |
| --- | --- | --- |
| Coordinate writes are atomic across actual writers | Two distinct blobs can exist under the same release version. A timeout/retry can overwrite the first visible choice. | Model history variable reveals a wrong activation. The catalog SQL shown during this pass enforced uniqueness at staging, earlier than the model’s deliberately permissive competing-candidate state. Replay competing requests through production writers, including restore, on each supported database and confirm both sides of the conflict. |
| Consumer evidence is bound to the policy and bytes | A receipt for an untrusted workflow, engine or lock can promote an untested artifact. | The model rejects wrong fields and policy epochs. The [catalog test](../internal/catalog/policy_test.go) accepts a signed report, changes the policy, refuses promotion with the old report, and then promotes the same bytes with a qualifying report. That runtime check covers this fixture, and the formal model retains its stated bounds. |
| Byte durability precedes metadata activation | A catalog can approve an object that was never readable or was discarded by staging cleanup. | Model separates blob creation and activation. Exercise interruption between real object write, verification and SQL commit on filesystem, S3 and Azure. Confirm a fresh consumer resolves the committed bytes after interruption and cleanup. |
| Catalog and artifact routes enforce matching access | Preview leaks through search, discovery or download. A held ticket overrides a revocation. | Model covers its catalog and mediated gateway decisions. Exercise anonymous, ordinary and preview requests against actual listing, search and download routes. Revoke a visible release and retry a held gateway token. Direct object-store links, existing streams and downloaded binaries have separate boundaries. |
| Recovery verifies the declared dependency closure | An omitted child, mismatched digest, or missing provider package appears usable. | The model starts with three known objects. The [bundle verifier](../internal/bundle/transfer.go) authenticates the manifest against an independent pin and reads all artifact bytes. The local bundle tests observed rejection of future, expired, wrong-pin and below-floor checkpoints. Stock client selection and real object verification are separate release evidence. |
| Recovery delivers only within the installed lease | A stale projection can mint new tickets or redeem a held ticket after cutoff expiry or pin replacement. | [Catalog lease checks](../internal/catalog/recovery.go#L138) enforce lineage, exact pin, minimum epoch, cutoff, signed expiry and maximum age. The [HTTP guard](../internal/httpapi/recovery.go) rechecks successful metadata responses, and the [artifact handler](../internal/httpapi/native.go#L293) rechecks after opening the object and before serving it. The [HTTP fixture](../internal/httpapi/recovery_test.go) served exact bytes and observed refusal on the native metadata route, a previously issued ticket, catalog and readiness with missing, wrong or expired trust. It changes the configured age limit to simulate expiry. |
| Installed policy survives normal restart and later activation | An older signed bundle lowers the floor or a later import omits a previous denial. | [Recovery activation](../internal/catalog/recovery.go#L228) binds the durable projection, epoch, cutoff and denial inserts in one transaction. The [catalog tests](../internal/catalog/recovery_test.go) observed floor and lease persistence across SQLite restart, refusal of an older epoch, and refusal to reactivate an ID after a later transfer omitted its denial. The model installs that fourth lease with the denied ID outside the allowed projection. The concrete importer rejects a transfer that tries to include the denied ID. |

The snapshot law begins with an operator-provided trusted pin and a monotonic
receiver clock. The current service uses configured trust and the host clock.
Physical loss or rollback of the catalog, trust material, or host time needs an
independently protected floor and clock. The last policy check and HTTP response
are separate operations, so the model's atomic serving transition does not
qualify the check-to-response race or interruption of an already-started stream.
No full trace correspondence, shipping artifact identity, or deadline guarantee
has been established. The trusted base includes the pinned TLC bytes, Java,
the runnable suite and the modeled operations.

## Updating the law

Review changes to the law, configuration, correspondence and negative controls
as one concern. When the installed skill is available, regenerate its proposed
`laws.lock` with `fv.py lock` from the repository root after editing
law inputs. Then regenerate the portable raw-input lock with
`python3 verification/verify.py --lock-inputs` and rerun the documented suite.
Both lock operations record proposed changes for review. A passing run on a
changed law does not establish that the previously reviewed behavior survived.
