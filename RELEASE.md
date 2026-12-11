# Release policy

InfraCairn release evidence must refer to the exact commit and artifacts that will ship. Record proposed support and untested behavior explicitly during development.

## Gates for a stable release

1. **User behavior.** Trace the promised capabilities to passing tests against the release candidate. Exercise both supported Terraform and OpenTofu clients, native module and provider installation, mirror resolution, and failure cases with empty caches.
2. **Self-hosting.** Run each advertised deployment and storage profile from a clean environment. Rehearse authorization, health and readiness, upgrade, backup, restore, and a disconnected install of a complete approved dependency set. Cloud adapter tests must exercise the stated backend and identity boundary before it is advertised as supported.
3. **Registry integrity.** Verify approval evidence stays bound to the exact served artifact, concurrent publication preserves admitted digests, and clients cannot see or install content outside their authorization. Close every known defect in the advertised release scope.
4. **Formal evidence.** Run the required laws and their controls on the release revision. Record the checked bounds, implementation correspondence, and remaining assumptions. Keep the model result and the product test result distinct.
5. **Web experience.** Review rendered catalog, version, compare, publication, and operator journeys at desktop and mobile widths. Verify keyboard interaction, screen-reader semantics, reduced motion, and relevant failure or empty states.
6. **Developer and agent experience.** Follow the README from a clean checkout. Exercise the CLI and the shipped skill with scoped credentials, an expected rejection, and an ambiguous write. Verify that every product screenshot and video clip comes from the actual application and that the captions identify the workflow and fixture data.
7. **Distribution.** Derive checksums and provenance from the release artifacts, include required license notices, and install or start the actual binary or image on each advertised target. Perform validation before publishing and independently verify the published digests afterward.

## GitHub release controls

The verification workflow covers pull requests and pushes to the default branch. Confirm the stable check and its GitHub Actions producer on the live repository before making it mandatory. Keep permissions at the job boundary, and keep publication credentials out of verification jobs.

Publication requires an intentionally invoked release path tied to the exact revision and accepted artifacts. Consult the current [GitHub event and token rules](https://docs.github.com/en/actions/how-tos/writing-workflows/choosing-when-your-workflow-runs/triggering-a-workflow) if a release or tag is expected to start another workflow.

The [release artifact guide](docs/release-artifacts.md) describes the candidate
layout, signature verification, support profiles, and evidence needed before
publication. The qualification command binds every required result to the
candidate and refuses omitted, expired, or failed evidence.
