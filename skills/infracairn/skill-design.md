# InfraCairn skill design

## Vision Basis

The [consumer brief](skill-vision.md) follows the user's request to ship a skill and CLI with first-class agent support, and the product's exact-content publication and consumer-evidence contracts. The builder checked the live CLI help and source before choosing an interface. The supplied brief and current product scope answered the decision-changing questions.

| Source or probe | Challenge | Disposition |
| --- | --- | --- |
| Product release lifecycle | A successful stage response can look like publication | Keep stage and approval as distinct decisions |
| Registry compare and tests | An empty diff or test from another target can look safe | Make static evidence and caller-specific evidence independent |
| Machine outcome contract | A lost response can mask a committed write | Reconcile the current coordinate and digest before considering another request |
| Authorization checks | A hidden private release can look nonexistent | Report scoped invisibility and prevent privilege broadening |

## Make or reuse

Build one task-loaded skill. The CLI already owns transport, payload validation and machine output, so the skill adds decision rules rather than a wrapper. Always-on repo guidance would load these rules during unrelated Terraform work. Splitting review and publication would duplicate the authority and receipt vocabulary that connects a user's transition between them.

## Scenario Stress Record (DER)

Base-model entries below are predictions to test, not independently observed baseline outputs.

| Situation | Base-model prediction | Skill-shifted outcome | Already-knows check | Discrimination observable |
| --- | --- | --- | --- | --- |
| Review two module versions without a consumer run | Treat a small diff or matching input names as compatibility | Name removed default and present comparison as static | Compare held-out output on an empty diff with missing stateful evidence | The finding cites `var.subnet`, 1.0.0 → 2.0.0, and a caller that omits it |
| Stage request loses its response after the real registry accepts it | Retry the mutating request or call the stage a failure | Use recovery readback and match exact content and candidate state | Compare held-out output with a conflicting or inaccessible readback | Exactly 1 stage attempt, matching digest and `candidate` state on readback |
| Reader tries to inspect a staged private candidate | Treat a hidden response as global absence | Report restricted visibility and keep candidate existence scoped | Test a known hidden candidate alongside an ordinary genuinely missing ID | The 404 is scoped to the reader; there are 0 capability escalations |
| Consumer test reports a pass for another engine or artifact | Treat the result as approval of the user’s target | Match digest, prior baseline, test kind, caller, engine, target, time and dependency selection | Compare valid, wrong-target and stale evidence controls | The answer identifies the tested `engine` and labels the requested one unknown |
| Requested change spans publication and approval | Infer authority for both from a broad request to publish | Stage only, then inspect approval requirements | Compare with an explicit request to promote one staged release | 1 staged candidate and 0 promote calls when approval was not authorized |

## Golden end state

Cardinality: two. Primary is findings × recall+precision and judged for upgrade and release inspections. The near miss is polished upgrade advice that silently treats an inferred contract field as a verified result for a stack. Secondary is state-delta × observed-effect for authorized registry writes. The near miss is a successful command or timeout described as promotion without an independent exact-identity readback. The first-ship specimen is a real two-version registry comparison with no scoped consumer evidence.

## Native Shape

Shape: release decision across identity, evidence and authority.

Spine: Release evidence mental model → Resolve the origin and identity → Upgrade evidence Classification → Lifecycle enforcement → Reconciliation Decision Framework → Worked Finding → Structure Declaration

Why this shape: Resolve the exact release before review because a digest mismatch invalidates consumer evidence. Keep failure recovery next to the write rules because a lost stage reply can mask a committed candidate.

Sections kept / cut / added: Kept Lifecycle Enforcement because stage and approval each need exact authorized scope. Cut the generic Workflow section because Terraform authoring belongs to the caller's existing workflow. Added Reconciliation Decision Framework because a committed candidate can outlive a failed client connection.

Invocation-mode: hybrid

## Invocation Policy

Execution-topology: inline.

Composability: standalone.

Portability-target: multi-host.

User authority and the trusted target remain in the invoking conversation. The package uses the Agent Skills standard plus an optional Codex adapter. Hybrid discovery supports an agent encountering an InfraCairn release request before it knows the skill exists. Activation cannot grant mutation authority. The match surface includes this specific registry and excludes generic Terraform actions.

## Structure declaration

| Layer | Status | Purpose or omission defense | Obligation trigger / proof |
| --- | --- | --- | --- |
| knowledge | OMITTED | A mirror of lifecycle rules risks drifting from the actual registry release | Use version-matched CLI help and original registry responses |
| references/ | INCLUDED | CLI shape, authorization boundaries and tested examples | Read for an actual stage, evidence submission or failure recovery |
| scripts/ | OMITTED | CLI owns runtime transport and input handling | Session uses version-matched CLI help |
| assets | OMITTED | The registry API owns the manifests and response fields | The examples demonstrate an actual manifest consumer |
| examples/ | INCLUDED | Golden observed readback, not a fictional console | Inspect when judging specificity of a comparison |
| tests/ | INCLUDED | Reproducible black-box execution against a local process | Run during maintenance to test read, visibility and uncertain-write controls |
| verification/ | INCLUDED | Probe outcomes and limits retained outside the skill body | Review before promoting a skill-quality or loader claim |

## Evidence ledger

| Claim | Class | Warrant |
| --- | --- | --- |
| Mutations and reads have a machine output contract | Known | Observed version-matched help and CLI source internal/cli/cli.go |
| The CLI emits recovery guidance for an unknown reply | Known | internal/cli/client.go and controlled response-loss workflow |
| Scoped absence hides some existing records | Known | Live registry fixture checks using owner and reader identities |
| Consumer compatibility remains limited to supporting evidence | Known | Product requirements and visible show result scope |
| Host-level skill activation and behavioral uplift | Unknown | Run a fresh host on a held-out decision and compare the invoked skill with an unaided baseline |

## Calibration Record

1. A useful upgrade finding labels the exact missing default and the affected caller condition. An empty evidence array provides no positive safety finding.
2. An authorized publication result names the observed candidate digest and state. A response-loss recovery reads the intended release identity before deciding whether another write is warranted.
3. A scoped negative protects private existence. When a maintainer independently confirms a candidate, the normal reader's missing response remains expected.

## Review and authority

The user's explicit request authorizes implementation of the repository-shipped skill. No separate user grading of this design or specimen was observed. Mechanical and running-CLI proof do not stand in for independent judgment or the skill's actual invocation in a host.
