# Skill verification receipts

## Observed end-to-end CLI boundary

| Scenario | Outcome | Observation |
| --- | --- | --- |
| S-1 Breaking and clean module controls | PASS | Breaking release returned `input.required` for `var.subnet`. The clean patch had zero changes. |
| S-2 Lost stage response | PASS | The exact readback matched the archive digest and `candidate` state after one forwarded write. |
| S-3 Preview and private visibility | PASS | Exact preview read succeeded. Approval failed. The ordinary reader received the same scoped failure for the hidden and absent releases. |
| S-4 Repository-local discovery regression | PASS | The Codex app server discovered the skill and stopped after removal of only the copied `SKILL.md`. |
| S-5 Independent reasoning regression | DEFERRED | No blinded model comparison has been executed. |
| S-6 Scoped recorded evidence | PASS | Terraform 1.14.6 validated the exact fixture. Preview submission was scoped to its exact candidate. The ordinary reader still saw an empty evidence array. |
| S-7 Authorized revocation | PASS | Operator show returned `revoked` and one matching namespace audit event. Reader show returned the same scoped failure as the absent release. |

```bash
python3 skills/infracairn/tests/test_workflow.py build/infracairn
python3 skills/infracairn/tests/test_workflow.py build/infracairn --terraform /opt/homebrew/bin/terraform
python3 skills/infracairn/tests/test_codex_discovery.py
```

Quality-delta: Product-level checks distinguish a committed unknown outcome from failure and a clean interface from a breaking change. Independent model uplift remains unmeasured.

`python3 skills/infracairn/tests/test_workflow.py build/infracairn` built the
fixture around a local working registry with disposable storage and a real
InfraCairn CLI process. The owner staged and approved exact releases. An
ordinary reader received identical public failure fields for a hidden
candidate and for an absent release. A preview credential could inspect its
exact candidate and the registry refused its attempt to approve it. The
compatible control reported zero static changes. The breaking comparison
reported `input.required` on `var.subnet` with no matched consumer evidence in
the show response.

A local relay forwarded one stage request, observed the upstream success and
closed the connection before delivering a response. The actual CLI exited 6
with `operation_outcome` equal to `unknown`. A direct authorized read at the
original registry matched the expected ID, archive digest and `candidate`
state. The fixture fails if the relay received a second request or the CLI
exposed an issued token.

The optional Terraform test ran local `validate` on the exact candidate ZIP's
HCL, under Terraform 1.14.6 with no provider dependencies. Preview identity
submitted the result for its candidate and was refused submission for a
different release. The evidence remained invisible to the ordinary reader.
The validation applies to the fixture and establishes no compatibility for
existing state or other configurations.

## Observed skill discovery

`python3 skills/infracairn/tests/test_codex_discovery.py` queried the real Codex
0.177.0 app server through `skills/list`. It found the live checkout's
repository-local skill and verified the resolved canonical source and display
name. It also found the isolation fixture's copy, then stopped finding that
entry when the fixture removed only the copied `SKILL.md`.

## Evidence limits

The host probe covers discovery and metadata. The CLI probe covers the product
operations that the skill calls. An independent model run of the skill and an
unaided comparison on held-out prompts are still pending. The [five evaluation
cases](../evals/evals.json) declare acceptance conditions for that comparison.
