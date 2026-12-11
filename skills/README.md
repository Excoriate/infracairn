# InfraCairn for agents

The [InfraCairn skill](infracairn/SKILL.md) teaches agents to inspect an exact
Terraform or OpenTofu release, compare module interfaces, and reconcile a
registry write whose response was lost. It uses the official InfraCairn CLI
for both human and machine workflows.

Build or install the CLI that matches your registry, then choose its approved
origin and a scoped identity. Add the entire `infracairn/` directory using your
host's Agent Skills discovery route. For Codex, make the canonical directory
available at the project's `.agents/skills/infracairn/` path.
See [Agent Skills](https://agentskills.io/specification) and the
[Codex skills documentation](https://developers.openai.com/codex/skills/).

Try asking the agent to compare two exact versions of a named module, identify
which caller condition changed and say which upgrade claims the visible
evidence supports. An inspection request grants no approval or publication
authority. Use the organization's normal secret mechanism for a token and
keep the token out of prompts and logs.

From this repository, `make build-go` followed by
`python3 skills/infracairn/tests/test_workflow.py build/infracairn` runs the
end-to-end skill command fixture. It starts and stops an isolated local
registry, checks read visibility and compares two actual immutable uploads.
It also tests readback when the network drops a successful stage reply.
Pass `--terraform /path/to/terraform` to additionally validate the candidate's
actual HCL and check submission and visibility of the resulting scoped evidence.

With Codex installed, `python3 skills/infracairn/tests/test_codex_discovery.py`
checks that the Codex app server discovers the checkout's repository-local skill.
A scratch copy checks that removing its `SKILL.md` removes only that discovery result.
