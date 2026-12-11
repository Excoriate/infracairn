# Network module upgrade review

## Scenario

A consumer asked whether an existing caller can upgrade the private module
platform/network/aws from 1.0.0 to 2.0.0. The comparison used an isolated
InfraCairn registry with SQLite and filesystem storage and an ordinary reader.
The fixture builder used an operator identity separately to promote test data.

## Observed comparison

### Planted defect

Version 2.0.0 removes the default for the input `var.subnet`.

| Release | Registry release ID | Module archive SHA-256 |
| --- | --- | --- |
| 1.0.0 | 02c8b518e96732f1a12b62493a5f6f97b466fd8d07468c5ff702f189cdcf73a1 | 7c5ecfc299ffa1d6b3165c82ba5e9d96af05e58383a0f0638b7f8daf893032ad |
| 2.0.0 | 02fe685b15fb57cd0aab04abd6dd0af9e2ab7a83a82dcb00fc0d93508043708d | 89b777040be176ecfab1be50e0b1d7a733e7885996fc75a390212f11183df974 |

The CLI returned one breaking change, `input.required` on `var.subnet`, with
the message “The input no longer has a default.” It returned no consumer
evidence visible to this reader for 2.0.0. Publication exposed the same archive
bytes the fixture staged.

## Finding and handoff

A caller that omitted `subnet` must supply it before selecting 2.0.0. A caller
that already provides `subnet` has cleared this specific interface concern.
Check that call site and its locked provider set and run the responsible team's
upgrade rehearsal before reporting compatibility for an existing deployment.
The static comparison and active state do not tell us how that deployment will
plan.

## Ambiguous publication control

A local test relay forwarded the stage for 2.0.0 once and closed the response
after the registry accepted it. The CLI returned exit 6 with
`operation_outcome: unknown` and a readback ID. An operator read against the
authoritative origin found the same coordinate, archive digest and candidate
state. No retried write produced that result. The ordinary reader received the
same scoped response for this candidate and an unrelated nonexistent ID.
