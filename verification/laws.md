# Formal verification scope

The owner asked for explicit formal verification within a feature-complete,
self-hosted registry. These are candidate formalizations of the release
behaviors described in the linked research. Approval of exact law meaning
remains a repository review decision.

| Obligation | Meaning in the configured instance | Allowed boundary | Forbidden boundary | Durable source |
| --- | --- | --- | --- | --- |
| Release ledger | A single registry coordinate may publish one immutable digest. Preview requires a matching grant. Promotion binds to the durable artifact, exact evidence tuple, and policy epoch active at commit. New managed gateway reads after quarantine are denied. | Publish verified digest A and issue its tickets. A later policy change preserves the historical authorization. A runner previews staged digest B. Quarantine retains committed identity and prevents later gateway redemption. | A second digest takes over that coordinate, a normal query exposes B, a report for another lock or policy epoch authorizes promotion, or a previous ticket bypasses quarantine. | [Protocol and architecture](../.ai/research/03-protocol-and-architecture.md) · [Contract and storage](../.ai/research/07-module-contract-and-storage.md) |
| Release boundary | The modeled exact report passes. Each of the ten distinct report discrepancies fails. A pending candidate is readable by a scoped runner using its digest, never by an ordinary caller. | Current required profile, workflow, baseline, provider lock, engine, target, predicate, and both declared and fetched digests agree. | A different engine or previous epoch is treated as an equivalent report. | [Consumer evidence proposal](../.ai/research/07-module-contract-and-storage.md) |
| Offline snapshot | Sealing requires every declared object. Admission and newly served metadata or downloads require the independently pinned checkpoint, a complete local restore, a valid local lease, and enforcement of installed denials. Installed policy never moves backwards. | Under the latest locally pinned, eligible lease, the recipient can redeem a held ticket after an upstream change it has yet to learn. A later trusted checkpoint closes access to its denials even when the ticket predates it. | Admission from an incomplete restore, a mismatched pin, a lease before its cutoff or at either expiry boundary, an older installed floor, or a request that bypasses a committed denial. | [Product requirements](../.ai/PRD.md#98-disconnected-distribution) · [Offline policy review](../.ai/reviews/prd-challenge.md#ic-01--offline-freshness-needs-an-operator-visible-cutoff) |

## Bounds and exclusions

The release model has one coordinate, two competing symbolic digests, one
volatile selected candidate and one report slot. Eleven report variants exercise
one exact tuple and ten independent single-field changes. One profile, workflow,
platform and engine tuple is required for promotion. The model includes an epoch
advance, retries, selection replacement, interruption of staged work, ticket
issuance and quarantine. Blob creation is separate from atomic activation. The
first digest and policy epoch at publication are model-only history variables.
An independent transition observer reads the active epoch when the coordinate
first becomes published. The authorization recorded by activation must match
that observation. A policy change after publication does not rewrite it. The
activation action assumes a serializable compare-and-set on the coordinate.
Preview and gateway predicates describe new request decisions under current
registry state.

The snapshot model has one recipient, one export, a root module, a nested
module, one provider package, four authenticated checkpoint epochs, eight
integer clock values, and one held ticket. The target's exact trust pin changes
only when it receives a checkpoint. Advancing upstream policy leaves the target
state alone. Once disconnected, an operator can still transfer authenticated
policy out of band. That transfer can be older than the source's latest policy.

A lease is usable from its inclusive cutoff until the earlier of the exclusive
signed expiry and the exclusive operator maximum age. Checkpoint installation, admission, minting, and
redemption use the target's local lease at the modeled decision point. Checkpoint
one expires at its signed limit first. Checkpoint two reaches the operator age
limit first. A checkpoint may be published just before its own cutoff, so testing
only post-cutoff histories would hide a missing not-before guard. Checkpoint three
commits a provider denial. The fourth lease can omit that denial; the receiver
must retain it. Process restart clears volatile admission and keeps installed
policy, history, and any ticket held by the client.

The complete search checks the three required objects as an input to admission.
The first witness redeems a ticket minted under checkpoint two after the third
checkpoint becomes effective upstream, with the target still isolated and the
second lease open. The refusal witness attempts mint and redemption at the exact
age limit, imports the denial, replaces the lease, and refuses the held ticket
again. Neither trace has to consult the upstream epoch as an authorization input.
The current upstream epoch appears in the first trace's observation only.


The safety configurations use finite breadth-first TLC exploration with one worker,
no fairness, no state or action pruning, and deadlock checking disabled so
intentional quiescence is permitted. The witness runs look for specific reachable
behaviors and stop on the matching trace. These runs establish no deadline or
progress guarantee.

Real persistence and transaction isolation, object-store byte integrity,
cross-process authorization propagation, cryptography, identity details,
multiple coordinates and tenant mappings, transport delay, trust-anchor freshness, clock skew and rollback, restoring an
old database image without an external floor, and races across HTTP and SQL
are outside these bounds. Already-completed reads, client caches
and direct object-store presigned URLs have separate revocation contracts.
The trusted base includes the pinned TLC JAR, Java runtime and executable
interpreter, manifest, model, observation boundary and native result parser.
The bounded model and the product observations have separate claims. The current
source mapping and its runtime limits are in [implementation evidence](README.md#what-qualifies-the-implementation).

## Expected negative controls

The controls preserve invariant predicates and change modeled actions or read
paths. Uniqueness alone would accept a rewrite so long as the coordinate still
has one entry, the first-publication variable exposes the rewrite. Checking that
a report exists would accept a wrong lock, the full release evidence comparison
exposes it. Testing only the first-seen public token would miss redemption after
quarantine; this model keeps the ticket through that transition. Checking only
that some objects were recovered would let a missing nested module pass; the
full closure expression and intentionally incomplete restore discriminate it.

Matching recorded approval to its own evidence would also allow an activation
to copy the wrong epoch into both values. The control substitutes the receipt's
epoch into the approval and recorded policy. The transition observer exposes
the mismatch using the policy that was active when the coordinate first
became published. A reachable witness preserves a valid publication across a
subsequent policy advance.

The snapshot controls remove checkpoint knowledge, cutoff, signed expiry,
maximum age, installed-floor persistence, and denial guards individually. The
partition witness also fails if redemption consults the current upstream epoch.
The refusal witness fails if the held ticket can bypass a committed denial.
Requiring artifact restoration inside the isolated environment is an allowed
variant and both snapshot witnesses remain reachable.
