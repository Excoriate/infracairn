---- MODULE ReleaseLedger ----
EXTENDS Naturals

CONSTANTS Digests, None

VARIABLES durable, candidate, receipt, epoch, published, firstPublished, authorization, ticket, blocked, commitEpoch
vars == <<durable, candidate, receipt, epoch, published, firstPublished, authorization, ticket, blocked, commitEpoch>>

Variants == {"valid", "digest", "observed", "baseline", "profile", "workflow", "lock", "engine", "target", "predicate", "epoch"}
Other(d) == CHOOSE x \in Digests : x /= d

Report(d, e, variant) ==
    [ digest    |-> IF variant = "digest" THEN Other(d) ELSE d,
      observed  |-> IF variant = "observed" THEN Other(d) ELSE d,
      baseline  |-> IF variant = "baseline" THEN "old" ELSE "previous",
      profile   |-> IF variant = "profile" THEN "another" ELSE "required",
      workflow  |-> IF variant = "workflow" THEN "another" ELSE "enrolled",
      lock      |-> IF variant = "lock" THEN "another" ELSE "expected",
      engine    |-> IF variant = "engine" THEN "another" ELSE "expected",
      target    |-> IF variant = "target" THEN "another" ELSE "expected",
      predicate |-> variant /= "predicate",
      epoch     |-> IF variant = "epoch" THEN 1 - e ELSE e ]

NoReport ==
    [ digest |-> None, observed |-> None, baseline |-> "absent", profile |-> "absent",
      workflow |-> "absent", lock |-> "absent", engine |-> "absent", target |-> "absent",
      predicate |-> FALSE, epoch |-> 0 ]
NoAuthorization == [evidence |-> NoReport, policy |-> 0]

(* Evaluator used by the promotion action. The invariant asserts its meaning independently. *)
Approve(r, d, e) ==
    IF r.digest = None THEN FALSE
    ELSE /\ r.digest = d
         /\ r.observed = d
         /\ r.baseline = "previous"
         /\ r.profile = "required"
         /\ r.workflow = "enrolled"
         /\ r.lock = "expected"
         /\ r.engine = "expected"
         /\ r.target = "expected"
         /\ r.predicate
         /\ r.epoch = e

Init ==
    /\ durable = {}
    /\ candidate = None
    /\ receipt = NoReport
    /\ epoch = 0
    /\ published = None
    /\ firstPublished = None
    /\ authorization = NoAuthorization
    /\ ticket = None
    /\ blocked = FALSE
    /\ commitEpoch = None

Store(d) ==
    /\ durable' = durable \cup {d}
    /\ UNCHANGED <<candidate, receipt, epoch, published, firstPublished, authorization, ticket, blocked>>

Discard(d) ==
    /\ d # candidate
    /\ d # published
    /\ durable' = durable \ {d}
    /\ UNCHANGED <<candidate, receipt, epoch, published, firstPublished, authorization, ticket, blocked>>

Select(d) ==
    /\ d \in durable
    /\ candidate' = d
    /\ UNCHANGED <<durable, receipt, epoch, published, firstPublished, authorization, ticket, blocked>>

Submit(v) ==
    /\ candidate \in Digests
    /\ receipt' = Report(candidate, epoch, v)
    /\ UNCHANGED <<durable, candidate, epoch, published, firstPublished, authorization, ticket, blocked>>

AdvancePolicy ==
    /\ epoch = 0
    /\ epoch' = 1
    /\ UNCHANGED <<durable, candidate, receipt, published, firstPublished, authorization, ticket, blocked>>

Restart ==
    /\ candidate' = None
    /\ receipt' = NoReport
    /\ UNCHANGED <<durable, epoch, published, firstPublished, authorization, ticket, blocked>>

(* A transaction checks the coordinate and evidence and sets a single committed mapping. *)
Promote(d) ==
    /\ published = None
    /\ d = candidate
    /\ d \in durable
    /\ Approve(receipt, d, epoch)
    /\ published' = d
    /\ firstPublished' = IF firstPublished = None THEN d ELSE firstPublished
    /\ authorization' = [evidence |-> receipt, policy |-> epoch]
    /\ UNCHANGED <<durable, candidate, receipt, epoch, ticket, blocked>>

OrdinaryVersions ==
    IF published = None \/ blocked THEN {} ELSE {published}
PreviewAllows(role, d, grant) ==
    /\ role = "runner"
    /\ d = grant
    /\ d = candidate
    /\ d \in durable
    /\ ~blocked
GatewayRedeems(d) ==
    /\ d = ticket
    /\ d = published
    /\ d \in durable
    /\ ~blocked

IssueTicket(d) ==
    /\ d \in OrdinaryVersions
    /\ ticket' = d
    /\ UNCHANGED <<durable, candidate, receipt, epoch, published, firstPublished, authorization, blocked>>

Quarantine ==
    /\ published # None
    /\ blocked' = TRUE
    /\ UNCHANGED <<durable, candidate, receipt, epoch, published, firstPublished, authorization, ticket>>

Next ==
    \/ \E d \in Digests : Store(d) \/ Discard(d) \/ Select(d) \/ Promote(d) \/ IssueTicket(d)
    \/ \E v \in Variants : Submit(v)
    \/ AdvancePolicy
    \/ Restart
    \/ Quarantine

(* Observe the policy clock from the transition that first publishes the coordinate.
   This observer has no dependence on the receipt or the recorded authorization. *)
RecordCommitEpoch ==
    commitEpoch' = IF published = None /\ published' # None THEN epoch ELSE commitEpoch
Step == Next /\ RecordCommitEpoch
Spec == Init /\ [][Step]_vars

ImmutableCoordinate == published = firstPublished
PromotionHasExactEvidence ==
    IF published = None THEN authorization = NoAuthorization
    ELSE authorization.evidence = Report(published, authorization.policy, "valid")
PromotionUsesCurrentEpoch == published = None \/ authorization.policy = commitEpoch
PromotionHasDurableArtifact == published = None \/ published \in durable
OrdinaryCannotSeePreview == OrdinaryVersions \subseteq {published}
PreviewRequiresScopedGrant ==
    \A d, g \in Digests, role \in {"runner", "ordinary", "anonymous"} :
        PreviewAllows(role, d, g) => (role = "runner" /\ d = g /\ d = candidate)
RevocationStopsNewGatewayReads ==
    blocked => (OrdinaryVersions = {} /\ \A d \in Digests : ~GatewayRedeems(d))

(* A witness involves both positive access paths, a competing candidate, a previously issued ticket,
   and quarantine. It starts with an empty registry, so reaching it requires real transitions. *)
NoReleaseLifecycleWitness ==
    ~(/\ published \in Digests
      /\ candidate = Other(published)
      /\ durable = Digests
      /\ ticket = published
      /\ blocked
      /\ commitEpoch = 0
      /\ epoch = 1)

(* Guard statements checked as concrete boundary cases alongside the lifecycle invariants. *)
ScopedPreviewBoundary ==
    IF candidate = None \/ blocked THEN TRUE
    ELSE /\ PreviewAllows("runner", candidate, candidate)
         /\ ~PreviewAllows("ordinary", candidate, candidate)
         /\ ~PreviewAllows("runner", candidate, Other(candidate))
PublicationBoundary ==
    IF candidate = None THEN TRUE
    ELSE /\ Approve(Report(candidate, epoch, "valid"), candidate, epoch)
         /\ \A v \in Variants \ {"valid"} : ~Approve(Report(candidate, epoch, v), candidate, epoch)
====
