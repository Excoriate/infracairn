---- MODULE SnapshotClosure ----
EXTENDS Naturals

CONSTANTS Objects

VARIABLES source, bundle, restored, world, target, last
vars == <<source, bundle, restored, world, target, last>>

Epochs == 1..4
Cutoff(epoch) == epoch - 1
SignedExpiry(epoch) == Cutoff(epoch) + (IF epoch = 1 THEN 2 ELSE 4)
MaxPolicyAge == 3
RevokedAt(epoch) == IF epoch = 3 THEN {"provider-linux-amd64"} ELSE {}

LeaseOpen(epoch) ==
    /\ epoch \in Epochs
    /\ world.now >= Cutoff(epoch)
    /\ world.now < SignedExpiry(epoch)
    /\ world.now - Cutoff(epoch) < MaxPolicyAge

(* Decision observations are audit-only. They never authorize a target action. *)
LeaseWindow(epoch) ==
    (Cutoff(epoch)..(SignedExpiry(epoch) - 1))
        \cap (Cutoff(epoch)..(Cutoff(epoch) + MaxPolicyAge - 1))

Observe(action, epoch, denied) ==
    [ action |-> action,
      matchesPin |-> epoch \in Epochs /\ epoch = target.pin,
      inLease |-> epoch \in Epochs /\ world.now \in LeaseWindow(epoch),
      allowed |-> denied \cap Objects = {},
      afterUnseenRevocation |-> action = "redeem" /\ target.ticket = 2
          /\ epoch = 2 /\ world.upstream = 3 /\ world.now >= Cutoff(3) /\ ~world.network ]

Init ==
    /\ source = {}
    /\ bundle = {}
    /\ restored = {}
    /\ world = [upstream |-> 1, now |-> 0, network |-> TRUE]
    /\ target = [pin |-> 0, installed |-> 0, highWater |-> 0,
          denials |-> {}, committedDenials |-> {}, admitted |-> FALSE, ticket |-> 0,
          sawLeaseRefusal |-> FALSE]
    /\ last = Observe("init", 0, {})

CopySource(o) ==
    /\ source' = source \cup {o}
    /\ UNCHANGED <<bundle, restored, world, target, last>>

Seal ==
    /\ source = Objects
    /\ bundle' = source
    /\ UNCHANGED <<source, restored, world, target, last>>

RestorePart(o) ==
    /\ o \in bundle
    /\ restored' = restored \cup {o}
    /\ UNCHANGED <<source, bundle, world, target, last>>

AdvancePolicy ==
    /\ world.upstream < 4
    /\ world.now + 1 >= Cutoff(world.upstream + 1)
    /\ world' = [world EXCEPT !.upstream = @ + 1]
    /\ UNCHANGED <<source, bundle, restored, target, last>>

Tick ==
    /\ world.now < 7
    /\ world' = [world EXCEPT !.now = @ + 1]
    /\ UNCHANGED <<source, bundle, restored, target, last>>

Disconnect ==
    /\ world' = [world EXCEPT !.network = FALSE]
    /\ UNCHANGED <<source, bundle, restored, target, last>>

(* Connected fetch sees the latest checkpoint. An independent operator handoff
   can supply an authenticated historic checkpoint even after disconnection. *)
ReceivePolicy(epoch) ==
    /\ epoch \in Epochs
    /\ epoch <= world.upstream
    /\ world.network => epoch = world.upstream
    /\ target' = [target EXCEPT !.pin = epoch]
    /\ UNCHANGED <<source, bundle, restored, world, last>>

InstallPolicy ==
    /\ target.pin >= target.installed
    /\ LeaseOpen(target.pin)
    /\ target' = [target EXCEPT
          !.installed = target.pin,
          !.highWater = IF target.pin > @ THEN target.pin ELSE @,
          !.denials = @ \cup RevokedAt(target.pin),
          !.committedDenials = @ \cup RevokedAt(target.pin),
          !.admitted = FALSE]
    /\ last' = Observe("install", target.pin, {})
    /\ UNCHANGED <<source, bundle, restored, world>>

Recover ==
    /\ ~world.network
    /\ bundle = Objects
    /\ restored = Objects
    /\ target.installed = target.pin
    /\ LeaseOpen(target.installed)
    /\ target.denials \cap Objects = {}
    /\ target' = [target EXCEPT !.admitted = TRUE]
    /\ last' = Observe("admit", target.installed, target.committedDenials)
    /\ UNCHANGED <<source, bundle, restored, world>>

MintTicket ==
    /\ target.admitted
    /\ target.installed = target.pin
    /\ LeaseOpen(target.installed)
    (* Distinguish a ticket minted under checkpoint two before the upstream advance. *)
    /\ target' = [target EXCEPT !.ticket = IF target.installed = 2 /\ world.upstream = 2 THEN 2 ELSE 1]
    /\ last' = Observe("mint", target.installed, target.committedDenials)
    /\ UNCHANGED <<source, bundle, restored, world>>

RedeemTicket ==
    /\ target.ticket # 0
    /\ target.installed = target.pin
    /\ LeaseOpen(target.installed)
    /\ target.denials \cap Objects = {}
    /\ last' = Observe("redeem", target.installed, target.committedDenials)
    /\ UNCHANGED <<source, bundle, restored, world, target>>

(* Explicit refused requests keep the refusal witness separate from safety
   violations. Its other preconditions isolate lease expiry and denial. *)
ProbeLeaseBoundary ==
    /\ target.admitted
    /\ target.ticket # 0
    /\ target.installed = 2
    /\ target.pin = 2
    /\ world.now = Cutoff(2) + MaxPolicyAge
    /\ ~ENABLED MintTicket
    /\ ~ENABLED RedeemTicket
    /\ target' = [target EXCEPT !.sawLeaseRefusal = TRUE]
    /\ UNCHANGED <<source, bundle, restored, world, last>>

ProbeDeniedTicket ==
    /\ target.sawLeaseRefusal
    /\ target.ticket # 0
    /\ target.installed = 4
    /\ target.pin = 4
    /\ world.now \in LeaseWindow(4)
    /\ target.denials \cap Objects # {}
    /\ ~ENABLED RedeemTicket
    /\ last' = Observe("denied", target.installed, target.committedDenials)
    /\ UNCHANGED <<source, bundle, restored, world, target>>

Restart ==
    /\ target' = [target EXCEPT !.admitted = FALSE]
    /\ UNCHANGED <<source, bundle, restored, world, last>>

Next ==
    \/ \E o \in Objects : CopySource(o) \/ RestorePart(o)
    \/ \E e \in Epochs : ReceivePolicy(e)
    \/ Seal
    \/ AdvancePolicy
    \/ Tick
    \/ Disconnect
    \/ InstallPolicy
    \/ Recover
    \/ MintTicket
    \/ RedeemTicket
    \/ ProbeLeaseBoundary
    \/ ProbeDeniedTicket
    \/ Restart
Spec == Init /\ [][Next]_vars

SnapshotIsComplete == bundle = {} \/ bundle = Objects
ReadyIncludesTransitiveObjects == target.admitted => (bundle = Objects /\ restored = Objects /\ ~world.network)
ReadyEnforcesTrustedPolicy == last.action = "admit" => last.matchesPin
ReadyRespectsRevocation == last.action = "admit" => last.allowed
PolicyLeaseAtInstall == last.action = "install" => last.inLease
PolicyLeaseAtAdmission == last.action = "admit" => last.inLease
PolicyLeaseAtMint == last.action = "mint" => last.inLease
PolicyLeaseAtRedemption == last.action = "redeem" => last.inLease
ServingUsesTrustedPolicy == last.action \in {"mint", "redeem"} => last.matchesPin
GatewayRespectsRevocation == last.action = "redeem" => last.allowed
InstalledFloorNeverRollsBack == target.installed = target.highWater
CommittedDenialsNeverDisappear == target.committedDenials \subseteq target.denials

NoCurrentOfflineRestoreWitness == ~last.afterUnseenRevocation
NoOfflineRefusalWitness == last.action # "denied"
====
