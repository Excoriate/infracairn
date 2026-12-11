---
title: InfraCairn product requirements
description: Self-hosted Terraform and OpenTofu release distribution with verifiable upgrade evidence and portable recovery.
tier: product
parent: n/a
kind: product
status: draft
---

# InfraCairn product requirements

This document defines the first feature-complete open-source release. The product behavior and thresholds below are requirements and proposed targets. Existing evidence consists of prior research and a disposable protocol fixture. Release qualification requires the built product, independent review, and observations from supported deployment and consumer paths.

## Table of contents

1. [Identity](#1-identity)
2. [Problem](#2-problem)
3. [Goals and success metrics](#3-goals-and-success-metrics)
4. [Non-goals](#4-non-goals)
5. [Users](#5-users)
6. [Ubiquitous language](#6-ubiquitous-language)
7. [How it is used](#7-how-it-is-used)
8. [Interface](#8-interface)
9. [Core features](#9-core-features)
10. [Quality](#10-quality)
11. [Tenets](#11-tenets)
12. [Dependencies](#12-dependencies)
13. [Open questions and risks](#13-open-questions-and-risks)
14. [References](#14-references)

## 1. Identity

| Field | Value |
| --- | --- |
| Product | InfraCairn |
| Kind | Product definition |
| Owner (product) | InfraCairn project sponsor |
| Engineering lead | Unassigned |
| Status | Draft — feature-complete release scope proposed, product qualification pending |
| Last updated | 2026-12-11 |

**TL;DR.** A platform team can publish Terraform and OpenTofu modules and providers to a registry it runs itself. Consumers compare exact releases, see what is known about their own upgrade, and install approved bytes. Operators can restore the same dependency set in a disconnected environment.

## 2. Problem

A shared module owner can publish a version without knowing which consumers require a migration. Practitioners report cross-repository updates, provider constraints that cannot be satisfied together, authorization across private source repositories, and synchronization failures that are hard to diagnose. These accounts establish concrete scenarios. Market prevalence and sustained demand remain unmeasured. [Practitioner evidence](research/08-practitioner-pains.md)

Existing products already cover typed module contracts, native installation, release tests, mirroring or air-gapped deployment. InfraCairn’s product hypothesis is that decisions made against the exact artifact, backed by consumer-owned evidence and reproducible after restore, shorten the path from an upgrade question to a verified install. [Open-source alternatives](research/01-open-source-landscape.md) · [Commercial alternatives](research/02-commercial-landscape.md)

## 3. Goals and success metrics

| Goal | Metric | Baseline | Target (intent) | Measured by | Gate? |
| --- | --- | --- | --- | --- | --- |
| Use both stock clients | Passing workflows in the declared engine, version and platform matrix | Disposable loopback fixture passed selected cases on Darwin arm64. Product baseline unmeasured | All declared cases pass | Cold client runs using ordinary HTTPS discovery and recorded output digests and lock checksums | Release check |
| Choose an upgrade with confidence | Correct selections and explanations, false-safe answers, and median completion time | Not measured | At least 90% correct, zero false-safe answers on planted blockers, and median completion at least 25% below the best tested comparator, with accuracy at least equal | Counterbalanced matched tasks, at least 16 paired participants per comparison as a directional pilot, independently scored install and validation | Correct behavior is a release check. Measured improvement is a competitive-claim check |
| Protect exact bytes and access | Mutable release mappings, unauthorized disclosures, accepted mismatched evidence or revoked downloads past the declared delivery limit | Not measured | Zero in the declared negative corpus | API, browser, delivery, concurrent write, restore and evidence replay checks | Release check |
| Restore in a restricted network | Clean installs after verified restore, external requests, and elapsed recovery time | Not measured | Every fixture install passes with zero outside requests. Directional target of 30 minutes on the named single-node fixture | Fresh-host restore with network traces, controlled grants, newer revocation and empty caches | Successful restore and network isolation are release checks |
| Bootstrap a prepared installation | Hands-on time from a prepared clean host to authenticated publication and installation | Not measured | Median below 15 minutes on the named fixture | Separate prerequisite setup from operator journey time and report both | Working bootstrap is a release check. Measured speed is a comparative target |
| Serve a realistic catalog | Warm search and metadata latency, indexing lag, throughput and resource use | Not measured | Proposed p95 below 300 ms for warm search and 200 ms for warm local metadata at 50 concurrent readers | Equal data and network conditions on a 4-vCPU, 8-GiB reference host with 10,000 package versions | Publish measurements and validate service behavior under load before release |
| Support operator-controlled storage | Successful acceptance flows on local disk, AWS S3 and Azure Blob Storage | Not measured | Every backend passes its supported profile, including migration without address changes when the hostname is retained | Same fixture on real cloud endpoints and a local setup, with failed writes and interrupted transfer controls | Release check |
| Deliver a polished and accessible web experience | Critical task completion by keyboard and screen reader, accessibility defects and motion regressions | Not measured | Conformance to WCAG 2.2 AA in declared scope, with all critical journeys verified under reduced motion and responsive layouts | Rendered reviews, automated accessibility checks, independent task walkthroughs and motion captures | Release check |
| Establish a trustworthy release | Required capability gates or formal obligations with missing, failing or stale evidence, and known release-scope bugs | Not measured | Zero | Release evidence tied to the shipping commit and artifact digests, with separate model and implementation evidence | Release check |
| Make developer and agent onboarding repeatable | Clean-clone task completion, reproducible CLI JSON, and fresh skill-consumer results | Not measured | Passing contributor start, first publish and exact upgrade review in supported environments | Clean environment and an agent trial using the shipped skill, with safe rejection and unknown-result controls | Release check |
| Earn repeated use | Teams returning to the upgrade workflow for a second real release | Not measured | Set after the first design-partner trial | Consent-based follow-up across two releases per participant | Discovery metric |

## 4. Non-goals

Terraform execution hosting, production state custody, automatic apply, infrastructure remediation and management of cloud credentials used by users’ providers are outside the product boundary. Consumer checks execute in teams’ existing CI.

Public namespaces are operator-enabled. Operating a global package-index service, acquiring blanket redistribution rights, hosting unrelated package formats and claiming coverage of every consumer repository are outside the first release. The compatibility matrix declares the tested engines, environments, integrations and features. Runtime behavior of arbitrary customer modules and unreached client combinations remains outside its guarantees.

## 5. Users

| Persona | Context | Job | Done when |
| --- | --- | --- | --- |
| Infrastructure developer | Uses modules and providers from Terraform or OpenTofu on a laptop and in CI | Find a version and understand the impact of adopting it | The expected release installs with an appropriate pin, and tested and unknown upgrade evidence are visible |
| Module or provider maintainer | Publishes from an individual repository, a monorepo or an existing build pipeline | Release traceable content and recover interrupted publishing | The authorized clients resolve the intended immutable artifact and the maintainer can explain failed stages |
| Consumer repository owner | Maintains a live stack that depends on shared modules | Report compatibility of the actual call sites and communicate migration work | An authorized workflow submits minimally scoped evidence for the tested release and environment |
| Approver | Owns organizational publishing or use policy | Decide if a release or install set can be used | The decision records the exact artifacts, required evidence, reason and acting identity |
| Registry operator | Runs the service with local or cloud storage on a connected or isolated network | Provision, diagnose, upgrade, migrate and recover the registry | Cold installs and restored policy remain verifiably correct on the supported profile |
| Coding agent | Operates within a developer-granted scope in existing workflows | Discover a module, explain exact upgrade evidence, and submit authorized work | The agent can complete a verified workflow from the shipped skill and CLI with deterministic evidence and no expanded authority |
| Auditor or security reviewer | Investigates an artifact, incident or historical decision | Trace visible packages and denials to evidence | Authorized export identifies the source, artifact digest and accountable action without disclosing credentials or raw consumer state |

## 6. Ubiquitous language

This PRD owns the vocabulary shared by publishing, catalog, distribution and recovery.

| Term | Means | Does not mean | Do not say |
| --- | --- | --- | --- |
| Package address | Fully qualified module or provider source identity, including its registry hostname | Storage bucket, archive URL or display label | Storage path |
| Coordinate | Package address and exact semantic version | A movable Git tag | Mutable version |
| Candidate | Verified, immutable staged bytes for a proposed coordinate, restricted to configured preview access | A release discoverable to ordinary clients | Published preview |
| Release | A committed mapping from a coordinate to a manifest of exact bytes and platform assets | A fresh lookup of an upstream tag or approval for every consumer | Latest archive |
| Module contract | Versioned normalized facts and explicit inference boundaries derived from exact module bytes | Proof of a deployment’s runtime behavior | Generated guarantee |
| Consumer evidence | Time-bound attributed observations for an exact release digest and declared caller, fixture, engine and dependency context | Organization-wide coverage or authority to promote by itself | Safe everywhere |
| Approval | Recorded allow decision under a policy for specified artifacts and scope | Proof every target can install or all stacks can upgrade | Verified compatible |
| Revocation | Recorded denial of access or eligibility within a defined scope | Deletion of historical evidence or retrieval of already-downloaded copies | Erased version |
| Origin | Registry that owns the package address used in CLI configuration | An object store or mirror location | Mirror identity |
| Provider mirror | Alternate distribution for an existing fully qualified provider address | A new provider identity or a universal module-source mirror | Replacement origin |
| Install set | Declared package versions, platforms, digests and policy evidence needed for a bounded installation | Native dependency lock coverage for module digests or an implicit transitive closure | Terraform module lock file |
| Restore checkpoint | Authenticated policy and audit high-water mark used to establish recovery integrity | Proof that a copied backup represents current policy | Latest backup |

## 7. How it is used

An operator deploys InfraCairn behind its permanent HTTPS hostname, selects a supported storage profile and checks identity, metadata and byte retrieval. The operator creates a private namespace, configures publisher and consumer identities, and sets required approvals. An isolated deployment uses local or private identity, local assets, and an explicitly prepared install set.

A maintainer publishes from CI or a configured GitHub release. The registry resolves a source commit, verifies content and required provider assets, derives the module contract, and presents the candidate to authorized reviewers. An enrolled consumer runner retrieves the candidate through scoped preview, verifies the exact fetched bytes, and submits a minimal result from its own CI. An approver can promote under policy after the required evidence is available. The released manifest binds the same bytes tested in preview.

A developer selects a version and engine, inspects changed inputs, defaults, provider constraints, and state migration signals, then copies a pinned example. For a known consumer, the developer can see which tests ran and what they observed. A missing platform or absent evidence remains visible. The same release can be checked in a version-upgrade pull request and installed through ordinary Terraform or OpenTofu commands.

An interrupted upload leaves a readable job state. If the caller loses the response, it looks up the original operation before deciding to retry. An identical accepted request returns the prior result. A conflicting file for an existing coordinate requires a new release version. A failed forge reconciliation leaves previously served releases available according to current policy.

An operator prepares and validates an install set, exports a signed bundle, and restores it on a separate deployment. Before enabling installation, the target reconciles the latest trusted restore checkpoint. Stock clients then install from empty caches on the isolated network. Missing assets or an inadequate policy checkpoint block the affected restore or installation with a specific operator-facing explanation.

## 8. Interface

| Job | What the user sees |
| --- | --- |
| Find a package | A searchable catalog with canonical addresses, typed facets, resolved scope and version-aware results |
| Understand a module or provider | One canonical release URL with source, README, install, contract or schema docs, examples, platforms, dependencies, trust and history |
| Make an upgrade decision | A shareable ordered comparison, an optional consumer profile, changed fields and source references, observed tests, conflicts and unknowns |
| Submit or repair a release | Publisher controls for draft inputs, exact source selection, visibility, job stages, logs, status and authorized replay |
| Approve and investigate | A digest-bound preview and evidence timeline, required gates, documented decision effects, audit filter and export |
| Set up or recover | Operator controls for deployment diagnostics, mirror priming, install-set coverage, snapshot verification, migration preview and restore status |
| Automate with CI or a coding agent | Versioned management API, an installable CLI with stable JSON and exit status, and repository-shipped skills for discovery, comparison, and authorized release work |
| Install with stock clients | HTTPS discovery, standard source addresses and optional network mirror configuration, with distinct human and CI authentication instructions |

**What the user sees**

Example comparison for a fictional release of a shared network module.

> **Network 2.2.0 → 2.3.0**
>
> Private endpoint default changed. One historical resource move was removed.
>
> Analytics upgrade rehearsal observed one replacement. Fresh-install fixture passed on both engines. Payments compatibility is unknown.
>
> Open the migration instructions or inspect the exact candidate.

A publish caller supplies the target namespace and coordinate, an upload or authorized source reference, and its request identity. The caller receives a stable job reference with status and a terminal digest, failure or conflict. CLI spelling and management payload examples are proposed until their versioned contracts are published.

**When it fails**

Keep the selected versions, target and inputs during a recoverable failure. A source acquisition or verification problem identifies the blocked stage to an authorized caller and gives the next available action. A timed-out mutation yields an unknown outcome and a lookup path. Unauthorized viewers receive responses that protect package existence and content. Machine callers receive machine-readable refusals without browser login redirects. A failed copy action exposes selectable text.

## 9. Core features

### 9.1 Native distribution

Terraform and OpenTofu discover and install native modules and private or public providers with standard clients. Modules support exact and constrained selection and declared nested and subdirectory layouts. Providers serve platform-specific packages with published checksums, upstream or publisher signatures and keys, and compatible lock behavior. The registry uses authorized byte delivery and declares engine, version, operating system, architecture and signature coverage. A provider network mirror preserves original provider addresses and original bytes. The operator can prewarm an approved set, observe missing platforms and control pull-through and direct fallback.

### 9.2 Publication and release lifecycle

Maintainers submit module archives and signed provider packages via supported APIs and CI workflows. A GitHub integration resolves tags and monorepo paths to commits, reconciles deliveries and diagnoses ownership and authorization changes. Generic CI publishing supports other forges through documented adapters or workflows. Webhook delivery, ingestion, verification, release visibility and indexing have independently visible states. Publication exposes a single immutable manifest after required blobs are durable. Identical replay is idempotent and conflicting bytes are rejected. Deprecation communicates an upgrade path while preserving eligible exact pins. Revocation enforces the declared delivery rule, retains an audit reason and leaves already-distributed copies outside its control.

### 9.3 Organization identity, policy and supply chain

Operators choose private namespaces by default and explicitly enable public visibility where permitted. Human browser sign-in supports a local path and enterprise OIDC. Authenticated stock-client reads use scoped registry credentials, while CI can use short-lived workload exchange and isolated deployment can use scoped local credentials. Namespace administration, publishing, preview, approval and installation are distinct authorities. Role assignments, expiry, rotation, revocation and archive delivery enforce those authorities consistently. Candidate approval evaluates the configured policy against verification and evidence, records an actor and reason, and identifies dissent or missing coverage. Publisher fingerprints, digest verification, optional provenance and SBOMs, and organization decisions remain independently inspectable.

### 9.4 Exact-version catalog and documentation

Users find permitted packages through addresses, names, descriptions, structured interfaces and documented provider symbols. Exact address matches rank predictably and private results, counts and suggestions respect effective grants. A deep link pins a release across docs, examples, submodules, install and evidence views. Version-matched README, changelog, generated module docs, and provider reference pages show source, freshness and available coverage. Copying produces an engine-appropriate configuration with an exact pin by default and a disclosed range option. The user can distinguish origin, mirror and missing artifact.

### 9.5 Module contracts, comparisons and resolution diagnostics

Maintainers and consumers inspect source-linked types, nested optional fields, defaults, null and sensitivity handling, validations, deprecations, output shapes, engine and provider constraints, aliases, resources, data sources and submodule references. Sensitive source values stay redacted where identified. Version comparison identifies additions, removals, tightened requirements, default changes, dependency conflicts and state migration signals. Each finding distinguishes declared, inferred, tested and unknown information. The resolver explains a known conflicting constraint chain and labels suggestions awaiting a stock-engine check. Provider schema comparisons use versioned evidence associated with the publisher artifact and expose missing coverage.

### 9.6 Consumer-owned upgrade evidence

An opted-in consumer can bind a signed, allowlisted compatibility result to the exact candidate and baseline, caller/profile, workflow run, fixture revision, engine, dependency locks and intended platform. A preview grant can read the specifically authorized candidate. Ordinary installations continue resolving published releases. Promotion exposes the tested bytes and applies the configured freshness and approval rules. Users can inspect pass, failure, stale and unknown evidence in comparisons or existing update PRs. Source declarations, observed resolution and reported deployment retain separate times and coverage. Registry storage and APIs accept summaries that exclude raw plans, state, secrets and environment values.

### 9.7 Self-hosting, hybrid storage and recovery

Operators can install a simple single-node profile with local disk and a replicated production Kubernetes profile using PostgreSQL and either AWS S3 or Azure Blob Storage. Replicas share authoritative metadata and artifact storage and continue qualified read paths during a registry instance restart. Each cloud profile supports private object access through the registry and scoped workload identity. A backend capability check covers permissions, write, read and expected integrity. Registry-owned digests and addresses travel across supported storage backends. Operators can preview, resume, verify and reconcile migrations, then cut over with an explicit publish freeze and rollback boundary. Upgrade and backup procedures retain metadata, artifact bytes, signing verification material, release history and current policy checkpoints.

### 9.8 Disconnected distribution

An approved install set includes all declared module and provider artifacts, platforms, digests, policy evidence and verification material needed for the promised isolated flow. Operators can preflight closure, export a signed portable bundle, import it without a vendor account, and restore it under newer policy. Unknown or unreachable submodule sources are visible before an install set is described as complete. The self-hosted web, authentication path, search and docs have zero public-network dependency in the qualified isolated deployment.

### 9.9 Operator, audit and release support

Operators can see discovery, auth, storage, publication, search-index, mirror and actual package readiness independently. The product provides queryable audit events for write, policy, identity, migration, restore and relevant access decisions, plus documented retention. Operational telemetry and diagnostics omit secret values and private download capabilities. Support covers self-hosted setup, runbooks, backup, updates and recovery. Public project materials give contributors a reproducible build and verification path and give operators signed multi-architecture images or artifacts, release evidence, provenance, dependency inventory and a way to report defects.

### 9.10 Web craft and interaction

The animated web experience gives developers and operators distinct task-oriented routes through search, compare, evidence, publishing and recovery. Transitions orient the user when state changes, keep dense information readable, preserve focus and support reduced motion. Typography and interaction priorities follow the design contract. Meaning remains available through text, keyboard and assistive technology. Real rendered product flows include mobile widths, direct deep links, expired sign-in, missing content, empty search, degraded service, asynchronous progress and retry.

### 9.11 Agent and developer workflows

An agent can use the shipped skill and CLI to locate a package, retrieve a versioned contract, distinguish tested results from unknowns, and identify an authorized next action. The same machine commands support developers and CI. Reads run with a read-only identity when appropriate. Mutating commands require an explicitly scoped credential and authorization for the actual decision, and ambiguous results provide a lookup before retry. The skill uses version-matched CLI help, indicates supported operations, and refuses to infer successful publication or deployment from a tag, a response timeout, or a stale result.

A contributor can go from a clean clone to a runnable service, deterministic fixtures, and the same verification commands used by CI. The README gives a concise first-use example, precise prerequisites, the supported deployment route, and links to contribution, verification, and support. Its logo and banner carry the product identity. Captions describe actual captured journeys, and a short video plus screenshots show the running product and its evidence interfaces.

## 10. Quality

### 10.1 Outcomes

- **Native client qualification.** Run the declared matrix on clean Terraform and OpenTofu consumers with trusted TLS, real discovery, empty caches and scoped identity. Test exact and constrained module selection, sequence of nested dependencies, signed multi-platform providers, portable provider locks and identity-preserving mirror installs with direct fallback disabled. Include modified bytes and signatures, missing platforms and assets, expired grants, omitted nested modules and upstream unavailability. Check initialization and validation with independent expected versions, digests and configuration outcomes.
- **Promotion and isolation.** Exercise concurrent conflicting publication, timeout and exact retry, a moved upstream tag, invalid provider trust, wrong workflow, candidate disclosure, stale or mismatched evidence and failed writes between storage and metadata. Stable resolutions must never advertise an incomplete manifest. Anonymous users and unrelated namespaces cannot infer protected records through search, docs, counts, downloads, job IDs or audit exports.
- **Compatibility judgment.** Plant a changed default, removed input or output, narrowed dependencies and a removed resource move in fixtures. Prove a difference between old-state upgrade and fresh install. Include evidence from a passing caller, a failing caller and an untested caller. Present the actual source location and evidence age.
- **Deployment and recovery.** Run the maintainer entry point, container and supported production profile, including ingress, workload identity, per-instance restart, concurrent replica writes, rolling upgrade and documented dependency outage behavior. Exercise all three storage backends, dual-cloud migration and a verified restore on a fresh instance. Confirm newer denials hold after an old bundle is restored. Detect external dependency by blocking and observing egress from server, clients and browser. Simulators provide regression signals alongside real cloud data-plane and identity qualification.
- **UI.** Test real data through onboarding, search, install, compare, failed publication, permission change, audit and restore. Capture rendered desktop, mobile, loading, empty, degraded and reduced-motion states. Verify keyboard routing, focus handling, accessible names and live feedback, contrast, screen-reader use and responsive content. Have independent reviewers test the key journeys, apply fixes and repeat the failed checks.
- **Verification policy.** Every advertised requirement maps to a passing observation or an explicitly blocked release gate. Known release-scope bugs, open safety counterexamples, missing obligations, stale evidence and unexplained skipped checks prevent release. Formal obligations cover artifact immutability, atomic visibility, authorization, evidence binding and restore policy monotonicity at explicit bounds or assumptions. Record completed solver or model runs, positive witnesses, failing negative controls, correspondence to production behavior and limitations separately. Repeat mutation, race, fault, integration and consumer tests up to the shipping artifacts. This zero-known-bugs policy is an enforceable release standard.
- **Competitive evidence.** Compare like-for-like release, upgrade and recovery fixtures against configured open-source and accessible commercial alternatives. Publish dates, versions, corpus, coverage, outcomes, errors, losses and unresolved comparisons. Unsupported claims remain outside marketing copy. [Benchmark scorecard](research/05-delivery-and-benchmarks.md)

### 10.2 Contracts

- **Stock clients.** HTTPS discovery advertises supported module and provider service IDs. Use the published module download response compatible with both clients, signed provider metadata and authorized package retrieval, and the published network mirror contract. Only advertise optional CLI login or engine extensions once independently verified. An unauthenticated or unknown operation follows its protocol and privacy semantics. [Native protocol behavior](research/03-protocol-and-architecture.md)
- **Management API and InfraCairn CLI.** Version schemas for mutations, reads, result states and stable scoped diagnostics. Document identity, grants, parameter normalization, retry and idempotency, terminal and ambiguous results, capability expiry, supported output format and compatibility policy. Provide machine-readable errors for absent, unauthorized, invalid, conflicting, rejected, pending and temporarily unavailable states where safe to distinguish. Keep human-oriented diagnostics out of structured output and redact secrets. Establish exact schemas and exit values before the release gate.
- **Artifacts and portability.** A release manifest identifies the coordinate, digests, lengths, platforms and provenance needed to reproduce delivery. Install sets, signed bundles, export records and trust checkpoints have documented schema, integrity, version and restore behavior. Unsupported bundle schemas, trust failures and incomplete sets produce distinguishable failures without exposing a partial restore. Verify the consumed bytes when an approval or publication depends on an artifact identity. [Module contracts and storage](research/07-module-contract-and-storage.md)

## 11. Tenets

1. **Every release refers to exact bytes.** A changed archive requires a new release coordinate. A fresh lookup of a tag cannot change a committed release.
2. **Availability, verification and approval are independent.** A cached package, valid signature or green fixture never implicitly grants production approval.
3. **Expose the boundary of the evidence.** A source inference, consumer test or deployment observation keeps its scope, provenance and time. Unknowns appear beside the decision they affect.
4. **Self-hosting is a product contract.** Local operation and a qualified disconnected restore must work without vendor services, remote visual assets or a required outbound identity provider.
5. **Support an exit.** Operators can take artifacts, policy and evidence to another supported installation without hidden dependencies. Identity changes explain any required client configuration or state migration.
6. **Motion should explain a change.** Views remain usable throughout transitions and when the user requests reduced motion.
7. **A passing claim requires a meaningful failure case.** Release evidence comes from the actual consumer path, and equivalent controls show when the promised behavior is absent.

## 12. Dependencies

| Dependency | Owner | Used by | Note |
| --- | --- | --- | --- |
| Terraform and OpenTofu protocol specifications and released clients | HashiCorp and OpenTofu maintainers | Runtime compatibility suite and stock installations | Pin and exercise declared versions. Registry output follows the common qualified contract |
| Deployment network, DNS, TLS and trust roots | Registry operator | Discovery, private delivery and portable identity | Address migration and disconnected trust need explicit rehearsal |
| Local filesystem, PostgreSQL, AWS S3 and Azure Blob Storage | Registry operator and storage provider | Metadata, bytes, durability, backup and recovery | Qualify actual backend behavior and credentials for each documented profile |
| Local identity, optional enterprise IdP and configured CI issuers | Registry operator and identity owners | Role assignment, workload exchange and offline access | Use real namespace authorization, claim binding and revocation tests |
| Source forge, upstream registries and approved package signatures | Package owners and configured integrations | Source ingestion and upstream mirror sync | Govern access and redistribution. Existing approved local content survives an interrupted source |
| Existing consumer CI and normalized test evidence | Participating consumer teams | Per-profile compatibility decisions | Teams own execution and control what is shared |
| Public source distribution, signed build and verification tooling | InfraCairn maintainers | OSS delivery, artifacts and formal gates | Publish provenance, reproducible commands, declared support and evidence bounds |

## 13. Open questions and risks

| Question or risk | Owner | Closes when |
| --- | --- | --- |
| Client and host support floor, including optional login and engine extensions | Engineering lead, unassigned | An explicit release matrix names pinned versions and platforms and every advertised consumer path has passing evidence |
| Which direct forge adapters add value beyond GitHub and generic CI publishing? | Product sponsor | Real partner workflows establish which specialized connections earn support and the release documents qualified integrations |
| Operational limits and credential policies for each deployment profile | Registry operator and Engineering lead, unassigned | Accepted TLS, availability, token expiry, retention and recovery profiles are exercised at recorded load and fault boundaries |
| Which package sources may be publicly indexed, mirrored and redistributed? | Project maintainer | Source rights, opt-in visibility and abuse handling are reviewed and used to constrain actual collection and distribution |
| Are the proposed storage and UX advantages useful enough for repeat adoption? | Product sponsor | Design partners use a second real upgrade and matched scorecards publish observed wins, losses and confidence limits |
| Who owns support and reviews each release? | Project maintainer | License and distribution terms, security reporting and support ownership, and an independent reviewer are recorded |
| Can evidence and recovery block a release without blocking good work indefinitely? | Engineering lead and operator, unassigned | Formal safety and progress obligations, bounded fault drills, and real recovery workflows reconcile failure with successful ordinary operation |

## 14. References

| Doc | Role |
| --- | --- |
| Project sponsor’s brief | Product name, feature-complete release, self-hosting, design, testing, formal verification and GitHub delivery intent |
| [Research synthesis](research/00-start-here.md) | Market position, evidence limits and product context |
| [Open-source GitHub landscape](research/01-open-source-landscape.md) | Existing OSS capability and suggested comparison baselines |
| [Commercial landscape](research/02-commercial-landscape.md) | Existing vendor capabilities and availability limits |
| [Protocol and architecture study](research/03-protocol-and-architecture.md) | Stock client contracts, prior fixture and deployment boundaries |
| [UI and product experience](research/04-ui-and-product-experience.md) | Named journeys, UX evidence and accessibility comparison |
| [Delivery scorecard](research/05-delivery-and-benchmarks.md) | Competitive fixtures, thresholds and discriminating functional gates |
| [Proposed project name](research/06-project-name.md) | Product name and trademark qualification boundary |
| [Module contracts and portable storage](research/07-module-contract-and-storage.md) | Digest-bound consumer evidence, contract details and first-class cloud storage |
| [Practitioner evidence](research/08-practitioner-pains.md) | Self-reported problems, workarounds and counterexamples |
| [Independent challenge and falsifiers](research/appendix-independent-challenge.md) | Adversarial review evidence and scoped market claims |
