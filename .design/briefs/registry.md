---
surface: registry
created: 2026-12-11
status: active
---

# Surface brief · Registry web interface

## Situation

mode: Operate
substrate: web
rung: rung=web:agent-browser agent-browser=0.45.0 chrome=/Applications/Google%20Chrome.app/Contents/MacOS/Google%20Chrome tmux=yes pty=yes ts=2026-12-11T08:44:05Z
review: full
origin: brief:provisional
quote: An infrastructure field atlas makes every release a fixed coordinate and every upgrade an inspectable route.
operation: new
project-root: .

## Direction contract

THESIS: An engineer should find a release, confirm its address, then see what would change before installing it.

OWN-WORLD: Warm paper, green masthead, clay controls, readable serif titles, tabular coordinates and fine dividing rules.

STORY: Search lands on one exact release. Comparing or opening evidence keeps its coordinate visible. Return revives the search context.

FIRST VIEWPORT: A short masthead, catalog heading and search, then aligned live package rows. A compact release route can sit beside search.

FORM: Field atlas. Keep an index's scan density and stage chronology.

FINISH: unreviewed and unrecorded is unfinished; this build ends with the finish review, the verdict, and the direction handed to designmd

## Implementation blueprint

Read [DESIGN.md](../../DESIGN.md) and import `web/src/tokens.css`. The app uses shared semantic custom properties. Read the [release UX](../../.ai/research/04-ui-and-product-experience.md) and [contract proposal](../../.ai/research/07-module-contract-and-storage.md) for product truth. The directions below describe the intended experience. Route names and example records are illustrative pending the actual application contract.

### Catalog and discovery

- The masthead holds the InfraCairn name, Catalog, and authenticated tasks enabled for the current identity. Use concise markup and responsive visible labels. Place a skip link first.
- Place the catalog title and search on the low-density introductory band. Use one short support line about what can be searched. Show an active namespace or visibility scope as a meaningful control. The catalog starts in the first desktop and mobile viewport.
- The identifying visual is a short release route built from the same authorized release data as the listing. Where real parent/child versions exist, connect the selected version to an inspectable prior release and give each stable labels. Show a short text explanation when no eligible lineage exists. Do not invent a demo section in a live empty catalog.
- Main column at large widths is a genuine result list with aligned release, kind, and origin metadata. A filters rail earns its place only if available facets change results. Filter elements stay reachable through an inline reveal on small displays. Let long addresses wrap or break at natural separators without hiding their ends.
- Visiting a result and returning keeps the query, facet choices, result scroll, and a focusable return target. URL-shareable state omits unauthorized or secret data. Out-of-order results must not replace the current search. A no-match result with active filters offers clear-only-the-filter or edit-your-query choices.
- The blank and permission states are distinct. A first-run publisher gets a real publish entry point. A reader can see before publishing what access is needed. An unauthorized package contributes no row, existence hint, count, history entry, or selection transition.

### Release, install and contract

- Across tabs keep one stable header with breadcrumb, exact canonical address, selected version, lifecycle text, and install action. Keep the primary action visually close to the identifier it copies. An address or digest shortcut has its own accessible label and acknowledgment.
- Overview has the versioned README and an adjacent release strip where authorized: digest, source, approval, observed availability, and latest relevant proof. If docs lag and known install evidence exists, keep installation available with a separate docs state.
- Contract views include collapsible nested input shapes and validation, outputs, dependencies and applicable environment constraints. Put type metadata in tabular type and disclose declaration source beside each row. Clear distinctions between declared, inferred, and observed data are visible without hovering.
- Engine, package origin, platform and pinning are explicit; exact release is the default when the user asks to copy the selected version. Reaching an unavailable selection keeps control focus and explains the actual denial or evidence gap to authorized readers. Mirror instructions preserve original provider identity. Clipboard failure reveals the selectable snippet.
- Provider releases use the same release coordinate and download response principles. Spell target names in an aligned platform table. Presence, checksum verification, policy, and a witnessed install are separate observations.

### Compare and candidate evidence

- Compare keeps both exact version controls visible and follows chronological order from selected baseline to candidate. Use split columns where readable and use a unified sequence at smaller widths. Match underlying states and routes where both presentations are available.
- First result is the actual consequence or evidence gap. Below it, group changed inputs, outputs, dependencies, and state moves. Each change includes old/new declarations and links to exact source where supported. Two identical values are not a change. Absent source evidence is not a negative result.
- Give the reviewer clear outcome labels for signed checkout, computed compatibility, reported stateful rehearsal, and unknown. Name consumer profile and run identity, evidence time/expiry, engine and package association where visible. The same candidate across teams can show different observed results. Real warning and failure remain visible without color.
- Evidence panel opens from the change row, keeps both version controls and its trigger stable, and returns keyboard focus on close. On mobile, disclose inline. A stale or different-artifact result must never visually become current evidence.
- A candidate stays a candidate until actual promotion. Preview authorization grants only the defined preview flow. Approved, promoted, deployable on this target, and installed elsewhere describe different scopes.

### Publish and operate

- Begin publication from an authorized namespace and an explicit archive or Git reference. Group coordinate and source before content and policies. At confirmation restate target visibility, immutable version, and digest where verified. Ordinary readers need no action inviting participation in a private candidate.
- Publish run history is a vertical chronology with a fixed identity and explicit stages. Use confirmed events for transitions from received to verified to visible. If an outcome is ambiguous, keep the same run link and reconcile before retrying. An identical retry points to existing content and a conflict explains its different digest. Failed fetch, validation, storage, policy and discovery need different messages.
- Operator screen begins with what fails to resolve for actual consumers. Keep liveness, readiness, authorization, upstream reachability and local delivery distinct. Use a signed restore or migration receipt showing the selected backend, affected namespace or scope, verified byte set, outstanding denial floor and committed check. Recovery explicitly presents a successful validation only after it becomes observable.
- Destructive or outward actions use a deliberate confirmation with exact target, authority and reason. A dry-run loss or denial preserves earlier successful receipts. Full timestamps and status history remain addressable after a reload.

## Motion choreography

| Interaction | Stable anchor | Default change | Reduced motion |
| --- | --- | --- | --- |
| Search or filter | Search field and heading | Immediate feedback. Surviving rows can settle from their current positions without replaying the catalog. | Existing results and pending indicator update immediately. |
| Version switch | Release header, address and the version control | Update selected metadata first. Evidence content settles within the same surface and cancels prior work on a second selection. | Snapshot update with the same focus and selected version. |
| Compare disclosure | Both version coordinates and the triggering hunk | Details reveal from their row. Opening another row retargets the current transition. | Disclose the same area instantly. |
| Copy | Control geometry | Swap its text to a brief confirmation and keep the code selectable. | Identical confirmation and polite announcement. |
| Publish or restore | Run identity and current stage | Advance the stage marker only on a real event. Never replay previous stages on refresh. | Immediate textual stage update. |

CSS authoring uses duration and easing from tokens. Motion should visibly
explain the result of a deliberate action. Skip page-wide entrance effects,
autoplay loops, scroll effects, and animation that blocks activation. Test
interruption and keyboard continuity before treating an animation as delivered.

## Adversarial finish checks

Use a running app. Record both schemes and both motion preferences at 375×812
and 1440×900. Also inspect 320 CSS px, one intermediate responsive width, and
large text or zoom. Check narrow tables, an unusually long qualified address,
and status rows with 2+ different outcomes. Run a completely cold page with
egress denied and inspect requests for external assets.

| Journey | Seed a case the wrong design can pass at a glance | Required witness |
| --- | --- | --- |
| Search and return | Near matches, a private package for another namespace and a slow stale response | Exact authorized result first, no private suggestions, and preserved keyboard focus when returning. |
| Install | Format nearly identical releases with different lifecycle and package availability | User copies the intended exact address and version. The auth and availability failures stay distinct. |
| Upgrade | Trivial docs change beside an important removal, stale approval and missing engine evidence | User finds the real blocker, reads its source and identifies which stack lacks observation. |
| Publish | One retry, different bytes for the same version, and a permission loss | The UI keeps run identity, proves what committed, and neither invites a duplicate mutation nor announces success early. |
| Restore | Healthy process with unavailable object storage or newer denial | UI distinguishes process availability, failed resolution, and whether checked evidence supports the restored bytes. |
| Accessibility | Keyboard-only resize and tab navigation, reduced motion, forced colors, and screen reader | Visible focus survives layout changes and announcements expose real status changes without repeated narration. |
| Motion | Rapid input switches with an interrupted transition and delayed response | Track the same object and activate the next control without waiting. Show equivalent static behavior under reduced motion. |

The later finish review compares rendered results with Terraform Registry,
OpenDepot Workshop, and MDN on destination clarity, narrow-width reading density,
and interaction continuity. Validate capture URLs, cite actual inspected frames,
judge the first viewport before running detect, then group real defects into a
second capture round. Maintain product tests separately from a taste verdict.

## Corrections observed

<!-- - YYYY-MM-DD · <surface> · <what was wrong> · <what fixed it> · <evidence path> -->
