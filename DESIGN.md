---
generated:
  by: designmd
  from: tokens.css
  source_sha256: 3e6b67f498e8a0c1dab54eb947b5f415a95e0d861b363a95230d5ed55ce64a86
  root_px: 16
  plane: light
colors:
  primary: "#873e2c"
  primary-ink: "#fffaf1"
  focus: "#236362"
  ground: "#f5f0e5"
  surface-raised: "#fffcf5"
  surface-deep: "#20372f"
  surface-atlas: "#142a23"
  hairline: "#d3c7b5"
  boundary: "#877c6d"
  text-primary: "#20312a"
  text-secondary: "#526055"
  text-inverse: "#fcf4e3"
  state-positive: "#276047"
  state-warning: "#85520d"
  state-danger: "#9c3430"
typography:
  display:
    fontFamily: "Iowan Old Style, Palatino Linotype, Palatino, Georgia, serif"
    fontSize: "clamp(2.5rem, 5vw, 4.5rem)"
    lineHeight: 1.03
  text:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif"
    fontSize: 16px
    lineHeight: 1.5
  numeric:
    fontFamily: "ui-monospace, SFMono-Regular, Consolas, monospace"
    fontSize: 14px
  font-size-meta:
    fontSize: 14px
  font-size-emphasis:
    fontSize: 18px
  font-size-subtitle:
    fontSize: 22px
  font-size-title:
    fontSize: 28px
  font-size-release:
    fontSize: 36px
rounded:
  control: 6px
  panel: 10px
spacing:
  "1": 4px
  "2": 8px
  "3": 12px
  "4": 16px
  "6": 24px
  "8": 32px
  "12": 48px
  "16": 64px
name: InfraCairn
description: "A navigable registry for exact infrastructure releases and their upgrade evidence."
version: alpha
components:
  button-primary: {backgroundColor: "{colors.primary}", textColor: "{colors.primary-ink}", rounded: "{rounded.control}"}
---

# InfraCairn design contract

## Overview

**Product.** InfraCairn lets Terraform and OpenTofu teams find, review, publish,
and restore exact releases. Voice is precise, candid, and calm. Use “safe” or
“compatible” only beside named evidence and scope. This block survives redesign.

**Reader and job.** A consumer locates a package. A reviewer compares specific
upgrade consequences. A publisher follows one candidate from upload to visibility.
An operator proves a restored release set works on a clean client. Align the
catalog for scanning, keep exact versions anchored, and give events a causal order.

**Direction: provisional.** See the [Field atlas brief](.design/briefs/_project.md).

**Contract.** This file owns design judgment. Its machine plane is generated from
`web/src/tokens.css` for the light scheme. Project state lives in `.design/` with
`briefs/`, `corrections.md`, `rules.local.json`, `critique/`, and `captures/`.
Open this file for UI work. Instruction-file pointers and the stylesheet
back-reference are uninstalled.

## Colors

- ground and surface-raised distinguish the working sheet from focused context.
- surface-atlas and text-inverse carry the illustrated catalog search. The masthead uses surface-raised and text-primary.
- hairline separates records. boundary identifies the edges of controls.
- text-primary carries content and text-secondary carries supporting context.
- primary and primary-ink mark active choices and commit actions. focus is independent.
- state-positive, state-warning and state-danger always accompany meaningful labels.

## Typography

display belongs to the catalog and package titles. text carries controls and prose.
numeric carries addresses, input and output types, versions, digests and tabular
measures. Use sentence case. Keep README prose within the measure token and give
tables and code the width they require.

## Layout

Make search reachable from the first catalog viewport, beside the exact published
release when a result is available. Scan the record list by package title and
address, followed by kind and version. Lead a release with its canonical address,
selected version, lifecycle and install action. Place the link to evidence beside
the change result. On a narrow viewport keep actions near the relevant record and
stack its evidence below. Preserve query, filters and focus on return.

## Elevation & Depth

Use ground around the work area and hairline to divide repeated rows on a raised
sheet. Use the same border system for the release header. Reserve panel shadow
for temporary context within reach of its trigger.

## Shapes

Use control radius for actionable components and panel radius for contextual
overlays. Give table boundaries and source excerpts square internal joins.

## Components

- A package row shows its title, exact address and version. Keep the summary
  secondary and include a text label when kind or access affects the next decision.
- The catalog release trail opens the current version or an explicit comparison
  from an earlier published module version. Provider and mirror trails only offer
  an exact release because their comparison operates through the schema workspace.
- A release coordinate pairs an exact version with its canonical address and
  release-level provenance. An install snippet reflects the selected coordinate.
- Evidence rows show status, evidence kind, subject, and observation or validity
  time when available. Put details beside the affected change.
- Publishing, mirror and restore timelines expose the active operation and list
  receipts. On failure expose the first recoverable action next to its stage.

## Do's and Don'ts

- Do put one primary action on the release header. *Why:* Install is the
  frequent return task and must retain an unambiguous subject during navigation.
- Do label “Unknown” and “Untested” with a reason where applicable. *Why:* Missing
  observations can change a promotion decision.
- Do keep a sticky version control clear of the focused element. *Why:* Keyboard
  navigation enters long tables, documentation and evidence beyond the header.
- Don't put release approval, policy decision, and package availability behind one
  “Verified” badge. *Why:* An unreachable approved artifact and a reachable
  candidate version require different recovery paths.

## Numbers

Show versions and digests exactly as stored. Distinguish an unavailable measure
from zero. Keep units on durations and storage. Display timestamp timezone and
make exact timestamps available beside age. A resolved dependency list identifies
the engine and platform when the evidence depends on them.

## Vocabulary

Use the color roles above through properties such as `--ic-primary`.
Text and headings use the `--ic-font-text` and `--ic-font-display` families.
Addresses and data use `--ic-font-numeric`. Use `--ic-measure` for prose,
`--ic-target` for touch controls, `--ic-shell-max` for the working sheet, and
`--ic-shadow-panel` for temporary context. The stylesheet further owns spacing,
sizing, motion durations, and easing. Bind any introduced UI library once
through its theme extension.

## Constraints

- Text contrast is at least 4.5:1 for normal text and 3:1 for large text under
  [WCAG 2.2](https://www.w3.org/TR/WCAG22/) definitions. Identifying control edges
  meet 3:1.
- Every keyboard-reachable control has a visible focus indicator.
- Touch controls target 44 × 44 CSS px. Meet the 24 × 24 CSS px AA size criterion
  or a documented exception.
- No horizontal page scroll at 320 CSS px except inside labelled regions that
  require two-dimensional layout.
- Every status and change carries a word or symbol with a text equivalent.
- Reduced-motion preferences preserve all controls, data, focus and outcomes.
  Non-essential transitions resolve immediately. No animation blocks activation.
- No font, icon, stylesheet, script or documentation renderer uses a CDN.
- No unauthorized release, namespace, count, suggestion, evidence or action is
  revealed by the interface. Operator alerts distinguish dependency failure from
  registry process health.

## Direction

The [provisional brief](.design/briefs/_project.md) owns the visual choice and its
alternatives. Take reference navigation from MDN, explicit source and version
selection from Terraform Registry, and dense contract browsing from OpenDepot
Workshop. Match those strengths against rendered tasks. When a visual device
competes with reading the exact coordinate, give the coordinate the clearer place.

The December 2026 review checked three adjacent workflows against their own
documentation and public product captures.

| Reference | What InfraCairn applies |
| --- | --- |
| [Terrakube private registry](https://terrakube.io/#backend) | Place package source, selected version and install action in the same header so the pinned coordinate stays obvious from every release section. |
| [env zero module usage](https://docs.envzero.com/guides/admin-guide/private-registry/modules/module-usage) | Link to scoped compatibility observations at the point of an upgrade decision. A static comparison and a recorded run retain their individual meanings. |
| [Argo CD ApplicationSets UI](https://argo-cd.readthedocs.io/en/stable/user-guide/application-set-ui/) | Keep status with the record it describes and expose exact detail on demand. A short two-version trail works for the catalog because its links resolve to real release IDs. |

The search illustration is an original ImageGen asset with engraved alpine
watershed contours on evergreen paper. It has no embedded text, is served as a
local WebP, and adds no functionality that depends on seeing it.

## Traps

- The projected `--ic-ground` is light only. Test the actual dark scheme
  instead of treating generated values as measurements of every state.
- The `hairline` divides adjacent rows. Use `boundary` when the edge identifies
  a form control.
- The `display` role gives catalog and release titles character. Controls, data
  and document headings follow the text or numeric role.
- A positive evidence result only speaks for its subject. On comparison,
  keep its version, digest and scope visible alongside the state-positive role.
- A primary install control is useful only when the current identity and policy
  allow the exact artifact. Keep any contextual reason close to the control.

## Motion

Use feedback for copy and selection, state for a changed result, and reveal for
an evidence panel opening from its row. Keep the release coordinate fixed during
tab changes. When a compare hunk opens, move from the row to its details and
keep the initiating control in place. A quick reselection retargets the current
transition. Publishing and restore stage motion responds to confirmed progress
events. Reduced motion uses the same states, text and focus with immediate settling.

## Accessibility

Use native landmarks and one main heading. Label search and preserve semantic
headers in reflowed data. Announce copy politely and action errors once. Return
focus to the opening control after dismissal. Walk through the actual release
journey with a screen reader as well as automation.

## Corrections

When a human says a result is wrong, append one line to
[the inbox](.design/corrections.md) using
`- YYYY-MM-DD · <surface> · <what was wrong> · <what fixed it> · <evidence path>`.
Designmd routes the correction to the contract, tokens or an executable check.
