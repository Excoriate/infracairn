# Field atlas token review

11 December 2026. A local sample exercised the real token stylesheet with
clearly labelled synthetic content. The actual registry paths remain open for
implementation and render review under the [registry brief](../briefs/registry.md).

## Observations

| Check | Result |
| --- | --- |
| Contract projection | `designmd_render.py --source web/src/tokens.css --check DESIGN.md` matched 37 keys. |
| Contract lint | `designmd_lint.py --repo . --source web/src/tokens.css DESIGN.md` exited 0 with strict PyYAML checking available. One warning, `token-source-backref-missing`. The user-authored consent file was absent. The read-head check printed an optional instruction line and made no changes. |
| Surface brief | `brief_lint.py .design/briefs/registry.md --repo .` passed. The project is provisional. |
| Browser captures | The functional `web:agent-browser` wrapper reported verified page identity. Captured 375×812 and 1440×900 in light/dark and default/reduced motion. |
| Contrast | Independently calculated 15 pairs from browser-resolved custom properties per scheme. Normal text had a minimum of 5.756:1 light and 7.990:1 dark. The lowest tested identifying edge or focus pair was 3.599:1 light and 4.407:1 dark. The pairs are limited to the intended token combinations. |
| Responsive | At 320 CSS px, document scroll width equalled the viewport in the sample. Desktop light and mobile dark captures were visually inspected. |
| Fixture interaction | Tab reached the package input and disclosure button. Enter exposed evidence and kept focus on the trigger. A default reveal was in progress at the next animation frame. A rapid close/reopen resolved to open. In reduced motion the same disclosure opened with computed duration zero. |
| Mechanical floor | `detect.py --substrate web web/src/tokens.css` exited 0, with `scanned=1 skipped=0 rules=29 overlay=ok unmatched=0`. The scan applies to the stylesheet only. |

Local capture directory is `.design/captures/token-preview/r1-20261211T084910Z/`.
Its manifest records the artifact hashes and verified URI. Interactive checks
are recorded in `behavior.json`. Captures are excluded from Git.

## Render judgment

Editorial display type gives the opening a clear hierarchy while the smaller
coordinate type remains legible. The first mobile viewport places search and
results ahead of the optional release route. This preserves orientation at the
cost of a secondary section moving below the fold. Use real release lineage to
earn the diagram and keep exact install actions beside the selected release.

The sample establishes a visual vocabulary and discrimination between the
styles. Comparison against live competitor workflows, keyboard continuity in
the actual application, stateful upgrade decisions, role-scoped access,
performance, forced colors and assistive-technology results remain open.
