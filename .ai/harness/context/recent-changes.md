# Recent changes that affect the next edit

The initial implementation landed at `e1ab203`. The current harness is being built over
the publicly observed baseline `a4c0e30`.

| Revision | Surface | What to inspect next |
|---|---|---|
| `4005275` | Contract review and self-hosted operations | Use both the exact-version UI and the relevant native/backup check when changing evidence or restore. |
| `cc4f029` | Packaged web tools and release workflows | Review artifact packaging and stable evidence separately when changing the build. |
| `a4c0e30` | Local qualification and recovery | Keep the signal-cut demo cleanup witness and the confirmed PostgreSQL backup/restore scope. |

The current change replaces Make with Just, introduces Go lint configuration and raises the
toolchain floor. The [contributor guide](../../../CONTRIBUTING.md), recipes, and CI jobs
describe the current command surface. Review this map after the next cross-boundary change.
