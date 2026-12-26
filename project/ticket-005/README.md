# Ticket 005: Migrate dsl-manifest.json to wellmanifest.dsl/manifest/v1

- **ID**: ticket-005
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-26

## Goal and scope

Migrate `dsl-manifest.json` to full `wellmanifest.dsl/manifest/v1` schema conformance (`@ c9b44856`), preserving `version: 0.3.0`, `semantics.effectModel: declarative-policy`, `semantics.unknownPolicy: preserve`, and all 11 digest-pinned artifacts.

## Acceptance criteria

- [x] AC-01: `dsl_check.py validate` and `dsl_check.py standards` both report `DSL-PASS (0 errors)`.
- [x] AC-02: `python3 standard/registry_check.py --all` and `unittest discover -s tests` pass.
- [x] AC-03: `./project/governance-check.sh` reports `GOV-PASS (0 errors, 0 warnings)`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 48/100 |
| Complexity | M |
| Estimated effort | 48 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
