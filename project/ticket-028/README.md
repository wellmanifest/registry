# Ticket 028: Add typed per-entry exclusion sidecar for registry projections

- **ID**: ticket-028
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-31

## Goal and scope

Atlas r6.96 P0 noted that compiling a Registry policy with write or secret entries excluded them silently with exit `0`
and no typed per-entry reason sidecar. This ticket adds an opt-in, closed-format `wellmanifest.registry/exclusions-sidecar/v1`
sidecar (`*.exclusions.json`) and fail-closed validator in `src/wellmanifest_registry/exclusions.py`, wired via
`--exclusions` / `--exclusions-dir` on `build` and `check`, and `--exclusions` on `explain`.

Existing `evaluator.py`, `schemas/registry-sidecar.schema.json`, `dsl-manifest.json`, and `examples/generated/*`
remain unchanged (disjoint from inactive `ticket-014`).

## Acceptance criteria

- [x] AC-01: Existing test suite passes unchanged alongside `tests/test_exclusions.py`.
- [x] AC-02: Excluded entries (`write`, `secret`, `symlink`, `REQUIRE` failure, unmatched) emit closed typed `reasonCodes` and `ruleIds` without secret leakage.
- [x] AC-03: Tampering, unknown reason codes, extra keys, bad counts, mismatched digests, or `grantsExecutionAuthority=true` fail closed.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 56/100 |
| Complexity | M |
| Estimated effort | 57 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
