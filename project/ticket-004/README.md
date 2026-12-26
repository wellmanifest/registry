# Ticket 004: Own standard paths in integration workstream

- **ID**: ticket-004
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-26

## Goal and scope

Declare ownership of `dsl-manifest.json`, `standard/**`, `schemas/**`, `spec/**`, `examples/**`, and `js/**` in `coordination.workstreams.integration.ownedPaths` so `wellmanifest/registry` clears `GOV-WORKSTREAM-005` and permits migrating `dsl-manifest.json` under an `integration` ticket.

## Acceptance criteria

- [x] AC-01: `.governance/manifest.json` assigns all 35 previously unowned standard paths to `integration`.
- [x] AC-02: `./project/governance-check.sh` passes with 0 errors and 0 warnings (`GOV-PASS`).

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
| Estimated effort | 44 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
