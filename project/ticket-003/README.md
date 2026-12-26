# Ticket 003: Adopt native governance v0.20.185

- **ID**: ticket-003
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-26

## Goal and scope

Archive the uncommitted `new-project 0.20.160` draft (primary + expired `ticket-001`) into `.subactor/recovery/pre-v020185-draft-archive-20261226/`, advance `main` to `4bc02d8`, and adopt published `wellmanifest/new-project` `v0.20.185` (`33d67ac97fd9bd9c8bf6a9a0acaebf119d30e818`) cleanly under `ticket-003` with `.governance/manifest.lock.json`, `./project/new-ticket.sh`, `./project/governance-check.sh`, CI workflows, `TODO.md`, and `project/TICKETS.md`.

## Acceptance criteria

- [x] AC-01: Uncommitted `0.20.160` draft archived with SHA-256 sums before cleanup.
- [x] AC-02: Canonical `ticket-003` worktree allocated via `./project/new-ticket.sh` with `--bootstrap-adoption-digest`.
- [x] AC-03: `./project/governance-check.sh` passes cleanly (`GOV-PASS`).
- [x] AC-04: `wellmanifest/new-project v0.20.185` lockfile, allocator, gate, and CI workflows installed.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 72/100 |
| Complexity | L |
| Estimated effort | 220 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
