# Ticket 021: Render and check public Markdown from pinned Registry artifact projections (PLF-26116)

- **ID**: ticket-021
- **Owner**: agent:codex (implementation)
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

PLF-26116, SESSION_EXECUTION_AUTHORIZATION, 2026-12-29. Add an opt-in
documentation consumer for existing Registry compiler, Policy DSL, artifact URIs
and project-ssot. Scope covers public Markdown, inert SVG, portable catalog,
selective regeneration, migration tests and read-only checks. Keep default
compilation, adapters and all protected paths unchanged. No Atlas writes, HID
models, account changes or releases. Consumer has separate scope.

On 2026-12-29 the owner authorized this change for protected review and
merge into `main`. The independent Validator must approve the exact head.
The request excludes releases and deployment.

## Acceptance criteria

- [x] AC-01: Verify pinned public sources, licenses, schema, digests and Registry references.
- [x] AC-02: Render twice identically, detect drift and preserve Markdown links.
- [x] AC-03: Fail closed on private, missing, duplicate, cyclic or unsafe inputs.
- [x] AC-04: Verify selective updates, no execution and unchanged legacy behavior.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 52/100 |
| Complexity | M |
| Estimated effort | 54 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
