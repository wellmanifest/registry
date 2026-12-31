# Ticket 026: FBB-02 Booking Bridge service catalog projection

- **ID**: ticket-026
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-31

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION from the owner's 2026-12-31 request to implement
the Atlas r6.85 proposals. This ticket owns FBB-02 (wellmanifest/registry/fbb-02).
Project service catalog records into a read-only shortlist for the FBB-01 request
contract. Use synthetic data. Booking, contact, payment and clinical authorization
are outside this scope. Publication requires independent validation.

## Acceptance criteria

- [x] AC-01: Keep unknown source, unknown price and a confirmed zero price distinct.
- [x] AC-02: Match area, service, time budget, travel and explicitly allowed channels.
- [x] AC-03: Verify withdrawal, stale evidence, malformed inputs and ambiguous catalog entries with offline tests.

Verified by 12 catalog tests and a local smoke test using the FBB-01 serialized request.
Planfile PLF-44415 depends on the Fabless intake record PLF-014.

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
| Estimated effort | 51 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
