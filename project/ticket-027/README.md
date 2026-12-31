# Ticket 027: FBB-17 Booking Bridge specialist qualification and privacy projection

- **ID**: ticket-027
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-31

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION from the owner's 2026-12-31 request to implement
the Atlas r6.85 proposals. FBB-17 / PLF-44430 is a single-record private
directory view over synthetic verifier assertions. No network lookup, bulk
register access, patient identity, clinical advice, prescription operation,
or live deployment. Independent validation required.

## Acceptance criteria

- [x] AC-01: Separate profession, qualification, facility and prescribing evidence.
- [x] AC-02: Verify subject, source, check date and expiry. Treat uncertainty as a stop.
- [x] AC-03: Withhold the service after withdrawal, preserve unknown cost and deny execution.

Full local suite passed with 102 tests, 71 subtests and 10 skips.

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
