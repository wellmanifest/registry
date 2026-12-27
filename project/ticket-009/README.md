# Ticket 009: Carry example phrases by language into projections

- **ID**: ticket-009
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-27

## Goal and scope

The owner asked for operation manifests with example phrases in Polish, English and German,
negative examples and context. The adapters for `dockuri-manifest@v2` and `poa-descriptor@v1`
carry these fields. A projection contains them only when its spec records them, so text of a
private source is not published by default. The projection schema does not change.

## Acceptance criteria

- [x] AC-01: `examples` and `negative_examples` keep their language tags; a plain list gets `und`.
- [x] AC-02: Without `RECORD` in the spec no example reaches a projection.
- [x] AC-03: A wrong shape is an error.
- [x] AC-04: Existing tests pass and committed projections do not change.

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
