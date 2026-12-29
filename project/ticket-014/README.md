# Ticket 014: Add ui-component source kind and catalog adapter

- **ID**: ticket-014
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

`SESSION_EXECUTION_AUTHORIZATION`: User explicitly selected Track (a) to add
the `ui-component` domain in `wellmanifest/registry` (`application` workstream).

Scope (repo-relative):
- `src/wellmanifest_registry/parser.py`: add `"ui-component"` to `VALID_SOURCE_KINDS`.
- `src/wellmanifest_registry/evaluator.py`: allow the 9 UI component fields in `PROJECTION_ALLOWED_FIELDS`.
- `src/wellmanifest_registry/adapters.py`: add `_adapt_ui_component_catalog` and dispatch `ui-component-catalog*` adapters with fail-closed `REG-DOM-006` validation.
- `tests/test_ui_component_domain.py`: cover positive cross-domain FakturApp2/Fabless catalogs and fail-closed rejection of invalid `uri`/`urn`, `render_mode`, `definition_kind`, `cache_policy`, inline secrets, and symlinks.

Note: normative spec/schema updates (`spec/REGISTRY_STANDARD.md`, `schemas/**`, `standard/registry_check.py`, `dsl-manifest.json`) belong to the `integration` workstream and are tracked separately.

## Acceptance criteria

- [x] AC-01: `compile_registry_spec` accepts `KIND = "ui-component"` with `ui-component-catalog@v1` and `json-entries@v1`.
- [x] AC-02: `_adapt_ui_component_catalog` validates `uri`/`urn`, `render_mode`, `definition_kind`, and `cache_policy` fail-closed (`REG-DOM-006`) and preserves catalog-only authority (`grants_execution_authority: false`).
- [x] AC-03: Inline secrets and symlinks are flagged and excluded from projections.
- [x] AC-04: Unit tests, `standard/registry_check.py --all`, `./project/governance-check.sh`, and `wellman check` pass.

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
