# Ticket 017: Add read-only DockURI catalog manifest for wellmanifest/registry

- **ID**: ticket-017
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Add `operations/dockuri.json` (`wellmanifest.dockuri/manifest/v1`,
`catalog_only_no_execution_grant`, `grants_execution_authority: false`)
declaring 6 pure/read-only Registry operations aligned with Atlas r6.49
`GAP-REG-RESOLVE-001` (`validate_three_urn_binding`,
`resolve_cross_repo_registry`, `load_and_resolve_cross_repo`,
`verify_projection`, `resolve_projection_report`, `compile_registry_spec`).

Conformance and smoke tests live in a follow-up `application` ticket
(`tests/test_dockuri_manifest.py`) per workstream ownership rules.

## Acceptance criteria

- [x] AC-01: `operations/dockuri.json` validates as strict JSON with 6 unique closed pure/read-only operations and `grants_execution_authority: false`.
- [x] AC-02: Existing `wellmanifest/registry` unit test suite and `./project/governance-check.sh` pass cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
