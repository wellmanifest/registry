# Ticket 019: Add DockURI catalog manifest conformance tests for wellmanifest/registry

- **ID**: ticket-019
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Add zero-skip conformance and smoke tests in `tests/test_dockuri_manifest.py`
verifying `operations/dockuri.json` (`ticket-017`) for strict JSON, secret-free
content, closed read-only schemas, unique IDs/URIs, callable `runtimeRef`
resolution, signature parity, and `validate_three_urn_binding` smoke checks
(valid binding and mutable `https://` rejection with `REG-XREPO-HTTP`).

## Acceptance criteria

- [x] AC-01: `tests/test_dockuri_manifest.py` passes with zero skips and validates all 6 catalog operations.
- [x] AC-02: `ruff check tests/test_dockuri_manifest.py` reports zero issues.
- [x] AC-03: Full unit test suite and `./project/governance-check.sh` pass cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
