# Ticket 015: Add cross-repo read-only 3-URN registry resolver

- **ID**: ticket-015
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Implement Atlas r6.49 P0 **`GAP-REG-RESOLVE-001`** (unified read-only
cross-repo Planfile/Scope/Report/URG registry resolver with 3-URN refs) in
`src/wellmanifest_registry/cross_repo.py`, composing verified
`RegistryProjection` / `load_projection` instances without modifying any
existing files.

Non-goals:
- Read-only catalog resolution only (`authority: "catalog_only_no_execution_grant"`,
  `grants_execution_authority: false`, `auto_import: false`).
- No edits to existing compiler, adapter, evaluator, emitter, runtime, CLI, or
  manifest files.
- No new canonical Atlas IDs.

## Acceptance criteria

- [x] AC-01: `validate_three_urn_binding`, `resolve_cross_repo_registry`, and
  `load_and_resolve_cross_repo` enforce mutually distinct 3-URN references,
  reject mutable `http://`/`https://` refs and non-read-only effects, detect
  cross-projection conflicts, deduplicate identical bindings, and preserve
  explicit `GAP_UNRESOLVED` records.
- [x] AC-02: Zero-skip tests in `tests/test_cross_repo_resolver.py` cover all
  8 `PLANFILE_RECONCILE_OPERATIONS`, real on-disk `poa-registry.json` loading,
  gaps, 3-URN/HTTP/effect/auth rejections, conflicts, and idempotency.
- [x] AC-03: `ruff check`, `unittest`, `compileall`, and
  `./project/governance-check.sh` pass.

## Verification commands

- `ruff check src/wellmanifest_registry/cross_repo.py tests/test_cross_repo_resolver.py`
- `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m unittest discover -s tests -p test_cross_repo_resolver.py -v`
- `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m unittest discover -s tests`
- `PYTHONDONTWRITEBYTECODE=1 python3 -m compileall -q src tests`
- `PYTHONDONTWRITEBYTECODE=1 ./project/governance-check.sh`
