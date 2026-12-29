# Plan: ticket-024

Add recursive `_assert_closed_schema` validation over all 6 operations in `operations/dockuri.json` (closed in `ticket-023`) and live return-shape parity checks for `validate_three_urn_binding`, `compile_registry_spec`, and `resolve_cross_repo_registry` (`RESOLVED`, `GAP_UNRESOLVED`, `INVALID` branches) in `tests/test_dockuri_manifest.py` with zero skips.
