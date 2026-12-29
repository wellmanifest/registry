# Plan: ticket-023

Close all 6 non-closed `outputSchema` definitions in `operations/dockuri.json` (`validate_three_urn_binding`, `resolve_cross_repo_registry`, `load_and_resolve_cross_repo`, `verify_projection`, `resolve_projection_report`, `compile_registry_spec`) while preserving `authority: "catalog_only_no_execution_grant"`, `grants_execution_authority: false`, and all 6 operation IDs/URIs/`inputSchema` definitions.

Recursive schema-closure and live return-shape assertions in `tests/test_dockuri_manifest.py` are delivered in the paired `application`-workstream follow-up ticket, matching the `ticket-017` / `ticket-019` ownership split.
