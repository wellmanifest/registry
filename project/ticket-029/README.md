# Ticket 029: Detect inline secret assignments in has_secret_literal

- **ID**: ticket-029
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-31

## Goal and scope

Close the secret-detection gap observed during Atlas r6.98 native qualification of
`wellmanifest/registry#34`: `has_secret_literal()` matched only token prefixes
(`sk-`, `ghp_`, `gho_`, `AKIA`, PEM headers) and admitted inline assignments such
as `api_key=<canary>` inside free-text fields like `desc`.

Extend `SECRET_LITERAL_PATTERNS` in `src/wellmanifest_registry/parser.py` to
reject inline key-value secret assignments (`password`, `passwd`, `secret`,
`api_key`/`apikey`, `access_token`, `client_secret`, `bearer_token`,
`private_key`) while preserving opaque references (`vault:`, `ref:`, `env:`,
`lockerless:`, `urn:secrets:`), placeholders (`{...}`, `<...>`, `$...`), empty
strings, and `true`/`false`/`null`/`none`.

## Acceptance criteria

- [x] AC-01: All existing registry tests pass with zero false positives.
- [x] AC-02: Inline `api_key=...` and sibling secret assignments trigger
  `SECRET_LITERAL_FORBIDDEN` in exclusion sidecars without leaking values, while
  opaque references, placeholders, and null/boolean literals remain admitted.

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
