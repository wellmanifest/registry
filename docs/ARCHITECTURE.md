# Architecture

```text
*.registry.policy (Policy DSL v1.1 — SSOT)
        │
        ▼  parser.py (Policy IR v1.1 -> wellmanifest.registry/spec/v1)
Source Adapters (read-only, no_symlink, secret-scan)
   ├── dockuri-manifest@v2        (uri-function)
   ├── uriprocess-native-catalog  (connector)
   ├── wellmanifest-scope-catalog (soa-service)
   └── poa-descriptor@v1          (poa-process)
        │
        ▼  evaluator.py (FORBID > INCLUDE, REQUIRE, ASSERT invariants)
Deterministic Emitter (emitter.py)
   ├── generated/*.json           (repo-json@1, grants_execution_authority: false)
   ├── generated/*.json.meta.json (artifactSha256, semanticSha256, specSha256)
   ├── generated/*.toon           (optional TOON projection)
   └── generated/*.gbnf           (optional closed-enum GBNF for LLM selection)
```

## Boundaries

- **Registry vs Authority**: Registry projections never authorize execution, leases, or merges.
- **Registry vs Secrets**: Secret literals cause immediate fail-closed rejection (`REG-SEC-001`).
- **Registry vs Runtime**: Runtime daemons (`dockuri`, `urtlog`, `subactor/registry`) consume generated projections read-only and verify sidecar digests.
