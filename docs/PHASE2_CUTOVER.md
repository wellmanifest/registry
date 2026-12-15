# Phase 2 Runtime Cutover Guide (`wellmanifest/registry@0.2.0`)

Phase 1 introduced declarative `*.registry.policy` specs, deterministic `repo-json@1` + `.meta.json` + `.toon` projections, and fail-closed drift tests across repositories. **Phase 2 (`0.2.0`)** completes the cutover so services read **only verified projections** at runtime and never parse legacy hand-edited catalogs directly.

## 1. Fail-Closed Runtime Verification Contract

Both Python (`wellmanifest_registry.load_projection`) and Node.js (`js/registry-reader.mjs` `loadProjection`) enforce all of the following before returning any catalog entry:

- **`REG-SEC-001`**: Refuse symlinked projection JSON, `.meta.json` sidecar, source `.registry.policy`, or `extraArtifacts` outputs (unless explicitly overridden).
- **`REG-AUTH-001`**: Require `authority === "catalog_only_no_execution_grant"` and `grants_execution_authority === false`.
- **`REG-SPEC-002`**: Enforce `wellmanifest.registry/projection/v1` schema envelope and optional `expected_target_schema` match.
- **`REG-DRIFT-001`**: Verify:
  1. Raw file bytes SHA-256 equals `meta.artifactSha256`.
  2. Canonical sorted JSON SHA-256 equals `meta.semanticSha256`.
  3. `meta.specSha256 === doc.spec_sha256` (and matches the on-disk `.registry.policy` file when `root` or `spec_path` is provided).
  4. `entry_count === meta.entryCount === len(doc.entries)`.
  5. Every entry in `meta.extraArtifacts` (`.toon`, `.gbnf`) exists on disk and matches its recorded `artifactSha256`.

## 2. Python Runtime Reader Drop-In

```python
from wellmanifest_registry import load_projection

catalog = load_projection(
    "src/registry/generated/process-catalog.projection.json",
    root=".",
    expected_target_schema="wellmanifest.poa/registry/v1",
)

entry = catalog.by_uri("poa://subactor.subllm/process/record-gateway-exchange/v1")
readonly_entries = catalog.filter_effects({"pure", "read"})
```

## 3. Node.js ESM Runtime Reader Drop-In

```js
import { loadProjection } from "wellmanifest/registry/js/registry-reader.mjs";

const catalog = loadProjection(
  "src/registry/generated/connector-routes.projection.json",
  {
    root: ".",
    expectedTargetSchema: "wellmanifest.registry/connectors/v1",
  },
);

const entry = catalog.byId("router://host/route/query/resolve");
const readOnly = catalog.filterEffects(["pure", "read"]);
```

## 4. CLI Runtime Commands (`verify` & `read`)

```bash
# Startup health / readiness check without writing (including tracked sources and TTL)
wellmanifest-registry verify src/registry/generated/service-catalog.projection.json --root . --check-sources --check-ttl

# Live cache-checked resolution (loads cached projection or recompiles atomically on source/DSL/TTL drift)
wellmanifest-registry resolve src/registry/ecosystem.registry.policy --root . --check-ttl

# Read all verified entries or query a single verified entry
wellmanifest-registry read src/registry/generated/service-catalog.projection.json --root . --uri "service://personauth/heyasa/prod/docs"
```

## 5. CI / Publication Gate & Deprecation Checklist

1. **Runtime cutover**: Replace direct runtime `json.load` / `yaml.safe_load` of legacy hand-edited catalogs with `load_projection(...)` / `loadProjection(...)`.
2. **Pre-merge CI enforcement**: Run `wellmanifest-registry check <spec> --root .` plus `standard/registry_check.py --all` so any hand edit to a projection or stale legacy catalog fails closed with `REG-DRIFT-001`.
3. **Deprecation of manual edits**: Reject direct manual changes to generated `*/generated/*.projection.json`, `*.meta.json`, `*.toon`, and `*.gbnf` files; treat `*.registry.policy` + source inputs as the sole regeneration interface.
