# Adoption Guide

To replace a hand-edited JSON/YAML registry with a declarative Policy DSL v1.1 specification:

1. Create `<name>.registry.policy` (or `.governance/registry.policy`) declaring:
   - `SOURCE` blocks for your upstream manifests/catalogs;
   - `PROJECTION` blocks for every generated JSON/TOON/GBNF artifact;
   - `RULE` and `SCOPE` clauses expressing admission, sanitization, and exclusions;
   - `ASSERT` invariants (`UNIQUE`, `COUNT`, `ALL_HAVE`).
2. Generate projections and sidecars:
   ```bash
   wellmanifest-registry build .governance/registry.policy --root .
   ```
3. Enforce drift protection in CI and `wellman check`:
   ```bash
   wellmanifest-registry check .governance/registry.policy --root .
   wellman check
   ```
4. Commit both the `.registry.policy` SSOT and the generated projection + `.meta.json` sidecar. Any manual edit to the generated file will fail `wellman check` with `GOV-REG-DRIFT-001`.
