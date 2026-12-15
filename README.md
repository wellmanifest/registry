# wellmanifest/registry

Normative Wellmanifest domain pack for **declarative registry generation via Policy DSL v1.1** across four domains:

1. **URI Functions** (`uri-function`, e.g. `proc://...` in `dockuri`, `wellmanifest/mcp`)
2. **Connectors** (`connector`, e.g. `scheme://...` in `urirun-connectors`, `subactor/uriprocess`)
3. **SOA Services** (`soa-service`, e.g. `service://...` / `https://...` in `wellmanifest/scope`, `subactor/registry`)
4. **POA Processes** (`poa-process`, e.g. `/v1/poa/registry` in `wellmanifest/poa`, `paxlet`, `urtlog`)

Instead of hand-editing generated registry JSON/YAML files, repositories author **Policy DSL v1.1 rules** (`*.registry.policy` / `*.rules.dsl`) declaring **sources**, **admission/rejection predicates**, **invariants**, and **target projections**. Generated outputs are read-only, deterministic projections (`repo-json@1`, `toon@1`, `gbnf@1`) with SHA-256 sidecars verified in CI (`--check` / `wellman check`).

## Boundary Matrix (HOME vs ADOPT)

- `HOME`: `wellmanifest` · `shape`: `domain_pack`
- `ADOPT`: `wellmanifest/dsl`, `wellmanifest/policy-dsl` (`v1.1`), `wellmanifest/new-project`

| Concern | HOME | Notes |
| --- | --- | --- |
| **Declarative registry DSL spec, compiler, adapters & drift check** | **this pack** | `wellmanifest.registry/spec/v1`, `projection/v1`, `sidecar/v1` |
| **Policy DSL grammar & IR** | `wellmanifest/policy-dsl` | `wellmanifest.policy/ir/v1.1` (`SOURCE`/`PROJECTION` blocks, named args, `SUBSET`/`STARTS_WITH`/`NULL`) |
| **Execution authority / grants** | `wellmanifest/authority-lifecycle`, `subactor/aql` | A registry entry NEVER grants execution authority (`grants_execution_authority: false`) |
| **Secret values** | `wellmanifest/secrets`, `lockerless` | Only opaque `credential_ref` pointers are allowed; inline secrets fail closed (`REG-SEC-001`) |
| **Runtime stores & gateways** | `dockuri`, `uritime/urtlog`, `subactor/registry` | Adopt this standard and generate projections from `.registry.policy` |

## Quick Start (Zero Dependencies, Python 3.11+)

```bash
# Validate a registry policy specification
PYTHONPATH=src python3 -m wellmanifest_registry.cli validate examples/ecosystem.registry.policy

# Build deterministic projections + .meta.json sidecars + TOON/GBNF
PYTHONPATH=src python3 -m wellmanifest_registry.cli build examples/ecosystem.registry.policy --root examples

# Fail-closed drift check (for CI / pre-commit / wellman check)
PYTHONPATH=src python3 -m wellmanifest_registry.cli check examples/ecosystem.registry.policy --root examples

# Live dynamic resolution (loads verified cache or recompiles on source/DSL/TTL drift)
PYTHONPATH=src python3 -m wellmanifest_registry.cli resolve examples/dynamic-fleet.registry.policy --root examples

# Standalone S1 conformance check
python3 standard/registry_check.py --all

# Node ESM read-only consumer check
node js/registry-check.mjs examples/generated/poa-registry.json
```

## Documents

- [`spec/REGISTRY_STANDARD.md`](spec/REGISTRY_STANDARD.md) — normative rules (`REG-SPEC-001..002`, `REG-SEC-001`, `REG-AUTH-001`, `REG-DET-001`, `REG-DRIFT-001`, `REG-DOM-001..005`, `REG-DYN-001`)
- [`spec/registry-dsl.v1.gbnf`](spec/registry-dsl.v1.gbnf) — closed GBNF grammar for LLM rule proposals
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — compilation pipeline & domain boundaries
- [`docs/ADOPTION_GUIDE.md`](docs/ADOPTION_GUIDE.md) — migrating hand-edited registries to Policy DSL v1.1
- [`examples/ecosystem.registry.policy`](examples/ecosystem.registry.policy) — complete 4-domain reference policy
