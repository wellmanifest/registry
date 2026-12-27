# Wellmanifest Registry Standard v0.1

Status: normative S1 specification (`wellmanifest/registry`)
Canonical specification schema: `wellmanifest.registry/spec/v1`
Canonical projection schema: `wellmanifest.registry/projection/v1`
Canonical sidecar schema: `wellmanifest.registry/sidecar/v1`

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, and MAY are
normative when written in uppercase.

## 1. Normative Rules

- **`REG-SPEC-001` (DSL as Single Source of Truth)**: Every governed registry
  projection MUST be compiled from a valid Policy DSL v1.1 document
  (`*.registry.policy`, `.governance/registry.policy`, or `*.rules.dsl`).
  Generated registry artifacts MUST NOT be hand-edited.
- **`REG-SPEC-002` (Closed Source & Projection Declarations)**: Every `SOURCE`
  block MUST declare `KIND` (`uri-function`, `connector`, `soa-service`,
  `poa-process`, `artifact`, or `fleet-policy`) and `ADAPTER`. Every
  `PROJECTION` block MUST declare `SCHEMA` and `OUTPUT`. Unknown block types,
  duplicate `(kind, id)` pairs, or unknown fields MUST fail closed.
- **`REG-SEC-001` (Zero Secrets and Zero Symlinks)**: Registry specifications
  and candidate source payloads MUST NOT contain plaintext secrets (`sk-...`,
  `ghp_...`, `gho_...`, `AKIA...`, PEM keys, or inline secret values) or
  symlinks. Only opaque `credential_ref` pointers are permitted.
- **`REG-AUTH-001` (No Execution or Merge Authority)**: Registry entries are
  catalog/discovery data only. Every generated projection MUST carry
  `authority: "catalog_only_no_execution_grant"` and
  `grants_execution_authority: false`.
- **`REG-DET-001` (Deterministic Output & Dual Digests)**: Projections using
  `repo-json@1` MUST emit UTF-8, LF-only, 2-space indented JSON with sorted keys
  and deterministic entry ordering, paired with a `.meta.json` sidecar carrying
  `specSha256`, `artifactSha256` (exact bytes), and `semanticSha256` (RFC 8785
  canonical JSON).
- **`REG-DRIFT-001` (Fail-Closed Drift Detection)**: `wellmanifest-registry check`
  and `wellman check` MUST fail closed whenever a generated projection is missing,
  manually edited, or out of sync with its `.meta.json` sidecar or source DSL
  digest (`specSha256`).
- **`REG-DOM-001` (URI Function Domain)**: `uri-function` entries MUST expose
  a valid `uri` (e.g. `proc://...`), normalized `effects` (defaulting fail-closed
  to `unknown`), and `input_schema`.
- **`REG-DOM-002` (Connector Domain)**: `connector` entries MUST bind a URI
  `scheme` and owning `repository` with verified catalog/manifest digest when
  pinned.
- **`REG-DOM-003` (SOA Service Domain)**: `soa-service` entries MUST declare
  `scope_uri` or service endpoint (`service://` / `https://`) and MUST NOT
  inline credentials.
- **`REG-DOM-004` (POA Process Domain)**: `poa-process` entries MUST separate
  read-only menu candidates (`pure`/`read`, capped at `MAX_ENTRIES`, default
  `<= 64` for bounded D1 routing) from mutating operations (`write` requires
  explicit `approval = "required"` and `permission`).
- **`REG-DOM-005` (Fleet Policy Domain)**: `fleet-policy` entries (including
  dynamic `workspace-ci@v1` discovery with `PROFILE` / `DEFAULTS` /
  `APPLY_PROFILE` / `DO SET`) MUST remain catalog-only (`REG-AUTH-001`), derive
  explicit `required_checks` / `allowed_base_branches` without hardcoding
  per-repository lists when covered by account/group rules, and reject symlinked
  workspaces (including symlinked ancestor directories pointing inside root) or
  inline secrets (`REG-SEC-001`). When `ONEDEV_CONFIG` is declared, a missing
  file MUST fail closed (`REG-DRIFT-001`), and `exclude` lists on `accounts` /
  `account_groups` MUST be respected. `DO APPLY_PROFILE <ID>` references MUST
  resolve to a declared `PROFILE` block (`REG-SPEC-002`).
- **`REG-DYN-001` (Dynamic Source-Fingerprint Freshness & Live Resolution)**:
  When a projection declares `REFRESH = "on-source-change"` / `TRACK_SOURCES = TRUE`
  or consumes a dynamic `workspace-ci@v1` source, its `.meta.json` sidecar MUST
  record canonical `sourceDigests` and `sourceFingerprint`. Runtime consumers
  calling `resolve_projection` or `verify_projection(..., check_sources=True, check_ttl=True)`
  MUST fail closed or atomically recompile from the SSOT DSL whenever tracked
  sources, DSL digest, or ISO-8601 `TTL` drift. Implementations SHOULD collect
  source candidates and SHA-256 digests in a single pass per resolution rather
  than re-scanning the workspace multiple times.

This pack is a conforming consumer profile of `wellmanifest/policy-dsl` v1.1
(`POLICY "wellmanifest.registry/policy/v1"`). Concrete literal/list values in
typed block fields (`KEY : TYPE = expr`) MUST match their declared `TYPE`
(`REG-SPEC-002`).

## 2. Evaluation Precedence

1. **Symlink & secret pre-screen**: candidates failing `REG-SEC-001` are flagged
   before rule evaluation.
2. **Strict `FORBID > INCLUDE` precedence**: any matching `FORBID INCLUDE`
   (global or `TARGET = <PROJECTION>`) overrides every `DO INCLUDE` for that
   projection.
3. **`DO REQUIRE` gate**: if a matched `REQUIRED` rule evaluates `DO REQUIRE`
   to false, the entry is rejected from the rule's target projections.
4. **Global `ASSERT` invariants**: `UNIQUE`, `COUNT`, `ALL_HAVE`, `HAS_FIELDS`,
   and `MAX_ENTRIES` are checked across the finalized projections; any violation
   aborts emission without writing partial artifacts.
