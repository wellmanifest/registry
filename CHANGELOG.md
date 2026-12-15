# Changelog

## 0.3.0
- Activate `PROFILE` and `DEFAULTS` blocks plus `DO APPLY_PROFILE` execution, `DO SET` propagation into `entry`, and action-level `WHEN` guards in `parser.py` / `evaluator.py`.
- Add `workspace-ci@v1` adapter and `collect_source_digests()` in `adapters.py` to dynamically discover `<owner>/<repo>` git checkouts, `.governance/required-checks.json`, `.github/workflows/*.yml`, and OneDev `repositories.toml` coverage without hardcoded repo lists.
- Record `sourceFingerprint` and closed-object `sourceDigests` in `.meta.json` sidecars for tracked/dynamic projections (`REFRESH = "on-source-change"` / `workspace-ci@v1`), using atomic writes (`os.replace`) while keeping non-tracked `0.1.x`/`0.2.0` sidecars byte-identical.
- Add live `resolve_projection()` / `resolve_projection_report()` + `resolve` CLI subcommand and `--check-sources` / `--check-ttl` verification in Python (`runtime.py`) and Node ESM (`js/registry-reader.mjs`).
- Harden `standard/registry_check.py` (symlink rejection across spec/projection/sidecar/extraArtifacts/sourceDigests, `semanticSha256` & `entryCount` drift detection, `sourceFingerprint`/`sourceDigests` parity, continuous `*.rules.dsl` security scan, and updated `_self_test()`).

## 0.2.0
- Add fail-closed Phase 2 runtime readers (`wellmanifest_registry.load_projection` / `verify_projection` in `src/wellmanifest_registry/runtime.py` and Node ESM `js/registry-reader.mjs`) verifying raw+semantic SHA-256, spec SHA-256, `extraArtifacts`, authority flags, and symlinks.
- Add `verify` and `read` subcommands to `wellmanifest-registry` CLI and publish `docs/PHASE2_CUTOVER.md` (`PLF-35627`).
- Keep `GENERATOR_COMPAT_VERSION = "0.1.0"` in `emitter.py` so existing `0.1.x` projections remain byte-compatible without regeneration.

## 0.1.9
- Add `ticket` to `json-entries@v1` ID fallback chain (right after `action_id`, before `name`) so benchmark/suite catalogs with shared project `name` values and unique `ticket` IDs receive distinct entries; preserve `ticket` and `anomaly_class` scalar fields.

## 0.1.8
- Fix dot-directory `ROOTS` and `EXCLUDE` path normalization in `_resolve_source_files` / `_matches_any` (replace `.lstrip("./")` with `_strip_dot_slash`, preserving leading dots on paths such as `.governance/poa-operations.json`).

## 0.1.7
- Normalize `"query"` -> `"read"` and `"command"` -> `"write"` in `_norm_effects`.
- Add `action_id` (before `name`) and `reference` (after `process_ref`) to the `json-entries@v1` ID fallback chain, resolve `reference` in `explicit_uri`, and preserve `action_id`, `connector_id`, and `engine` scalar fields.

## 0.1.6
- Support wildcard segments (`*`) in `COLLECTION_KEY` (e.g., `schemes.*.operations`) in `json-entries@v1`, deriving `<scheme>.<key>` IDs and `<scheme>://<key>` URIs.
- Support boolean `side_effects` -> `["write"]`/`["read"]` derivation, `code`/`verb` ID fallbacks, `urn` URI fallback, and `severity`/`rule`/`message`/`remediation`/`risk`/`scope`/`slug` scalar fields.

## 0.1.5
- Support `skillId` ID fallback in `json-entries@v1` for `wellmanifest.skill-catalog/v1` catalogs and preserve `safetyClass`, `track`, `case_path`, `target`, and `authority` scalar fields.

## 0.1.4
- Extend `json-entries@v1` to adapt string items inside list collections (e.g., `public_uris`, `routes`), deriving `scheme` and `/command/` vs `/query/` `read`/`write` effects.
- Add `group`, `detection`, `default_controller`, `project`, `language`, `operation_uri`, `root_cause_authority`, and `provenance` to preserved generic scalar fields.

## 0.1.3
- Support dotted nested `COLLECTION_KEY` paths (e.g. `spec.projects`) and `"."` root-dict mode in `json-entries@v1`, plus `process_ref` URI fallback and additional scalar/boolean/port metadata fields.

## 0.1.2
- Extend `json-entries@v1` entry ID & URI fallback derivation (`sourceId`, `operation`, `name`) and preserve `type`, `agent`, `adapter`, `role`, `module`, `protocol`, and `baseUrl` scalar fields.

## 0.1.1
- Extend `json-entries@v1` adapter with `COLLECTION_KEY` (and expanded collection auto-discovery for dict/list catalogs such as `protocols`, `providers`, `offers`, `stages`, `nodes`, `processes`) plus versioned entry URIs and scalar metadata preservation.
- Extend `poa-descriptor@v1` and `json-entries@v1` to derive `write`/`read` effects from boolean `mutating` flags when explicit `effect`/`effects` are omitted, falling back to `summary` for descriptions and preserving `method`/`path`/`skill`.

## 0.1.0
- Initial `wellmanifest/registry` normative standard, closed JSON Schemas, Policy DSL v1.1 compiler, domain adapters (URI functions, connectors, SOA services, POA processes), deterministic `repo-json@1` + TOON + GBNF emitter, standalone S1 checker (`standard/registry_check.py`), and Node ESM verifier (`js/registry-check.mjs`).
