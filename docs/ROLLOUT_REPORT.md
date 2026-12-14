# Wellmanifest Registry Rollout Report (`wellmanifest/registry@0.2.0`)

Snapshot date: **2026-12-14**  
Standard repository: `wellmanifest/registry` (`main` at `0.2.0`)

## 1. Standard Evolution (`0.1.0` -> `0.2.0`)

- **`0.1.0`**: Normative specification (`spec/REGISTRY_STANDARD.md`), GBNF grammar (`spec/registry-dsl.v1.gbnf`), closed JSON Schemas, Policy DSL v1.1 parser/evaluator, `repo-json@1` + TOON + GBNF emitter, dual-hash `.meta.json` sidecar, S1 checker (`standard/registry_check.py`), Node ESM verifier (`js/registry-check.mjs`).
- **`0.1.1` – `0.1.2`**: `COLLECTION_KEY` and expanded collection auto-discovery (`protocols`, `providers`, `offers`, `stages`, `nodes`, `processes`, `services`, `models`, `tools`), boolean `mutating` effect derivation, `sourceId`/`operation`/`name` ID fallbacks, scalar metadata preservation.
- **`0.1.3` – `0.1.4`**: Dotted `COLLECTION_KEY` (`spec.projects`), root-dict `"."`, string-list item adaptation (`public_uris`, `routes`) with `/command/` vs `/query/` effect inference, `process_ref` URI fallback.
- **`0.1.5` – `0.1.6`**: `skillId`, `code`, `verb` ID fallbacks, `urn` URI fallback, wildcard `*` segments in `COLLECTION_KEY` (`schemes.*.operations`, `routes.*`), boolean `side_effects` effect mapping.
- **`0.1.7`**: `"query"`/`"command"` effect normalization, `action_id` and `reference` ID fallbacks, `reference` resolution in `explicit_uri`, `action_id`/`connector_id`/`engine` scalar fields.
- **`0.1.8`**: Preserve leading dots on dot-directory `ROOTS` and `EXCLUDE` paths (`_strip_dot_slash` replacing `.lstrip("./")`, e.g. `.governance/poa-operations.json`).
- **`0.1.9`**: `ticket` ID fallback (after `action_id`, before `name`) and `ticket`/`anomaly_class` scalar preservation for suite catalogs with shared project names.
- **`0.2.0`**: Fail-closed Phase 2 runtime readers (`wellmanifest_registry.load_projection` / `verify_projection` and Node ESM `js/registry-reader.mjs`), `verify` / `read` CLI subcommands, and `docs/PHASE2_CUTOVER.md` (`PLF-35627`).

## 2. Live Rollout Coverage (Verified 2026-12-14)

- **GitHub Pull Requests (`is:pr "Policy DSL v1.1" archived:false`)**: **158 `MERGED`**, **0 `OPEN`** (all 23 waves merged).
- **Wave 23 (`0.1.9`, verified `MERGED`)**:
  - `uri-pot/uribench`: **13** entries (`suites/continuous-catalog.yaml` via `origin/main`) -> `https://github.com/uri-pot/uribench/pull/3` (`MERGED`, merge commit `f98d6ef`, `PLF-35612` reconciled as `done`).
  - `subactor/validator-agent`: **357** entries (`config/direct-pr-registry.json`, `ticket-929`, `GOV-PASS`) -> `https://github.com/subactor/validator-agent/pull/1013` (`MERGED`, merge commit `cded101`, `PLF-35561` reconciled as `done`).
- **Local Worktree Cleanup**:
  - Retired **134** verified-`MERGED` clean owned worktrees (receipt stored in `.subactor/recovery/registry-rollout-20261214/retired-worktrees.json`, including `subactor/validator-agent` `ticket-930`).
  - Preserved **1** local-only worktree on the archived repository `wronai/hypervisor` (`feat/adopt-registry-policy-dsl` at `9fee334`).

## 3. Central Planfile Queue Reconciliation (`49` Per-Project Tickets)

All tickets in `.subactor/recovery/registry-rollout-20261214/queued-tickets.json` were created with canonical per-project repository bindings (`sync.planfile_target.repository` + `repository:<owner>/<repo>`) and verified via `GET /tickets/<id>`.

### Reconciled as `done` (`17`)

| Planfile ID | Repository | Merged PR | Merge Commit |
| --- | --- | --- | --- |
| `PLF-35559` | `heyasa/willcore` | `#40` | `c8de48c` |
| `PLF-35560` | `heyasa/heyasa` | `#1478` | `557a882` |
| `PLF-35561` | `subactor/validator-agent` | `#1013` | `cded101` |
| `PLF-35567` | `subactor/subllm` | `#319` | `0ba2488` |
| `PLF-35571` | `twinerd/prepanel` | `#43` | `892ceb6` |
| `PLF-35580` | `paxlet-com/connect-heyasa-com` | `#5` | `c9e554f` |
| `PLF-35581` | `paxlet-com/examples` | `#18` | `3338777` |
| `PLF-35582` | `semcod/prefact` | `#518` | `599345f` |
| `PLF-35587` | `tellmesh/uri2ops` | `#2` | `cc27893` |
| `PLF-35588` | `uri-pot/uriportal` | `#59` | `8611b5b` |
| `PLF-35590` | `wellmanifest/modularity` | `#23` | `f4d746c` |
| `PLF-35591` | `urirun-connectors/urirun-connector-router` | `#2` | `5504f11` |
| `PLF-35607` | `bioxfoundry/twin-dsl` | `#3` | `513e10d` |
| `PLF-35609` | `semcod/portalhub` | `#17` | `c282ae2` |
| `PLF-35612` | `uri-pot/uribench` | `#3` | `f98d6ef` |
| `PLF-35625` | `subactor/validator-agent` (`registry-policy` CI gate) | `#1014` | `dc8a6289` |
| `PLF-35627` | `wellmanifest/registry` (`0.2.0` cutover) | `main` | `876c264` |

### Remaining `open` (`32`) by Category

- **Phase 2 platform integration (`1`, `high`)**: `PLF-35622` (`wellmanifest/wellman` — integrate `wellmanifest/registry` into `wellman.registry` and `wellman check`; currently blocked by `GOV-WORK-START-001` scope reservation on foreign active `ticket-180` + untracked `docs/ANALYSIS/PLF-34937-issue-182-jobs-2026-12-13.md`).
- **Dirty primary checkout / active sibling worktrees (`12`)**: `PLF-35557` (`heyasa/willman`), `PLF-35558` (`heyasa/willmux`), `PLF-35563` (`subactor/connectors`), `PLF-35578` (`autogrammar/data2dsl`), `PLF-35579` (`maskservice/viewer`), `PLF-35583` (`subactor/llm-code-benchmark`), `PLF-35584` (`subactor/shell`), `PLF-35585` (`subactor/skills-agent`), `PLF-35586` (`subactor/www-sub-actor`), `PLF-35589` (`wellmanifest/lifecycle`), `PLF-35608` (`kvmouse/esp32key`), `PLF-35610` (`semcod/uncrash`).
- **`GOV-WORK-START-001` / foreign ticket observation (`6`)**: `PLF-35551` (`dockuri/willrust`), `PLF-35555` (`dockuri/paxlet`), `PLF-35569` (`wellmanifest/data-plane`), `PLF-35570` (`wellmanifest/wellman`), `PLF-35576` (`wellmanifest/goal`), `PLF-35598` (`uri-pot/old_uripot`).
- **Broken or untracked governance index (`5`)**: `PLF-35552` (`dockuri/urirun-llm-runtime`), `PLF-35553` (`dockuri/curi`), `PLF-35554` (`dockuri/dockuri-spec`), `PLF-35564` (`subactor/offer`), `PLF-35565` (`subactor/twin-developer`).
- **`GOV-SYNC-001` misnamed `.governance/required-checks.json` (`2`)**: `PLF-35599` (`if-uri/urirun-llm-runtime`), `PLF-35606` (`lockerless/llm-account-inventory`).
- **Pre-commit hook requires `ticket-NNN` without `new-ticket.sh` (`4`)**: `PLF-35572` (`urirun-connectors/urirun-connector-plesk`), `PLF-35575` (`wellmanifest/pcb`), `PLF-35603` (`wellmanifest/sch`), `PLF-35628` (`zlecenia/cm`).
- **Security gate `REG-SEC-001` (`has_secret_literal=True`) (`1`)**: `PLF-35604` (`digitaltwin-run/plesk-service-twin`).
- **Untracked catalog missing from `origin/main` (`1`)**: `PLF-35611` (`tom-sapletta-com/ymll`).

## 4. Verification Baseline on `0.2.0`

- `PYTHONPATH=src python3 -m unittest discover -s tests -v`: **18/18 OK**
- `node --test tests/test_js_reader.mjs`: **2/2 pass**
- `python3 standard/registry_check.py --all`: `REGISTRY-S1-CONFORMANCE-PASS`
- `PYTHONPATH=src python3 -m wellmanifest_registry.cli check examples/ecosystem.registry.policy --root examples`: `REGISTRY-CHECK-PASS`
- `PYTHONPATH=src python3 -m wellmanifest_registry.cli verify examples/generated/poa-registry.json --root examples`: `REGISTRY-RUNTIME-PASS`
- `node js/registry-check.mjs examples/generated/poa-registry.json`: `REGISTRY-JS-PASS`
