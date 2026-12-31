"""Typed, secret-free per-entry exclusion sidecar for registry projections."""

from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
from typing import Any

from .evaluator import eval_expr
from .parser import RegistryError, extract_named_args

EXCLUSION_SIDECAR_SCHEMA = "wellmanifest.registry/exclusions-sidecar/v1"
EXCLUSION_REASON_CODES = frozenset(
    {
        "SECRET_LITERAL_FORBIDDEN",
        "SYMLINK_FORBIDDEN",
        "REQUIRE_FAILED",
        "FORBIDDEN_BY_RULE",
        "FORBIDDEN_TARGET",
        "NO_INCLUDE_RULE",
    }
)
_ALLOWED_SIDECAR_KEYS = frozenset(
    {
        "schema",
        "projectionId",
        "specSha256",
        "target",
        "authority",
        "grantsExecutionAuthority",
        "admittedCount",
        "excludedCount",
        "excluded",
    }
)
_ALLOWED_ROW_KEYS = frozenset({"id", "sourceId", "sourcePath", "target", "reasonCodes", "ruleIds"})


def build_exclusion_records(
    spec: dict[str, Any],
    candidates_by_source: dict[str, list[dict[str, Any]]],
    evaluated: dict[str, Any],
) -> dict[str, list[dict[str, Any]]]:
    """Derive deterministic typed exclusion records keyed by projection ID.

    Never copies raw candidate payloads, descriptions, or secret literals.
    Fails closed if target admission diverges from ``evaluated["explain"]``.
    """
    bindings = {b["name"]: b["value"] for b in spec["bindings"]}
    sources_map = {s["id"]: s for s in spec["sources"]}
    projections_map = {p["id"]: p for p in spec["projections"]}
    profiles_map: dict[str, dict[str, Any]] = {
        p["id"]: {f["name"].lower(): deepcopy(f["value"]) for f in p.get("fields", [])}
        for p in spec.get("profiles", [])
    }
    defaults_map: dict[str, Any] = {}
    for blk in spec.get("defaults", []):
        for f in blk.get("fields", []):
            defaults_map[f["name"].lower()] = deepcopy(f["value"])

    explain_log = evaluated["explain"]
    excluded_by_proj: dict[str, list[dict[str, Any]]] = {pid: [] for pid in projections_map}
    explain_idx = 0
    # Mirrors evaluator projection ordering without mutating evaluator outputs.
    projections_entries: dict[str, list[dict[str, Any]]] = {pid: [] for pid in projections_map}

    for src_id, candidates in candidates_by_source.items():
        source = sources_map[src_id]
        for raw_cand in candidates:
            if explain_idx >= len(explain_log):
                raise RegistryError("REG-INV-001", "exclusion trace shorter than candidate stream")
            exp = explain_log[explain_idx]
            explain_idx += 1

            entry = dict(raw_cand)
            for dk, dv in defaults_map.items():
                entry.setdefault(dk, deepcopy(dv))
            ctx = {
                "bindings": bindings,
                "source": source,
                "entry": entry,
                "projections_map": projections_map,
                "projections_entries": projections_entries,
            }
            included_targets: set[str] = set()
            forbidden_targets: set[str] = set()
            forbidden_all = False
            failed_require = False
            matched_rules: list[str] = []
            forbidden_all_rules: list[str] = []
            forbidden_target_rules: dict[str, list[str]] = {}
            failed_require_rules: list[str] = []

            for rule in spec["rules"]:
                if not bool(eval_expr(rule["condition"], ctx)):
                    continue
                rid = str(rule["id"])
                matched_rules.append(rid)
                rule_rejected = False
                for action in rule["actions"]:
                    if action.get("guard") is not None and not bool(eval_expr(action["guard"], ctx)):
                        continue
                    opcode = action["opcode"]
                    named = extract_named_args(action)
                    if opcode == "NORMALIZE_EFFECTS":
                        default = str(
                            named.get("DEFAULT", {}).get("value", "unknown")
                            if isinstance(named.get("DEFAULT"), dict)
                            else "unknown"
                        )
                        if not entry.get("effects"):
                            entry["effects"] = [default]
                    elif opcode == "APPLY_PROFILE":
                        tnode = named.get("PROFILE") if named else action.get("payload")
                        pid_name = str(
                            tnode["name"]
                            if isinstance(tnode, dict) and tnode.get("node") == "symbol"
                            else eval_expr(tnode, ctx)
                        )
                        if pid_name not in profiles_map:
                            raise RegistryError("REG-SPEC-002", f"unknown profile {pid_name!r}")
                        for pk, pv in profiles_map[pid_name].items():
                            entry[pk] = deepcopy(pv)
                        entry["profile"] = pid_name
                    elif opcode == "REQUIRE":
                        if named:
                            for k, vnode in named.items():
                                if entry.get(k.lower()) != eval_expr(vnode, ctx):
                                    rule_rejected = True
                        elif action["payload"] is not None:
                            if not bool(eval_expr(action["payload"], ctx)):
                                rule_rejected = True
                    elif opcode == "SET":
                        if named:
                            for k, vnode in named.items():
                                kl = k.lower()
                                entry[kl] = eval_expr(vnode, ctx)
                    elif opcode == "INCLUDE":
                        target = named.get("TARGET")
                        if target is not None:
                            tname = str(target["name"] if target.get("node") == "symbol" else eval_expr(target, ctx))
                            if tname in projections_map:
                                included_targets.add(tname)
                            if "TAG" in named:
                                tag_val = str(eval_expr(named["TAG"], ctx))
                                tags = list(entry.get("tags") or [])
                                if tag_val not in tags:
                                    tags.append(tag_val)
                                entry["tags"] = tags

                for forbid in rule["forbidden"]:
                    if forbid["opcode"] == "INCLUDE":
                        named = extract_named_args(forbid)
                        if not named or "TARGET" not in named:
                            forbidden_all = True
                            forbidden_all_rules.append(rid)
                        else:
                            tnode = named["TARGET"]
                            tname = str(tnode["name"] if tnode.get("node") == "symbol" else eval_expr(tnode, ctx))
                            forbidden_targets.add(tname)
                            forbidden_target_rules.setdefault(tname, []).append(rid)

                if rule_rejected:
                    failed_require = True
                    failed_require_rules.append(rid)

            final_targets: list[str] = []
            if not forbidden_all and not failed_require and not entry.get("has_secret_literal") and not entry.get("is_symlink"):
                final_targets = sorted(included_targets - forbidden_targets)
            if final_targets != list(exp.get("admitted_to", [])):
                raise RegistryError("REG-INV-001", f"exclusion trace mismatch for entry {exp.get('id', '')!r}")

            global_codes: set[str] = set()
            global_rules: set[str] = set()
            if entry.get("has_secret_literal"):
                global_codes.add("SECRET_LITERAL_FORBIDDEN")
                global_rules.update(matched_rules)
            if entry.get("is_symlink"):
                global_codes.add("SYMLINK_FORBIDDEN")
                global_rules.update(matched_rules)
            if failed_require:
                global_codes.add("REQUIRE_FAILED")
                global_rules.update(failed_require_rules)
            if forbidden_all:
                global_codes.add("FORBIDDEN_BY_RULE")
                global_rules.update(forbidden_all_rules)

            entry_id = str(exp.get("id", entry.get("id", entry.get("uri", ""))))
            source_path = str(exp.get("source_path", entry.get("source_path", "")))
            for pid in projections_map:
                if pid in final_targets:
                    continue
                codes = set(global_codes)
                rules = set(global_rules)
                if pid in forbidden_targets:
                    codes.add("FORBIDDEN_TARGET")
                    rules.update(forbidden_target_rules.get(pid, ()))
                if not codes:
                    codes.add("NO_INCLUDE_RULE")
                    rules.update(matched_rules)
                excluded_by_proj[pid].append(
                    {
                        "id": entry_id,
                        "sourceId": str(src_id),
                        "sourcePath": source_path,
                        "target": pid,
                        "reasonCodes": sorted(codes),
                        "ruleIds": sorted(rules),
                    }
                )

    if explain_idx != len(explain_log):
        raise RegistryError("REG-INV-001", "exclusion trace longer than candidate stream")

    for pid in excluded_by_proj:
        excluded_by_proj[pid].sort(
            key=lambda row: (row["sourceId"], row["sourcePath"], row["id"], row["target"])
        )
    return excluded_by_proj


def build_exclusion_sidecar(
    projection_id: str,
    *,
    spec_sha256: str,
    target_output: str,
    admitted_count: int,
    excluded_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Assemble a closed typed exclusion sidecar envelope."""
    return {
        "schema": EXCLUSION_SIDECAR_SCHEMA,
        "projectionId": projection_id,
        "specSha256": spec_sha256,
        "target": target_output,
        "authority": "catalog_only_no_execution_grant",
        "grantsExecutionAuthority": False,
        "admittedCount": int(admitted_count),
        "excludedCount": len(excluded_rows),
        "excluded": excluded_rows,
    }


def render_exclusion_sidecar(
    projection_id: str,
    *,
    spec_sha256: str,
    target_output: str,
    admitted_count: int,
    excluded_rows: list[dict[str, Any]],
) -> bytes:
    """Serialize a deterministic repo-json@1 exclusion sidecar."""
    envelope = build_exclusion_sidecar(
        projection_id,
        spec_sha256=spec_sha256,
        target_output=target_output,
        admitted_count=admitted_count,
        excluded_rows=excluded_rows,
    )
    return (json.dumps(envelope, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def verify_exclusion_sidecar(
    path: Path,
    *,
    expected_projection_id: str | None = None,
    expected_spec_sha256: str | None = None,
) -> dict[str, Any]:
    """Fail-closed validator for an exclusions sidecar JSON artifact."""
    if not path.is_file() or path.is_symlink():
        raise RegistryError("REG-DRIFT-001", f"missing or symlink exclusion sidecar: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data) != _ALLOWED_SIDECAR_KEYS:
        raise RegistryError("REG-DRIFT-001", "invalid exclusion sidecar keys")
    if data.get("schema") != EXCLUSION_SIDECAR_SCHEMA:
        raise RegistryError("REG-DRIFT-001", f"invalid exclusion sidecar schema: {data.get('schema')!r}")
    if data.get("authority") != "catalog_only_no_execution_grant" or data.get("grantsExecutionAuthority") is not False:
        raise RegistryError("REG-SEC-001", "exclusion sidecar must not grant execution authority")
    if expected_projection_id is not None and data.get("projectionId") != expected_projection_id:
        raise RegistryError("REG-DRIFT-001", "exclusion sidecar projectionId mismatch")
    if expected_spec_sha256 is not None and data.get("specSha256") != expected_spec_sha256:
        raise RegistryError("REG-DRIFT-001", "exclusion sidecar specSha256 mismatch")
    rows = data.get("excluded")
    if not isinstance(rows, list) or data.get("excludedCount") != len(rows):
        raise RegistryError("REG-DRIFT-001", "exclusion sidecar excludedCount mismatch")
    if not isinstance(data.get("admittedCount"), int) or data["admittedCount"] < 0:
        raise RegistryError("REG-DRIFT-001", "exclusion sidecar admittedCount invalid")
    for row in rows:
        if not isinstance(row, dict) or set(row) != _ALLOWED_ROW_KEYS:
            raise RegistryError("REG-DRIFT-001", "invalid exclusion sidecar row keys")
        codes = row.get("reasonCodes")
        if not isinstance(codes, list) or not codes or not all(isinstance(c, str) and c in EXCLUSION_REASON_CODES for c in codes):
            raise RegistryError("REG-DRIFT-001", f"invalid exclusion reason codes: {codes!r}")
        rules = row.get("ruleIds")
        if not isinstance(rules, list) or not all(isinstance(r, str) for r in rules):
            raise RegistryError("REG-DRIFT-001", f"invalid exclusion ruleIds: {rules!r}")
    return data
