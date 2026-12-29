"""Deterministic Policy DSL v1.1 rule evaluator for registry projections."""

from __future__ import annotations

from copy import deepcopy
from fnmatch import fnmatch
from typing import Any

from .parser import RegistryError, extract_named_args

PROJECTION_ALLOWED_FIELDS = frozenset(
    {
        "id",
        "uri",
        "name",
        "desc",
        "kind",
        "system",
        "scheme",
        "repository",
        "revision",
        "digest_verified",
        "transports",
        "scope_uri",
        "health_path",
        "endpoint_url",
        "credential_mode",
        "credential_refs",
        "environment",
        "sensitivity",
        "approval",
        "permission",
        "triggers",
        "tags",
        "input_schema",
        "output_schema",
        "source_id",
        "source_kind",
        "source_path",
        "content_sha256",
        "effects",
        "recorded",
        "owner",
        "owners",
        "profile",
        "allowed_base_branches",
        "required_checks",
        "scheduled_scan",
        "superseded_checks",
        "review_gated_checks",
        "merge_method",
        "include_forks",
        "respect_repository_scan",
        "ci_checks",
        "workflow_jobs",
        "has_onedev",
        "has_ci",
        "has_workflows",
        "ci_digest",
        "policy_source",
        "definition_kind",
        "render_mode",
        "layout_engine",
        "runtime_ref",
        "events",
        "states",
        "locales",
        "themes",
        "cache_policy",
    }
)


def _lookup_symbol(name: str, ctx: dict[str, Any]) -> Any:
    if name in ctx["bindings"]:
        return ctx["bindings"][name]
    parts = name.split(".")
    root_key = parts[0].upper()
    if root_key == "ENTRY":
        cur: Any = ctx["entry"]
        for seg in parts[1:]:
            if not isinstance(cur, dict):
                return None
            key = seg.lower()
            if key in cur:
                cur = cur[key]
            elif seg in cur:
                cur = cur[seg]
            else:
                return None
        return cur
    if root_key == "SOURCE":
        cur = ctx["source"]
        for seg in parts[1:]:
            if not isinstance(cur, dict):
                return None
            cur = cur.get(seg.lower(), cur.get(seg))
        return cur
    if name in ctx.get("projections_map", {}):
        return name
    return name


def _eval_call(fn: str, args: list[Any], ctx: dict[str, Any]) -> Any:
    if fn == "LEN":
        val = args[0]
        return len(val) if isinstance(val, (list, dict, str)) else 0
    if fn == "HAS_FIELDS":
        obj = args[0]
        fields = args[1] if len(args) > 1 else []
        if not isinstance(obj, dict) or not isinstance(fields, list):
            return False
        return all(str(f) in obj and obj[str(f)] not in (None, "") for f in fields)
    if fn == "COUNT":
        proj_id = str(args[0])
        entries = ctx.get("projections_entries", {}).get(proj_id)
        if entries is None:
            raise RegistryError("REG-SPEC-002", f"ASSERT COUNT references unknown projection {proj_id}")
        return len(entries)
    if fn == "UNIQUE":
        proj_id = str(args[0])
        field = str(args[1]) if len(args) > 1 else "uri"
        entries = ctx.get("projections_entries", {}).get(proj_id)
        if entries is None:
            raise RegistryError("REG-SPEC-002", f"ASSERT UNIQUE references unknown projection {proj_id}")
        seen: set[Any] = set()
        for entry in entries:
            val = entry.get(field)
            if val in (None, ""):
                return False
            if val in seen:
                return False
            seen.add(val)
        return True
    if fn == "ALL_HAVE":
        proj_id = str(args[0])
        fields = args[1] if len(args) > 1 else []
        entries = ctx.get("projections_entries", {}).get(proj_id)
        if entries is None or not isinstance(fields, list):
            raise RegistryError("REG-SPEC-002", f"ASSERT ALL_HAVE references unknown projection {proj_id}")
        for entry in entries:
            for fld in fields:
                val = entry.get(str(fld))
                if val is None or val == "" or (isinstance(val, list) and not val):
                    return False
        return True
    raise RegistryError("REG-SPEC-002", f"unknown builtin {fn}")


def eval_expr(node: dict[str, Any], ctx: dict[str, Any]) -> Any:
    kind = node.get("node")
    if kind == "null":
        return None
    if kind == "literal":
        return node["value"]
    if kind == "symbol":
        return _lookup_symbol(node["name"], ctx)
    if kind == "list":
        return [eval_expr(item, ctx) for item in node["items"]]
    if kind == "unary":
        val = eval_expr(node["operand"], ctx)
        if node["operator"] == "NOT":
            return not bool(val)
        if node["operator"] == "-":
            return -val
    if kind == "call":
        eval_args = [
            (arg["name"] if arg.get("node") == "symbol" and arg["name"] in ctx.get("projections_map", {}) else eval_expr(arg, ctx))
            for arg in node["args"]
        ]
        return _eval_call(node["function"], eval_args, ctx)
    if kind == "binary":
        op = node["operator"]
        if op == "AND":
            return bool(eval_expr(node["left"], ctx)) and bool(eval_expr(node["right"], ctx))
        if op == "OR":
            return bool(eval_expr(node["left"], ctx)) or bool(eval_expr(node["right"], ctx))
        left = eval_expr(node["left"], ctx)
        right = eval_expr(node["right"], ctx)
        if op == "=":
            return left == right
        if op == "!=":
            return left != right
        if op == "IN":
            return left in right if isinstance(right, (list, tuple, set, str)) else False
        if op == "SUBSET":
            if not isinstance(left, list) or not isinstance(right, list):
                return False
            return bool(left) and set(left).issubset(set(right))
        if op == "STARTS_WITH":
            return isinstance(left, str) and isinstance(right, str) and left.startswith(right)
        if op == "ENDS_WITH":
            return isinstance(left, str) and isinstance(right, str) and left.endswith(right)
        if op == "GLOB":
            return isinstance(left, str) and isinstance(right, str) and fnmatch(left, right)
        if left is None or right is None:
            return False
        if op == "<":
            return left < right
        if op == "<=":
            return left <= right
        if op == ">":
            return left > right
        if op == ">=":
            return left >= right
        if op == "+":
            return left + right
        if op == "-":
            return left - right
        if op == "*":
            return left * right
        if op == "/":
            return left / right
        if op == "%":
            return left % right
    raise RegistryError("REG-SPEC-002", f"unsupported AST node {kind!r}")


def _clean_entry_for_projection(entry: dict[str, Any], recorded: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in entry.items() if k in PROJECTION_ALLOWED_FIELDS and v is not None}
    for k in ("approval", "permission", "sensitivity", "tags"):
        if k in recorded and k in PROJECTION_ALLOWED_FIELDS:
            out[k] = recorded[k]
    extra_rec = [{"key": k, "value": v} for k, v in sorted(recorded.items()) if k not in {"approval", "permission", "sensitivity", "tags"}]
    if extra_rec:
        out["recorded"] = extra_rec
    return out


def evaluate_spec(
    spec: dict[str, Any],
    candidates_by_source: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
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
    projection_entries: dict[str, list[dict[str, Any]]] = {pid: [] for pid in projections_map}
    explain_log: list[dict[str, Any]] = []

    for src_id, candidates in candidates_by_source.items():
        source = sources_map[src_id]
        for raw_cand in candidates:
            entry = dict(raw_cand)
            for dk, dv in defaults_map.items():
                entry.setdefault(dk, deepcopy(dv))
            ctx = {
                "bindings": bindings,
                "source": source,
                "entry": entry,
                "projections_map": projections_map,
                "projections_entries": projection_entries,
            }
            included_targets: set[str] = set()
            forbidden_targets: set[str] = set()
            forbidden_all = False
            failed_require = False
            recorded: dict[str, Any] = {}
            matched_rules: list[str] = []
            reasons: list[str] = []

            for rule in spec["rules"]:
                if not bool(eval_expr(rule["condition"], ctx)):
                    continue
                matched_rules.append(rule["id"])
                rule_rejected = False
                for action in rule["actions"]:
                    if action.get("guard") is not None and not bool(eval_expr(action["guard"], ctx)):
                        continue
                    opcode = action["opcode"]
                    named = extract_named_args(action)
                    if opcode == "NORMALIZE_EFFECTS":
                        default = str(named.get("DEFAULT", {}).get("value", "unknown") if isinstance(named.get("DEFAULT"), dict) else "unknown")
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
                    elif opcode == "RECORD":
                        if named:
                            for k, vnode in named.items():
                                val = eval_expr(vnode, ctx)
                                recorded[k.lower()] = val
                                if k.lower() == "reason":
                                    reasons.append(str(val))
                    elif opcode == "SET":
                        if named:
                            for k, vnode in named.items():
                                kl = k.lower()
                                val = eval_expr(vnode, ctx)
                                entry[kl] = val
                                if kl == "reason":
                                    reasons.append(str(val))
                                    recorded[kl] = val
                                elif kl not in PROJECTION_ALLOWED_FIELDS:
                                    recorded[kl] = val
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
                            if "APPROVAL" in named:
                                recorded["approval"] = str(eval_expr(named["APPROVAL"], ctx))

                for forbid in rule["forbidden"]:
                    if forbid["opcode"] == "INCLUDE":
                        named = extract_named_args(forbid)
                        if not named or "TARGET" not in named:
                            forbidden_all = True
                        else:
                            tnode = named["TARGET"]
                            tname = str(tnode["name"] if tnode.get("node") == "symbol" else eval_expr(tnode, ctx))
                            forbidden_targets.add(tname)

                if rule_rejected:
                    failed_require = True
                    reasons.append(f"FAILED_REQUIRE:{rule['id']}")

            final_targets: list[str] = []
            if not forbidden_all and not failed_require and not entry.get("has_secret_literal") and not entry.get("is_symlink"):
                final_targets = sorted(included_targets - forbidden_targets)
            for pid in final_targets:
                projection_entries[pid].append(_clean_entry_for_projection(entry, recorded))

            explain_log.append(
                {
                    "source_id": src_id,
                    "source_path": entry.get("source_path", ""),
                    "id": entry.get("id", entry.get("uri", "")),
                    "matched_rules": matched_rules,
                    "admitted_to": final_targets,
                    "rejected": not bool(final_targets),
                    "reasons": reasons,
                }
            )

    # Sort deterministically and enforce MAX_ENTRIES per projection
    for proj in spec["projections"]:
        pid = proj["id"]
        fields = {f["name"]: f["value"] for f in proj["fields"]}
        sort_keys = fields.get("SORT_BY") or ["uri", "id", "source_path"]
        if isinstance(sort_keys, str):
            sort_keys = [sort_keys]
        projection_entries[pid].sort(key=lambda row: tuple(str(row.get(k, "")) for k in sort_keys))
        max_entries = fields.get("MAX_ENTRIES")
        if isinstance(max_entries, int) and len(projection_entries[pid]) > max_entries:
            raise RegistryError(
                "REG-INV-001",
                f"projection {pid} has {len(projection_entries[pid])} entries exceeding MAX_ENTRIES={max_entries}",
            )

    # Global assertions
    assert_ctx = {
        "bindings": bindings,
        "source": {},
        "entry": {},
        "projections_map": projections_map,
        "projections_entries": projection_entries,
    }
    for assertion in spec["assertions"]:
        if not bool(eval_expr(assertion, assert_ctx)):
            raise RegistryError("REG-INV-001", f"global ASSERT invariant failed: {assertion}")

    return {"projections": projection_entries, "explain": explain_log}
