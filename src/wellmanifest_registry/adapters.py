"""Read-only source adapters with symlink guards, content SHA-256, and secret scanning."""

from __future__ import annotations

from fnmatch import fnmatch
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import tomllib
from typing import Any

from .parser import RegistryError, has_secret_literal

SECRET_FIELD_NAMES = frozenset(
    {"password", "passwd", "secret", "api_key", "apikey", "bearer_token", "private_key", "access_token", "client_secret"}
)
OPAQUE_REF_PREFIXES = ("vault:", "ref:", "env:", "lockerless:", "urn:secrets:")


def sha256_bytes(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _is_symlink_path(path: Path, root: Path) -> bool:
    cur = path
    while True:
        if cur.is_symlink():
            return True
        if cur == root or cur == cur.parent:
            break
        cur = cur.parent
    return False


def _strip_dot_slash(value: str) -> str:
    while value.startswith("./"):
        value = value[2:]
    return value.lstrip("/")


def _matches_any(rel_posix: str, patterns: list[str]) -> bool:
    for pat in patterns:
        norm = _strip_dot_slash(pat)
        if fnmatch(rel_posix, norm) or fnmatch("/" + rel_posix, "*/" + norm):
            return True
    return False


def _resolve_source_files(root: Path, fields: dict[str, Any]) -> list[tuple[Path, str, bool]]:
    """Return sorted (path, rel_posix, is_symlink) tuples without following symlinks."""
    roots = fields.get("ROOTS") or fields.get("INCLUDE") or ([fields["MANIFEST"]] if "MANIFEST" in fields else [])
    if isinstance(roots, str):
        roots = [roots]
    excludes = fields.get("EXCLUDE") or ["**/.git/**", "**/.worktrees/**", "**/.venv/**", "**/node_modules/**"]
    if isinstance(excludes, str):
        excludes = [excludes]

    seen: set[Path] = set()
    found: list[tuple[Path, str, bool]] = []
    for raw_pat in roots:
        pat = _strip_dot_slash(str(raw_pat))
        candidates: list[Path]
        if any(ch in pat for ch in "*?["):
            candidates = sorted(root.glob(pat))
        else:
            direct = root / pat
            if direct.is_dir():
                candidates = sorted(p for p in direct.rglob("*") if p.is_file() or p.is_symlink())
            elif direct.exists() or direct.is_symlink():
                candidates = [direct]
            else:
                candidates = []
        for cand in candidates:
            if cand in seen:
                continue
            seen.add(cand)
            try:
                rel = cand.relative_to(root).as_posix()
            except ValueError:
                rel = cand.name
            if _matches_any(rel, list(excludes)):
                continue
            is_link = _is_symlink_path(cand, root)
            if cand.is_file() or is_link:
                found.append((cand, rel, is_link))
    found.sort(key=lambda item: item[1])
    return found


def _scan_inline_secrets(obj: Any, *, inside_ref: bool = False) -> bool:
    if isinstance(obj, str):
        if has_secret_literal(obj):
            return True
        return False
    if isinstance(obj, list):
        return any(_scan_inline_secrets(item, inside_ref=inside_ref) for item in obj)
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in {"credential_ref", "credential_refs", "derived_credential_ref"}:
                if _scan_inline_secrets(v, inside_ref=True):
                    return True
                continue
            if kl in SECRET_FIELD_NAMES and not inside_ref:
                if isinstance(v, str) and v.strip() and not v.strip().lower().startswith(OPAQUE_REF_PREFIXES):
                    return True
            if _scan_inline_secrets(v, inside_ref=inside_ref):
                return True
    return False


def _load_structured(path: Path, raw: bytes) -> Any:
    text = raw.decode("utf-8")
    if path.suffix.lower() == ".json":
        return json.loads(text)
    try:
        import yaml  # type: ignore

        return yaml.safe_load(text)
    except ImportError:
        return _parse_simple_yaml(text)


def _parse_simple_yaml(text: str) -> Any:
    """Minimal dependency-free YAML subset parser for simple dockuri/registry manifests."""
    stripped = text.strip()
    if not stripped:
        return {}
    if stripped.startswith("{") or stripped.startswith("["):
        return json.loads(stripped)

    lines: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        no_comment = raw_line.split("#", 1)[0].rstrip()
        if not no_comment.strip():
            continue
        indent = len(no_comment) - len(no_comment.lstrip(" "))
        lines.append((indent, no_comment.strip()))

    def parse_scalar(val: str) -> Any:
        val = val.strip()
        if val in {"true", "True"}:
            return True
        if val in {"false", "False"}:
            return False
        if val in {"null", "Null", "~"}:
            return None
        if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
            return val[1:-1]
        if val.startswith("[") and val.endswith("]"):
            inner = val[1:-1].strip()
            if not inner:
                return []
            return [parse_scalar(part) for part in inner.split(",")]
        if re.fullmatch(r"-?[0-9]+", val):
            return int(val)
        if re.fullmatch(r"-?[0-9]+\.[0-9]+", val):
            return float(val)
        return val

    def parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        if idx >= len(lines):
            return {}, idx
        if lines[idx][1].startswith("- "):
            arr: list[Any] = []
            list_indent = lines[idx][0]
            while idx < len(lines) and lines[idx][0] == list_indent and lines[idx][1].startswith("- "):
                rest = lines[idx][1][2:].strip()
                idx += 1
                if not rest:
                    child, idx = parse_block(idx, list_indent + 1)
                    arr.append(child)
                elif ":" in rest and not rest.startswith(('"', "'")):
                    k, _, v = rest.partition(":")
                    item: dict[str, Any] = {k.strip(): parse_scalar(v) if v.strip() else None}
                    if not v.strip() and idx < len(lines) and lines[idx][0] > list_indent:
                        child, idx = parse_block(idx, list_indent + 1)
                        item[k.strip()] = child
                    if idx < len(lines) and lines[idx][0] > list_indent and not lines[idx][1].startswith("- "):
                        extra, idx = parse_block(idx, list_indent + 1)
                        if isinstance(extra, dict):
                            item.update(extra)
                    arr.append(item)
                else:
                    arr.append(parse_scalar(rest))
            return arr, idx

        mapping: dict[str, Any] = {}
        map_indent = lines[idx][0]
        while idx < len(lines) and lines[idx][0] >= min_indent:
            indent, content = lines[idx]
            if indent > map_indent:
                break
            if content.startswith("- "):
                break
            if ":" not in content:
                idx += 1
                continue
            k, _, v = content.partition(":")
            key = k.strip().strip('"').strip("'")
            idx += 1
            if v.strip():
                mapping[key] = parse_scalar(v)
            else:
                if idx < len(lines) and lines[idx][0] > indent:
                    child, idx = parse_block(idx, indent + 1)
                    mapping[key] = child
                else:
                    mapping[key] = {}
        return mapping, idx

    parsed, _ = parse_block(0, 0)
    return parsed


def _norm_effects(raw: Any) -> list[str]:
    mapping = {
        "pure": "pure",
        "read": "read",
        "query": "read",
        "write": "write",
        "command": "write",
        "idempotent": "write",
        "mutating": "write",
        "unknown": "unknown",
    }
    if isinstance(raw, str):
        items = [raw]
    elif isinstance(raw, list):
        items = [str(x) for x in raw]
    else:
        return ["unknown"]
    out = [mapping.get(item.strip().lower(), "unknown") for item in items if str(item).strip()]
    return out or ["unknown"]


def _base_candidate(source: dict[str, Any], rel: str, raw: bytes, item: Any) -> dict[str, Any]:
    return {
        "source_id": source["id"],
        "source_kind": source["kind"],
        "source_path": rel,
        "content_sha256": sha256_bytes(raw),
        "has_secret_literal": _scan_inline_secrets(item),
        "is_symlink": False,
    }


def _phrases_by_language(raw: Any, field: str, rel: str) -> dict[str, list[str]]:
    """`{pl: [...], en: [...]}`. A plain list has no stated language and goes under `und` (BCP 47)."""
    by_language = {"und": raw} if isinstance(raw, list) else raw
    if not isinstance(by_language, dict):
        raise RegistryError("REG-SPEC-002", f"{field} in {rel} must be a list or a map from language to list")
    out: dict[str, list[str]] = {}
    for language, phrases in sorted(by_language.items(), key=lambda item: str(item[0])):
        if not isinstance(language, str) or not re.fullmatch(r"[a-z]{2,3}(-[A-Za-z0-9]{2,8})*", language):
            raise RegistryError("REG-SPEC-002", f"{field} in {rel} has an invalid language tag {language!r}")
        if not isinstance(phrases, list) or not all(isinstance(p, str) and p.strip() for p in phrases):
            raise RegistryError("REG-SPEC-002", f"{field}.{language} in {rel} must be a list of non-empty strings")
        out[language] = list(dict.fromkeys(p.strip() for p in phrases))
    return out


def _language_fields(op: dict[str, Any], rel: str) -> dict[str, Any]:
    """Texts that help to find an operation. They describe it and never grant a permission.

    A projection carries them only when its spec records them, for example
    `DO RECORD EXAMPLES = ENTRY.EXAMPLES`, so text of a private source is not published by default.
    """
    out: dict[str, Any] = {k: _phrases_by_language(op[k], k, rel) for k in ("examples", "negative_examples") if op.get(k)}
    context = op.get("context")
    if context:
        if not isinstance(context, dict) or not all(isinstance(v, str) for v in context.values()):
            raise RegistryError("REG-SPEC-002", f"context in {rel} must be a map of strings")
        out["context"] = {str(k): v for k, v in sorted(context.items())}
    return out


def _adapt_dockuri_manifest(source: dict[str, Any], rel: str, raw: bytes, doc: Any) -> list[dict[str, Any]]:
    if not isinstance(doc, dict):
        return []
    app = str(doc.get("app") or doc.get("name") or PurePosixPath(rel).parent.name or "app")
    raw_ops = doc.get("operations") or doc.get("procedures") or doc.get("processes") or []
    entries: list[dict[str, Any]] = []
    if isinstance(raw_ops, dict):
        items = [{"name": k, **(v if isinstance(v, dict) else {"desc": str(v)})} for k, v in raw_ops.items()]
    elif isinstance(raw_ops, list):
        items = [x for x in raw_ops if isinstance(x, dict)]
    else:
        items = []
    for op in items:
        cand = _base_candidate(source, rel, raw, op)
        name = str(op.get("name") or op.get("id") or "op")
        uri = str(op.get("uri") or f"proc://{app}/{name}/v1")
        cand.update(
            {
                "id": str(op.get("id") or name),
                "name": name,
                "uri": uri,
                "desc": str(op.get("desc") or op.get("description") or ""),
                "effects": _norm_effects(op.get("effects") or op.get("effect")),
                "input_schema": op.get("inputSchema") or op.get("input_schema") or op.get("parameters"),
                "output_schema": op.get("outputSchema") or op.get("output_schema"),
                "tags": [str(t) for t in op.get("tags", []) if isinstance(t, (str, int, float))],
                **_language_fields(op, rel),
            }
        )
        entries.append(cand)
    return entries


def _adapt_connector_catalog(source: dict[str, Any], rel: str, raw: bytes, doc: Any, fields: dict[str, Any]) -> list[dict[str, Any]]:
    if not isinstance(doc, dict):
        return []
    entries: list[dict[str, Any]] = []
    pinned_rev = str(fields.get("REVISION") or "")
    pinned_repo = str(fields.get("REPOSITORY") or "")

    if isinstance(doc.get("packages"), list):
        for pkg in doc["packages"]:
            if not isinstance(pkg, dict):
                continue
            cand = _base_candidate(source, rel, raw, pkg)
            pkg_id = str(pkg.get("id") or pkg.get("name") or "connector")
            uris = [str(u) for u in pkg.get("public_uris", [])]
            scheme = uris[0].split("://", 1)[0] if uris and "://" in uris[0] else pkg_id
            cand.update(
                {
                    "id": pkg_id,
                    "scheme": scheme,
                    "uri": uris[0] if uris else f"{scheme}://{pkg_id}/v1",
                    "repository": str(pkg.get("repository") or pinned_repo or f"urirun-connector-{pkg_id}"),
                    "revision": str(pkg.get("revision") or pinned_rev or "unpinned"),
                    "digest_verified": bool(pkg.get("files") or pkg.get("sha256") or pkg.get("digest_verified", True)),
                    "effects": _norm_effects(pkg.get("effects") or "read"),
                    "tags": [str(t) for t in pkg.get("tags", [])],
                }
            )
            entries.append(cand)
    elif isinstance(doc.get("schemes"), dict):
        for scheme, cfg in sorted(doc["schemes"].items()):
            if not isinstance(cfg, dict):
                continue
            cand = _base_candidate(source, rel, raw, cfg)
            cand.update(
                {
                    "id": str(scheme),
                    "scheme": str(scheme),
                    "uri": f"{scheme}://connector/v1",
                    "repository": str(cfg.get("repository") or cfg.get("source") or "built-in"),
                    "revision": str(cfg.get("revision") or pinned_rev or "unpinned"),
                    "digest_verified": bool(cfg.get("digest_verified", True)),
                    "transports": [str(t) for t in cfg.get("transports", [])],
                    "effects": _norm_effects(cfg.get("effects") or "read"),
                }
            )
            entries.append(cand)
    elif "scheme" in doc or "id" in doc:
        cand = _base_candidate(source, rel, raw, doc)
        scheme = str(doc.get("scheme") or doc.get("id"))
        cand.update(
            {
                "id": str(doc.get("id") or scheme),
                "scheme": scheme,
                "uri": str(doc.get("uri") or f"{scheme}://connector/v1"),
                "repository": str(doc.get("repository") or pinned_repo or "local"),
                "revision": str(doc.get("revision") or pinned_rev or "unpinned"),
                "digest_verified": bool(doc.get("digest_verified", True)),
                "effects": _norm_effects(doc.get("effects") or "read"),
            }
        )
        entries.append(cand)
    return entries


def _adapt_soa_catalog(source: dict[str, Any], rel: str, raw: bytes, doc: Any) -> list[dict[str, Any]]:
    if not isinstance(doc, dict):
        return []
    raw_items = doc.get("services") or doc.get("bindings") or ([doc] if "id" in doc else [])
    entries: list[dict[str, Any]] = []
    for svc in raw_items:
        if not isinstance(svc, dict):
            continue
        cand = _base_candidate(source, rel, raw, svc)
        endpoint = svc.get("endpoint") if isinstance(svc.get("endpoint"), dict) else {}
        health_path = str(svc.get("health_path") or endpoint.get("path") or "")
        endpoint_url = str(svc.get("endpoint_url") or endpoint.get("url") or svc.get("connector_uri") or "")
        cred_refs_obj = svc.get("credential_refs") or {}
        cred_refs = [f"{k}:{v}" for k, v in sorted(cred_refs_obj.items())] if isinstance(cred_refs_obj, dict) else []
        if cand["has_secret_literal"] or "password" in svc or "secret" in svc or "api_key" in svc:
            cred_mode = "inline"
        elif cred_refs or svc.get("credential_ref"):
            cred_mode = "ref"
        else:
            cred_mode = str(svc.get("credential_mode") or "none")
        svc_id = str(svc.get("id") or svc.get("name") or "service")
        scope_uri = svc.get("scope_uri") or svc.get("uri")
        cand.update(
            {
                "id": svc_id,
                "name": str(svc.get("label") or svc.get("name") or svc_id),
                "uri": str(scope_uri or endpoint_url or f"service://local/{svc_id}"),
                "health_path": health_path,
                "endpoint_url": endpoint_url,
                "credential_mode": cred_mode,
                "credential_refs": cred_refs,
                "environment": str(svc.get("environment") or svc.get("scope") or "default"),
                "effects": _norm_effects(svc.get("effects") or "read"),
            }
        )
        if scope_uri:
            cand["scope_uri"] = str(scope_uri)
        entries.append(cand)
    return entries


def _derive_effects(item: dict[str, Any]) -> list[str]:
    raw_effects = item.get("effects") or item.get("effect")
    if raw_effects:
        return _norm_effects(raw_effects)
    if isinstance(item.get("mutating"), bool):
        return ["write"] if item["mutating"] else ["read"]
    if isinstance(item.get("side_effects"), bool):
        return ["write"] if item["side_effects"] else ["read"]
    return ["read"]


def _adapt_poa_catalog(source: dict[str, Any], rel: str, raw: bytes, doc: Any) -> list[dict[str, Any]]:
    if not isinstance(doc, dict):
        return []
    raw_ops = doc.get("operations") or ([doc] if "uri" in doc else [])
    entries: list[dict[str, Any]] = []
    for op in raw_ops:
        if not isinstance(op, dict):
            continue
        cand = _base_candidate(source, rel, raw, op)
        uri = str(op.get("uri") or "")
        reqs = op.get("requirements") if isinstance(op.get("requirements"), dict) else {}
        raw_effects = op.get("effects") or op.get("effect")
        if raw_effects:
            effects = _norm_effects(raw_effects)
        elif isinstance(op.get("mutating"), bool):
            effects = ["write"] if op["mutating"] else ["read"]
        else:
            effects = _norm_effects(None)
        cand.update(
            {
                "id": str(op.get("id") or f"poa:{uri}"),
                "uri": uri,
                "system": str(op.get("system") or doc.get("system") or "unknown"),
                "kind": str(op.get("kind") or "query"),
                "desc": str(op.get("desc") or op.get("description") or op.get("summary") or ""),
                "effects": effects,
                "sensitivity": str(op.get("sensitivity") or "internal"),
                "approval": str(op.get("approval") or reqs.get("approval") or "none"),
                "permission": str(op.get("permission") or reqs.get("permission") or ""),
                "triggers": [str(t) for t in op.get("triggers", [])],
                **_language_fields(op, rel),
            }
        )
        for k in ("method", "path", "skill"):
            if k in op and isinstance(op[k], str):
                cand[k] = op[k]
        entries.append(cand)
    return entries


UI_COMPONENT_RENDER_MODES = frozenset({"html", "svg_document", "svg_image"})
UI_COMPONENT_DEFINITION_KINDS = frozenset({"component", "layout", "theme", "view"})
UI_COMPONENT_CACHE_POLICIES = frozenset({"none", "org_scoped_read_only"})


def _string_list(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    return [str(v).strip() for v in raw if isinstance(v, str) and v.strip()]


def _adapt_ui_component_catalog(source: dict[str, Any], rel: str, raw: bytes, doc: Any) -> list[dict[str, Any]]:
    if isinstance(doc, dict):
        raw_items = doc.get("components")
        if raw_items is None:
            raw_items = doc.get("entries")
        if raw_items is None:
            raw_items = [doc] if ("uri" in doc or "urn" in doc) else []
        default_system = str(doc.get("system") or "unknown")
    elif isinstance(doc, list):
        raw_items = doc
        default_system = "unknown"
    else:
        return []

    entries: list[dict[str, Any]] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        cand = _base_candidate(source, rel, raw, item)
        cand["has_secret_literal"] = bool(cand.get("has_secret_literal") or _scan_inline_secrets(item))

        uri = str(item.get("uri") or item.get("urn") or "").strip()
        if not uri or ("://" not in uri and not uri.startswith("urn:")):
            raise RegistryError(
                "REG-DOM-006",
                f"ui-component entry in {rel} requires a non-empty uri or urn",
            )

        render_mode = str(item.get("render_mode") or item.get("renderMode") or "html").strip()
        if render_mode not in UI_COMPONENT_RENDER_MODES:
            raise RegistryError(
                "REG-DOM-006",
                f"ui-component {uri!r} in {rel} has unsupported render_mode {render_mode!r}",
            )

        definition_kind = str(item.get("definition_kind") or item.get("definitionKind") or "component").strip()
        if definition_kind not in UI_COMPONENT_DEFINITION_KINDS:
            raise RegistryError(
                "REG-DOM-006",
                f"ui-component {uri!r} in {rel} has unsupported definition_kind {definition_kind!r}",
            )

        cache_policy = str(item.get("cache_policy") or item.get("cachePolicy") or "none").strip()
        if cache_policy not in UI_COMPONENT_CACHE_POLICIES:
            raise RegistryError(
                "REG-DOM-006",
                f"ui-component {uri!r} in {rel} has unsupported cache_policy {cache_policy!r}",
            )

        raw_effects = item.get("effects")
        effects = _norm_effects(raw_effects) if raw_effects else ["read"]

        cand.update(
            {
                "id": str(item.get("id") or uri),
                "uri": uri,
                "name": str(item.get("name") or item.get("id") or uri),
                "desc": str(item.get("desc") or item.get("description") or item.get("summary") or ""),
                "kind": str(item.get("kind") or "panel"),
                "system": str(item.get("system") or default_system),
                "definition_kind": definition_kind,
                "render_mode": render_mode,
                "layout_engine": str(item.get("layout_engine") or item.get("layoutEngine") or "css-grid"),
                "runtime_ref": str(item.get("runtime_ref") or item.get("runtimeRef") or ""),
                "cache_policy": cache_policy,
                "effects": effects,
                "events": _string_list(item.get("events")),
                "states": _string_list(item.get("states")),
                "locales": _string_list(item.get("locales")),
                "themes": _string_list(item.get("themes")),
                "tags": _string_list(item.get("tags")),
            }
        )
        for k in ("repository", "revision", "owner"):
            if isinstance(item.get(k), str) and item[k].strip():
                cand[k] = item[k].strip()
        for k in ("input_schema", "output_schema"):
            if k in item and item[k] is not None:
                cand[k] = item[k]
        entries.append(cand)
    return entries


_GENERIC_SCALAR_FIELDS = (
    "name",
    "desc",
    "description",
    "summary",
    "kind",
    "system",
    "scheme",
    "scope_uri",
    "sensitivity",
    "approval",
    "permission",
    "status",
    "title",
    "compatibility",
    "path",
    "alias",
    "endpoint",
    "method",
    "skill",
    "owner",
    "entrypoint",
    "hostname",
    "type",
    "agent",
    "adapter",
    "role",
    "module",
    "protocol",
    "baseUrl",
    "organization",
    "repository",
    "lifecycle",
    "family",
    "transport",
    "category",
    "lane",
    "stability",
    "surface",
    "host",
    "process_ref",
    "delivery_adapter",
    "plan",
    "kategoria",
    "label",
    "group",
    "detection",
    "default_controller",
    "project",
    "language",
    "operation_uri",
    "root_cause_authority",
    "provenance",
    "safetyClass",
    "track",
    "case_path",
    "target",
    "authority",
    "severity",
    "rule",
    "message",
    "remediation",
    "risk",
    "scope",
    "slug",
    "action_id",
    "connector_id",
    "engine",
    "ticket",
    "anomaly_class",
)
_FLEET_SCALAR_FIELDS = (
    "merge_method",
    "profile",
    "policy_source",
    "ci_digest",
)
_FLEET_BOOL_FIELDS = (
    "scheduled_scan",
    "include_forks",
    "respect_repository_scan",
    "has_onedev",
    "has_ci",
    "has_workflows",
)
_FLEET_LIST_FIELDS = (
    "allowed_base_branches",
    "required_checks",
    "superseded_checks",
    "review_gated_checks",
    "owners",
    "ci_checks",
    "workflow_jobs",
)
_AUTO_COLLECTION_KEYS = (
    "entries",
    "operations",
    "items",
    "protocols",
    "providers",
    "offers",
    "stages",
    "nodes",
    "processes",
    "services",
    "models",
    "tools",
)


def _adapt_string_list_item(text: str, source_kind: str) -> dict[str, Any]:
    uri = text if "://" in text else f"{source_kind}://{text}"
    scheme = uri.split("://", 1)[0] if "://" in uri else source_kind
    effects = ["write"] if "/command/" in uri else ["read"]
    return {"id": text, "uri": uri, "scheme": scheme, "effects": effects}


def _extract_pairs(
    selected: Any, source_kind: str, parent_key: str | None = None
) -> list[tuple[str | None, dict[str, Any]]]:
    pairs: list[tuple[str | None, dict[str, Any]]] = []
    if isinstance(selected, dict):
        for k, v in sorted(selected.items()):
            if isinstance(v, dict):
                item = dict(v)
                if parent_key:
                    item.setdefault("scheme", parent_key)
                    item.setdefault("uri", f"{parent_key}://{k}")
                    pairs.append((f"{parent_key}.{k}", item))
                else:
                    pairs.append((str(k), item))
            elif isinstance(v, str) and v.strip():
                item = _adapt_string_list_item(v.strip(), parent_key or source_kind)
                if parent_key:
                    item["category"] = parent_key
                pairs.append((f"{parent_key}.{k}" if parent_key else str(k), item))
    elif isinstance(selected, list):
        for item in selected:
            if isinstance(item, dict):
                entry = dict(item)
                if parent_key:
                    entry.setdefault("category", parent_key)
                pairs.append((None, entry))
            elif isinstance(item, str) and item.strip():
                entry = _adapt_string_list_item(item.strip(), parent_key or source_kind)
                if parent_key:
                    entry["category"] = parent_key
                pairs.append((None, entry))
    return pairs


def _collect_wildcard_pairs(
    node: Any, parts: list[str], source_kind: str, parent_key: str | None = None
) -> list[tuple[str | None, dict[str, Any]]]:
    if not parts:
        return _extract_pairs(node, source_kind, parent_key=parent_key)
    head, tail = parts[0], parts[1:]
    if head == "*":
        if not isinstance(node, dict):
            return []
        out: list[tuple[str | None, dict[str, Any]]] = []
        for k, v in sorted(node.items()):
            out.extend(_collect_wildcard_pairs(v, tail, source_kind, parent_key=str(k)))
        return out
    if not isinstance(node, dict) or node.get(head) is None:
        return []
    return _collect_wildcard_pairs(node[head], tail, source_kind, parent_key=parent_key)


def _adapt_generic_entries(
    source: dict[str, Any], rel: str, raw: bytes, doc: Any, fields: dict[str, Any]
) -> list[dict[str, Any]]:
    collection_key = fields.get("COLLECTION_KEY")
    pairs: list[tuple[str | None, dict[str, Any]]] = []
    if isinstance(doc, list):
        pairs = _extract_pairs(doc, source["kind"])
    elif isinstance(doc, dict):
        if isinstance(collection_key, str) and collection_key:
            if collection_key == ".":
                pairs = _extract_pairs(doc, source["kind"])
            elif "*" in collection_key.split("."):
                pairs = _collect_wildcard_pairs(doc, collection_key.split("."), source["kind"])
            else:
                cur: Any = doc
                for part in collection_key.split("."):
                    cur = cur.get(part) if isinstance(cur, dict) else None
                pairs = _extract_pairs(cur, source["kind"])
        else:
            selected: Any = None
            for key in _AUTO_COLLECTION_KEYS:
                if doc.get(key) is not None:
                    selected = doc[key]
                    break
            if selected is None:
                selected = [doc]
            pairs = _extract_pairs(selected, source["kind"])
    else:
        return []

    entries: list[dict[str, Any]] = []
    for key_id, item in pairs:
        cand = _base_candidate(source, rel, raw, item)
        entry_id = str(
            item.get("id")
            or key_id
            or item.get("sourceId")
            or item.get("skillId")
            or item.get("action_id")
            or item.get("ticket")
            or item.get("code")
            or item.get("verb")
            or item.get("operation")
            or item.get("name")
            or item.get("process_ref")
            or item.get("reference")
            or item.get("uri")
            or item.get("path")
            or rel
        )
        version_val = item.get("version")
        explicit_uri = item.get("uri") or item.get("urn") or item.get("reference") or item.get("process_ref")
        if explicit_uri:
            uri = str(explicit_uri)
        elif key_id is not None:
            uri = str(item.get("endpoint") or f"{source['kind']}://{key_id}")
        elif entry_id != rel and version_val is not None:
            uri = f"{source['kind']}://{entry_id}/v{version_val}"
        elif entry_id != rel:
            uri = str(item.get("endpoint") or f"{source['kind']}://{entry_id}")
        else:
            uri = str(item.get("endpoint") or f"artifact://{rel}")
        cand.update(
            {
                "id": entry_id,
                "uri": uri,
                "effects": _derive_effects(item),
            }
        )
        if key_id is not None:
            cand["name"] = str(item.get("name") or key_id)
        if isinstance(version_val, (str, int)) and not isinstance(version_val, bool):
            cand["version"] = str(version_val)
        if isinstance(item.get("mutating"), bool):
            cand["mutating"] = item["mutating"]
        if isinstance(item.get("validator_required"), bool):
            cand["validator_required"] = item["validator_required"]
        if isinstance(item.get("port"), int) and not isinstance(item.get("port"), bool):
            cand["port"] = item["port"]
        for k in _GENERIC_SCALAR_FIELDS:
            if k in item and isinstance(item[k], str):
                cand[k] = item[k]
        if fields.get("PRESERVE_FLEET_FIELDS") is True:
            for k in _FLEET_SCALAR_FIELDS:
                if k in item and isinstance(item[k], str):
                    cand[k] = item[k]
            for k in _FLEET_BOOL_FIELDS:
                if k in item and isinstance(item[k], bool):
                    cand[k] = item[k]
            for k in _FLEET_LIST_FIELDS:
                if k in item and isinstance(item[k], list):
                    cand[k] = [str(v) for v in item[k] if isinstance(v, (str, int, float))]
        entries.append(cand)
    return entries


_WF_JOB_KEY_RE = re.compile(r"^  ([A-Za-z0-9][A-Za-z0-9_-]*):\s*(?:#.*)?$")
_WF_JOB_NAME_RE = re.compile(r"^    name:\s*(.+?)\s*$")
_WF_TOP_LEVEL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*:")
_REPO_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,38})/[A-Za-z0-9_.-]{1,100}$")
_CI_DECL_PATHS = (Path(".governance/required-checks.json"), Path("governance/required-checks.json"))


def _extract_workflow_pr_checks(text: str, ignore_checks: frozenset[str]) -> list[str]:
    """Return job display names from a pull_request-triggered GitHub Actions workflow."""
    lines = text.splitlines()
    in_on = has_pr = False
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            in_on = line.startswith("on:")
            if in_on:
                rest = line[3:].split("#", 1)[0].strip()
                if rest in {"pull_request", "pull_request_target"}:
                    has_pr = True
                elif rest.startswith("[") and rest.endswith("]"):
                    events = {
                        item.strip().strip('"').strip("'")
                        for item in rest[1:-1].split(",")
                    }
                    if events & {"pull_request", "pull_request_target"}:
                        has_pr = True
            continue
        if in_on and re.fullmatch(r"  (?:pull_request|pull_request_target)(?::.*|\s*)", line.split("#", 1)[0].rstrip()):
            has_pr = True
    if not has_pr:
        return []
    in_jobs, jobs, cur_job, cur_name = False, [], None, None
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if _WF_TOP_LEVEL_RE.match(line):
            if in_jobs and cur_job is not None:
                jobs.append(cur_name or cur_job)
                cur_job = cur_name = None
            in_jobs = line.startswith("jobs:")
            continue
        if not in_jobs:
            continue
        jm = _WF_JOB_KEY_RE.match(line)
        if jm:
            if cur_job is not None:
                jobs.append(cur_name or cur_job)
            cur_job, cur_name = jm.group(1), None
            continue
        nm = _WF_JOB_NAME_RE.match(line)
        if nm and cur_job is not None and cur_name is None:
            cand = nm.group(1).strip().strip('"').strip("'").split(" #", 1)[0].strip()
            if "${{" not in cand:
                cur_name = cand
    if in_jobs and cur_job is not None:
        jobs.append(cur_name or cur_job)
    return [j for j in jobs if j and j not in ignore_checks]


def _load_onedev_coverage(
    onedev_cfg_rel: str | None, root: Path
) -> tuple[set[str], set[str], set[str], str | None, str | None]:
    if not onedev_cfg_rel:
        return set(), set(), set(), None, None
    root_resolved = root.resolve()
    cfg_path = (root / onedev_cfg_rel).resolve()
    if not cfg_path.is_relative_to(root_resolved):
        raise RegistryError("REG-SEC-001", f"ONEDEV_CONFIG escapes root: {onedev_cfg_rel}")
    raw_cfg = root / _strip_dot_slash(onedev_cfg_rel)
    if _is_symlink_path(raw_cfg, root):
        raise RegistryError("REG-SEC-001", f"symlinked ONEDEV_CONFIG is forbidden: {onedev_cfg_rel}")
    if not raw_cfg.is_file():
        raise RegistryError("REG-DRIFT-001", f"missing ONEDEV_CONFIG: {onedev_cfg_rel}")
    raw_bytes = raw_cfg.read_bytes()
    rel = raw_cfg.relative_to(root).as_posix()
    try:
        doc = tomllib.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise RegistryError("REG-SPEC-002", f"invalid TOML in ONEDEV_CONFIG {onedev_cfg_rel}: {exc}") from exc
    pr = doc.get("pull_request_verification") if isinstance(doc, dict) else {}
    if not isinstance(pr, dict):
        pr = {}
    repos: set[str] = set()
    owners: set[str] = set()
    excludes: set[str] = set()
    for row in pr.get("repositories") or ():
        if isinstance(row, dict) and isinstance(row.get("full_name"), str):
            repos.add(row["full_name"].strip().lower())
    for row in pr.get("accounts") or ():
        if isinstance(row, dict):
            if isinstance(row.get("owner"), str):
                owners.add(row["owner"].strip().lower())
            for excluded in row.get("exclude") or ():
                if isinstance(excluded, str) and excluded.strip():
                    excludes.add(excluded.strip().lower())
    for row in pr.get("account_groups") or ():
        if isinstance(row, dict):
            for owner in row.get("owners") or ():
                if isinstance(owner, str) and owner.strip():
                    owners.add(owner.strip().lower())
            for excluded in row.get("exclude") or ():
                if isinstance(excluded, str) and excluded.strip():
                    excludes.add(excluded.strip().lower())
    return repos, owners, excludes, rel, sha256_bytes(raw_bytes)


def _discover_workspace_ci_repos(
    source: dict[str, Any], root: Path, fields: dict[str, Any]
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    roots = fields.get("ROOTS") or ["."]
    if isinstance(roots, str):
        roots = [roots]
    excludes = fields.get("EXCLUDE") or ["**/.git/**", "**/.worktrees/**", "**/.venv/**", "**/node_modules/**"]
    if isinstance(excludes, str):
        excludes = [excludes]
    owner_filter = {
        str(o).strip().lower() for o in (fields.get("OWNERS") or []) if str(o).strip()
    }
    ignore_checks = frozenset(
        str(c).strip() for c in (fields.get("IGNORE_CHECKS") or []) if str(c).strip()
    )
    require_git = fields.get("REQUIRE_GIT", True) is not False
    onedev_cfg_val = str(fields.get("ONEDEV_CONFIG") or "").strip() or None
    onedev_repos, onedev_owners, onedev_excludes, onedev_rel, onedev_sha = _load_onedev_coverage(onedev_cfg_val, root)

    root_resolved = root.resolve()
    source_digests: dict[str, str] = {}
    if onedev_rel and onedev_sha:
        source_digests[onedev_rel] = onedev_sha

    candidates: list[dict[str, Any]] = []
    seen_slugs: set[str] = set()

    for raw_base in roots:
        base_rel = _strip_dot_slash(str(raw_base))
        base_dir = root if base_rel in ("", ".") else (root / base_rel)
        if not base_dir.resolve().is_relative_to(root_resolved):
            raise RegistryError("REG-SEC-001", f"workspace-ci root escapes root: {raw_base}")
        if _is_symlink_path(base_dir, root) or not base_dir.is_dir():
            continue
        for owner_dir in sorted(base_dir.iterdir(), key=lambda p: p.name):
            if owner_dir.name.startswith("."):
                continue
            owner_name = owner_dir.name.lower()
            if owner_filter and owner_name not in owner_filter:
                continue
            if owner_dir.is_symlink():
                continue
            if not owner_dir.is_dir():
                continue
            for repo_dir in sorted(owner_dir.iterdir(), key=lambda p: p.name):
                if repo_dir.name.startswith("."):
                    continue
                slug = f"{owner_name}/{repo_dir.name.lower()}"
                if not _REPO_SLUG_RE.fullmatch(slug) or slug in seen_slugs:
                    continue
                try:
                    rel_repo = repo_dir.relative_to(root).as_posix()
                except ValueError:
                    rel_repo = repo_dir.name
                if _matches_any(rel_repo, list(excludes)):
                    continue
                if repo_dir.is_symlink():
                    seen_slugs.add(slug)
                    source_digests[f"repo:{slug}"] = "sha256:" + ("0" * 64)
                    candidates.append(
                        {
                            "id": slug,
                            "uri": f"fleet-policy://{slug}",
                            "repository": slug,
                            "owner": owner_name,
                            "name": slug,
                            "source_id": source["id"],
                            "source_kind": source["kind"],
                            "source_path": rel_repo,
                            "content_sha256": "sha256:" + ("0" * 64),
                            "has_secret_literal": False,
                            "is_symlink": True,
                            "effects": ["unknown"],
                        }
                    )
                    continue
                has_git = (repo_dir / ".git").exists()
                has_ci_marker = (
                    any((repo_dir / rel_decl).is_file() for rel_decl in _CI_DECL_PATHS)
                    or (repo_dir / ".github" / "workflows").is_dir()
                )
                if not repo_dir.is_dir() or (require_git and not has_git) or (not require_git and not has_git and not has_ci_marker):
                    continue

                seen_slugs.add(slug)
                ci_file_digests: dict[str, str] = {}
                ci_checks: list[str] = []
                workflow_jobs: list[str] = []
                has_secret = False
                has_symlink = False

                for rel_decl in _CI_DECL_PATHS:
                    decl_path = repo_dir / rel_decl
                    if _is_symlink_path(decl_path, repo_dir):
                        has_symlink = True
                        break
                    if decl_path.is_file():
                        raw_bytes = decl_path.read_bytes()
                        file_rel = decl_path.relative_to(root).as_posix()
                        file_sha = sha256_bytes(raw_bytes)
                        ci_file_digests[rel_decl.as_posix()] = file_sha
                        source_digests[file_rel] = file_sha
                        text = raw_bytes.decode("utf-8", errors="ignore")
                        if has_secret_literal(text):
                            has_secret = True
                        try:
                            doc = json.loads(text)
                        except json.JSONDecodeError:
                            doc = None
                        if isinstance(doc, dict):
                            ignored = set(doc.get("circularGovernanceChecksIgnoredByValidator") or ()) | set(ignore_checks)
                            names = doc.get("requiredCheckNames") or [
                                item.get("name") for item in (doc.get("requiredChecks") or []) if isinstance(item, dict)
                            ]
                            for name in names or ():
                                if isinstance(name, str) and name.strip() and name.strip() not in ignored and name.strip() not in ci_checks:
                                    ci_checks.append(name.strip())
                        break

                wf_dir = repo_dir / ".github" / "workflows"
                if _is_symlink_path(wf_dir, repo_dir):
                    has_symlink = True
                elif wf_dir.is_dir():
                    for wf in sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))):
                        if wf.is_symlink():
                            has_symlink = True
                            continue
                        if not wf.is_file():
                            continue
                        raw_bytes = wf.read_bytes()
                        file_rel = wf.relative_to(root).as_posix()
                        file_sha = sha256_bytes(raw_bytes)
                        ci_file_digests[wf.relative_to(repo_dir).as_posix()] = file_sha
                        source_digests[file_rel] = file_sha
                        text = raw_bytes.decode("utf-8", errors="ignore")
                        if has_secret_literal(text):
                            has_secret = True
                        for job in _extract_workflow_pr_checks(text, ignore_checks):
                            if job not in workflow_jobs:
                                workflow_jobs.append(job)

                ci_digest = sha256_bytes(
                    json.dumps(ci_file_digests, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
                )
                source_digests[f"repo:{slug}"] = ci_digest
                has_onedev = slug in onedev_repos or (owner_name in onedev_owners and slug not in onedev_excludes)
                candidates.append(
                    {
                        "id": slug,
                        "uri": f"fleet-policy://{slug}",
                        "repository": slug,
                        "owner": owner_name,
                        "name": slug,
                        "source_id": source["id"],
                        "source_kind": source["kind"],
                        "source_path": rel_repo,
                        "content_sha256": ci_digest,
                        "ci_digest": ci_digest,
                        "ci_checks": ci_checks,
                        "workflow_jobs": workflow_jobs,
                        "has_ci": bool(ci_checks),
                        "has_workflows": bool(workflow_jobs),
                        "has_onedev": has_onedev,
                        "has_secret_literal": has_secret,
                        "is_symlink": has_symlink,
                        "effects": ["read"],
                    }
                )

    return candidates, source_digests


def _load_source_candidates_and_digests(
    source: dict[str, Any], root: Path
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    fields = {f["name"]: f["value"] for f in source["fields"]}
    adapter = source["adapter"]
    if adapter.startswith("workspace-ci"):
        return _discover_workspace_ci_repos(source, root, fields)
    candidates: list[dict[str, Any]] = []
    digests: dict[str, str] = {}
    for path, rel, is_link in _resolve_source_files(root, fields):
        if is_link:
            digests[rel] = "sha256:" + ("0" * 64)
            candidates.append(
                {
                    "source_id": source["id"],
                    "source_kind": source["kind"],
                    "source_path": rel,
                    "content_sha256": "sha256:" + ("0" * 64),
                    "has_secret_literal": False,
                    "is_symlink": True,
                    "effects": ["unknown"],
                }
            )
            continue
        raw = path.read_bytes()
        digests[rel] = sha256_bytes(raw)
        if adapter == "workspace-artifacts@v1":
            candidates.append(
                {
                    "id": rel,
                    "uri": f"artifact://{rel}",
                    "source_id": source["id"],
                    "source_kind": source["kind"],
                    "source_path": rel,
                    "content_sha256": digests[rel],
                    "has_secret_literal": has_secret_literal(raw.decode("utf-8", errors="ignore")),
                    "is_symlink": False,
                    "effects": ["read"],
                }
            )
            continue
        doc = _load_structured(path, raw)
        if adapter.startswith("dockuri-manifest"):
            candidates.extend(_adapt_dockuri_manifest(source, rel, raw, doc))
        elif adapter.startswith(("uriprocess-native-catalog", "urirun-connectors")):
            candidates.extend(_adapt_connector_catalog(source, rel, raw, doc, fields))
        elif adapter.startswith("wellmanifest-scope-catalog"):
            candidates.extend(_adapt_soa_catalog(source, rel, raw, doc))
        elif adapter.startswith("poa-descriptor"):
            candidates.extend(_adapt_poa_catalog(source, rel, raw, doc))
        elif adapter.startswith("ui-component-catalog"):
            candidates.extend(_adapt_ui_component_catalog(source, rel, raw, doc))
        elif adapter.startswith("json-entries"):
            candidates.extend(_adapt_generic_entries(source, rel, raw, doc, fields))
        else:
            raise RegistryError("REG-SPEC-002", f"unsupported adapter {adapter!r} in SOURCE {source['id']}")
    return candidates, digests


def collect_sources_and_digests(
    spec: dict[str, Any], root: Path
) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, str]], str]:
    """Load candidates and canonical SHA-256 source digests across all SOURCE blocks in one pass."""
    candidates_by_source: dict[str, list[dict[str, Any]]] = {}
    all_digests: dict[str, str] = {}
    for source in spec.get("sources", []):
        candidates, src_digests = _load_source_candidates_and_digests(source, root)
        candidates_by_source[source["id"]] = candidates
        all_digests.update(src_digests)
    digest_list = [{"path": k, "sha256": v} for k, v in sorted(all_digests.items())]
    fp = sha256_bytes(json.dumps(digest_list, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    return candidates_by_source, digest_list, fp


def collect_source_digests(spec: dict[str, Any], root: Path) -> tuple[list[dict[str, str]], str]:
    """Collect sorted canonical SHA-256 digests across all SOURCE inputs for freshness checks."""
    _, digest_list, fp = collect_sources_and_digests(spec, root)
    return digest_list, fp


def load_source_candidates(source: dict[str, Any], root: Path) -> list[dict[str, Any]]:
    candidates, _ = _load_source_candidates_and_digests(source, root)
    return candidates
