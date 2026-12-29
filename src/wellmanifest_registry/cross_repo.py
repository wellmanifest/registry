"""Read-only cross-repo 3-URN registry resolver (Atlas r6.49 GAP-REG-RESOLVE-001).

Also provides the minimal DockURI manifest adapter and read-only resolver parity
comparator against ``wellmanifest/uriprocess`` (Atlas r6.52 PILOT P3) without
introducing a third resolver or granting execution authority.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from .parser import RegistryError
from .runtime import RegistryProjection, load_projection

RESOLVER_SCHEMA = "wellmanifest.registry/cross-repo-resolution/v1alpha1"
BINDING_SCHEMA = "wellmanifest.registry/operation-binding/v1alpha1"
DOCKURI_MANIFEST_SCHEMA = "wellmanifest.dockuri/manifest/v1"
PARITY_REPORT_SCHEMA = "wellmanifest.registry/resolver-parity-report/v1alpha1"

READ_ONLY_EFFECTS = frozenset({"pure", "read", "query", "observe", "read-only"})
DOCKURI_READ_ONLY_EFFECTS = frozenset({"pure", "read"})
FORBIDDEN_EFFECTS = frozenset({"write", "execute", "deploy", "merge", "delete", "actuate", "mutate"})
MAX_DOCKURI_MANIFESTS = 64
MAX_DOCKURI_OPERATIONS = 512
MAX_DOCKURI_FILE_BYTES = 262_144
VALID_NAMESPACE_MODES = frozenset({"bare", "app_qualified"})

PLANFILE_RECONCILE_OPERATIONS = (
    "resolve_registry",
    "read_project_scope_revision",
    "read_ticket_proposals",
    "compare_three_snapshots",
    "read_evidence_gaps",
    "source_diff",
    "manifest_bundle",
    "validate_return",
)

BINDING_REQUIRED_FIELDS = frozenset(
    {
        "logical_name",
        "repository",
        "process_urn",
        "logic_urn",
        "schema_urn",
        "runtime_ref",
        "version",
        "effects",
    }
)
BINDING_ALLOWED_FIELDS = BINDING_REQUIRED_FIELDS | {"uri", "gap_code", "output_schema_urn"}

_URN_OR_PROC_RE = re.compile(
    r"\A(?:urn:[a-z0-9][a-z0-9-]{0,31}:[a-zA-Z0-9._:/-]+"
    r"|proc://[a-z0-9][a-z0-9._/-]*"
    r"|scope://[a-z0-9][a-z0-9._/-]*)\Z"
)
_STRICT_URN_RE = re.compile(r"\Aurn:[a-z0-9][a-z0-9-]{0,31}:[a-zA-Z0-9._:/-]+\Z")
_PROC_URI_RE = re.compile(r"\Aproc://[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)+\Z")
_PY_CALLABLE_REF_RE = re.compile(
    r"\A[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*:[A-Za-z_][A-Za-z0-9_]*\Z"
)
_MUTABLE_HTTP_RE = re.compile(r"\Ahttps?://", re.IGNORECASE)
_SEMVER_RE = re.compile(r"\A[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.-]+)?\Z")
_REPO_RE = re.compile(r"\A[a-z0-9_.-]+/[a-z0-9_.-]+\Z")
_GITHUB_REPO_URL_RE = re.compile(
    r"\Ahttps://github\.com/([a-z0-9_.-]+/[a-z0-9_.-]+?)(?:\.git)?/?\Z",
    re.IGNORECASE,
)
_URN_SEGMENT_RE = re.compile(r"[^a-z0-9.-]+")
_SECRET_KEY_RE = re.compile(
    r"(?:^|[_-])(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|"
    r"access[_-]?key|client[_-]?secret|auth[_-]?header|bearer)(?:$|[_-])",
    re.IGNORECASE,
)
# Built dynamically so this source file holds no literal secret prefixes.
_SECRET_VALUE_PATTERNS = tuple(
    re.compile(pattern)
    for pattern in (
        r"-----BEGIN [A-Z0-9 ]+PRIV" + r"ATE KEY-----",
        r"\bsk" + r"-[A-Za-z0-9_-]{8,}",
        r"\bgh" + r"[pousr]_[A-Za-z0-9]{12,}",
        r"\bpa_" + r"at_[A-Za-z0-9_-]{8,}",
        r"\blk_" + r"svc_[A-Za-z0-9_-]{8,}",
        r"\bAK" + r"IA[0-9A-Z]{16}\b",
    )
)


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(
        obj,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _finding(code: str, detail: str) -> dict[str, str]:
    return {"code": code, "detail": detail}


def _norm_urn_segment(value: str) -> str:
    cleaned = _URN_SEGMENT_RE.sub("-", value.lower().replace("_", "-")).strip("-")
    return cleaned or "unknown"


def _normalize_dockuri_repository(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    if _REPO_RE.fullmatch(candidate):
        return candidate
    match = _GITHUB_REPO_URL_RE.fullmatch(candidate)
    if match:
        repo = match.group(1).lower()
        if _REPO_RE.fullmatch(repo):
            return repo
    return None


def _is_valid_dockuri_runtime_ref(value: Any) -> bool:
    if not isinstance(value, str) or not value or _MUTABLE_HTTP_RE.match(value):
        return False
    if _URN_OR_PROC_RE.fullmatch(value):
        return True
    if not _PY_CALLABLE_REF_RE.fullmatch(value):
        return False
    rel_path, _ = value.split(":", 1)
    parts = rel_path.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def _has_nonfinite_or_surrogate(value: Any) -> bool:
    if isinstance(value, float):
        return not math.isfinite(value)
    if isinstance(value, str):
        return any(0xD800 <= ord(ch) <= 0xDFFF for ch in value)
    if isinstance(value, Mapping):
        for key, child in value.items():
            if _has_nonfinite_or_surrogate(key) or _has_nonfinite_or_surrogate(child):
                return True
        return False
    if isinstance(value, (list, tuple)):
        return any(_has_nonfinite_or_surrogate(item) for item in value)
    return False


def _scan_dockuri_secrets(value: Any, findings: list[dict[str, str]]) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            if isinstance(key, str) and _SECRET_KEY_RE.search(key) and child not in (None, "", False):
                findings.append(_finding("REG-XREPO-SECRET", f"secret-like key detected: {key}"))
                return
            _scan_dockuri_secrets(child, findings)
            if any(f["code"] == "REG-XREPO-SECRET" for f in findings):
                return
    elif isinstance(value, (list, tuple)):
        for item in value:
            _scan_dockuri_secrets(item, findings)
            if any(f["code"] == "REG-XREPO-SECRET" for f in findings):
                return
    elif isinstance(value, str):
        for pattern in _SECRET_VALUE_PATTERNS:
            if pattern.search(value):
                findings.append(_finding("REG-XREPO-SECRET", "secret value pattern detected"))
                return


def _load_strict_json(raw: bytes) -> Any:
    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=unique_object,
        parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"invalid JSON constant: {c}")),
    )


def _derive_dockuri_three_urns(
    app: str,
    op_id: str,
    op: Mapping[str, Any],
    findings: list[dict[str, str]],
) -> dict[str, str]:
    explicit = op.get("urns")
    if explicit is not None:
        if not isinstance(explicit, Mapping):
            findings.append(_finding("REG-XREPO-URN", f"operation {op_id!r} urns must be an object"))
            return {}
        out: dict[str, str] = {}
        for key in ("logic_urn", "input_schema_urn", "output_schema_urn"):
            candidate = explicit.get(key)
            if isinstance(candidate, str) and _MUTABLE_HTTP_RE.match(candidate):
                findings.append(
                    _finding("REG-XREPO-HTTP", f"mutable HTTP/HTTPS ref forbidden in {key}")
                )
            elif not isinstance(candidate, str) or not _STRICT_URN_RE.fullmatch(candidate):
                findings.append(_finding("REG-XREPO-URN", f"invalid {key}: {candidate!r}"))
            else:
                out[key] = candidate
        return out

    norm_app = _norm_urn_segment(app)
    norm_id = _norm_urn_segment(op_id)
    derived = {
        "logic_urn": f"urn:wellmanifest:logic:{norm_app}:{norm_id}:v1",
        "input_schema_urn": f"urn:wellmanifest:schema:{norm_app}:{norm_id}:input:v1",
        "output_schema_urn": f"urn:wellmanifest:schema:{norm_app}:{norm_id}:output:v1",
    }
    for key, urn in derived.items():
        if not _STRICT_URN_RE.fullmatch(urn):
            findings.append(_finding("REG-XREPO-URN", f"derived {key} invalid: {urn!r}"))
    return derived


def validate_three_urn_binding(binding: Any) -> list[dict[str, str]]:
    """Validate a read-only 3-URN operation binding fail-closed."""
    findings: list[dict[str, str]] = []
    if not isinstance(binding, dict):
        return [_finding("REG-XREPO-SHAPE", "binding must be an object")]

    actual = set(binding)
    missing = sorted(BINDING_REQUIRED_FIELDS - actual)
    unknown = sorted(actual - BINDING_ALLOWED_FIELDS)
    if missing:
        findings.append(_finding("REG-XREPO-SHAPE", f"missing fields: {', '.join(missing)}"))
    if unknown:
        findings.append(_finding("REG-XREPO-SHAPE", f"unknown fields: {', '.join(unknown)}"))
    if findings:
        return findings

    logical_name = binding["logical_name"]
    if not isinstance(logical_name, str) or not logical_name.strip():
        findings.append(_finding("REG-XREPO-SHAPE", "logical_name must be a non-empty string"))

    repo = binding["repository"]
    if not isinstance(repo, str) or not _REPO_RE.fullmatch(repo):
        findings.append(_finding("REG-XREPO-SHAPE", f"invalid repository: {repo!r}"))

    version = binding["version"]
    if not isinstance(version, str) or not _SEMVER_RE.fullmatch(version):
        findings.append(_finding("REG-XREPO-SHAPE", f"invalid semver version: {version!r}"))

    for field in ("process_urn", "logic_urn", "schema_urn", "output_schema_urn", "runtime_ref", "uri"):
        val = binding.get(field)
        if isinstance(val, str) and _MUTABLE_HTTP_RE.match(val):
            findings.append(_finding("REG-XREPO-HTTP", f"mutable HTTP/HTTPS ref forbidden in {field}"))

    urn_values: list[str] = []
    for field in ("process_urn", "logic_urn", "schema_urn"):
        val = binding[field]
        if not isinstance(val, str) or _MUTABLE_HTTP_RE.match(val) or not _URN_OR_PROC_RE.fullmatch(val):
            findings.append(_finding("REG-XREPO-URN", f"invalid URN/proc ref for {field}: {val!r}"))
        else:
            urn_values.append(val)
    output_schema_urn = binding.get("output_schema_urn")
    if output_schema_urn is not None:
        if (
            not isinstance(output_schema_urn, str)
            or _MUTABLE_HTTP_RE.match(output_schema_urn)
            or not _URN_OR_PROC_RE.fullmatch(output_schema_urn)
        ):
            findings.append(
                _finding("REG-XREPO-URN", f"invalid URN/proc ref for output_schema_urn: {output_schema_urn!r}")
            )
        else:
            urn_values.append(output_schema_urn)
    if len(urn_values) != len(set(urn_values)):
        findings.append(
            _finding(
                "REG-XREPO-URN",
                "process_urn, logic_urn, schema_urn, and output_schema_urn must be distinct",
            )
        )

    runtime_ref = binding["runtime_ref"]
    if (
        runtime_ref is not None
        and not _is_valid_dockuri_runtime_ref(runtime_ref)
        and not (isinstance(runtime_ref, str) and _MUTABLE_HTTP_RE.match(runtime_ref))
    ):
        findings.append(_finding("REG-XREPO-SHAPE", f"invalid runtime_ref: {runtime_ref!r}"))

    uri = binding.get("uri")
    if uri is not None and (
        not isinstance(uri, str) or _MUTABLE_HTTP_RE.match(uri) or not _URN_OR_PROC_RE.fullmatch(uri)
    ):
        findings.append(_finding("REG-XREPO-URN", f"invalid uri: {uri!r}"))

    gap_code = binding.get("gap_code")
    if gap_code is not None and (not isinstance(gap_code, str) or not gap_code.strip()):
        findings.append(_finding("REG-XREPO-SHAPE", "gap_code must be non-empty string or null"))

    effects = binding["effects"]
    if not isinstance(effects, list) or not effects or not all(isinstance(e, str) and e for e in effects):
        findings.append(_finding("REG-XREPO-EFFECT", "effects must be a non-empty list of strings"))
    else:
        for eff in effects:
            if eff in FORBIDDEN_EFFECTS or eff not in READ_ONLY_EFFECTS:
                findings.append(
                    _finding("REG-XREPO-EFFECT", f"non-read-only effect forbidden: {eff!r}")
                )

    return findings


def _entry_effects_read_only(entry: dict[str, Any]) -> list[dict[str, str]]:
    effects = entry.get("effects")
    if not isinstance(effects, list):
        return [_finding("REG-XREPO-EFFECT", "projection entry missing effects list")]
    findings: list[dict[str, str]] = []
    for eff in effects:
        if not isinstance(eff, str) or eff in FORBIDDEN_EFFECTS or eff not in READ_ONLY_EFFECTS:
            findings.append(
                _finding("REG-XREPO-EFFECT", f"projection entry declares forbidden effect: {eff!r}")
            )
    return findings


def _validate_logical_name_aliases(
    logical_name_aliases: Mapping[str, str] | None,
) -> tuple[dict[str, str], list[dict[str, str]], list[dict[str, Any]]]:
    """Validate explicit URI -> logical_name contract aliases fail-closed."""
    if logical_name_aliases is None:
        return {}, [], []
    if not isinstance(logical_name_aliases, Mapping):
        return {}, [_finding("REG-XREPO-SHAPE", "logical_name_aliases must be a mapping")], []

    normalized: dict[str, str] = {}
    findings: list[dict[str, str]] = []
    conflicts: list[dict[str, Any]] = []
    target_to_uri: dict[str, str] = {}

    for raw_uri, raw_alias in logical_name_aliases.items():
        if not isinstance(raw_uri, str) or not raw_uri.strip():
            findings.append(_finding("REG-XREPO-URN", f"invalid alias URI key: {raw_uri!r}"))
            continue
        uri = raw_uri.strip()
        if _MUTABLE_HTTP_RE.match(uri):
            findings.append(
                _finding("REG-XREPO-HTTP", f"mutable HTTP/HTTPS alias URI forbidden: {uri!r}")
            )
            continue
        if not _PROC_URI_RE.fullmatch(uri):
            findings.append(_finding("REG-XREPO-URN", f"invalid proc alias URI: {uri!r}"))
            continue
        if not isinstance(raw_alias, str) or not raw_alias.strip():
            findings.append(
                _finding("REG-XREPO-SHAPE", f"alias target for {uri} must be a non-empty string")
            )
            continue
        alias = raw_alias.strip()
        if alias in target_to_uri and target_to_uri[alias] != uri:
            detail = (
                f"conflicting alias target {alias!r} mapped to both "
                f"{target_to_uri[alias]} and {uri}"
            )
            findings.append(_finding("REG-XREPO-CONFLICT", detail))
            conflicts.append({"code": "REG-XREPO-CONFLICT", "key": alias, "detail": detail})
            continue
        target_to_uri[alias] = uri
        normalized[uri] = alias

    return normalized, findings, conflicts


def adapt_dockuri_manifest(
    manifest: Any,
    *,
    strict_effects: bool = True,
    namespace_mode: str = "bare",
    logical_name_aliases: Mapping[str, str] | None = None,
) -> tuple[RegistryProjection | None, list[dict[str, Any]], list[dict[str, str]]]:
    """Adapt a catalog-only DockURI manifest into a ``RegistryProjection`` and 3-URN bindings."""
    if namespace_mode not in VALID_NAMESPACE_MODES:
        return (
            None,
            [],
            [_finding("REG-XREPO-SHAPE", f"unsupported namespace_mode: {namespace_mode!r}")],
        )
    alias_map, alias_findings, _ = _validate_logical_name_aliases(logical_name_aliases)
    if alias_findings:
        return None, [], alias_findings

    findings: list[dict[str, str]] = []
    if not isinstance(manifest, Mapping):
        return None, [], [_finding("REG-XREPO-SHAPE", "dockuri manifest must be an object")]
    if _has_nonfinite_or_surrogate(manifest):
        return None, [], [_finding("REG-XREPO-SHAPE", "non-finite number or surrogate in manifest")]

    _scan_dockuri_secrets(manifest, findings)
    if findings:
        return None, [], findings

    if manifest.get("schema") != DOCKURI_MANIFEST_SCHEMA:
        findings.append(
            _finding("REG-XREPO-SHAPE", f"expected schema {DOCKURI_MANIFEST_SCHEMA!r}")
        )
    if (
        manifest.get("authority") != "catalog_only_no_execution_grant"
        or manifest.get("grants_execution_authority") is not False
    ):
        findings.append(
            _finding(
                "REG-XREPO-AUTH",
                "dockuri manifest must declare catalog_only_no_execution_grant and grants_execution_authority=false",
            )
        )

    app = manifest.get("app")
    raw_repository = manifest.get("repository")
    repository = _normalize_dockuri_repository(raw_repository)
    operations = manifest.get("operations")
    raw_version = manifest.get("version")
    version_str = "1.0.0" if raw_version is None else raw_version

    if not isinstance(app, str) or not app.strip():
        findings.append(_finding("REG-XREPO-SHAPE", "app must be a non-empty string"))
    if repository is None:
        findings.append(_finding("REG-XREPO-SHAPE", f"invalid repository: {raw_repository!r}"))
    if not isinstance(version_str, str) or not _SEMVER_RE.fullmatch(version_str):
        findings.append(_finding("REG-XREPO-SHAPE", f"invalid semver version: {version_str!r}"))
    if not isinstance(operations, list):
        findings.append(_finding("REG-XREPO-SHAPE", "operations must be a list"))

    if findings:
        return None, [], findings

    assert isinstance(app, str)
    assert isinstance(repository, str)
    assert isinstance(version_str, str)
    assert isinstance(operations, list)

    allowed_effects = DOCKURI_READ_ONLY_EFFECTS if strict_effects else READ_ONLY_EFFECTS
    entries: list[dict[str, Any]] = []
    bindings: list[dict[str, Any]] = []
    seen_uris: set[str] = set()

    for op in operations:
        if not isinstance(op, Mapping):
            findings.append(_finding("REG-XREPO-SHAPE", "operation must be an object"))
            continue

        op_id = op.get("id")
        uri = op.get("uri")
        effects = op.get("effects")
        runtime_ref = op.get("runtimeRef")
        input_schema = op.get("inputSchema")
        output_schema = op.get("outputSchema")

        if not isinstance(op_id, str) or not op_id.strip():
            findings.append(_finding("REG-XREPO-SHAPE", "operation id must be a non-empty string"))
            continue
        if not isinstance(uri, str) or not uri.strip():
            findings.append(_finding("REG-XREPO-URN", f"operation {op_id!r} missing uri"))
            continue
        if _MUTABLE_HTTP_RE.match(uri):
            findings.append(_finding("REG-XREPO-HTTP", f"mutable HTTP/HTTPS uri forbidden: {uri!r}"))
            continue
        if not _PROC_URI_RE.fullmatch(uri):
            findings.append(_finding("REG-XREPO-URN", f"invalid proc URI: {uri!r}"))
            continue
        if uri in seen_uris:
            findings.append(_finding("REG-XREPO-CONFLICT", f"duplicate uri in manifest {app}: {uri}"))
            continue
        seen_uris.add(uri)

        op_findings: list[dict[str, str]] = []
        if (
            not isinstance(effects, list)
            or not effects
            or not all(isinstance(e, str) and e in allowed_effects for e in effects)
        ):
            op_findings.append(
                _finding("REG-XREPO-EFFECT", f"operation {op_id!r} declares disallowed effects: {effects!r}")
            )
        if isinstance(runtime_ref, str) and _MUTABLE_HTTP_RE.match(runtime_ref):
            op_findings.append(
                _finding("REG-XREPO-HTTP", f"mutable HTTP/HTTPS runtimeRef forbidden for {op_id!r}")
            )
        elif not _is_valid_dockuri_runtime_ref(runtime_ref):
            op_findings.append(
                _finding("REG-XREPO-SHAPE", f"invalid runtimeRef for {op_id!r}: {runtime_ref!r}")
            )
        if not isinstance(input_schema, Mapping) or not isinstance(output_schema, Mapping):
            op_findings.append(
                _finding("REG-XREPO-SHAPE", f"operation {op_id!r} requires mapping inputSchema and outputSchema")
            )

        urns = _derive_dockuri_three_urns(app, op_id, op, op_findings)
        if op_findings:
            findings.extend(op_findings)
            continue

        assert isinstance(effects, list)
        if uri in alias_map:
            logical_name = alias_map[uri]
        elif namespace_mode == "app_qualified":
            logical_name = f"{app}:{op_id}"
        else:
            logical_name = op_id
        entry_payload = {
            "id": f"{app}:{op_id}",
            "bare_id": op_id,
            "uri": uri,
            "app": app,
            "repository": repository,
            "name": str(op.get("name", op_id)),
            "effects": list(effects),
            "runtime_ref": runtime_ref,
        }
        entry = {
            **entry_payload,
            "content_sha256": _canonical_sha256(entry_payload),
        }
        entries.append(entry)
        bindings.append(
            {
                "logical_name": logical_name,
                "repository": repository,
                "process_urn": uri,
                "logic_urn": urns["logic_urn"],
                "schema_urn": urns["input_schema_urn"],
                "output_schema_urn": urns["output_schema_urn"],
                "runtime_ref": runtime_ref,
                "uri": uri,
                "version": version_str,
                "effects": list(effects),
            }
        )

    entries.sort(key=lambda item: item["uri"])
    bindings.sort(key=lambda item: item["uri"])
    spec_sha = _canonical_sha256(dict(manifest))
    semantic_sha = _canonical_sha256(entries)
    projection = RegistryProjection(
        projection_id=f"dockuri:{app}",
        target_schema=DOCKURI_MANIFEST_SCHEMA,
        source_dsl="dockuri/v1",
        spec_sha256=spec_sha,
        artifact_sha256=spec_sha,
        semantic_sha256=semantic_sha,
        entry_count=len(entries),
        ttl="PT1H",
        entries=tuple(entries),
        extra_artifacts=(),
        authority="catalog_only_no_execution_grant",
        grants_execution_authority=False,
    )
    return projection, bindings, findings


def resolve_cross_repo_registry(
    projections: Iterable[RegistryProjection],
    bindings: Iterable[dict[str, Any]],
    *,
    required_operations: Iterable[str] = (),
    allow_partial_gaps: bool = True,
) -> dict[str, Any]:
    """Resolve 3-URN operation bindings across verified read-only RegistryProjections."""
    projection_list = list(projections)
    binding_list = list(bindings)
    req_ops = list(required_operations)

    # Verify every projection preserves read-only catalog boundary.
    proj_meta: list[dict[str, Any]] = []
    by_uri: dict[str, tuple[RegistryProjection, dict[str, Any]]] = {}
    by_id: dict[str, tuple[RegistryProjection, dict[str, Any]]] = {}
    conflicted_uris: set[str] = set()
    conflicted_ids: set[str] = set()
    conflicts: list[dict[str, Any]] = []

    for proj in projection_list:
        if (
            proj.grants_execution_authority is not False
            or proj.authority != "catalog_only_no_execution_grant"
        ):
            raise RegistryError(
                "REG-XREPO-AUTH",
                f"projection {proj.projection_id!r} must be catalog-only with zero execution authority",
            )
        proj_meta.append(
            {
                "projection_id": proj.projection_id,
                "target_schema": proj.target_schema,
                "semantic_sha256": proj.semantic_sha256,
                "entry_count": proj.entry_count,
            }
        )
        for entry in proj.entries:
            sha = str(entry.get("content_sha256") or _canonical_sha256(entry))
            uri = entry.get("uri")
            if isinstance(uri, str) and uri:
                if uri in by_uri:
                    _prev_proj, prev_entry = by_uri[uri]
                    prev_sha = str(prev_entry.get("content_sha256") or _canonical_sha256(prev_entry))
                    if prev_sha != sha:
                        conflicted_uris.add(uri)
                        conflicts.append(
                            {
                                "code": "REG-XREPO-CONFLICT",
                                "key": uri,
                                "detail": f"conflicting content_sha256 across projections for {uri}",
                            }
                        )
                else:
                    by_uri[uri] = (proj, entry)
            eid = entry.get("id")
            if isinstance(eid, str) and eid:
                if eid in by_id:
                    _prev_proj, prev_entry = by_id[eid]
                    prev_sha = str(prev_entry.get("content_sha256") or _canonical_sha256(prev_entry))
                    if prev_sha != sha:
                        conflicted_ids.add(eid)
                        conflicts.append(
                            {
                                "code": "REG-XREPO-CONFLICT",
                                "key": eid,
                                "detail": f"conflicting content_sha256 across projections for id {eid}",
                            }
                        )
                else:
                    by_id[eid] = (proj, entry)

    proj_meta.sort(key=lambda item: (item["projection_id"], item["semantic_sha256"]))
    projections_sha256 = _canonical_sha256(proj_meta)

    # Deduplicate exact identical bindings; flag conflicts sharing logical_name.
    deduped_bindings = 0
    by_logical: dict[str, dict[str, Any]] = {}
    conflicted_logical: set[str] = set()
    invalid_records: list[dict[str, Any]] = []

    for binding in binding_list:
        b_findings = validate_three_urn_binding(binding)
        logical_name = binding.get("logical_name") if isinstance(binding, dict) else None
        if b_findings:
            invalid_records.append(
                {
                    "logical_name": logical_name,
                    "status": "INVALID",
                    "findings": b_findings,
                }
            )
            continue
        assert isinstance(logical_name, str)
        if logical_name in by_logical:
            if by_logical[logical_name] == binding:
                deduped_bindings += 1
            else:
                conflicted_logical.add(logical_name)
                conflicts.append(
                    {
                        "code": "REG-XREPO-CONFLICT",
                        "key": logical_name,
                        "detail": f"conflicting bindings declared for logical_name {logical_name!r}",
                    }
                )
            continue
        by_logical[logical_name] = binding

    results: list[dict[str, Any]] = list(invalid_records)
    handled_names: set[str] = {
        rec["logical_name"] for rec in invalid_records if isinstance(rec.get("logical_name"), str)
    }

    for logical_name in sorted(by_logical):
        handled_names.add(logical_name)
        binding = by_logical[logical_name]
        if logical_name in conflicted_logical:
            results.append(
                {
                    "logical_name": logical_name,
                    "status": "CONFLICT",
                    "findings": [
                        _finding("REG-XREPO-CONFLICT", "conflicting bindings for logical_name")
                    ],
                }
            )
            continue

        runtime_ref = binding["runtime_ref"]
        lookup_uri = binding.get("uri") or binding["process_urn"]
        if lookup_uri in conflicted_uris or (
            isinstance(runtime_ref, str)
            and (runtime_ref in conflicted_uris or runtime_ref in conflicted_ids)
        ):
            results.append(
                {
                    "logical_name": logical_name,
                    "status": "CONFLICT",
                    "findings": [
                        _finding("REG-XREPO-CONFLICT", "conflicting entry across projections")
                    ],
                }
            )
            continue

        if runtime_ref is None:
            results.append(
                {
                    "logical_name": logical_name,
                    "status": "GAP_UNRESOLVED",
                    "gap_code": binding.get("gap_code"),
                    "reason": "runtime_ref_is_null",
                }
            )
            continue

        hit = by_uri.get(lookup_uri)
        if hit is None:
            hit = by_uri.get(runtime_ref) or by_id.get(runtime_ref)
        if hit is None:
            results.append(
                {
                    "logical_name": logical_name,
                    "status": "GAP_UNRESOLVED",
                    "gap_code": binding.get("gap_code"),
                    "reason": "entry_not_found_in_projections",
                }
            )
            continue

        proj, entry = hit
        eff_findings = _entry_effects_read_only(entry)
        if eff_findings:
            results.append(
                {
                    "logical_name": logical_name,
                    "status": "INVALID",
                    "findings": eff_findings,
                }
            )
            continue

        results.append(
            {
                "logical_name": logical_name,
                "status": "RESOLVED",
                "repository": binding["repository"],
                "projection_id": proj.projection_id,
                "projection_semantic_sha256": proj.semantic_sha256,
                "entry_id": entry.get("id"),
                "entry_uri": entry.get("uri"),
                "entry_content_sha256": entry.get("content_sha256") or _canonical_sha256(entry),
                "process_urn": binding["process_urn"],
                "logic_urn": binding["logic_urn"],
                "schema_urn": binding["schema_urn"],
                "output_schema_urn": binding.get("output_schema_urn"),
                "effects": list(binding["effects"]),
                "runtime_ref": runtime_ref,
                "version": binding["version"],
            }
        )

    for op_name in req_ops:
        if op_name not in handled_names:
            handled_names.add(op_name)
            results.append(
                {
                    "logical_name": op_name,
                    "status": "GAP_UNRESOLVED",
                    "gap_code": None,
                    "reason": "missing_required_operation_binding",
                }
            )

    resolved_count = sum(1 for item in results if item["status"] == "RESOLVED")
    gap_count = sum(1 for item in results if item["status"] == "GAP_UNRESOLVED")
    conflict_count = sum(1 for item in results if item["status"] == "CONFLICT")
    invalid_count = sum(1 for item in results if item["status"] == "INVALID")

    if conflict_count > 0 or conflicts:
        status = "CONFLICT"
    elif invalid_count > 0:
        status = "INVALID"
    elif gap_count == 0:
        status = "COMPLETE"
    else:
        status = "PARTIAL_WITH_GAPS" if allow_partial_gaps else "BLOCKED_BY_GAPS"

    return {
        "schema": RESOLVER_SCHEMA,
        "status": status,
        "projections_sha256": projections_sha256,
        "projections": proj_meta,
        "results": results,
        "conflicts": conflicts,
        "counts": {
            "resolved": resolved_count,
            "gaps": gap_count,
            "conflicts": conflict_count,
            "invalid": invalid_count,
            "deduped_bindings": deduped_bindings,
        },
        "authority": "catalog_only_no_execution_grant",
        "grants_execution_authority": False,
        "auto_import": False,
    }


def _invalid_dockuri_resolution(
    adapter_findings: list[dict[str, str]],
    *,
    adapted_manifest_count: int = 0,
    conflicts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    conflict_list = list(conflicts or [])
    status = "CONFLICT" if conflict_list else "INVALID"
    return {
        "schema": RESOLVER_SCHEMA,
        "status": status,
        "projections_sha256": _canonical_sha256([]),
        "projections": [],
        "results": [],
        "conflicts": conflict_list,
        "adapter_findings": adapter_findings,
        "adapted_manifest_count": adapted_manifest_count,
        "counts": {
            "resolved": 0,
            "gaps": 0,
            "conflicts": len(conflict_list),
            "invalid": len(adapter_findings),
            "deduped_bindings": 0,
        },
        "authority": "catalog_only_no_execution_grant",
        "grants_execution_authority": False,
        "auto_import": False,
        "end_to_end_verified": False,
        "production_gate": "HOLD",
    }


def resolve_dockuri_manifests_via_registry(
    manifests: Sequence[Mapping[str, Any]],
    *,
    required_operations: Iterable[str] = (),
    allow_partial_gaps: bool = True,
    strict_effects: bool = True,
    namespace_mode: str = "bare",
    logical_name_aliases: Mapping[str, str] | None = None,
    max_manifests: int = MAX_DOCKURI_MANIFESTS,
    max_operations: int = MAX_DOCKURI_OPERATIONS,
) -> dict[str, Any]:
    """Adapt DockURI manifests and resolve them through ``resolve_cross_repo_registry``."""
    if namespace_mode not in VALID_NAMESPACE_MODES:
        return _invalid_dockuri_resolution(
            [_finding("REG-XREPO-SHAPE", f"unsupported namespace_mode: {namespace_mode!r}")]
        )
    alias_map, alias_findings, alias_conflicts = _validate_logical_name_aliases(
        logical_name_aliases
    )
    if alias_findings:
        return _invalid_dockuri_resolution(alias_findings, conflicts=alias_conflicts)
    if type(max_manifests) is not int or max_manifests <= 0:
        return _invalid_dockuri_resolution(
            [_finding("REG-XREPO-LIMIT", "max_manifests must be a positive integer")]
        )
    if type(max_operations) is not int or max_operations <= 0:
        return _invalid_dockuri_resolution(
            [_finding("REG-XREPO-LIMIT", "max_operations must be a positive integer")]
        )
    if not isinstance(manifests, Sequence) or isinstance(manifests, (str, bytes)):
        return _invalid_dockuri_resolution(
            [_finding("REG-XREPO-SHAPE", "manifests must be a sequence")]
        )
    if len(manifests) > max_manifests:
        return _invalid_dockuri_resolution(
            [_finding("REG-XREPO-LIMIT", f"manifest count {len(manifests)} exceeds limit {max_manifests}")],
            adapted_manifest_count=len(manifests),
        )

    projections: list[RegistryProjection] = []
    bindings: list[dict[str, Any]] = []
    adapter_findings: list[dict[str, str]] = []
    extra_conflicts: list[dict[str, Any]] = []
    seen_uris: dict[str, str] = {}
    bare_id_to_uris: dict[str, list[str]] = {}
    uri_to_logical_name: dict[str, str] = {}
    applied_aliases: dict[str, str] = {}
    total_ops = 0

    for manifest in manifests:
        if isinstance(manifest, Mapping) and isinstance(manifest.get("operations"), list):
            total_ops += len(manifest["operations"])
            if total_ops > max_operations:
                return _invalid_dockuri_resolution(
                    [
                        _finding(
                            "REG-XREPO-LIMIT",
                            f"operation count {total_ops} exceeds limit {max_operations}",
                        )
                    ],
                    adapted_manifest_count=len(manifests),
                )

        proj, proj_bindings, m_findings = adapt_dockuri_manifest(
            manifest,
            strict_effects=strict_effects,
            namespace_mode=namespace_mode,
            logical_name_aliases=alias_map or None,
        )
        for item in m_findings:
            adapter_findings.append(item)
            if item["code"] == "REG-XREPO-CONFLICT":
                extra_conflicts.append(
                    {"code": "REG-XREPO-CONFLICT", "key": item["detail"], "detail": item["detail"]}
                )
        if proj is not None:
            bare_by_uri = {
                e["uri"]: e["bare_id"]
                for e in proj.entries
                if isinstance(e.get("uri"), str) and isinstance(e.get("bare_id"), str)
            }
            for binding in proj_bindings:
                uri = binding["uri"]
                app_label = proj.projection_id
                if uri in seen_uris:
                    detail = f"duplicate uri across manifests: {uri} ({seen_uris[uri]}, {app_label})"
                    adapter_findings.append(_finding("REG-XREPO-CONFLICT", detail))
                    extra_conflicts.append(
                        {"code": "REG-XREPO-CONFLICT", "key": uri, "detail": detail}
                    )
                else:
                    seen_uris[uri] = app_label
                    uri_to_logical_name[uri] = binding["logical_name"]
                    if uri in alias_map:
                        applied_aliases[uri] = alias_map[uri]
                    bare_id = bare_by_uri.get(uri)
                    if bare_id is not None:
                        bare_id_to_uris.setdefault(bare_id, []).append(uri)
            projections.append(proj)
            bindings.extend(proj_bindings)

    bound_logical_names = set(uri_to_logical_name.values())
    resolved_required_ops: list[str] = []
    for req_op in required_operations:
        if namespace_mode == "app_qualified" and req_op not in bound_logical_names:
            matching_uris = bare_id_to_uris.get(req_op, [])
            if len(matching_uris) == 1:
                resolved_required_ops.append(uri_to_logical_name[matching_uris[0]])
            elif len(matching_uris) > 1:
                detail = (
                    f"ambiguous bare required_operation {req_op!r} matches multiple URIs: "
                    f"{', '.join(sorted(matching_uris))}"
                )
                adapter_findings.append(_finding("REG-XREPO-CONFLICT", detail))
                extra_conflicts.append(
                    {"code": "REG-XREPO-CONFLICT", "key": req_op, "detail": detail}
                )
            else:
                resolved_required_ops.append(req_op)
        else:
            resolved_required_ops.append(req_op)

    report = resolve_cross_repo_registry(
        projections,
        bindings,
        required_operations=resolved_required_ops,
        allow_partial_gaps=allow_partial_gaps,
    )
    if extra_conflicts:
        report["conflicts"].extend(extra_conflicts)
        report["counts"]["conflicts"] += len(extra_conflicts)
    if adapter_findings:
        report["adapter_findings"] = adapter_findings
        if report["conflicts"]:
            report["status"] = "CONFLICT"
        else:
            report["status"] = "INVALID"
    report["namespace_mode"] = namespace_mode
    report["applied_aliases"] = dict(sorted(applied_aliases.items()))
    report["unused_aliases"] = sorted(set(alias_map) - set(applied_aliases))
    report["adapted_manifest_count"] = len(manifests)
    report["end_to_end_verified"] = False
    report["production_gate"] = "HOLD"
    return report


def load_and_resolve_dockuri_manifests(
    paths: Sequence[str | Path],
    *,
    required_operations: Iterable[str] = (),
    allow_partial_gaps: bool = True,
    strict_effects: bool = True,
    namespace_mode: str = "bare",
    logical_name_aliases: Mapping[str, str] | None = None,
    max_file_bytes: int = MAX_DOCKURI_FILE_BYTES,
) -> dict[str, Any]:
    """Load DockURI JSON manifests safely (no symlinks, bounded bytes) and resolve via registry."""
    if namespace_mode not in VALID_NAMESPACE_MODES:
        return _invalid_dockuri_resolution(
            [_finding("REG-XREPO-SHAPE", f"unsupported namespace_mode: {namespace_mode!r}")]
        )
    alias_map, alias_findings, alias_conflicts = _validate_logical_name_aliases(
        logical_name_aliases
    )
    if alias_findings:
        return _invalid_dockuri_resolution(alias_findings, conflicts=alias_conflicts)
    if type(max_file_bytes) is not int or max_file_bytes <= 0:
        return _invalid_dockuri_resolution(
            [_finding("REG-XREPO-LIMIT", "max_file_bytes must be a positive integer")]
        )
    if not isinstance(paths, Sequence) or isinstance(paths, (str, bytes)):
        return _invalid_dockuri_resolution(
            [_finding("REG-XREPO-SHAPE", "paths must be a sequence")]
        )
    if len(paths) > MAX_DOCKURI_MANIFESTS:
        return _invalid_dockuri_resolution(
            [
                _finding(
                    "REG-XREPO-LIMIT",
                    f"manifest path count {len(paths)} exceeds limit {MAX_DOCKURI_MANIFESTS}",
                )
            ],
            adapted_manifest_count=len(paths),
        )

    manifests: list[Mapping[str, Any]] = []
    findings: list[dict[str, str]] = []
    for raw_path in paths:
        target = Path(raw_path)
        if not target.exists() or target.is_symlink() or not target.is_file():
            findings.append(_finding("REG-XREPO-IO", f"manifest unreadable or symlink: {target.name}"))
            continue
        if target.stat().st_size > max_file_bytes:
            findings.append(
                _finding("REG-XREPO-LIMIT", f"manifest exceeds {max_file_bytes} bytes: {target.name}")
            )
            continue
        try:
            doc = _load_strict_json(target.read_bytes())
        except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            findings.append(_finding("REG-XREPO-IO", f"invalid strict JSON in {target.name}: {exc}"))
            continue
        if not isinstance(doc, Mapping):
            findings.append(_finding("REG-XREPO-SHAPE", f"manifest root must be object: {target.name}"))
            continue
        manifests.append(doc)

    if findings:
        return _invalid_dockuri_resolution(findings, adapted_manifest_count=len(paths))
    return resolve_dockuri_manifests_via_registry(
        manifests,
        required_operations=required_operations,
        allow_partial_gaps=allow_partial_gaps,
        strict_effects=strict_effects,
        namespace_mode=namespace_mode,
        logical_name_aliases=alias_map or None,
    )


def compare_resolver_outputs(
    registry_result: Mapping[str, Any],
    uriprocess_result: Mapping[str, Any],
) -> dict[str, Any]:
    """Compare read-only outputs of ``wellmanifest/registry`` and ``wellmanifest/uriprocess`` resolvers."""
    authority_findings: list[str] = []
    if (
        registry_result.get("authority") != "catalog_only_no_execution_grant"
        or registry_result.get("grants_execution_authority") is not False
        or registry_result.get("auto_import") is not False
    ):
        authority_findings.append("registry_authority_boundary_violation")
    if (
        uriprocess_result.get("authority") is not False
        or uriprocess_result.get("auto_import") is not False
        or uriprocess_result.get("execution_allowed") is not False
        or uriprocess_result.get("acceptance_granted") is not False
        or uriprocess_result.get("production_gate") != "HOLD"
    ):
        authority_findings.append("uriprocess_authority_boundary_violation")

    reg_by_uri: dict[str, Mapping[str, Any]] = {}
    reg_gaps: set[str] = set()
    reg_conflicts: set[str] = set()
    for item in registry_result.get("results", []):
        if not isinstance(item, Mapping):
            continue
        st = item.get("status")
        if st == "RESOLVED" and isinstance(item.get("entry_uri"), str):
            reg_by_uri[item["entry_uri"]] = item
        elif st == "GAP_UNRESOLVED" and isinstance(item.get("logical_name"), str):
            reg_gaps.add(item["logical_name"])
        elif st == "CONFLICT" and isinstance(item.get("logical_name"), str):
            reg_conflicts.add(item["logical_name"])

    urp_by_uri: dict[str, Mapping[str, Any]] = {}
    for item in uriprocess_result.get("operations", []):
        if isinstance(item, Mapping) and isinstance(item.get("uri"), str):
            urp_by_uri[item["uri"]] = item

    urp_gaps = {
        name for name in uriprocess_result.get("unresolved_logical_names", []) if isinstance(name, str)
    }
    urp_collisions_raw = uriprocess_result.get("logical_name_collisions", {})
    urp_collisions = (
        {
            name: sorted(uris)
            for name, uris in urp_collisions_raw.items()
            if isinstance(name, str) and isinstance(uris, list)
        }
        if isinstance(urp_collisions_raw, Mapping)
        else {}
    )

    reg_uris = set(reg_by_uri)
    urp_uris = set(urp_by_uri)
    matched_uris = sorted(reg_uris & urp_uris)
    registry_only_uris = sorted(reg_uris - urp_uris)
    uriprocess_only_uris = sorted(urp_uris - reg_uris)

    urn_mismatches: list[dict[str, Any]] = []
    effect_mismatches: list[dict[str, Any]] = []
    for uri in matched_uris:
        reg_item = reg_by_uri[uri]
        urp_item = urp_by_uri[uri]
        urp_urns = urp_item.get("urns") if isinstance(urp_item.get("urns"), Mapping) else {}

        diffs: dict[str, dict[str, Any]] = {}
        if reg_item.get("logic_urn") != urp_urns.get("logic_urn"):
            diffs["logic_urn"] = {
                "registry": reg_item.get("logic_urn"),
                "uriprocess": urp_urns.get("logic_urn"),
            }
        if reg_item.get("schema_urn") != urp_urns.get("input_schema_urn"):
            diffs["input_schema_urn"] = {
                "registry": reg_item.get("schema_urn"),
                "uriprocess": urp_urns.get("input_schema_urn"),
            }
        reg_out_urn = reg_item.get("output_schema_urn")
        if reg_out_urn is not None and reg_out_urn != urp_urns.get("output_schema_urn"):
            diffs["output_schema_urn"] = {
                "registry": reg_out_urn,
                "uriprocess": urp_urns.get("output_schema_urn"),
            }
        if diffs:
            urn_mismatches.append({"uri": uri, "diffs": diffs})

        reg_effects = sorted({e for e in reg_item.get("effects", []) if isinstance(e, str)})
        urp_effects = sorted({e for e in urp_item.get("effects", []) if isinstance(e, str)})
        if reg_effects != urp_effects:
            effect_mismatches.append(
                {"uri": uri, "registry": reg_effects, "uriprocess": urp_effects}
            )

    gap_parity = {
        "matched": sorted(reg_gaps & urp_gaps),
        "registry_only": sorted(reg_gaps - urp_gaps),
        "uriprocess_only": sorted(urp_gaps - reg_gaps),
    }

    collision_policy_diff: list[dict[str, Any]] = []
    disambiguated_collisions: list[dict[str, Any]] = []
    for name in sorted(set(urp_collisions) | reg_conflicts):
        colliding_uris = urp_collisions.get(name, [])
        all_resolved = (
            bool(colliding_uris)
            and name not in reg_conflicts
            and all(u in reg_by_uri for u in colliding_uris)
        )
        if all_resolved:
            resolved_names = [reg_by_uri[u].get("logical_name") for u in colliding_uris]
            if (
                all(isinstance(n, str) and n for n in resolved_names)
                and len(set(resolved_names)) == len(colliding_uris)
            ):
                disambiguated_collisions.append(
                    {
                        "logical_name": name,
                        "uriprocess_collision_uris": colliding_uris,
                        "registry_status": "RESOLVED_DISAMBIGUATED",
                        "registry_logical_names_by_uri": {
                            u: reg_by_uri[u]["logical_name"] for u in colliding_uris
                        },
                    }
                )
                continue
        collision_policy_diff.append(
            {
                "logical_name": name,
                "uriprocess_collision_uris": colliding_uris,
                "registry_status": "CONFLICT" if name in reg_conflicts else "NOT_CONFLICTED",
            }
        )

    has_diff = bool(
        registry_only_uris
        or uriprocess_only_uris
        or urn_mismatches
        or effect_mismatches
        or gap_parity["registry_only"]
        or gap_parity["uriprocess_only"]
        or collision_policy_diff
    )
    if authority_findings:
        status = "AUTHORITY_VIOLATION"
    elif has_diff:
        status = "PARITY_DIFF"
    else:
        status = "PARITY_PASS"

    digest_payload = {
        "schema": PARITY_REPORT_SCHEMA,
        "status": status,
        "matched_uris": matched_uris,
        "registry_only_uris": registry_only_uris,
        "uriprocess_only_uris": uriprocess_only_uris,
        "urn_mismatches": urn_mismatches,
        "effect_mismatches": effect_mismatches,
        "gap_parity": gap_parity,
        "collision_policy_diff": collision_policy_diff,
        "disambiguated_collisions": disambiguated_collisions,
        "authority_findings": authority_findings,
    }
    return {
        **digest_payload,
        "report_digest": _canonical_sha256(digest_payload),
        "authority": "catalog_only_no_execution_grant",
        "grants_execution_authority": False,
        "auto_import": False,
        "end_to_end_verified": False,
        "production_gate": "HOLD",
    }


def load_and_resolve_cross_repo(
    projection_specs: Iterable[tuple[Path, Path | None]],
    bindings: Iterable[dict[str, Any]],
    *,
    required_operations: Iterable[str] = (),
    allow_partial_gaps: bool = True,
) -> dict[str, Any]:
    """Load verified projections from disk fail-closed and resolve cross-repo bindings."""
    loaded = [load_projection(proj_path, root=root) for proj_path, root in projection_specs]
    return resolve_cross_repo_registry(
        loaded,
        bindings,
        required_operations=required_operations,
        allow_partial_gaps=allow_partial_gaps,
    )
