"""Read-only cross-repo 3-URN registry resolver (Atlas r6.49 GAP-REG-RESOLVE-001)."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .parser import RegistryError
from .runtime import RegistryProjection, load_projection

RESOLVER_SCHEMA = "wellmanifest.registry/cross-repo-resolution/v1alpha1"
BINDING_SCHEMA = "wellmanifest.registry/operation-binding/v1alpha1"
READ_ONLY_EFFECTS = frozenset({"pure", "read", "query", "observe", "read-only"})
FORBIDDEN_EFFECTS = frozenset({"write", "execute", "deploy", "merge", "delete", "actuate", "mutate"})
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
BINDING_ALLOWED_FIELDS = BINDING_REQUIRED_FIELDS | {"uri", "gap_code"}

_URN_OR_PROC_RE = re.compile(
    r"\A(?:urn:[a-z0-9][a-z0-9-]{0,31}:[a-zA-Z0-9._:/-]+"
    r"|proc://[a-z0-9][a-z0-9._/-]*"
    r"|scope://[a-z0-9][a-z0-9._/-]*)\Z"
)
_MUTABLE_HTTP_RE = re.compile(r"\Ahttps?://", re.IGNORECASE)
_SEMVER_RE = re.compile(r"\A[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.-]+)?\Z")
_REPO_RE = re.compile(r"\A[a-z0-9_.-]+/[a-z0-9_.-]+\Z")


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _finding(code: str, detail: str) -> dict[str, str]:
    return {"code": code, "detail": detail}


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

    for field in ("process_urn", "logic_urn", "schema_urn", "runtime_ref", "uri"):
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
    if len(urn_values) == 3 and len(set(urn_values)) != 3:
        findings.append(
            _finding("REG-XREPO-URN", "process_urn, logic_urn, and schema_urn must be distinct")
        )

    runtime_ref = binding["runtime_ref"]
    if runtime_ref is not None and (not isinstance(runtime_ref, str) or not runtime_ref.strip()):
        findings.append(_finding("REG-XREPO-SHAPE", "runtime_ref must be non-empty string or null"))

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
