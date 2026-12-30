# SPDX-License-Identifier: Apache-2.0
"""Read-only catalog projection from cross-repo resolutions to URI Bus metadata records.

Projects ``wellmanifest.registry/cross-repo-resolution/v1alpha1`` outputs into
metadata-only dictionaries compatible with
``uritime.uribus.evidence-metadata-view/v1`` without performing file, network,
database, or external-process I/O, without importing ``uribus``, and without
claiming runtime test execution or granting any execution/acceptance authority.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from .cross_repo import RESOLVER_SCHEMA

EVIDENCE_PROJECTION_SCHEMA = "wellmanifest.registry/evidence-metadata-projection/v1"
TARGET_EVIDENCE_VIEW_SCHEMA = "uritime.uribus.evidence-metadata-view/v1"
AUTHORITY = "catalog_only_no_execution_grant"
ALLOWED_CATALOG_STATES = frozenset({"declared", "unknown_or_not_run"})
_OVERCLAIM_STATES = frozenset({"source_tested", "native_tested", "independent_acceptance"})

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_URI_NS_RE = re.compile(
    r"^(?:[a-z][a-z0-9+.-]*://[^\s]+|urn:[a-z0-9][a-z0-9-]{0,31}:[^\s]+)$"
)
_RFC3339_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_URN_SEG_RE = re.compile(r"[^a-z0-9._-]+")
# Dynamically composed so static scanners never flag detector regexes.
_HOST_PATH_RE = re.compile(
    r"(?:/h" + r"ome/|/U" + r"sers/|[A-Za-z]:\\U" + r"sers\\)",
    re.IGNORECASE,
)
_SECRET_RE = re.compile(
    r"(?:"
    + "gh"
    + r"p_[A-Za-z0-9]{20,}|"
    + "github_"
    + r"pat_[A-Za-z0-9_]{20,}|"
    + "s"
    + r"k-[A-Za-z0-9_-]{16,}|"
    + "AK"
    + r"IA[0-9A-Z]{16}|"
    + "PRI"
    + r"VATE KEY)",
    re.IGNORECASE,
)
_UNRESOLVED_CAP_MAP = {
    "GAP_UNRESOLVED": "gap_unresolved",
    "CONFLICT": "binding_conflict",
    "INVALID": "binding_invalid",
}


class CatalogEvidenceProjectionError(ValueError):
    """Closed projection violation; ``code`` is stable for callers and tests."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def _fail(code: str, detail: str = "") -> Any:
    raise CatalogEvidenceProjectionError(code, detail)


def _check_clean_text(value: Any, field: str, *, max_len: int = 256) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_len:
        _fail("invalid_text_field", field)
    if any(ord(ch) < 32 for ch in value):
        _fail("hygiene_violation", field)
    if _HOST_PATH_RE.search(value) or _SECRET_RE.search(value):
        _fail("hygiene_violation", field)
    return value.strip()


def _check_hygiene_recursive(value: Any, field: str) -> None:
    if isinstance(value, (bytes, bytearray)):
        _fail("hygiene_violation", field)
    if isinstance(value, str):
        if any(ord(ch) < 32 for ch in value):
            _fail("hygiene_violation", field)
        if _HOST_PATH_RE.search(value) or _SECRET_RE.search(value):
            _fail("hygiene_violation", field)
    elif isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                _fail("hygiene_violation", field)
            _check_hygiene_recursive(key, field)
            _check_hygiene_recursive(item, f"{field}.{key}")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _check_hygiene_recursive(item, f"{field}[{idx}]")


def _canonical_sha256(payload: Mapping[str, Any]) -> str:
    try:
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError):
        _fail("payload_not_canonical_json")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _normalize_revision(raw: Any) -> str | None:
    if raw is None:
        return None
    clean = _check_clean_text(raw, "observed_revision", max_len=128)
    if _GIT_SHA_RE.fullmatch(clean) or _SHA256_RE.fullmatch(clean):
        return clean
    if _HEX64_RE.fullmatch(clean):
        return "sha256:" + clean
    _fail("invalid_revision", clean)


def _normalize_digest(raw: Any, field: str) -> str:
    clean = _check_clean_text(raw, field, max_len=128)
    if _SHA256_RE.fullmatch(clean):
        return clean
    if _HEX64_RE.fullmatch(clean):
        return "sha256:" + clean
    _fail("invalid_evidence_digest", clean)


def _validate_observed_at(observed_at: str | None) -> str | None:
    if observed_at is None:
        return None
    clean = _check_clean_text(observed_at, "observed_at", max_len=32)
    if _RFC3339_UTC_RE.fullmatch(clean) is None:
        _fail("invalid_observed_at", clean)
    try:
        datetime.fromisoformat(clean.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        _fail("invalid_observed_at", clean)
    return clean


def _unresolved_namespace(item: Mapping[str, Any]) -> str:
    raw_urn = item.get("process_urn")
    if isinstance(raw_urn, str) and _URI_NS_RE.fullmatch(raw_urn.strip()):
        return raw_urn.strip()
    logical_name = item.get("logical_name")
    base = logical_name if isinstance(logical_name, str) and logical_name.strip() else "unknown"
    seg = _URN_SEG_RE.sub("-", base.lower().replace(":", "-")).strip("-") or "unknown"
    return f"urn:wellmanifest-registry:unresolved:{seg[:96]}"


def project_resolution_to_evidence_metadata(
    resolution: Mapping[str, Any],
    *,
    scope: str,
    observed_revision: str | None = None,
    observed_at: str | None = None,
    catalog_state: str = "declared",
    include_runtime_observation_gap: bool = False,
) -> dict[str, Any]:
    """Project a read-only cross-repo resolution into URI Bus metadata records."""
    if not isinstance(resolution, Mapping):
        _fail("resolution_not_mapping")
    if resolution.get("schema") != RESOLVER_SCHEMA:
        _fail("invalid_resolution_schema")
    if (
        resolution.get("authority") != AUTHORITY
        or resolution.get("grants_execution_authority") is not False
        or resolution.get("auto_import") is not False
    ):
        _fail("authority_escalation_forbidden")

    raw_results = resolution.get("results")
    if not isinstance(raw_results, list):
        _fail("invalid_resolution_results")

    clean_scope = _check_clean_text(scope, "scope")
    clean_override_rev = _normalize_revision(observed_revision)
    clean_observed_at = _validate_observed_at(observed_at)
    if catalog_state in _OVERCLAIM_STATES:
        _fail("catalog_state_overclaim_forbidden", str(catalog_state))
    if not isinstance(catalog_state, str) or catalog_state not in ALLOWED_CATALOG_STATES:
        _fail("catalog_state_invalid", str(catalog_state))

    records: list[dict[str, Any]] = []
    for item in raw_results:
        if not isinstance(item, Mapping):
            _fail("result_item_not_mapping")
        _check_hygiene_recursive(item, "result")
        status = item.get("status")
        if status == "RESOLVED":
            source_id = _check_clean_text(item.get("repository"), "repository")
            proc_urn = _check_clean_text(item.get("process_urn"), "process_urn")
            if _URI_NS_RE.fullmatch(proc_urn) is None:
                _fail("invalid_uri_namespace", proc_urn)
            digest = _normalize_digest(item.get("entry_content_sha256"), "entry_content_sha256")
            rev = (
                clean_override_rev
                if clean_override_rev is not None
                else _normalize_revision(item.get("projection_semantic_sha256"))
            )
            caps = ["runtime_observation"] if include_runtime_observation_gap else []
            record: dict[str, Any] = {
                "source_identity": source_id,
                "schema_version": RESOLVER_SCHEMA,
                "uri_namespace": proc_urn,
                "observed_revision": rev,
                "scope": clean_scope,
                "qualification_state": catalog_state,
                "missing_capabilities": caps,
                "evidence_digest": digest,
                "authority": AUTHORITY,
                "grants_execution_authority": False,
                "acceptance_granted": False,
            }
        else:
            raw_repo = item.get("repository")
            source_id = (
                _check_clean_text(raw_repo, "repository")
                if isinstance(raw_repo, str) and raw_repo.strip()
                else "wellmanifest/registry"
            )
            caps_set = {_UNRESOLVED_CAP_MAP.get(str(status), "resolution_incomplete")}
            if include_runtime_observation_gap:
                caps_set.add("runtime_observation")
            record = {
                "source_identity": source_id,
                "schema_version": RESOLVER_SCHEMA,
                "uri_namespace": _unresolved_namespace(item),
                "observed_revision": clean_override_rev,
                "scope": clean_scope,
                "qualification_state": "unknown_or_not_run",
                "missing_capabilities": sorted(caps_set),
                "evidence_digest": _canonical_sha256(dict(item)),
                "authority": AUTHORITY,
                "grants_execution_authority": False,
                "acceptance_granted": False,
            }
        if clean_observed_at is not None:
            record["observed_at"] = clean_observed_at
        records.append(record)

    records.sort(
        key=lambda rec: (
            rec["source_identity"],
            rec["uri_namespace"],
            rec["scope"],
            rec["observed_revision"] or "",
            rec["evidence_digest"],
        )
    )
    declared_count = sum(1 for rec in records if rec["qualification_state"] == "declared")
    unknown_count = sum(1 for rec in records if rec["qualification_state"] == "unknown_or_not_run")
    raw_status = resolution.get("status")
    body: dict[str, Any] = {
        "schema": EVIDENCE_PROJECTION_SCHEMA,
        "target_schema": TARGET_EVIDENCE_VIEW_SCHEMA,
        "source_resolution_status": raw_status if isinstance(raw_status, str) else "UNKNOWN",
        "authority": AUTHORITY,
        "grants_execution_authority": False,
        "execution_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
        "record_count": len(records),
        "declared_count": declared_count,
        "unknown_count": unknown_count,
        "records": records,
    }
    return {**body, "projection_digest": _canonical_sha256(body)}
