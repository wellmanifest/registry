"""Fail-closed Phase 2 runtime reader for verified wellmanifest/registry projections."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import time
from typing import Any

from .adapters import collect_sources_and_digests
from .parser import RegistryError, compile_registry_spec

_ISO_DURATION_RE = re.compile(
    r"^P(?:(?P<weeks>[0-9]+)W|(?:(?P<days>[0-9]+)D)?(?:T(?:(?P<hours>[0-9]+)H)?(?:(?P<minutes>[0-9]+)M)?(?:(?P<seconds>[0-9]+(?:\.[0-9]+)?)S)?)?)$"
)


def _parse_iso_duration_seconds(ttl: str) -> float:
    raw = ttl.strip()
    m = _ISO_DURATION_RE.fullmatch(raw)
    if not m or not any(m.group(g) is not None for g in ("weeks", "days", "hours", "minutes", "seconds")):
        raise RegistryError("REG-SPEC-002", f"invalid ISO-8601 TTL duration: {ttl!r}")
    if "T" in raw and not any(m.group(g) is not None for g in ("hours", "minutes", "seconds")):
        raise RegistryError("REG-SPEC-002", f"invalid ISO-8601 TTL duration: {ttl!r}")
    return (
        int(m.group("weeks") or 0) * 7 * 86400
        + int(m.group("days") or 0) * 86400
        + int(m.group("hours") or 0) * 3600
        + int(m.group("minutes") or 0) * 60
        + float(m.group("seconds") or 0.0)
    )


def _verify_source_freshness(
    meta: dict[str, Any], base_root: Path | None, *, allow_symlinks: bool
) -> int:
    source_digests = meta.get("sourceDigests")
    source_fp = meta.get("sourceFingerprint")
    if not isinstance(source_digests, list) or not isinstance(source_fp, str) or not source_fp:
        raise RegistryError("REG-DRIFT-001", "sidecar missing sourceDigests/sourceFingerprint for --check-sources")
    actual_fp = _semantic_sha256(source_digests)
    if actual_fp != source_fp:
        raise RegistryError(
            "REG-DRIFT-001",
            f"sourceFingerprint mismatch ({actual_fp} != {source_fp})",
        )
    verified = 0
    for item in source_digests:
        if not isinstance(item, dict) or not item.get("path") or not item.get("sha256"):
            raise RegistryError("REG-DRIFT-001", "invalid sourceDigests entry in sidecar")
        rel = str(item["path"])
        if rel.startswith("repo:"):
            verified += 1
            continue
        if base_root is None:
            raise RegistryError("REG-DRIFT-001", f"root required to verify source path {rel}")
        raw_abs = Path(os.path.abspath(base_root / rel))
        if raw_abs != base_root and base_root not in raw_abs.parents:
            raise RegistryError("REG-SEC-001", f"source path escapes root: {rel}")
        if not allow_symlinks:
            cur = base_root / rel
            while cur != base_root and cur != cur.parent:
                if cur.is_symlink():
                    raise RegistryError("REG-SEC-001", f"refusing symlinked source path: {rel}")
                cur = cur.parent
        resolved = raw_abs.resolve()
        if resolved != base_root and base_root not in resolved.parents:
            raise RegistryError("REG-SEC-001", f"source path escapes root: {rel}")
        if not resolved.is_file():
            raise RegistryError("REG-DRIFT-001", f"missing tracked source file: {rel}")
        actual_sha = _sha256_bytes(resolved.read_bytes())
        if actual_sha != item["sha256"]:
            raise RegistryError(
                "REG-DRIFT-001",
                f"source file changed since projection build: {rel} ({actual_sha} != {item['sha256']})",
            )
        verified += 1
    return verified


def _sha256_bytes(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _semantic_sha256(obj: Any) -> str:
    canonical = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _sha256_bytes(canonical)


def _check_not_symlink(path: Path, label: str, *, allow_symlinks: bool) -> None:
    if not allow_symlinks and path.is_symlink():
        raise RegistryError("REG-SEC-001", f"refusing symlinked {label}: {path}")


def _resolve_base_root(proj_path: Path, meta: dict[str, Any], root: Path | None) -> Path | None:
    if root is not None:
        return Path(root).resolve()
    target = str(meta.get("target") or "").strip("/")
    if target:
        target_parts = Path(target).parts
        resolved_proj = proj_path.resolve()
        if resolved_proj.parts[-len(target_parts) :] == target_parts:
            return Path(*resolved_proj.parts[: len(resolved_proj.parts) - len(target_parts)])
    return None


def _resolve_extra_artifact(proj_path: Path, extra_rel: str, base_root: Path | None) -> Path:
    if base_root is not None:
        candidate = (base_root / extra_rel).resolve()
        if not candidate.is_relative_to(base_root):
            raise RegistryError("REG-SEC-001", f"extra artifact escapes root: {extra_rel}")
        return candidate
    return proj_path.parent / Path(extra_rel).name


@dataclass(frozen=True)
class RegistryProjection:
    """Verified read-only catalog projection loaded from disk."""

    projection_id: str
    target_schema: str
    source_dsl: str
    spec_sha256: str
    artifact_sha256: str
    semantic_sha256: str
    entry_count: int
    ttl: str | None
    entries: tuple[dict[str, Any], ...]
    extra_artifacts: tuple[dict[str, Any], ...]
    authority: str = "catalog_only_no_execution_grant"
    grants_execution_authority: bool = False

    def ids(self) -> list[str]:
        return [str(entry["id"]) for entry in self.entries if entry.get("id") not in (None, "")]

    def uris(self) -> list[str]:
        return [str(entry["uri"]) for entry in self.entries if entry.get("uri") not in (None, "")]

    def by_id(self, entry_id: str) -> dict[str, Any] | None:
        for entry in self.entries:
            if entry.get("id") == entry_id:
                return deepcopy(entry)
        return None

    def by_uri(self, uri: str) -> dict[str, Any] | None:
        for entry in self.entries:
            if entry.get("uri") == uri:
                return deepcopy(entry)
        return None

    def filter_effects(self, allowed_effects: set[str] | list[str] | tuple[str, ...]) -> list[dict[str, Any]]:
        allowed = set(allowed_effects)
        return [
            deepcopy(entry)
            for entry in self.entries
            if set(entry.get("effects") or []).issubset(allowed)
        ]


def verify_projection(
    projection_path: Path | str,
    *,
    root: Path | str | None = None,
    spec_path: Path | str | None = None,
    expected_target_schema: str | None = None,
    verify_extra_artifacts: bool = True,
    allow_symlinks: bool = False,
    check_sources: bool = False,
    check_ttl: bool = False,
    now: float | None = None,
) -> dict[str, Any]:
    """Verify projection, .meta.json dual-hash integrity, optional spec, and extra artifacts."""
    proj_path = Path(projection_path)
    _check_not_symlink(proj_path, "projection", allow_symlinks=allow_symlinks)
    if not proj_path.is_file():
        raise RegistryError("REG-DRIFT-001", f"missing projection artifact: {proj_path}")

    meta_path = Path(str(proj_path) + ".meta.json")
    _check_not_symlink(meta_path, "sidecar", allow_symlinks=allow_symlinks)
    if not meta_path.is_file():
        raise RegistryError("REG-DRIFT-001", f"missing projection sidecar: {meta_path}")

    raw_proj = proj_path.read_bytes()
    raw_meta = meta_path.read_bytes()
    try:
        doc = json.loads(raw_proj.decode("utf-8"))
        meta = json.loads(raw_meta.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RegistryError("REG-DRIFT-001", f"invalid JSON in projection/sidecar: {exc}") from exc

    if not isinstance(doc, dict) or not isinstance(meta, dict):
        raise RegistryError("REG-SPEC-002", "projection and sidecar must be JSON objects")
    if doc.get("schema") != "wellmanifest.registry/projection/v1":
        raise RegistryError("REG-SPEC-002", f"invalid projection schema: {doc.get('schema')!r}")
    if (
        doc.get("authority") != "catalog_only_no_execution_grant"
        or doc.get("grants_execution_authority") is not False
    ):
        raise RegistryError("REG-AUTH-001", "registry projection must not grant execution authority")
    if meta.get("schema") != "wellmanifest.registry/sidecar/v1":
        raise RegistryError("REG-DRIFT-001", f"invalid sidecar schema: {meta.get('schema')!r}")

    entries = doc.get("entries")
    if not isinstance(entries, list):
        raise RegistryError("REG-SPEC-002", "projection entries must be a list")

    actual_artifact_sha = _sha256_bytes(raw_proj)
    if meta.get("artifactSha256") != actual_artifact_sha:
        raise RegistryError(
            "REG-DRIFT-001",
            f"artifactSha256 mismatch ({actual_artifact_sha} != {meta.get('artifactSha256')})",
        )

    actual_semantic_sha = _semantic_sha256(doc)
    if meta.get("semanticSha256") != actual_semantic_sha:
        raise RegistryError(
            "REG-DRIFT-001",
            f"semanticSha256 mismatch ({actual_semantic_sha} != {meta.get('semanticSha256')})",
        )

    if meta.get("specSha256") != doc.get("spec_sha256"):
        raise RegistryError("REG-DRIFT-001", "specSha256 mismatch between projection and sidecar")
    if meta.get("projectionId") != doc.get("projection_id"):
        raise RegistryError("REG-DRIFT-001", "projectionId mismatch between projection and sidecar")
    if meta.get("targetSchema") != doc.get("target_schema"):
        raise RegistryError("REG-DRIFT-001", "targetSchema mismatch between projection and sidecar")
    if doc.get("entry_count") != len(entries) or meta.get("entryCount") != len(entries):
        raise RegistryError("REG-DRIFT-001", "entryCount mismatch between projection, entries, and sidecar")

    if expected_target_schema is not None and doc.get("target_schema") != expected_target_schema:
        raise RegistryError(
            "REG-SPEC-002",
            f"unexpected target_schema {doc.get('target_schema')!r} != {expected_target_schema!r}",
        )

    base_root = _resolve_base_root(proj_path, meta, Path(root) if root is not None else None)
    resolved_spec: Path | None = None
    if spec_path is not None:
        resolved_spec = Path(spec_path)
    elif root is not None and doc.get("source_dsl"):
        candidate_spec = Path(root) / str(doc["source_dsl"])
        if candidate_spec.exists() or candidate_spec.is_symlink():
            resolved_spec = candidate_spec

    if resolved_spec is not None:
        _check_not_symlink(resolved_spec, "spec", allow_symlinks=allow_symlinks)
        if not resolved_spec.is_file():
            raise RegistryError("REG-DRIFT-001", f"missing source DSL spec: {resolved_spec}")
        actual_spec_sha = _sha256_bytes(resolved_spec.read_bytes())
        if actual_spec_sha != meta.get("specSha256"):
            raise RegistryError(
                "REG-DRIFT-001",
                f"specSha256 mismatch ({actual_spec_sha} != {meta.get('specSha256')})",
            )

    extra_artifacts = meta.get("extraArtifacts") or []
    if not isinstance(extra_artifacts, list):
        raise RegistryError("REG-DRIFT-001", "sidecar extraArtifacts must be a list")

    if verify_extra_artifacts:
        for extra in extra_artifacts:
            if not isinstance(extra, dict) or not extra.get("path"):
                raise RegistryError("REG-DRIFT-001", "invalid extraArtifacts entry in sidecar")
            epath = _resolve_extra_artifact(proj_path, str(extra["path"]), base_root)
            _check_not_symlink(epath, f"extra artifact {extra['path']}", allow_symlinks=allow_symlinks)
            if not epath.is_file():
                raise RegistryError("REG-DRIFT-001", f"missing extra projection artifact: {epath}")
            extra_sha = _sha256_bytes(epath.read_bytes())
            if extra_sha != extra.get("artifactSha256"):
                raise RegistryError(
                    "REG-DRIFT-001",
                    f"extra artifact SHA-256 mismatch for {extra['path']}: {extra_sha} != {extra.get('artifactSha256')}",
                )

    if check_ttl and doc.get("ttl") is not None:
        ttl_seconds = _parse_iso_duration_seconds(str(doc["ttl"]))
        current_now = time.time() if now is None else float(now)
        age_seconds = current_now - proj_path.stat().st_mtime
        if age_seconds >= ttl_seconds:
            raise RegistryError(
                "REG-DRIFT-001",
                f"projection TTL expired ({age_seconds:.1f}s >= {ttl_seconds:.1f}s)",
            )

    verified_sources = 0
    if check_sources:
        verified_sources = _verify_source_freshness(meta, base_root, allow_symlinks=allow_symlinks)

    return {
        "doc": doc,
        "meta": meta,
        "summary": {
            "status": "REGISTRY-RUNTIME-PASS",
            "projectionId": doc["projection_id"],
            "targetSchema": doc["target_schema"],
            "sourceDsl": doc["source_dsl"],
            "specSha256": meta["specSha256"],
            "semanticSha256": actual_semantic_sha,
            "artifactSha256": actual_artifact_sha,
            "entryCount": len(entries),
            "verifiedExtraArtifacts": len(extra_artifacts) if verify_extra_artifacts else 0,
            "verifiedSources": verified_sources,
            "sourceFingerprint": meta.get("sourceFingerprint"),
        },
    }


def load_projection(
    projection_path: Path | str,
    *,
    root: Path | str | None = None,
    spec_path: Path | str | None = None,
    expected_target_schema: str | None = None,
    verify_extra_artifacts: bool = True,
    allow_symlinks: bool = False,
    check_sources: bool = False,
    check_ttl: bool = False,
    now: float | None = None,
) -> RegistryProjection:
    """Verify projection fail-closed and return an immutable RegistryProjection object."""
    verified = verify_projection(
        projection_path,
        root=root,
        spec_path=spec_path,
        expected_target_schema=expected_target_schema,
        verify_extra_artifacts=verify_extra_artifacts,
        allow_symlinks=allow_symlinks,
        check_sources=check_sources,
        check_ttl=check_ttl,
        now=now,
    )
    doc = verified["doc"]
    meta = verified["meta"]
    return RegistryProjection(
        projection_id=str(doc["projection_id"]),
        target_schema=str(doc["target_schema"]),
        source_dsl=str(doc["source_dsl"]),
        spec_sha256=str(meta["specSha256"]),
        artifact_sha256=str(meta["artifactSha256"]),
        semantic_sha256=str(meta["semanticSha256"]),
        entry_count=int(doc["entry_count"]),
        ttl=doc.get("ttl"),
        entries=tuple(deepcopy(entry) for entry in doc["entries"]),
        extra_artifacts=tuple(deepcopy(item) for item in (meta.get("extraArtifacts") or [])),
        authority=str(doc["authority"]),
        grants_execution_authority=bool(doc["grants_execution_authority"]),
    )


def resolve_projection_report(
    spec_path: Path | str,
    *,
    projection_id: str | None = None,
    root: Path | str | None = None,
    expected_target_schema: str | None = None,
    check_ttl: bool = True,
    force: bool = False,
    now: float | None = None,
) -> dict[str, Any]:
    """Load verified projection on cache hit or rebuild atomically when sources/DSL/TTL drift."""
    from .emitter import run_registry_pipeline

    spec_file = Path(spec_path)
    _check_not_symlink(spec_file, "spec", allow_symlinks=False)
    spec = compile_registry_spec(spec_file.read_text(encoding="utf-8"))
    base_root = Path(root).resolve() if root is not None else spec_file.parent.resolve()

    if projection_id is None:
        proj_decl = spec["projections"][0]
    else:
        matches = [p for p in spec["projections"] if p["id"] == projection_id]
        if not matches:
            raise RegistryError("REG-SPEC-002", f"unknown projection {projection_id!r}")
        proj_decl = matches[0]

    out_path = (base_root / proj_decl["output"]).resolve()
    if out_path != base_root and not out_path.is_relative_to(base_root):
        raise RegistryError("REG-SEC-001", f"projection output escapes root: {proj_decl['output']}")

    proj_fields = {f["name"]: f["value"] for f in proj_decl.get("fields", [])}
    track_sources = bool(
        any(str(s.get("adapter") or "").startswith("workspace-ci") for s in spec["sources"])
        or proj_fields.get("REFRESH") == "on-source-change"
        or proj_fields.get("TRACK_SOURCES") is True
    )
    # Validate the policy before a cold or forced build can replace a good cache.
    declared_ttl = proj_fields.get("TTL")
    if declared_ttl is not None:
        _parse_iso_duration_seconds(str(declared_ttl))
        # REG-DYN-001 requires freshness for live, source-tracked projections.
        check_ttl = check_ttl or track_sources

    preloaded_candidates: dict[str, list[dict[str, Any]]] | None = None
    preloaded_digests: list[dict[str, str]] | None = None
    live_fp: str | None = None

    def _ensure_live_sources() -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, str]], str]:
        nonlocal preloaded_candidates, preloaded_digests, live_fp
        if preloaded_candidates is None or preloaded_digests is None or live_fp is None:
            preloaded_candidates, preloaded_digests, live_fp = collect_sources_and_digests(spec, base_root)
        return preloaded_candidates, preloaded_digests, live_fp

    if track_sources:
        _ensure_live_sources()

    cache_hit = False
    if not force and not out_path.is_symlink() and out_path.is_file():
        try:
            verified = verify_projection(
                out_path,
                root=base_root,
                spec_path=spec_file,
                expected_target_schema=expected_target_schema,
                verify_extra_artifacts=True,
                check_sources=False,
                check_ttl=check_ttl,
                now=now,
            )
            meta = verified["meta"]
            if meta.get("specSha256") == spec["spec_sha256"] and verified["doc"].get("ttl") == declared_ttl:
                if track_sources:
                    _, expected_digests, expected_fp = _ensure_live_sources()
                    cache_hit = (
                        meta.get("sourceFingerprint") == expected_fp
                        and meta.get("sourceDigests") == expected_digests
                    )
                elif meta.get("sourceFingerprint") is not None:
                    _, expected_digests, expected_fp = _ensure_live_sources()
                    cache_hit = (
                        meta.get("sourceFingerprint") == expected_fp
                        and meta.get("sourceDigests") == expected_digests
                    )
                else:
                    run_registry_pipeline(spec_file, root=base_root, write=False, check=True)
                    cache_hit = True
        except RegistryError:
            cache_hit = False

    if not cache_hit:
        pre_tracking = (preloaded_digests, live_fp) if (preloaded_digests is not None and live_fp is not None) else None
        run_registry_pipeline(
            spec_file,
            root=base_root,
            write=True,
            check=False,
            preloaded_candidates=preloaded_candidates,
            preloaded_source_tracking=pre_tracking,
        )

    verified_final = verify_projection(
        out_path,
        root=base_root,
        spec_path=spec_file,
        expected_target_schema=expected_target_schema,
        verify_extra_artifacts=True,
        check_sources=False,
        check_ttl=bool(check_ttl and cache_hit),
        now=now,
    )
    doc = verified_final["doc"]
    meta = verified_final["meta"]
    if track_sources:
        _, expected_digests, expected_fp = _ensure_live_sources()
        if meta.get("sourceFingerprint") != expected_fp or meta.get("sourceDigests") != expected_digests:
            raise RegistryError("REG-DRIFT-001", "sourceFingerprint/sourceDigests mismatch after resolve")
    projection = RegistryProjection(
        projection_id=str(doc["projection_id"]),
        target_schema=str(doc["target_schema"]),
        source_dsl=str(doc["source_dsl"]),
        spec_sha256=str(meta["specSha256"]),
        artifact_sha256=str(meta["artifactSha256"]),
        semantic_sha256=str(meta["semanticSha256"]),
        entry_count=int(doc["entry_count"]),
        ttl=doc.get("ttl"),
        entries=tuple(deepcopy(entry) for entry in doc["entries"]),
        extra_artifacts=tuple(deepcopy(item) for item in (meta.get("extraArtifacts") or [])),
        authority=str(doc["authority"]),
        grants_execution_authority=bool(doc["grants_execution_authority"]),
    )
    return {
        "projection": projection,
        "summary": {
            "status": "REGISTRY-RESOLVE-PASS",
            "cacheHit": cache_hit,
            "rebuilt": not cache_hit,
            "projectionId": projection.projection_id,
            "targetSchema": projection.target_schema,
            "entryCount": projection.entry_count,
            "specSha256": projection.spec_sha256,
            "artifactSha256": projection.artifact_sha256,
            "semanticSha256": projection.semantic_sha256,
            "sourceFingerprint": live_fp if track_sources else None,
        },
    }


def resolve_projection(
    spec_path: Path | str,
    *,
    projection_id: str | None = None,
    root: Path | str | None = None,
    expected_target_schema: str | None = None,
    check_ttl: bool = True,
    force: bool = False,
    now: float | None = None,
) -> RegistryProjection:
    """Resolve and return a verified live RegistryProjection, rebuilding on drift."""
    return resolve_projection_report(
        spec_path,
        projection_id=projection_id,
        root=root,
        expected_target_schema=expected_target_schema,
        check_ttl=check_ttl,
        force=force,
        now=now,
    )["projection"]
