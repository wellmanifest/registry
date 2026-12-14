"""Fail-closed Phase 2 runtime reader for verified wellmanifest/registry projections."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import Any

from .parser import RegistryError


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
) -> RegistryProjection:
    """Verify projection fail-closed and return an immutable RegistryProjection object."""
    verified = verify_projection(
        projection_path,
        root=root,
        spec_path=spec_path,
        expected_target_schema=expected_target_schema,
        verify_extra_artifacts=verify_extra_artifacts,
        allow_symlinks=allow_symlinks,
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
