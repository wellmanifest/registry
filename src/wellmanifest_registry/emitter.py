"""Deterministic repo-json@1, TOON, GBNF, and dual-hash sidecar emitter with drift checks."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from . import __version__
from .adapters import collect_sources_and_digests
from .evaluator import evaluate_spec
from .exclusions import build_exclusion_records, render_exclusion_sidecar
from .parser import RegistryError, compile_registry_spec

GENERATOR_COMPAT_VERSION = "0.1.0"


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def _sha256_bytes(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _semantic_sha256(obj: Any) -> str:
    canonical = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _sha256_bytes(canonical)


def _format_json(obj: Any, fmt: str) -> bytes:
    if fmt == "wire-json@1":
        text = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
    else:
        text = json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    return text.encode("utf-8")


def _render_toon(proj_id: str, target_schema: str, entries: list[dict[str, Any]]) -> bytes:
    lines = [
        f"# wellmanifest.registry/toon@1 projection={proj_id} schema={target_schema}",
        f"entries[{len(entries)}]{{id,uri,source_kind,effects}}:",
    ]
    for row in entries:
        rid = str(row.get("id", "")).replace(",", " ")
        uri = str(row.get("uri", "")).replace(",", " ")
        sk = str(row.get("source_kind", "")).replace(",", " ")
        eff = "|".join(str(e) for e in row.get("effects", []))
        lines.append(f"  {rid},{uri},{sk},{eff}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def _escape_gbnf(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"')


def _render_gbnf(proj_id: str, entries: list[dict[str, Any]]) -> bytes:
    uris = [str(row["uri"]) for row in entries if row.get("uri")]
    if not uris:
        choice = '"NO_OPERATIONS_AVAILABLE"'
    else:
        choice = " | ".join(f'"\\"{_escape_gbnf(u)}\\""' for u in uris)
    text = (
        f"# Closed GBNF selection grammar for projection {proj_id}\n"
        f'root ::= "{{\\"projection\\":\\"{proj_id}\\",\\"uri\\":" uri "}}"\n'
        f"uri ::= {choice}\n"
    )
    return text.encode("utf-8")


def _safe_output_path(root: Path, rel_output: str) -> Path:
    out_path = (root / rel_output).resolve()
    root_resolved = root.resolve()
    if not out_path.is_relative_to(root_resolved):
        raise RegistryError("REG-SEC-001", f"projection output escapes root: {rel_output}")
    return out_path


def run_registry_pipeline(
    spec_path: Path,
    *,
    root: Path | None = None,
    write: bool = False,
    check: bool = False,
    emit_exclusions: bool = False,
    exclusions_dir: Path | None = None,
    preloaded_candidates: dict[str, list[dict[str, Any]]] | None = None,
    preloaded_source_tracking: tuple[list[dict[str, str]], str] | None = None,
) -> dict[str, Any]:
    spec_text = spec_path.read_text(encoding="utf-8")
    spec = compile_registry_spec(spec_text)
    base_root = root if root is not None else spec_path.parent
    try:
        spec_rel = spec_path.resolve().relative_to(base_root.resolve()).as_posix()
    except ValueError:
        spec_rel = spec_path.name

    source_tracking_cache: tuple[list[dict[str, str]], str] | None = preloaded_source_tracking
    if preloaded_candidates is not None:
        candidates_by_source = preloaded_candidates
    else:
        candidates_by_source, digest_list, source_fp = collect_sources_and_digests(spec, base_root)
        if source_tracking_cache is None:
            source_tracking_cache = (digest_list, source_fp)

    evaluated = evaluate_spec(spec, candidates_by_source)
    exclusions_by_proj = build_exclusion_records(spec, candidates_by_source, evaluated)
    outputs_report: list[dict[str, Any]] = []
    has_workspace_ci = any(
        str(src.get("adapter") or "").startswith("workspace-ci") for src in spec.get("sources", [])
    )

    for proj in spec["projections"]:
        pid = proj["id"]
        fields = {f["name"]: f["value"] for f in proj["fields"]}
        entries = evaluated["projections"][pid]
        envelope: dict[str, Any] = {
            "schema": "wellmanifest.registry/projection/v1",
            "projection_id": pid,
            "target_schema": proj["schema"],
            "authority": "catalog_only_no_execution_grant",
            "grants_execution_authority": False,
            "source_dsl": spec_rel,
            "spec_sha256": spec["spec_sha256"],
            "generated_by": f"wellmanifest-registry/{GENERATOR_COMPAT_VERSION}",
            "ttl": fields.get("TTL"),
            "entry_count": len(entries),
            "entries": entries,
        }
        payload_bytes = _format_json(envelope, proj["format"])
        artifact_sha = _sha256_bytes(payload_bytes)
        semantic_sha = _semantic_sha256(envelope)

        out_path = _safe_output_path(base_root, proj["output"])
        meta_path = _safe_output_path(base_root, proj["output"] + ".meta.json")

        also_emit = fields.get("ALSO_EMIT") or []
        if isinstance(also_emit, str):
            also_emit = [also_emit]
        extra_artifacts: list[dict[str, Any]] = []
        extra_files: list[tuple[Path, bytes]] = []
        stem = out_path.with_suffix("")
        for extra_fmt in also_emit:
            if extra_fmt == "toon@1":
                ebytes = _render_toon(pid, proj["schema"], entries)
                epath = stem.with_suffix(".toon")
            elif extra_fmt == "gbnf@1":
                ebytes = _render_gbnf(pid, entries)
                epath = stem.with_suffix(".gbnf")
            else:
                raise RegistryError("REG-SPEC-002", f"unsupported ALSO_EMIT format {extra_fmt!r}")
            erel = epath.relative_to(base_root.resolve()).as_posix()
            extra_artifacts.append({"format": extra_fmt, "path": erel, "artifactSha256": _sha256_bytes(ebytes)})
            extra_files.append((epath, ebytes))

        sidecar: dict[str, Any] = {
            "schema": "wellmanifest.registry/sidecar/v1",
            "projectionId": pid,
            "source": spec_rel,
            "target": proj["output"],
            "targetFormat": proj["format"],
            "targetSchema": proj["schema"],
            "generator": {"name": "wellmanifest-registry", "version": GENERATOR_COMPAT_VERSION},
            "specSha256": spec["spec_sha256"],
            "semanticSha256": semantic_sha,
            "artifactSha256": artifact_sha,
            "entryCount": len(entries),
        }
        if extra_artifacts:
            sidecar["extraArtifacts"] = extra_artifacts
        track_sources = bool(
            has_workspace_ci
            or fields.get("REFRESH") == "on-source-change"
            or fields.get("TRACK_SOURCES") is True
        )
        if track_sources:
            if source_tracking_cache is None:
                _, digest_list, source_fp = collect_sources_and_digests(spec, base_root)
                source_tracking_cache = (digest_list, source_fp)
            source_digests, source_fingerprint = source_tracking_cache
            sidecar["sourceFingerprint"] = source_fingerprint
            sidecar["sourceDigests"] = source_digests
        sidecar_bytes = _format_json(sidecar, "repo-json@1")
        excl_path: Path | None = None
        excl_bytes: bytes | None = None
        excl_rel: str | None = None
        if emit_exclusions or exclusions_dir is not None:
            excl_rows = exclusions_by_proj[pid]
            excl_bytes = render_exclusion_sidecar(
                pid,
                spec_sha256=spec["spec_sha256"],
                target_output=proj["output"],
                admitted_count=len(entries),
                excluded_rows=excl_rows,
            )
            if exclusions_dir is not None:
                excl_base = exclusions_dir.resolve()
                excl_path = (excl_base / f"{stem.name}.exclusions.json").resolve()
                if not excl_path.is_relative_to(excl_base):
                    raise RegistryError("REG-SEC-001", f"exclusion sidecar escapes dir: {excl_path}")
                excl_rel = str(excl_path)
            else:
                excl_rel = f"{Path(proj['output']).with_suffix('').as_posix()}.exclusions.json"
                excl_path = _safe_output_path(base_root, excl_rel)

        if check:
            if not out_path.is_file():
                raise RegistryError("REG-DRIFT-001", f"missing generated projection: {proj['output']}")
            if out_path.read_bytes() != payload_bytes:
                raise RegistryError("REG-DRIFT-001", f"generated projection drifted from DSL: {proj['output']}")
            if not meta_path.is_file():
                raise RegistryError("REG-DRIFT-001", f"missing projection sidecar: {proj['output']}.meta.json")
            if meta_path.read_bytes() != sidecar_bytes:
                raise RegistryError("REG-DRIFT-001", f"projection sidecar drifted: {proj['output']}.meta.json")
            for epath, ebytes in extra_files:
                if not epath.is_file() or epath.read_bytes() != ebytes:
                    raise RegistryError("REG-DRIFT-001", f"extra projection artifact drifted: {epath.name}")
            if excl_path is not None and excl_bytes is not None:
                if not excl_path.is_file() or excl_path.read_bytes() != excl_bytes:
                    raise RegistryError("REG-DRIFT-001", f"exclusion sidecar drifted: {excl_rel}")

        if write:
            _atomic_write_bytes(out_path, payload_bytes)
            _atomic_write_bytes(meta_path, sidecar_bytes)
            for epath, ebytes in extra_files:
                _atomic_write_bytes(epath, ebytes)
            if excl_path is not None and excl_bytes is not None:
                _atomic_write_bytes(excl_path, excl_bytes)

        out_entry: dict[str, Any] = {
            "projection_id": pid,
            "output": proj["output"],
            "entry_count": len(entries),
            "excluded_count": len(exclusions_by_proj[pid]),
            "artifactSha256": artifact_sha,
            "semanticSha256": semantic_sha,
            "extra": [e["path"] for e in extra_artifacts],
        }
        if excl_rel is not None:
            out_entry["exclusions_sidecar"] = excl_rel
        outputs_report.append(out_entry)

    return {
        "schema": "wellmanifest.registry/build-report/v1",
        "spec_sha256": spec["spec_sha256"],
        "projections": outputs_report,
        "explain": evaluated["explain"],
        "exclusions": exclusions_by_proj,
    }
