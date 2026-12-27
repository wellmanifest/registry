#!/usr/bin/env python3
"""Standalone zero-dependency S1 conformance checker for wellmanifest/registry.

This module is self-contained so wellman can bundle it offline into
``wellman._bundled.registry_check``. It validates Policy DSL v1.1 registry
specifications and verifies projection + sidecar SHA-256 parity without
executing source adapters or granting authority.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any

SYMBOL = r"[A-Za-z_][A-Za-z0-9_.:/-]*"
STABLE_ID = r"[A-Z][A-Z0-9_-]*"
SCALAR_TYPES = {"STRING", "INTEGER", "NUMBER", "BOOLEAN", "URL", "PATH"}
FIELD_TYPES = SCALAR_TYPES | {"LIST"}
VALID_SOURCE_KINDS = frozenset(
    {"uri-function", "connector", "soa-service", "poa-process", "artifact", "fleet-policy"}
)
VALID_FORMATS = frozenset({"repo-json@1", "wire-json@1"})
EXCLUDED_DIRS = frozenset({".git", ".worktrees", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache"})

SECRET_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgho_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
)


class RegistryCheckError(Exception):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(f"{code}: {message}")


def _sha256_bytes(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _semantic_sha256(obj: Any) -> str:
    canonical = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _sha256_bytes(canonical)


def _strip_comment(line: str) -> str:
    quoted = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
        elif ch == "\\" and quoted:
            escaped = True
        elif ch == '"':
            quoted = not quoted
        elif ch == "#" and not quoted:
            return line[:idx]
    return line


def _has_symlink_component(path: Path, root: Path) -> bool:
    """Return True if path or any ancestor below root is a symlink."""
    current = path
    root_abs = Path(os.path.abspath(root))
    while True:
        if current.is_symlink():
            return True
        if Path(os.path.abspath(current)) == root_abs or current == current.parent:
            break
        current = current.parent
    return False


def _scan_dsl_security(source: str) -> None:
    if source.startswith("\ufeff") or "\r" in source or "\t" in source:
        raise RegistryCheckError("REG-SYNTAX-001", "BOM, CR, and tab characters are forbidden in registry DSL.")
    for number, raw in enumerate(source.splitlines(), 1):
        if any(pat.search(raw) for pat in SECRET_PATTERNS):
            raise RegistryCheckError("REG-SEC-001", f"line {number}: secret literal is forbidden in registry DSL.")
        line = _strip_comment(raw).strip()
        if not line:
            continue
        unquoted = re.sub(r'"(?:\\.|[^"\\])*"', '""', line)
        if "$(" in unquoted or "`" in unquoted or re.search(r"(^|\s)(?:;|&&|\|\|)(\s|$)", unquoted):
            raise RegistryCheckError("REG-SEC-001", f"line {number}: shell syntax is forbidden in registry DSL.")


def parse_registry_spec_summary(source: str) -> dict[str, Any]:
    """Validate header, SOURCE/PROJECTION blocks, and return spec digest + declared projections."""
    _scan_dsl_security(source)
    lines = [_strip_comment(raw).strip() for raw in source.splitlines()]
    lines = [line for line in lines if line]
    if not lines or not re.fullmatch(r"DOCUMENT " + SYMBOL, lines[0]):
        raise RegistryCheckError("REG-SYNTAX-001", "registry policy must begin with DOCUMENT <NAME>.")

    has_version = any(re.fullmatch(r"VERSION [1-9][0-9]*", ln) for ln in lines[:8])
    has_mode = any(re.fullmatch(r"MODE (?:STRICT|PROCEDURAL)", ln) for ln in lines[:8])
    if not has_version or not has_mode:
        raise RegistryCheckError("REG-SYNTAX-001", "registry policy header requires VERSION and MODE.")

    sources: list[dict[str, str]] = []
    projections: list[dict[str, str]] = []
    profile_ids: set[str] = set()
    apply_profiles: list[str] = []
    seen_blocks: set[tuple[str, str]] = set()
    field_re = re.compile(r"(" + SYMBOL + r")(?:\s+:\s+(\w+))?\s*=\s*(.+)")

    idx = 0
    while idx < len(lines):
        ln = lines[idx]
        m = re.fullmatch(r"(SOURCE|PROJECTION|PROFILE|DEFAULTS) (" + STABLE_ID + r")", ln)
        if not m:
            pm = re.fullmatch(r"DO\s+APPLY_PROFILE\s+(?:PROFILE\s*=\s*)?(" + STABLE_ID + r")(?:\s+WHEN\s+.+)?", ln)
            if pm:
                apply_profiles.append(pm.group(1))
            idx += 1
            continue
        bkind, bid = m.group(1), m.group(2)
        if (bkind, bid) in seen_blocks:
            raise RegistryCheckError("REG-SPEC-002", f"duplicate {bkind} block {bid}.")
        seen_blocks.add((bkind, bid))
        idx += 1
        fields: dict[str, str] = {}
        while idx < len(lines) and lines[idx] != "END":
            buf = lines[idx]
            while buf.count("[") > buf.count("]") and idx + 1 < len(lines):
                idx += 1
                buf += " " + lines[idx]
            fm = field_re.fullmatch(buf)
            if not fm:
                raise RegistryCheckError("REG-SYNTAX-001", f"invalid field in {bkind} {bid}: {buf!r}")
            fname, ftype, fval = fm.group(1), fm.group(2), fm.group(3).strip()
            if ftype is not None and ftype not in FIELD_TYPES:
                raise RegistryCheckError("REG-SPEC-002", f"unknown field type {ftype} in {bkind} {bid}.")
            if fname in fields:
                raise RegistryCheckError("REG-SPEC-002", f"duplicate field {fname} in {bkind} {bid}.")
            fields[fname] = fval
            idx += 1
        if idx >= len(lines) or lines[idx] != "END":
            raise RegistryCheckError("REG-SYNTAX-001", f"{bkind} {bid} is missing closing END.")
        if not fields:
            raise RegistryCheckError("REG-SPEC-002", f"empty {bkind} block {bid}.")
        idx += 1

        if bkind == "SOURCE":
            kind_raw = fields.get("KIND", "").strip('"')
            adapter_raw = fields.get("ADAPTER", "").strip('"')
            if kind_raw not in VALID_SOURCE_KINDS:
                raise RegistryCheckError("REG-SPEC-002", f"SOURCE {bid} has invalid KIND {kind_raw!r}.")
            if not adapter_raw:
                raise RegistryCheckError("REG-SPEC-002", f"SOURCE {bid} requires ADAPTER.")
            sources.append({"id": bid, "kind": kind_raw, "adapter": adapter_raw})
        elif bkind == "PROJECTION":
            schema_raw = fields.get("SCHEMA", "").strip('"')
            output_raw = fields.get("OUTPUT", "").strip('"')
            format_raw = fields.get("FORMAT", '"repo-json@1"').strip('"')
            refresh_raw = fields.get("REFRESH", "").strip('"')
            if not schema_raw or not output_raw:
                raise RegistryCheckError("REG-SPEC-002", f"PROJECTION {bid} requires SCHEMA and OUTPUT.")
            if format_raw not in VALID_FORMATS:
                raise RegistryCheckError("REG-SPEC-002", f"PROJECTION {bid} has unsupported FORMAT {format_raw!r}.")
            projections.append(
                {
                    "id": bid,
                    "schema": schema_raw,
                    "output": output_raw,
                    "format": format_raw,
                    "refresh": refresh_raw,
                }
            )

        elif bkind == "PROFILE":
            profile_ids.add(bid)

    for target_profile in apply_profiles:
        if target_profile not in profile_ids:
            raise RegistryCheckError("REG-SPEC-002", f"APPLY_PROFILE references unknown profile {target_profile!r}.")

    if not sources:
        raise RegistryCheckError("REG-SPEC-001", "registry policy requires at least one SOURCE block.")
    if not projections:
        raise RegistryCheckError("REG-SPEC-001", "registry policy requires at least one PROJECTION block.")

    return {
        "spec_sha256": _sha256_bytes(source.encode("utf-8")),
        "sources": sources,
        "projections": projections,
    }


def _walk_files(root: Path) -> list[Path]:
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d not in EXCLUDED_DIRS and (not d.startswith(".") or d == ".governance")
        )
        base = Path(dirpath)
        for name in sorted(filenames):
            found.append(base / name)
    return found


def find_registry_specs(root: Path) -> list[Path]:
    return [
        cand
        for cand in _walk_files(root)
        if cand.name.endswith(".registry.policy") or cand.name == "registry.policy"
    ]


def check_spec_and_projections(spec_path: Path, root: Path) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    rel_spec = spec_path.relative_to(root).as_posix() if spec_path.is_relative_to(root) else str(spec_path)
    if spec_path.is_symlink():
        findings.append(
            {
                "code": "REG-SEC-001",
                "message": f"{rel_spec}: symlinked registry policy is forbidden.",
                "path": rel_spec,
                "remediation": f"Replace symlink {rel_spec} with a regular file.",
            }
        )
        return findings
    try:
        summary = parse_registry_spec_summary(spec_path.read_text(encoding="utf-8"))
    except RegistryCheckError as err:
        findings.append(
            {
                "code": err.code,
                "message": f"{rel_spec}: {err}",
                "path": rel_spec,
                "remediation": f"Fix Policy DSL v1.1 registry specification in {rel_spec}.",
            }
        )
        return findings

    root_resolved = root.resolve()
    spec_sha = summary["spec_sha256"]
    base_root = spec_path.parent if (spec_path.parent / summary["projections"][0]["output"]).exists() else root
    for proj in summary["projections"]:
        out_rel = proj["output"]
        raw_out = base_root / out_rel
        raw_meta = base_root / (out_rel + ".meta.json")
        if _has_symlink_component(raw_out, root) or _has_symlink_component(raw_meta, root):
            findings.append(
                {
                    "code": "REG-SEC-001",
                    "message": f"{out_rel}: symlinked projection, sidecar, or ancestor directory is forbidden.",
                    "path": out_rel,
                    "remediation": f"Remove symlink and regenerate {out_rel} from {rel_spec}.",
                }
            )
            continue
        out_path = raw_out.resolve()
        if not out_path.is_relative_to(root_resolved):
            findings.append(
                {
                    "code": "REG-SEC-001",
                    "message": f"{rel_spec}: projection {proj['id']} output {out_rel!r} escapes repository root.",
                    "path": rel_spec,
                    "remediation": "Keep all projection outputs inside the owning repository.",
                }
            )
            continue
        meta_path = raw_meta.resolve()
        if not meta_path.is_relative_to(root_resolved):
            findings.append(
                {
                    "code": "REG-SEC-001",
                    "message": f"{out_rel}.meta.json escapes repository root.",
                    "path": out_rel + ".meta.json",
                    "remediation": "Keep sidecar inside the owning repository.",
                }
            )
            continue
        if not out_path.is_file() or not meta_path.is_file():
            out_parts = Path(out_rel).parts
            is_runtime_cache = (
                proj.get("refresh") == "on-source-change"
                and len(out_parts) >= 3
                and out_parts[:2] == (".subactor", "cache")
                and not out_path.exists()
                and not meta_path.exists()
            )
            if is_runtime_cache:
                continue
            findings.append(
                {
                    "code": "REG-DRIFT-001",
                    "message": f"{rel_spec}: projection {out_rel} or its .meta.json sidecar is missing.",
                    "path": out_rel,
                    "remediation": f"Regenerate projections with 'wellmanifest-registry build {rel_spec}'.",
                }
            )
            continue

        raw_proj = out_path.read_bytes()
        actual_sha = _sha256_bytes(raw_proj)
        try:
            proj_doc = json.loads(raw_proj.decode("utf-8"))
            meta_doc = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception as exc:
            findings.append(
                {
                    "code": "REG-DRIFT-001",
                    "message": f"{out_rel}: invalid JSON in projection or sidecar ({exc}).",
                    "path": out_rel,
                    "remediation": f"Regenerate {out_rel} from {rel_spec}.",
                }
            )
            continue

        if proj_doc.get("grants_execution_authority") is not False or proj_doc.get("authority") != "catalog_only_no_execution_grant":
            findings.append(
                {
                    "code": "REG-AUTH-001",
                    "message": f"{out_rel}: projection must declare authority='catalog_only_no_execution_grant' and grants_execution_authority=false.",
                    "path": out_rel,
                    "remediation": f"Regenerate {out_rel} with wellmanifest-registry.",
                }
            )

        if meta_doc.get("schema") != "wellmanifest.registry/sidecar/v1":
            findings.append(
                {
                    "code": "REG-DRIFT-001",
                    "message": f"{out_rel}.meta.json has invalid sidecar schema.",
                    "path": out_rel + ".meta.json",
                    "remediation": f"Regenerate {out_rel} from {rel_spec}.",
                }
            )
            continue

        entries = proj_doc.get("entries")
        if not isinstance(entries, list):
            findings.append(
                {
                    "code": "REG-SPEC-002",
                    "message": f"{out_rel}: projection entries must be a list.",
                    "path": out_rel,
                    "remediation": f"Regenerate {out_rel} from {rel_spec}.",
                }
            )
            continue

        if proj_doc.get("entry_count") != len(entries) or meta_doc.get("entryCount") != len(entries):
            findings.append(
                {
                    "code": "REG-DRIFT-001",
                    "message": f"{out_rel}: entryCount mismatch between projection and sidecar.",
                    "path": out_rel,
                    "remediation": f"Regenerate {out_rel} from {rel_spec}.",
                }
            )

        if meta_doc.get("semanticSha256") != _semantic_sha256(proj_doc):
            findings.append(
                {
                    "code": "REG-DRIFT-001",
                    "message": f"{out_rel}: semanticSha256 mismatch with sidecar.",
                    "path": out_rel,
                    "remediation": f"Regenerate {out_rel} from {rel_spec}.",
                }
            )

        if meta_doc.get("specSha256") != spec_sha or meta_doc.get("artifactSha256") != actual_sha:
            findings.append(
                {
                    "code": "REG-DRIFT-001",
                    "message": f"{out_rel}: projection or DSL spec drifted from sidecar SHA-256 (hand-edited or stale output).",
                    "path": out_rel,
                    "remediation": f"Do not edit {out_rel} manually; rebuild from {rel_spec}.",
                }
            )

        for extra in meta_doc.get("extraArtifacts", []):
            raw_epath = base_root / str(extra.get("path", ""))
            if _has_symlink_component(raw_epath, base_root):
                findings.append(
                    {
                        "code": "REG-SEC-001",
                        "message": f"{extra.get('path')}: symlinked extra artifact or ancestor directory is forbidden.",
                        "path": str(extra.get("path", out_rel)),
                        "remediation": f"Rebuild artifacts from {rel_spec}.",
                    }
                )
                continue
            epath = raw_epath.resolve()
            if not epath.is_relative_to(root_resolved):
                findings.append(
                    {
                        "code": "REG-SEC-001",
                        "message": f"{extra.get('path')}: extra artifact escapes repository root.",
                        "path": str(extra.get("path", out_rel)),
                        "remediation": f"Rebuild artifacts from {rel_spec}.",
                    }
                )
                continue
            if not epath.is_file() or _sha256_bytes(epath.read_bytes()) != extra.get("artifactSha256"):
                findings.append(
                    {
                        "code": "REG-DRIFT-001",
                        "message": f"{extra.get('path')}: extra artifact missing or drifted from sidecar SHA-256.",
                        "path": str(extra.get("path", out_rel)),
                        "remediation": f"Rebuild artifacts from {rel_spec}.",
                    }
                )

        if "sourceDigests" in meta_doc or "sourceFingerprint" in meta_doc:
            s_digests = meta_doc.get("sourceDigests")
            s_fp = meta_doc.get("sourceFingerprint")
            if not isinstance(s_digests, list) or not isinstance(s_fp, str) or _semantic_sha256(s_digests) != s_fp:
                findings.append(
                    {
                        "code": "REG-DRIFT-001",
                        "message": f"{out_rel}: sourceFingerprint or sourceDigests drifted.",
                        "path": out_rel + ".meta.json",
                        "remediation": f"Rebuild {out_rel} from {rel_spec}.",
                    }
                )
            else:
                for item in s_digests:
                    if not isinstance(item, dict) or not item.get("path") or not item.get("sha256"):
                        findings.append(
                            {
                                "code": "REG-DRIFT-001",
                                "message": f"{out_rel}: invalid sourceDigests item.",
                                "path": out_rel + ".meta.json",
                                "remediation": f"Rebuild {out_rel} from {rel_spec}.",
                            }
                        )
                        continue
                    srel = str(item["path"])
                    if srel.startswith("repo:"):
                        continue
                    raw_spath = base_root / srel
                    if _has_symlink_component(raw_spath, base_root):
                        findings.append(
                            {
                                "code": "REG-SEC-001",
                                "message": f"{srel}: symlinked tracked source or ancestor directory is forbidden.",
                                "path": srel,
                                "remediation": f"Replace symlink {srel} with a regular file.",
                            }
                        )
                        continue
                    spath = raw_spath.resolve()
                    if not spath.is_relative_to(root_resolved):
                        findings.append(
                            {
                                "code": "REG-SEC-001",
                                "message": f"{srel}: tracked source escapes repository root.",
                                "path": srel,
                                "remediation": f"Keep all source paths inside {rel_spec} root.",
                            }
                        )
                        continue
                    if not spath.is_file() or _sha256_bytes(spath.read_bytes()) != item["sha256"]:
                        findings.append(
                            {
                                "code": "REG-DRIFT-001",
                                "message": f"{srel}: tracked source changed since {out_rel} build.",
                                "path": out_rel,
                                "remediation": f"Rebuild {out_rel} from {rel_spec}.",
                            }
                        )
    return findings


def check_repository(root: Path, *, require_present: bool = False) -> list[dict[str, str]]:
    specs = find_registry_specs(root)
    findings: list[dict[str, str]] = []
    # Always validate legacy *.rules.dsl security hygiene when present
    for rpath in _walk_files(root):
        if not rpath.name.endswith(".rules.dsl"):
            continue
        rel_parts = rpath.relative_to(root).parts
        if any(p.startswith(".") for p in rel_parts[:-1]):
            continue
        try:
            _scan_dsl_security(rpath.read_text(encoding="utf-8"))
        except RegistryCheckError as err:
            rel = rpath.relative_to(root).as_posix()
            findings.append({"code": err.code, "message": f"{rel}: {err}", "path": rel, "remediation": f"Fix {rel}."})

    if not specs:
        if require_present:
            findings.append(
                {
                    "code": "REG-MISSING",
                    "message": "Repository requires wellmanifest/registry but no *.registry.policy or .governance/registry.policy file was found.",
                    "path": ".governance/registry.policy",
                    "remediation": "Add a Policy DSL v1.1 registry specification and build its projections.",
                }
            )
        return findings

    for spec in specs:
        findings.extend(check_spec_and_projections(spec, root))
    return findings


def _self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="wellmanifest-registry-selftest-") as tmp:
        root = Path(tmp)
        spec_text = (
            'DOCUMENT SELF_TEST\nVERSION 1\nMODE STRICT\nPOLICY "wellmanifest.registry/policy/v1"\n'
            'SOURCE S1\n  KIND = "uri-function"\n  ADAPTER = "dockuri-manifest@v2"\nEND\n'
            'PROJECTION P1\n  SCHEMA = "wellmanifest.mcp/registry/v1"\n  OUTPUT = "generated/p1.json"\nEND\n'
        )
        spec_path = root / "test.registry.policy"
        spec_path.write_text(spec_text, encoding="utf-8")
        proj_path = root / "generated/p1.json"
        proj_path.parent.mkdir(parents=True, exist_ok=True)
        proj_doc = {
            "schema": "wellmanifest.registry/projection/v1",
            "projection_id": "P1",
            "target_schema": "wellmanifest.mcp/registry/v1",
            "authority": "catalog_only_no_execution_grant",
            "grants_execution_authority": False,
            "source_dsl": "test.registry.policy",
            "spec_sha256": _sha256_bytes(spec_text.encode("utf-8")),
            "generated_by": "wellmanifest-registry/0.1.0",
            "ttl": None,
            "entry_count": 0,
            "entries": [],
        }
        proj_bytes = (json.dumps(proj_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
        proj_path.write_bytes(proj_bytes)
        meta_path = root / "generated/p1.json.meta.json"
        meta_doc = {
            "schema": "wellmanifest.registry/sidecar/v1",
            "projectionId": "P1",
            "source": "test.registry.policy",
            "target": "generated/p1.json",
            "targetFormat": "repo-json@1",
            "targetSchema": "wellmanifest.mcp/registry/v1",
            "generator": {"name": "wellmanifest-registry", "version": "0.1.0"},
            "specSha256": _sha256_bytes(spec_text.encode("utf-8")),
            "semanticSha256": _semantic_sha256(proj_doc),
            "artifactSha256": _sha256_bytes(proj_bytes),
            "entryCount": 0,
        }
        meta_path.write_text(json.dumps(meta_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        assert check_repository(root, require_present=True) == []

        # Tamper projection bytes -> REG-DRIFT-001
        proj_path.write_bytes(proj_bytes + b" ")
        drift = check_repository(root, require_present=True)
        assert any(f["code"] == "REG-DRIFT-001" for f in drift)
        proj_path.write_bytes(proj_bytes)

        # Semantic/entryCount mismatch -> REG-DRIFT-001
        bad_meta = dict(meta_doc, semanticSha256="sha256:" + ("0" * 64), entryCount=1)
        meta_path.write_text(json.dumps(bad_meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        sem_drift = check_repository(root, require_present=True)
        assert any(f["code"] == "REG-DRIFT-001" for f in sem_drift)
        meta_path.write_text(json.dumps(meta_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        # Symlinked projection -> REG-SEC-001
        proj_path.unlink()
        os.symlink(spec_path, proj_path)
        sym = check_repository(root, require_present=True)
        assert any(f["code"] == "REG-SEC-001" for f in sym)
        proj_path.unlink()
        proj_path.write_bytes(proj_bytes)

        # Symlinked ancestor directory pointing inside root -> REG-SEC-001
        real_dir = root / "real_out"
        real_dir.mkdir(parents=True, exist_ok=True)
        link_dir = root / "link_out"
        os.symlink(real_dir, link_dir)
        assert _has_symlink_component(link_dir / "p1.json", root) is True
        link_dir.unlink()
        real_dir.rmdir()

        # Unknown APPLY_PROFILE -> REG-SPEC-002
        bad_profile_spec = spec_text + "RULE R1\nWHEN ENTRY.ID != \"\"\nDO APPLY_PROFILE MISSING_PROFILE\n"
        try:
            parse_registry_spec_summary(bad_profile_spec)
        except RegistryCheckError as exc:
            assert exc.code == "REG-SPEC-002"
        else:
            raise AssertionError("expected REG-SPEC-002 for unknown APPLY_PROFILE")

        # Runtime on-source-change cache under .subactor/cache/ may be absent before first resolve
        cache_spec = root / "cache.registry.policy"
        cache_spec.write_text(
            'DOCUMENT CACHE_TEST\nVERSION 1\nMODE STRICT\n'
            'SOURCE S1\n  KIND = "fleet-policy"\n  ADAPTER = "workspace-ci@v1"\nEND\n'
            'PROJECTION P1\n  SCHEMA = "wellmanifest.registry/fleet-policy/v1"\n'
            '  OUTPUT = ".subactor/cache/validator-fleet/live.json"\n  REFRESH = "on-source-change"\nEND\n',
            encoding="utf-8",
        )
        assert check_spec_and_projections(cache_spec, root) == []

        # Secret rejection
        spec_path.write_text(spec_text + 'SECRET_TEST = "sk-1234567890abcdefghij"\n', encoding="utf-8")
        sec = check_repository(root, require_present=True)
        assert any(f["code"] == "REG-SEC-001" for f in sec)

    print("REGISTRY-S1-CONFORMANCE-PASS")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", nargs="?", type=Path, default=Path("."))
    parser.add_argument("--all", action="store_true", help="Run built-in S1 positive and negative self-tests")
    parser.add_argument("--require-present", action="store_true")
    args = parser.parse_args(argv)
    if args.all:
        return _self_test()
    root = args.target.parent if args.target.is_file() else args.target
    findings = (
        check_spec_and_projections(args.target, root)
        if args.target.is_file()
        else check_repository(root, require_present=args.require_present)
    )
    if findings:
        for item in findings:
            print(f"{item['code']}: {item['message']}", file=sys.stderr)
        return 1
    print("REGISTRY-S1-PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
