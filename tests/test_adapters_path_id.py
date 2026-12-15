from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from wellmanifest_registry.cli import main as registry_cli


def test_json_entries_uses_path_fallback_for_artifact_registry(tmp_path: Path) -> None:
    """Artifact registries whose items carry `path` without `id`/`uri`/`name` get unique IDs."""
    artifacts_dir = tmp_path / "artifacts" / ".wellmanifest"
    artifacts_dir.mkdir(parents=True)
    catalog_path = artifacts_dir / "artifact-registry.json"
    catalog = {
        "schema_id": "wellmanifest.pcb/artifact-registry/v1",
        "schema_version": "1.0.0",
        "project_id": "panel9",
        "artifacts": [
            {
                "path": "firmware/code.py",
                "kind": "firmware",
                "lifecycle": "canonical",
                "mutable": True,
            },
            {
                "path": "pcb/panel9.kicad_pcb",
                "kind": "pcb",
                "lifecycle": "canonical",
                "mutable": True,
            },
            {
                "path": "drawings/panel-frame.scad",
                "kind": "cad",
                "lifecycle": "historical",
                "mutable": False,
            },
        ],
    }
    catalog_path.write_text(json.dumps(catalog, indent=2) + "\n", encoding="utf-8")

    spec_dir = tmp_path / "src" / "registry"
    spec_dir.mkdir(parents=True)
    spec_path = spec_dir / "artifacts.registry.policy"
    spec_path.write_text(
        "\n".join(
            [
                "DOCUMENT VIEWER_ARTIFACT_REGISTRY",
                "VERSION 1",
                "LANGUAGE EN",
                "MODE STRICT",
                'PURPOSE "Artifact registry projection via path identifier fallback"',
                'POLICY "wellmanifest.registry/policy/v1"',
                "",
                "SOURCE ARTIFACTS",
                '  KIND = "artifact"',
                '  ADAPTER = "json-entries@v1"',
                '  COLLECTION_KEY = "artifacts"',
                '  ROOTS = ["artifacts/.wellmanifest/artifact-registry.json"]',
                '  SYMLINKS = "forbid"',
                '  PIN_MODE = "content-sha256"',
                "END",
                "",
                "PROJECTION ARTIFACTS_V1",
                '  SCHEMA = "wellmanifest.registry/artifacts/v1"',
                '  FORMAT = "repo-json@1"',
                '  OUTPUT = "src/registry/generated/artifacts.projection.json"',
                '  ALSO_EMIT = ["toon@1"]',
                '  SORT_BY = ["id"]',
                "END",
                "",
                "RULE REG-SEC-001 TYPE FORBIDDEN",
                "WHEN ENTRY.HAS_SECRET_LITERAL = TRUE OR ENTRY.IS_SYMLINK = TRUE",
                "FORBID INCLUDE",
                "",
                "RULE REG-ART-001 TYPE REQUIRED",
                'WHEN ENTRY.ID != ""',
                "DO INCLUDE TARGET = ARTIFACTS_V1",
                "",
            ]
        ),
        encoding="utf-8",
    )

    assert registry_cli(["validate", str(spec_path)]) == 0
    assert registry_cli(["build", "--root", str(tmp_path), str(spec_path)]) == 0
    assert registry_cli(["check", "--root", str(tmp_path), str(spec_path)]) == 0
    proj_path = tmp_path / "src" / "registry" / "generated" / "artifacts.projection.json"
    assert registry_cli(
        ["verify", "--root", str(tmp_path), "--spec", str(spec_path), str(proj_path)]
    ) == 0

    projection = json.loads(proj_path.read_text(encoding="utf-8"))
    assert projection["entry_count"] == 3
    assert projection["grants_execution_authority"] is False
    assert [entry["id"] for entry in projection["entries"]] == [
        "drawings/panel-frame.scad",
        "firmware/code.py",
        "pcb/panel9.kicad_pcb",
    ]


def test_json_entries_preserves_existing_id_precedence_over_path(tmp_path: Path) -> None:
    """Explicit `id`, `code`, `name`, or `uri` wins over `path` when both are present."""
    data_path = tmp_path / "mixed.json"
    data_path.write_text(
        json.dumps(
            {
                "entries": [
                    {"id": "explicit-id", "path": "ignored/a.py"},
                    {"code": "ERR-001", "path": "ignored/b.py"},
                    {"name": "named-item", "path": "ignored/c.py"},
                    {"uri": "artifact://custom-uri", "path": "ignored/d.py"},
                    {"path": "only/path.py"},
                ]
            }
        ),
        encoding="utf-8",
    )
    spec_path = tmp_path / "mixed.registry.policy"
    spec_path.write_text(
        "\n".join(
            [
                "DOCUMENT MIXED_PRECEDENCE",
                "VERSION 1",
                "LANGUAGE EN",
                "MODE STRICT",
                'PURPOSE "Verify identifier precedence"',
                'POLICY "wellmanifest.registry/policy/v1"',
                "",
                "SOURCE MIXED",
                '  KIND = "artifact"',
                '  ADAPTER = "json-entries@v1"',
                '  COLLECTION_KEY = "entries"',
                '  ROOTS = ["mixed.json"]',
                '  SYMLINKS = "forbid"',
                '  PIN_MODE = "content-sha256"',
                "END",
                "",
                "PROJECTION MIXED_V1",
                '  SCHEMA = "wellmanifest.registry/artifacts/v1"',
                '  FORMAT = "repo-json@1"',
                '  OUTPUT = "generated/mixed.projection.json"',
                '  SORT_BY = ["id"]',
                "END",
                "",
                "RULE REG-MIX-001 TYPE REQUIRED",
                'WHEN ENTRY.ID != ""',
                "DO INCLUDE TARGET = MIXED_V1",
                "",
            ]
        ),
        encoding="utf-8",
    )

    assert registry_cli(["build", "--root", str(tmp_path), str(spec_path)]) == 0
    projection = json.loads((tmp_path / "generated" / "mixed.projection.json").read_text(encoding="utf-8"))
    assert sorted(entry["id"] for entry in projection["entries"]) == sorted(
        ["explicit-id", "ERR-001", "named-item", "artifact://custom-uri", "only/path.py"]
    )
