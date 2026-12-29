"""Tests for the ui-component source kind, catalog adapter, and fail-closed checks."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from wellmanifest_registry.emitter import run_registry_pipeline
from wellmanifest_registry.parser import RegistryError, compile_registry_spec


def _policy(adapter: str = "ui-component-catalog@v1", roots: str = '["catalog.json"]') -> str:
    return "\n".join(
        [
            "DOCUMENT UI_COMPONENTS",
            "VERSION 1",
            "LANGUAGE EN",
            "MODE STRICT",
            'PURPOSE "UI component registry"',
            'POLICY "wellmanifest.registry/policy/v1"',
            "",
            "SOURCE UI_CATALOG",
            '  KIND = "ui-component"',
            f'  ADAPTER = "{adapter}"',
            f"  ROOTS = {roots}",
            "END",
            "",
            "PROJECTION UI_REGISTRY_V1",
            '  SCHEMA = "wellmanifest.registry/ui-components/v1"',
            '  FORMAT = "repo-json@1"',
            '  OUTPUT = "generated/ui-registry.json"',
            '  ALSO_EMIT = ["toon@1", "gbnf@1"]',
            "END",
            "",
            "RULE REG-SEC-001 TYPE FORBIDDEN",
            "WHEN ENTRY.HAS_SECRET_LITERAL = TRUE OR ENTRY.IS_SYMLINK = TRUE",
            "FORBID INCLUDE",
            "",
            "RULE REG-UI-001 TYPE REQUIRED",
            'WHEN ENTRY.URI != ""',
            "DO INCLUDE TARGET = UI_REGISTRY_V1",
            "",
        ]
    )


class TestUiComponentDomain(unittest.TestCase):
    def test_compile_accepts_ui_component_kind_and_adapters(self) -> None:
        for adapter in ("ui-component-catalog@v1", "json-entries@v1"):
            spec = compile_registry_spec(_policy(adapter=adapter))
            self.assertEqual(spec["sources"][0]["kind"], "ui-component")
            self.assertEqual(spec["sources"][0]["adapter"], adapter)

    def test_cross_domain_pipeline_write_and_drift_check(self) -> None:
        catalog = {
            "system": "atlas-ui",
            "components": [
                {
                    "id": "fakturapp2.invoice-form",
                    "urn": "urn:wellmanifest:ui:fakturapp2:invoice-form@1",
                    "name": "Invoice Form",
                    "desc": "Invoice editing view",
                    "kind": "form",
                    "system": "fakturapp2",
                    "repository": "dockuri/willapx",
                    "revision": "main",
                    "owner": "fakturapp2",
                    "definition_kind": "view",
                    "render_mode": "html",
                    "layout_engine": "css-grid",
                    "runtime_ref": "urn:wellmanifest:runtime:web-shell@1",
                    "cache_policy": "org_scoped_read_only",
                    "effects": ["read"],
                    "events": ["invoice.draft.save", "invoice.preview.open"],
                    "states": ["loading", "ready", "empty", "error"],
                    "locales": ["pl", "en", "de"],
                    "themes": ["white", "dark"],
                    "tags": ["billing", "fakturapp2"],
                    "input_schema": {"type": "object"},
                },
                {
                    "id": "fabless.process-flow-canvas",
                    "uri": "urn:wellmanifest:ui:fabless:process-flow-canvas@1",
                    "name": "Process Flow Canvas",
                    "desc": "Declarative SVG process graph",
                    "kind": "panel",
                    "system": "fabless",
                    "definitionKind": "component",
                    "renderMode": "svg_document",
                    "layoutEngine": "svg",
                    "runtimeRef": "urn:wellmanifest:runtime:svg-host@1",
                    "cachePolicy": "none",
                    "events": ["process.node.select"],
                    "states": ["loading", "ready", "empty", "error"],
                    "locales": ["en"],
                    "themes": ["white", "dark"],
                },
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "catalog.json").write_text(json.dumps(catalog), encoding="utf-8")
            spec_path = root / "ui.registry.policy"
            spec_path.write_text(_policy(), encoding="utf-8")

            report = run_registry_pipeline(spec_path, root=root, write=True)
            self.assertEqual(report["projections"][0]["entry_count"], 2)

            out_path = root / "generated" / "ui-registry.json"
            meta_path = root / "generated" / "ui-registry.json.meta.json"
            toon_path = root / "generated" / "ui-registry.toon"
            gbnf_path = root / "generated" / "ui-registry.gbnf"
            for path in (out_path, meta_path, toon_path, gbnf_path):
                self.assertTrue(path.is_file(), f"missing {path}")

            envelope = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(envelope["authority"], "catalog_only_no_execution_grant")
            self.assertIs(envelope["grants_execution_authority"], False)
            self.assertEqual(envelope["entry_count"], 2)

            by_id = {entry["id"]: entry for entry in envelope["entries"]}
            inv = by_id["fakturapp2.invoice-form"]
            self.assertEqual(inv["source_kind"], "ui-component")
            self.assertEqual(inv["definition_kind"], "view")
            self.assertEqual(inv["render_mode"], "html")
            self.assertEqual(inv["layout_engine"], "css-grid")
            self.assertEqual(inv["runtime_ref"], "urn:wellmanifest:runtime:web-shell@1")
            self.assertEqual(inv["cache_policy"], "org_scoped_read_only")
            self.assertEqual(inv["events"], ["invoice.draft.save", "invoice.preview.open"])
            self.assertEqual(inv["states"], ["loading", "ready", "empty", "error"])
            self.assertEqual(inv["locales"], ["pl", "en", "de"])
            self.assertEqual(inv["themes"], ["white", "dark"])
            self.assertEqual(inv["effects"], ["read"])

            fab = by_id["fabless.process-flow-canvas"]
            self.assertEqual(fab["source_kind"], "ui-component")
            self.assertEqual(fab["definition_kind"], "component")
            self.assertEqual(fab["render_mode"], "svg_document")
            self.assertEqual(fab["layout_engine"], "svg")
            self.assertEqual(fab["runtime_ref"], "urn:wellmanifest:runtime:svg-host@1")
            self.assertEqual(fab["cache_policy"], "none")
            self.assertEqual(fab["events"], ["process.node.select"])

            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            self.assertTrue(meta["artifactSha256"].startswith("sha256:"))
            self.assertTrue(meta["semanticSha256"].startswith("sha256:"))

            check_report = run_registry_pipeline(spec_path, root=root, check=True)
            self.assertEqual(check_report["projections"][0]["entry_count"], 2)

    def test_invalid_render_mode_missing_uri_definition_kind_and_cache_policy_fail_closed(self) -> None:
        cases = (
            ("missing-uri", {"id": "x", "render_mode": "html"}),
            ("bad-uri", {"id": "x", "uri": "not-a-uri", "render_mode": "html"}),
            ("bad-render-mode", {"id": "x", "urn": "urn:wm:ui:x@1", "render_mode": "raw_eval"}),
            ("bad-definition-kind", {"id": "x", "urn": "urn:wm:ui:x@1", "definition_kind": "script"}),
            ("bad-cache-policy", {"id": "x", "urn": "urn:wm:ui:x@1", "cache_policy": "global_public"}),
        )
        for label, item in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    (root / "catalog.json").write_text(json.dumps({"components": [item]}), encoding="utf-8")
                    spec_path = root / "ui.registry.policy"
                    spec_path.write_text(_policy(), encoding="utf-8")
                    with self.assertRaises(RegistryError) as ctx:
                        run_registry_pipeline(spec_path, root=root, write=True)
                    self.assertEqual(ctx.exception.code, "REG-DOM-006")

    def test_secret_literal_and_symlink_are_excluded(self) -> None:
        synthetic_secret = "sk-" + ("a" * 24)
        catalog = {
            "components": [
                {
                    "id": "safe.component",
                    "urn": "urn:wellmanifest:ui:safe:card@1",
                    "render_mode": "html",
                },
                {
                    "id": "leaky.component",
                    "urn": "urn:wellmanifest:ui:leaky:card@1",
                    "render_mode": "html",
                    "desc": f"leaked {synthetic_secret}",
                },
            ]
        }
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_catalog = root / "catalog.json"
            real_catalog.write_text(json.dumps(catalog), encoding="utf-8")
            link_catalog = root / "linked-catalog.json"
            link_catalog.symlink_to(real_catalog)

            spec_path = root / "ui.registry.policy"
            spec_path.write_text(_policy(roots='["catalog.json", "linked-catalog.json"]'), encoding="utf-8")

            report = run_registry_pipeline(spec_path, root=root, write=True)
            self.assertEqual(report["projections"][0]["entry_count"], 1)
            envelope = json.loads((root / "generated" / "ui-registry.json").read_text(encoding="utf-8"))
            self.assertEqual([entry["id"] for entry in envelope["entries"]], ["safe.component"])


if __name__ == "__main__":
    unittest.main()
