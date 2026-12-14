"""Unit and integration tests for wellmanifest/registry."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "standard"))

import registry_check as S1  # noqa: E402
from wellmanifest_registry.cli import main as cli_main  # noqa: E402
from wellmanifest_registry.emitter import run_registry_pipeline  # noqa: E402
from wellmanifest_registry.parser import RegistryError, compile_registry_spec  # noqa: E402


def _schema_is_closed(node: object) -> bool:
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            return False
        return all(_schema_is_closed(v) for v in node.values())
    if isinstance(node, list):
        return all(_schema_is_closed(v) for v in node)
    return True


class WellmanifestRegistryTest(unittest.TestCase):
    def test_schemas_are_closed_and_dsl_manifest_digests_match(self):
        for rel in (
            "schemas/registry-spec.schema.json",
            "schemas/registry-projection.schema.json",
            "schemas/registry-sidecar.schema.json",
        ):
            with self.subTest(schema=rel):
                schema = json.loads((ROOT / rel).read_text(encoding="utf-8"))
                self.assertTrue(_schema_is_closed(schema), f"{rel} is not closed")

        manifest = json.loads((ROOT / "dsl-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual((ROOT / "VERSION").read_text(encoding="utf-8").strip(), manifest["version"])
        for art in manifest["artifacts"]:
            p = ROOT / art["path"]
            self.assertTrue(p.is_file(), f"missing artifact {art['path']}")
            digest = "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(art["digest"], digest, f"digest mismatch for {art['path']}")

    def test_example_ecosystem_spec_builds_and_checks_cleanly(self):
        spec_path = ROOT / "examples/ecosystem.registry.policy"
        report = run_registry_pipeline(spec_path, root=ROOT / "examples", write=False, check=True)
        by_id = {p["projection_id"]: p for p in report["projections"]}
        self.assertEqual(1, by_id["MCP_V1"]["entry_count"])
        self.assertEqual(1, by_id["POA_MENU_V1"]["entry_count"])
        self.assertEqual(1, by_id["POA_GATED_V1"]["entry_count"])
        self.assertEqual(1, by_id["CONNECTORS_V1"]["entry_count"])
        self.assertEqual(1, by_id["SOA_CATALOG_V1"]["entry_count"])

        # Verify secret-bearing SOA service was rejected
        rejected = [e for e in report["explain"] if e["id"] == "bad-inline-secret"]
        self.assertEqual(1, len(rejected))
        self.assertTrue(rejected[0]["rejected"])
        self.assertIn("SECRET_OR_SYMLINK_FORBIDDEN", rejected[0]["reasons"])

        # Verify TOON and GBNF outputs
        toon = (ROOT / "examples/generated/poa-registry.toon").read_text(encoding="utf-8")
        gbnf = (ROOT / "examples/generated/poa-registry.gbnf").read_text(encoding="utf-8")
        self.assertIn("proc://dockuri/paxlet/verify/v1", toon)
        self.assertIn("proc://dockuri/paxlet/verify/v1", gbnf)
        self.assertNotIn("store-put", gbnf)

    def test_tampering_triggers_reg_drift_001_in_cli_and_s1_checker(self):
        with tempfile.TemporaryDirectory() as tmp:
            ex_dir = Path(tmp) / "examples"
            shutil.copytree(ROOT / "examples", ex_dir)
            shutil.rmtree(ex_dir / "invalid", ignore_errors=True)
            spec = ex_dir / "ecosystem.registry.policy"

            self.assertEqual(0, cli_main(["check", str(spec), "--root", str(ex_dir)]))
            self.assertEqual([], S1.check_repository(ex_dir, require_present=True))

            # Hand-edit generated JSON -> must fail closed with REG-DRIFT-001
            target = ex_dir / "generated/mcp-registry.json"
            target.write_text(target.read_text(encoding="utf-8") + "\n", encoding="utf-8")

            with self.assertRaisesRegex(RegistryError, "REG-DRIFT-001"):
                run_registry_pipeline(spec, root=ex_dir, write=False, check=True)
            findings = S1.check_repository(ex_dir, require_present=True)
            self.assertTrue(any(f["code"] == "REG-DRIFT-001" for f in findings))

    def test_symlink_is_rejected_by_reg_sec_001(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_file = root / "secret_target.json"
            real_file.write_text('{"app":"x","operations":[{"uri":"proc://x/y/v1","inputSchema":{}}]}', encoding="utf-8")
            link_file = root / "dockuri.json"
            os.symlink(real_file, link_file)

            spec_path = root / "sym.registry.policy"
            spec_path.write_text(
                'DOCUMENT SYM_TEST\nVERSION 1\nMODE STRICT\n'
                'SOURCE S1\n  KIND = "uri-function"\n  ADAPTER = "dockuri-manifest@v2"\n  ROOTS = ["dockuri.json"]\nEND\n'
                'PROJECTION P1\n  SCHEMA = "wellmanifest.mcp/registry/v1"\n  OUTPUT = "generated/p1.json"\nEND\n'
                'RULE R-SYM TYPE FORBIDDEN\nWHEN ENTRY.IS_SYMLINK = TRUE\nFORBID INCLUDE\n'
                'RULE R-OK\nWHEN ENTRY.IS_SYMLINK = FALSE\nDO INCLUDE TARGET = P1\n',
                encoding="utf-8",
            )
            report = run_registry_pipeline(spec_path, root=root, write=True, check=False)
            run_registry_pipeline(spec_path, root=root, write=False, check=True)
            self.assertEqual(0, report["projections"][0]["entry_count"])
            self.assertTrue(report["explain"][0]["rejected"])

    def test_global_assert_failure_aborts_before_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ops.json").write_text(
                json.dumps(
                    {
                        "app": "dup",
                        "operations": [
                            {"id": "a", "uri": "proc://dup/op/v1", "inputSchema": {}},
                            {"id": "b", "uri": "proc://dup/op/v1", "inputSchema": {}},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            spec = root / "dup.registry.policy"
            spec.write_text(
                'DOCUMENT DUP\nVERSION 1\nMODE STRICT\n'
                'SOURCE S1\n  KIND = "uri-function"\n  ADAPTER = "dockuri-manifest@v2"\n  ROOTS = ["ops.json"]\nEND\n'
                'PROJECTION P1\n  SCHEMA = "wellmanifest.mcp/registry/v1"\n  OUTPUT = "generated/p1.json"\nEND\n'
                'RULE R-1\nWHEN ENTRY.URI != NULL\nDO INCLUDE TARGET = P1\n'
                'ASSERT UNIQUE(P1, "uri")\n',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(RegistryError, "REG-INV-001"):
                run_registry_pipeline(spec, root=root, write=True, check=False)
            self.assertFalse((root / "generated/p1.json").exists())

    def test_invalid_policies_fail_closed(self):
        with self.assertRaisesRegex(RegistryError, "REG-SPEC-002"):
            compile_registry_spec((ROOT / "examples/invalid/empty-block.registry.policy").read_text(encoding="utf-8"))
        with self.assertRaisesRegex(RegistryError, "REG-SEC-001"):
            compile_registry_spec((ROOT / "examples/invalid/secret-literal.registry.policy").read_text(encoding="utf-8"))

    def test_standalone_s1_and_js_verifiers(self):
        self.assertEqual(0, S1.main(["--all"]))
        res = subprocess.run(
            ["node", str(ROOT / "js/registry-check.mjs"), str(ROOT / "examples/generated/poa-registry.json")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(0, res.returncode, res.stderr)
        parsed = json.loads(res.stdout)
        self.assertEqual("REGISTRY-JS-PASS", parsed["status"])

    def test_collection_key_dict_and_versioned_list_and_mutating_bool(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Dict-keyed providers + versioned offers list + mutating bool POA catalog
            (root / "providers.yaml").write_text(
                "version: 1\nproviders:\n  google:\n    description: Google Cloud\n  anthropic:\n    description: Claude\n",
                encoding="utf-8",
            )
            (root / "offers.json").write_text(
                json.dumps(
                    {
                        "offers": [
                            {"id": "cloud", "version": 2, "status": "current", "title": "v2"},
                            {"id": "cloud", "version": 1, "status": "archived", "title": "v1"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            (root / "api.json").write_text(
                json.dumps(
                    {
                        "operations": [
                            {"id": "health", "uri": "proc://api/health", "mutating": False, "summary": "Health check"},
                            {"id": "create", "uri": "proc://api/create", "mutating": True, "summary": "Create item"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            spec = root / "multi.registry.policy"
            spec.write_text(
                'DOCUMENT MULTI\nVERSION 1\nMODE STRICT\n'
                'SOURCE PROV\n  KIND = "connector"\n  ADAPTER = "json-entries@v1"\n  COLLECTION_KEY = "providers"\n  ROOTS = ["providers.yaml"]\nEND\n'
                'SOURCE OFFERS\n  KIND = "artifact"\n  ADAPTER = "json-entries@v1"\n  COLLECTION_KEY = "offers"\n  ROOTS = ["offers.json"]\nEND\n'
                'SOURCE API\n  KIND = "poa-process"\n  ADAPTER = "poa-descriptor@v1"\n  ROOTS = ["api.json"]\nEND\n'
                'PROJECTION PROV_OUT\n  SCHEMA = "wellmanifest.registry/connectors/v1"\n  OUTPUT = "generated/providers.json"\nEND\n'
                'PROJECTION OFF_CUR\n  SCHEMA = "subactor.offer/registry/v1"\n  OUTPUT = "generated/offers-current.json"\nEND\n'
                'PROJECTION OFF_ARC\n  SCHEMA = "subactor.offer/registry/v1"\n  OUTPUT = "generated/offers-archived.json"\nEND\n'
                'PROJECTION API_RO\n  SCHEMA = "wellmanifest.poa/registry/v1"\n  OUTPUT = "generated/api-ro.json"\nEND\n'
                'PROJECTION API_RW\n  SCHEMA = "wellmanifest.poa/gated-registry/v1"\n  OUTPUT = "generated/api-rw.json"\nEND\n'
                'RULE R1\nWHEN SOURCE.ID = "PROV"\nDO INCLUDE TARGET = PROV_OUT\n'
                'RULE R2\nWHEN SOURCE.ID = "OFFERS" AND ENTRY.STATUS = "current"\nDO INCLUDE TARGET = OFF_CUR\n'
                'RULE R3\nWHEN SOURCE.ID = "OFFERS" AND ENTRY.STATUS = "archived"\nDO INCLUDE TARGET = OFF_ARC\n'
                'RULE R4\nWHEN SOURCE.ID = "API" AND ENTRY.EFFECTS SUBSET ["pure", "read"]\nDO INCLUDE TARGET = API_RO\n'
                'RULE R5\nWHEN SOURCE.ID = "API" AND "write" IN ENTRY.EFFECTS\nFORBID INCLUDE TARGET = API_RO\nDO INCLUDE TARGET = API_RW\n',
                encoding="utf-8",
            )
            report = run_registry_pipeline(spec, root=root, write=True, check=False)
            run_registry_pipeline(spec, root=root, write=False, check=True)
            counts = {p["projection_id"]: p["entry_count"] for p in report["projections"]}
            self.assertEqual({"PROV_OUT": 2, "OFF_CUR": 1, "OFF_ARC": 1, "API_RO": 1, "API_RW": 1}, counts)
            cur_doc = json.loads((root / "generated/offers-current.json").read_text(encoding="utf-8"))
            self.assertEqual("artifact://cloud/v2", cur_doc["entries"][0]["uri"])

    def test_generic_entries_sourceid_operation_and_name_fallbacks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sources.json").write_text(
                json.dumps({"sources": [{"sourceId": "crm", "adapter": "postgresql", "role": "projection"}]}),
                encoding="utf-8",
            )
            (root / "ops.json").write_text(
                json.dumps({"operations": [{"operation": "source.git.clone", "status": "implemented"}]}),
                encoding="utf-8",
            )
            (root / "components.json").write_text(
                json.dumps({"components": [{"name": "Ollama", "type": "llm", "version": "latest"}]}),
                encoding="utf-8",
            )
            spec = root / "fallbacks.registry.policy"
            spec.write_text(
                'DOCUMENT FALLBACKS\nVERSION 1\nMODE STRICT\n'
                'SOURCE SRCS\n  KIND = "connector"\n  ADAPTER = "json-entries@v1"\n  COLLECTION_KEY = "sources"\n  ROOTS = ["sources.json"]\nEND\n'
                'SOURCE OPS\n  KIND = "poa-process"\n  ADAPTER = "json-entries@v1"\n  COLLECTION_KEY = "operations"\n  ROOTS = ["ops.json"]\nEND\n'
                'SOURCE COMPS\n  KIND = "soa-service"\n  ADAPTER = "json-entries@v1"\n  COLLECTION_KEY = "components"\n  ROOTS = ["components.json"]\nEND\n'
                'PROJECTION OUT_S\n  SCHEMA = "wellmanifest.registry/connectors/v1"\n  OUTPUT = "generated/s.json"\nEND\n'
                'PROJECTION OUT_O\n  SCHEMA = "wellmanifest.poa/registry/v1"\n  OUTPUT = "generated/o.json"\nEND\n'
                'PROJECTION OUT_C\n  SCHEMA = "wellmanifest.scope/service-catalog/v1"\n  OUTPUT = "generated/c.json"\nEND\n'
                'RULE RS\nWHEN SOURCE.ID = "SRCS"\nDO INCLUDE TARGET = OUT_S\n'
                'RULE RO\nWHEN SOURCE.ID = "OPS"\nDO INCLUDE TARGET = OUT_O\n'
                'RULE RC\nWHEN SOURCE.ID = "COMPS"\nDO INCLUDE TARGET = OUT_C\n',
                encoding="utf-8",
            )
            run_registry_pipeline(spec, root=root, write=True, check=False)
            run_registry_pipeline(spec, root=root, write=False, check=True)
            s_doc = json.loads((root / "generated/s.json").read_text(encoding="utf-8"))
            o_doc = json.loads((root / "generated/o.json").read_text(encoding="utf-8"))
            c_doc = json.loads((root / "generated/c.json").read_text(encoding="utf-8"))
            self.assertEqual(("crm", "connector://crm"), (s_doc["entries"][0]["id"], s_doc["entries"][0]["uri"]))
            self.assertEqual(("source.git.clone", "poa-process://source.git.clone"), (o_doc["entries"][0]["id"], o_doc["entries"][0]["uri"]))
            self.assertEqual(("Ollama", "soa-service://Ollama/vlatest"), (c_doc["entries"][0]["id"], c_doc["entries"][0]["uri"]))

    def test_dotted_collection_key_root_dict_and_process_ref(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools.yaml").write_text(
                "spec:\n  projects:\n    - id: subactor/registry\n      lifecycle: active\n",
                encoding="utf-8",
            )
            (root / "ports.json").write_text(
                json.dumps({"127.0.0.1:9000": {"host": "127.0.0.1", "port": 9000, "owner": "examples/cli"}}),
                encoding="utf-8",
            )
            (routes_file := root / "routes.json").write_text(
                json.dumps({"routes": [{"process_ref": "poa://subactor.dev/process/direct/v1", "validator_required": False}]}),
                encoding="utf-8",
            )
            assert routes_file.exists()
            spec = root / "nested.registry.policy"
            spec.write_text(
                'DOCUMENT NESTED\nVERSION 1\nMODE STRICT\n'
                'SOURCE TOOLS\n  KIND = "artifact"\n  ADAPTER = "json-entries@v1"\n  COLLECTION_KEY = "spec.projects"\n  ROOTS = ["tools.yaml"]\nEND\n'
                'SOURCE PORTS\n  KIND = "soa-service"\n  ADAPTER = "json-entries@v1"\n  COLLECTION_KEY = "."\n  ROOTS = ["ports.json"]\nEND\n'
                'SOURCE ROUTES\n  KIND = "poa-process"\n  ADAPTER = "json-entries@v1"\n  COLLECTION_KEY = "routes"\n  ROOTS = ["routes.json"]\nEND\n'
                'PROJECTION OUT_T\n  SCHEMA = "subactor.io/ecosystem/v1"\n  OUTPUT = "generated/t.json"\nEND\n'
                'PROJECTION OUT_P\n  SCHEMA = "wellmanifest.scope/service-catalog/v1"\n  OUTPUT = "generated/p.json"\nEND\n'
                'PROJECTION OUT_R\n  SCHEMA = "wellmanifest.poa/registry/v1"\n  OUTPUT = "generated/r.json"\nEND\n'
                'RULE RT\nWHEN SOURCE.ID = "TOOLS"\nDO INCLUDE TARGET = OUT_T\n'
                'RULE RP\nWHEN SOURCE.ID = "PORTS"\nDO INCLUDE TARGET = OUT_P\n'
                'RULE RR\nWHEN SOURCE.ID = "ROUTES"\nDO INCLUDE TARGET = OUT_R\n',
                encoding="utf-8",
            )
            run_registry_pipeline(spec, root=root, write=True, check=False)
            run_registry_pipeline(spec, root=root, write=False, check=True)
            t_doc = json.loads((root / "generated/t.json").read_text(encoding="utf-8"))
            p_doc = json.loads((root / "generated/p.json").read_text(encoding="utf-8"))
            r_doc = json.loads((root / "generated/r.json").read_text(encoding="utf-8"))
            self.assertEqual("subactor/registry", t_doc["entries"][0]["id"])
            self.assertEqual(("127.0.0.1:9000", "soa-service://127.0.0.1:9000"), (p_doc["entries"][0]["id"], p_doc["entries"][0]["uri"]))
            self.assertEqual("poa://subactor.dev/process/direct/v1", r_doc["entries"][0]["uri"])

    def test_json_entries_string_list_routes_and_effects(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "connector.manifest.json").write_text(
                json.dumps(
                    {
                        "id": "github",
                        "routes": [
                            "github://host/auth/query/status",
                            "github://host/repo/command/clone",
                        ],
                    }
                ),
                encoding="utf-8",
            )
            spec = root / "routes.registry.policy"
            spec.write_text(
                'DOCUMENT GITHUB_ROUTES\nVERSION 1\nMODE STRICT\n'
                'SOURCE GITHUB_ROUTES\n  KIND = "connector"\n  ADAPTER = "json-entries@v1"\n  COLLECTION_KEY = "routes"\n  ROOTS = ["connector.manifest.json"]\nEND\n'
                'PROJECTION ROUTES_OUT\n  SCHEMA = "wellmanifest.registry/connectors/v1"\n  OUTPUT = "generated/routes.json"\nEND\n'
                'RULE R1\nWHEN SOURCE.ID = "GITHUB_ROUTES" AND ENTRY.SCHEME = "github"\nDO INCLUDE TARGET = ROUTES_OUT\n',
                encoding="utf-8",
            )
            run_registry_pipeline(spec, root=root, write=True, check=False)
            run_registry_pipeline(spec, root=root, write=False, check=True)
            doc = json.loads((root / "generated/routes.json").read_text(encoding="utf-8"))
            by_id = {entry["id"]: entry for entry in doc["entries"]}
            self.assertEqual(["read"], by_id["github://host/auth/query/status"]["effects"])
            self.assertEqual(["write"], by_id["github://host/repo/command/clone"]["effects"])

    def test_json_entries_skill_id_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "skills.json").write_text(
                json.dumps(
                    {
                        "schema": "wellmanifest.skill-catalog/v1",
                        "entries": [
                            {
                                "skillId": "skill.repository.bootstrap.v1",
                                "safetyClass": "routine",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            spec = root / "skills.registry.policy"
            spec.write_text(
                'DOCUMENT SKILLS_CAT\nVERSION 1\nMODE STRICT\n'
                'SOURCE SKILLS\n  KIND = "poa-process"\n  ADAPTER = "json-entries@v1"\n  COLLECTION_KEY = "entries"\n  ROOTS = ["skills.json"]\nEND\n'
                'PROJECTION SKILLS_OUT\n  SCHEMA = "wellmanifest.poa/registry/v1"\n  OUTPUT = "generated/skills.json"\nEND\n'
                'RULE R1\nWHEN SOURCE.ID = "SKILLS" AND ENTRY.ID != ""\nDO INCLUDE TARGET = SKILLS_OUT\n',
                encoding="utf-8",
            )
            run_registry_pipeline(spec, root=root, write=True, check=False)
            run_registry_pipeline(spec, root=root, write=False, check=True)
            doc = json.loads((root / "generated/skills.json").read_text(encoding="utf-8"))
            self.assertEqual("skill.repository.bootstrap.v1", doc["entries"][0]["id"])

    def test_wildcard_collection_key_code_verb_urn_and_side_effects(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ops.yaml").write_text(
                "schemes:\n"
                "  browser:\n"
                "    operations:\n"
                "      open:\n"
                "        side_effects: true\n"
                "      extract_dom:\n"
                "        side_effects: false\n",
                encoding="utf-8",
            )
            (root / "errs.json").write_text(
                json.dumps({"errors": [{"code": "MOD-JSON-001", "severity": "error"}]}),
                encoding="utf-8",
            )
            (root / "verbs.json").write_text(
                json.dumps({"verbs": [{"verb": "act", "risk": "medium", "scope": "windows"}]}),
                encoding="utf-8",
            )
            (root / "scenarios.json").write_text(
                json.dumps({"scenarios": [{"id": "01-zamowienia", "urn": "urn:paxlet:heyasa:zamowienia"}]}),
                encoding="utf-8",
            )
            spec = root / "wild.registry.policy"
            spec.write_text(
                'DOCUMENT WILD\nVERSION 1\nMODE STRICT\n'
                'SOURCE OPS\n  KIND = "poa-process"\n  ADAPTER = "json-entries@v1"\n  COLLECTION_KEY = "schemes.*.operations"\n  ROOTS = ["ops.yaml"]\nEND\n'
                'SOURCE ERRS\n  KIND = "poa-process"\n  ADAPTER = "json-entries@v1"\n  COLLECTION_KEY = "errors"\n  ROOTS = ["errs.json"]\nEND\n'
                'SOURCE VERBS\n  KIND = "poa-process"\n  ADAPTER = "json-entries@v1"\n  COLLECTION_KEY = "verbs"\n  ROOTS = ["verbs.json"]\nEND\n'
                'SOURCE SCENARIOS\n  KIND = "poa-process"\n  ADAPTER = "json-entries@v1"\n  COLLECTION_KEY = "scenarios"\n  ROOTS = ["scenarios.json"]\nEND\n'
                'PROJECTION OUT_O\n  SCHEMA = "wellmanifest.poa/registry/v1"\n  OUTPUT = "generated/o.json"\nEND\n'
                'PROJECTION OUT_E\n  SCHEMA = "wellmanifest.poa/registry/v1"\n  OUTPUT = "generated/e.json"\nEND\n'
                'PROJECTION OUT_V\n  SCHEMA = "wellmanifest.poa/registry/v1"\n  OUTPUT = "generated/v.json"\nEND\n'
                'PROJECTION OUT_S\n  SCHEMA = "wellmanifest.poa/registry/v1"\n  OUTPUT = "generated/s.json"\nEND\n'
                'RULE RO\nWHEN SOURCE.ID = "OPS"\nDO INCLUDE TARGET = OUT_O\n'
                'RULE RE\nWHEN SOURCE.ID = "ERRS"\nDO INCLUDE TARGET = OUT_E\n'
                'RULE RV\nWHEN SOURCE.ID = "VERBS"\nDO INCLUDE TARGET = OUT_V\n'
                'RULE RS\nWHEN SOURCE.ID = "SCENARIOS"\nDO INCLUDE TARGET = OUT_S\n',
                encoding="utf-8",
            )
            run_registry_pipeline(spec, root=root, write=True, check=False)
            run_registry_pipeline(spec, root=root, write=False, check=True)
            o_doc = json.loads((root / "generated/o.json").read_text(encoding="utf-8"))
            by_id = {e["id"]: e for e in o_doc["entries"]}
            self.assertEqual("browser://open", by_id["browser.open"]["uri"])
            self.assertEqual(["write"], by_id["browser.open"]["effects"])
            self.assertEqual(["read"], by_id["browser.extract_dom"]["effects"])
            e_doc = json.loads((root / "generated/e.json").read_text(encoding="utf-8"))
            v_doc = json.loads((root / "generated/v.json").read_text(encoding="utf-8"))
            s_doc = json.loads((root / "generated/s.json").read_text(encoding="utf-8"))
            self.assertEqual("MOD-JSON-001", e_doc["entries"][0]["id"])
            self.assertEqual("act", v_doc["entries"][0]["id"])
            self.assertEqual("urn:paxlet:heyasa:zamowienia", s_doc["entries"][0]["uri"])

    def test_action_id_reference_and_query_command_effects(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "intent.json").write_text(
                json.dumps(
                    {
                        "default_connector_catalog": [
                            {
                                "uri": "task://host/tickets/query/list",
                                "action_id": "planfile.task.list",
                                "connector_id": "planfile",
                                "engine": "dockuri",
                                "name": "Planfile",
                                "effect": "query",
                            },
                            {
                                "uri": "task://host/ticket/command/create",
                                "action_id": "planfile.task.create",
                                "connector_id": "planfile",
                                "engine": "dockuri",
                                "name": "Planfile",
                                "effect": "command",
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            (root / "services.json").write_text(
                json.dumps(
                    {
                        "services": [
                            {
                                "reference": "service://personauth/heyasa/prod/docs",
                                "kind": "http",
                                "endpoint": "https://docs.personauth.com/",
                                "description": "personauth documentation site",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            spec = root / "v017.registry.policy"
            spec.write_text(
                'DOCUMENT V017\nVERSION 1\nMODE STRICT\n'
                'SOURCE INTENT\n  KIND = "connector"\n  ADAPTER = "json-entries@v1"\n  COLLECTION_KEY = "default_connector_catalog"\n  ROOTS = ["intent.json"]\nEND\n'
                'SOURCE SERVICES\n  KIND = "soa-service"\n  ADAPTER = "json-entries@v1"\n  COLLECTION_KEY = "services"\n  ROOTS = ["services.json"]\nEND\n'
                'PROJECTION OUT_I\n  SCHEMA = "wellmanifest.registry/connectors/v1"\n  OUTPUT = "generated/intent.json"\nEND\n'
                'PROJECTION OUT_S\n  SCHEMA = "wellmanifest.scope/service-catalog/v1"\n  OUTPUT = "generated/services.json"\nEND\n'
                'RULE RI\nWHEN SOURCE.ID = "INTENT" AND ENTRY.CONNECTOR_ID = "planfile" AND ENTRY.ENGINE = "dockuri"\nDO INCLUDE TARGET = OUT_I\n'
                'RULE RS\nWHEN SOURCE.ID = "SERVICES"\nDO INCLUDE TARGET = OUT_S\n',
                encoding="utf-8",
            )
            run_registry_pipeline(spec, root=root, write=True, check=False)
            run_registry_pipeline(spec, root=root, write=False, check=True)
            i_doc = json.loads((root / "generated/intent.json").read_text(encoding="utf-8"))
            by_id = {e["id"]: e for e in i_doc["entries"]}
            self.assertEqual({"planfile.task.list", "planfile.task.create"}, set(by_id))
            self.assertEqual(["read"], by_id["planfile.task.list"]["effects"])
            self.assertEqual(["write"], by_id["planfile.task.create"]["effects"])
            s_doc = json.loads((root / "generated/services.json").read_text(encoding="utf-8"))
            self.assertEqual("service://personauth/heyasa/prod/docs", s_doc["entries"][0]["id"])
            self.assertEqual("service://personauth/heyasa/prod/docs", s_doc["entries"][0]["uri"])
            self.assertEqual("http", s_doc["entries"][0]["kind"])

    def test_dot_directory_source_roots_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gov = root / ".governance"
            gov.mkdir(parents=True)
            (gov / "poa-operations.json").write_text(
                json.dumps([{"uri": "proc://clikvm/android/tap/v1", "summary": "Tap coordinate"}]),
                encoding="utf-8",
            )
            spec = root / "poa.registry.policy"
            spec.write_text(
                'DOCUMENT DOTDIR\nVERSION 1\nMODE STRICT\n'
                'SOURCE OPS\n  KIND = "poa-process"\n  ADAPTER = "json-entries@v1"\n  ROOTS = [".governance/poa-operations.json"]\nEND\n'
                'PROJECTION OUT\n  SCHEMA = "wellmanifest.poa/registry/v1"\n  OUTPUT = "generated/poa.json"\nEND\n'
                'RULE R1\nWHEN SOURCE.ID = "OPS" AND ENTRY.URI != ""\nDO INCLUDE TARGET = OUT\n',
                encoding="utf-8",
            )
            run_registry_pipeline(spec, root=root, write=True, check=False)
            run_registry_pipeline(spec, root=root, write=False, check=True)
            doc = json.loads((root / "generated/poa.json").read_text(encoding="utf-8"))
            self.assertEqual(1, doc["entry_count"])
            self.assertEqual("proc://clikvm/android/tap/v1", doc["entries"][0]["uri"])

    def test_ticket_id_fallback_for_duplicate_project_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "suite.yaml").write_text(
                "name: suite\nprojects:\n"
                "  - name: koru\n    ticket: PLF-25999\n    anomaly_class: complexity_hotspot\n"
                "  - name: koru\n    ticket: PLF-26000\n    anomaly_class: lint_regression\n",
                encoding="utf-8",
            )
            spec = root / "suite.registry.policy"
            spec.write_text(
                'DOCUMENT SUITE\nVERSION 1\nMODE STRICT\n'
                'SOURCE PROJS\n  KIND = "poa-process"\n  ADAPTER = "json-entries@v1"\n  COLLECTION_KEY = "projects"\n  ROOTS = ["suite.yaml"]\nEND\n'
                'PROJECTION OUT\n  SCHEMA = "wellmanifest.poa/registry/v1"\n  OUTPUT = "generated/suite.json"\nEND\n'
                'RULE R1\nWHEN SOURCE.ID = "PROJS" AND ENTRY.ID != ""\nDO INCLUDE TARGET = OUT\n',
                encoding="utf-8",
            )
            run_registry_pipeline(spec, root=root, write=True, check=False)
            run_registry_pipeline(spec, root=root, write=False, check=True)
            doc = json.loads((root / "generated/suite.json").read_text(encoding="utf-8"))
            self.assertEqual(2, doc["entry_count"])
            self.assertEqual({"PLF-25999", "PLF-26000"}, {e["id"] for e in doc["entries"]})


if __name__ == "__main__":
    unittest.main()
