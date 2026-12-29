# SPDX-License-Identifier: Apache-2.0
"""Conformance and smoke tests for operations/dockuri.json."""

from __future__ import annotations

import importlib
import inspect
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
MANIFEST_PATH = ROOT / "operations" / "dockuri.json"
SECRET_PATTERN = re.compile(
    r"(?:"
    + "gh" + r"p_|"
    + "github_" + r"pat_|"
    + "sk" + r"-[A-Za-z0-9_-]{12,}|"
    + "AK" + r"IA[0-9A-Z]{16}|"
    + "PRIV" + r"ATE KEY|"
    + r"bearer\s+[A-Za-z0-9._-]{16,})",
    re.IGNORECASE,
)


def _load_strict(path: Path) -> dict:
    def unique_object(pairs: list[tuple[str, object]]) -> dict:
        result: dict = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)


class RegistryDockuriManifestTests(unittest.TestCase):
    def _assert_closed_schema(self, schema: object, path: str) -> None:
        self.assertIsInstance(schema, dict, f"{path}: schema must be an object")
        assert isinstance(schema, dict)
        if "anyOf" in schema:
            branches = schema["anyOf"]
            self.assertIsInstance(branches, list, f"{path}.anyOf must be a list")
            self.assertTrue(branches, f"{path}.anyOf must be non-empty")
            for idx, branch in enumerate(branches):
                self._assert_closed_schema(branch, f"{path}.anyOf[{idx}]")
            return
        if "oneOf" in schema:
            branches = schema["oneOf"]
            self.assertIsInstance(branches, list, f"{path}.oneOf must be a list")
            self.assertTrue(branches, f"{path}.oneOf must be non-empty")
            for idx, branch in enumerate(branches):
                self._assert_closed_schema(branch, f"{path}.oneOf[{idx}]")
            return

        stype = schema.get("type")
        if stype == "object":
            additional = schema.get("additionalProperties")
            self.assertIsNot(additional, True, f"{path}: additionalProperties=true is open")
            props = schema.get("properties")
            if isinstance(props, dict) and props:
                for key, sub in props.items():
                    self._assert_closed_schema(sub, f"{path}.properties.{key}")
            else:
                self.assertTrue(
                    additional is False or (isinstance(additional, dict) and bool(additional)),
                    f"{path}: object schema must declare closed properties or typed additionalProperties",
                )
            if isinstance(additional, dict):
                self.assertTrue(additional, f"{path}: empty additionalProperties object is open")
        elif stype == "array":
            items = schema.get("items")
            self.assertIsInstance(items, dict, f"{path}: array schema requires items object")
            self._assert_closed_schema(items, f"{path}.items")
        else:
            self.assertIsNotNone(stype, f"{path}: schema must declare type or anyOf/oneOf")

    def test_manifest_is_closed_read_only_and_secret_free(self) -> None:
        raw_text = MANIFEST_PATH.read_text(encoding="utf-8")
        self.assertIsNone(SECRET_PATTERN.search(raw_text))

        manifest = _load_strict(MANIFEST_PATH)
        self.assertEqual(manifest["schema"], "wellmanifest.dockuri/manifest/v1")
        self.assertEqual(manifest["app"], "wellmanifest-registry")
        self.assertEqual(manifest["repository"], "https://github.com/wellmanifest/registry")
        self.assertEqual(manifest["authority"], "catalog_only_no_execution_grant")
        self.assertIs(manifest["grants_execution_authority"], False)

        ops = manifest["operations"]
        self.assertEqual(len(ops), 6)
        ids = [op["id"] for op in ops]
        uris = [op["uri"] for op in ops]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(uris), len(set(uris)))

        for op in ops:
            self.assertTrue(op["uri"].startswith("proc://wellmanifest-registry/"))
            self.assertTrue(op["uri"].endswith("/v1"))
            self.assertTrue(op["effects"])
            self.assertTrue(set(op["effects"]).issubset({"pure", "read"}))
            self.assertEqual(op["inputSchema"]["type"], "object")
            self.assertIs(op["inputSchema"]["additionalProperties"], False)
            self._assert_closed_schema(op["outputSchema"], f"{op['id']}.outputSchema")

    def test_runtime_refs_resolve_match_signatures_and_live_output_shapes(self) -> None:
        if str(SRC_DIR) not in sys.path:
            sys.path.insert(0, str(SRC_DIR))
        manifest = _load_strict(MANIFEST_PATH)
        ops_by_id = {op["id"]: op for op in manifest["operations"]}
        resolved: dict[str, object] = {}
        for op in manifest["operations"]:
            rel_path, symbol = op["runtimeRef"].split(":", 1)
            self.assertTrue(rel_path.startswith("src/wellmanifest_registry/"), rel_path)
            mod_name = rel_path.removeprefix("src/").removesuffix(".py").replace("/", ".")
            module = importlib.import_module(mod_name)
            target = getattr(module, symbol, None)
            self.assertTrue(callable(target), f"{op['runtimeRef']} is not callable")
            params = set(inspect.signature(target).parameters)
            declared = set(op["inputSchema"]["properties"])
            required = set(op["inputSchema"]["required"])
            self.assertTrue(required.issubset(params))
            self.assertTrue(declared.issubset(params))
            resolved[op["id"]] = target

        validate_binding = resolved["validate_three_urn_binding"]
        assert callable(validate_binding)

        valid_binding = {
            "logical_name": "resolve_registry",
            "repository": "wellmanifest/registry",
            "process_urn": "proc://wellmanifest-registry/cross-repo/resolve/v1",
            "logic_urn": "urn:wellmanifest:logic:registry:cross-repo-resolve:v1",
            "schema_urn": "urn:wellmanifest:schema:registry:cross-repo-resolution:v1alpha1",
            "runtime_ref": "src/wellmanifest_registry/cross_repo.py:resolve_cross_repo_registry",
            "version": "0.3.0",
            "effects": ["pure"],
        }
        self.assertEqual(validate_binding(valid_binding), [])

        mutable_binding = dict(valid_binding)
        mutable_binding["process_urn"] = "https://example.invalid/mutable/op"
        findings = validate_binding(mutable_binding)
        self.assertIn("REG-XREPO-HTTP", [f["code"] for f in findings])
        finding_req = set(ops_by_id["validate_three_urn_binding"]["outputSchema"]["items"]["required"])
        for finding in findings:
            self.assertEqual(set(finding), finding_req)

        # Verify compile_registry_spec matches declared closed outputSchema
        compile_spec = resolved["compile_registry_spec"]
        assert callable(compile_spec)
        compile_schema = ops_by_id["compile_registry_spec"]["outputSchema"]
        for rel in ("examples/ecosystem.registry.policy", "examples/dynamic-fleet.registry.policy"):
            ir = compile_spec((ROOT / rel).read_text(encoding="utf-8"))
            self.assertTrue(set(compile_schema["required"]).issubset(ir))
            self.assertTrue(set(ir).issubset(compile_schema["properties"]))
            self.assertEqual(ir["schema"], compile_schema["properties"]["schema"]["const"])
            self.assertEqual(set(ir["document"]), set(compile_schema["properties"]["document"]["required"]))

        # Verify resolve_cross_repo_registry matches declared closed outputSchema
        cross_repo = importlib.import_module("wellmanifest_registry.cross_repo")
        resolve_fn = resolved["resolve_cross_repo_registry"]
        assert callable(resolve_fn)
        projection = cross_repo.RegistryProjection(
            projection_id="dockuri:test",
            target_schema="wellmanifest.dockuri/manifest/v1",
            source_dsl="dockuri/v1",
            spec_sha256="sha256:" + "0" * 64,
            artifact_sha256="sha256:" + "0" * 64,
            semantic_sha256="sha256:" + "1" * 64,
            entry_count=1,
            ttl="PT1H",
            entries=(
                {
                    "id": "wellmanifest-registry:resolve_cross_repo_registry",
                    "uri": "proc://wellmanifest-registry/cross-repo/resolve/v1",
                    "effects": ["pure"],
                    "content_sha256": "sha256:" + "2" * 64,
                },
            ),
            extra_artifacts=(),
            authority="catalog_only_no_execution_grant",
            grants_execution_authority=False,
        )
        res_schema = ops_by_id["resolve_cross_repo_registry"]["outputSchema"]
        result = resolve_fn(
            [projection],
            [valid_binding, mutable_binding],
            required_operations=["missing_op"],
        )
        self.assertEqual(set(result), set(res_schema["required"]))
        self.assertIn(result["status"], res_schema["properties"]["status"]["enum"])
        self.assertEqual(result["authority"], "catalog_only_no_execution_grant")
        self.assertIs(result["grants_execution_authority"], False)
        self.assertIs(result["auto_import"], False)
        self.assertEqual(set(result["counts"]), set(res_schema["properties"]["counts"]["required"]))
        for proj_row in result["projections"]:
            self.assertEqual(set(proj_row), set(res_schema["properties"]["projections"]["items"]["required"]))
        branches_by_status = {
            "RESOLVED": set(res_schema["properties"]["results"]["items"]["anyOf"][0]["required"]),
            "GAP_UNRESOLVED": set(res_schema["properties"]["results"]["items"]["anyOf"][1]["required"]),
            "CONFLICT": set(res_schema["properties"]["results"]["items"]["anyOf"][2]["required"]),
            "INVALID": set(res_schema["properties"]["results"]["items"]["anyOf"][2]["required"]),
        }
        seen_statuses = set()
        for row in result["results"]:
            self.assertEqual(set(row), branches_by_status[row["status"]])
            seen_statuses.add(row["status"])
        self.assertEqual(seen_statuses, {"RESOLVED", "GAP_UNRESOLVED", "INVALID"})


if __name__ == "__main__":
    unittest.main()
