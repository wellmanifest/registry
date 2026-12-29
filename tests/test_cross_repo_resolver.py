"""Tests for read-only cross-repo 3-URN registry resolver (GAP-REG-RESOLVE-001)."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from wellmanifest_registry.cross_repo import (
    PLANFILE_RECONCILE_OPERATIONS,
    RESOLVER_SCHEMA,
    load_and_resolve_cross_repo,
    resolve_cross_repo_registry,
    validate_three_urn_binding,
)
from wellmanifest_registry.parser import RegistryError
from wellmanifest_registry.runtime import RegistryProjection


def _projection(
    projection_id: str,
    entries: list[dict[str, Any]],
    *,
    target_schema: str = "wellmanifest.registry/projection/v1",
    semantic_sha: str | None = None,
    authority: str = "catalog_only_no_execution_grant",
    grants_execution_authority: bool = False,
) -> RegistryProjection:
    return RegistryProjection(
        projection_id=projection_id,
        target_schema=target_schema,
        source_dsl="policy-dsl/v1.1",
        spec_sha256="sha256:" + "1" * 64,
        artifact_sha256="sha256:" + "2" * 64,
        semantic_sha256=semantic_sha or ("sha256:" + "3" * 64),
        entry_count=len(entries),
        ttl="PT1H",
        entries=tuple(entries),
        extra_artifacts=(),
        authority=authority,
        grants_execution_authority=grants_execution_authority,
    )


def _entry(op_name: str, repo: str, *, effects: list[str] | None = None, sha_char: str = "a") -> dict[str, Any]:
    return {
        "id": f"{repo}:{op_name}",
        "uri": f"proc://{repo}/{op_name}/v1",
        "effects": effects if effects is not None else ["read"],
        "content_sha256": "sha256:" + sha_char * 64,
    }


def _binding(op_name: str, repo: str, **overrides: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "logical_name": op_name,
        "repository": repo,
        "process_urn": f"urn:wellmanifest:process:{op_name}:v1",
        "logic_urn": f"urn:wellmanifest:logic:{op_name}:v1",
        "schema_urn": f"urn:wellmanifest:schema:{op_name}:v1",
        "runtime_ref": f"proc://{repo}/{op_name}/v1",
        "version": "1.0.0",
        "effects": ["read"],
    }
    doc.update(overrides)
    return doc


class CrossRepoResolverTests(unittest.TestCase):
    def setUp(self) -> None:
        self.planfile_proj = _projection(
            "PLANFILE_V1",
            [
                _entry("resolve_registry", "semcod/planfile", sha_char="1"),
                _entry("read_ticket_proposals", "semcod/planfile", sha_char="2"),
                _entry("compare_three_snapshots", "semcod/planfile", sha_char="3"),
                _entry("source_diff", "semcod/planfile", sha_char="4"),
            ],
            semantic_sha="sha256:" + "a" * 64,
        )
        self.scope_proj = _projection(
            "SCOPE_V1",
            [
                _entry("read_project_scope_revision", "wellmanifest/scope", sha_char="5"),
                _entry("validate_return", "wellmanifest/scope", sha_char="6"),
            ],
            semantic_sha="sha256:" + "b" * 64,
        )
        self.report_proj = _projection(
            "REPORT_V1",
            [_entry("manifest_bundle", "wellmanifest/report", sha_char="7")],
            semantic_sha="sha256:" + "c" * 64,
        )
        self.urg_proj = _projection(
            "URG_V1",
            [_entry("read_evidence_gaps", "wellmanifest/urg", sha_char="8")],
            semantic_sha="sha256:" + "d" * 64,
        )
        self.bindings = [
            _binding("resolve_registry", "semcod/planfile"),
            _binding("read_project_scope_revision", "wellmanifest/scope"),
            _binding("read_ticket_proposals", "semcod/planfile"),
            _binding("compare_three_snapshots", "semcod/planfile"),
            _binding("read_evidence_gaps", "wellmanifest/urg"),
            _binding("source_diff", "semcod/planfile"),
            _binding("manifest_bundle", "wellmanifest/report"),
            _binding("validate_return", "wellmanifest/scope"),
        ]

    def test_happy_path_all_eight_reconcile_operations_resolved(self) -> None:
        report = resolve_cross_repo_registry(
            [self.planfile_proj, self.scope_proj, self.report_proj, self.urg_proj],
            self.bindings,
            required_operations=PLANFILE_RECONCILE_OPERATIONS,
        )
        self.assertEqual(report["schema"], RESOLVER_SCHEMA)
        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual(report["counts"]["resolved"], 8)
        self.assertEqual(report["counts"]["gaps"], 0)
        self.assertEqual(report["counts"]["conflicts"], 0)
        self.assertEqual(report["counts"]["invalid"], 0)
        self.assertEqual(report["authority"], "catalog_only_no_execution_grant")
        self.assertFalse(report["grants_execution_authority"])
        self.assertFalse(report["auto_import"])
        by_name = {item["logical_name"]: item for item in report["results"]}
        self.assertEqual(
            by_name["manifest_bundle"]["projection_semantic_sha256"], "sha256:" + "c" * 64
        )
        self.assertEqual(by_name["manifest_bundle"]["entry_content_sha256"], "sha256:" + "7" * 64)

    def test_load_and_resolve_real_example_poa_projection(self) -> None:
        proj_path = ROOT / "examples/generated/poa-registry.json"
        ex_root = ROOT / "examples"
        binding = {
            "logical_name": "paxlet_verify",
            "repository": "wellmanifest/registry",
            "process_urn": "urn:wellmanifest:process:paxlet-verify:v1",
            "logic_urn": "urn:wellmanifest:logic:paxlet-verify:v1",
            "schema_urn": "urn:wellmanifest:schema:paxlet-verify:v1",
            "runtime_ref": "proc://dockuri/paxlet/verify/v1",
            "uri": "proc://dockuri/paxlet/verify/v1",
            "version": "1.0.0",
            "effects": ["pure"],
        }
        report = load_and_resolve_cross_repo([(proj_path, ex_root)], [binding])
        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual(report["results"][0]["entry_id"], "poa:paxlet-verify")
        self.assertFalse(report["grants_execution_authority"])

    def test_partial_gaps_and_blocked_by_gaps_mode(self) -> None:
        gap_binding = _binding(
            "read_evidence_gaps",
            "wellmanifest/urg",
            runtime_ref=None,
            gap_code="GAP-REG-EVIDENCE-GAPS-005",
        )
        partial = resolve_cross_repo_registry(
            [self.planfile_proj],
            [self.bindings[0], gap_binding],
            required_operations=PLANFILE_RECONCILE_OPERATIONS,
            allow_partial_gaps=True,
        )
        self.assertEqual(partial["status"], "PARTIAL_WITH_GAPS")
        self.assertEqual(partial["counts"]["resolved"], 1)
        self.assertEqual(partial["counts"]["gaps"], 7)
        by_name = {item["logical_name"]: item for item in partial["results"]}
        self.assertEqual(by_name["read_evidence_gaps"]["gap_code"], "GAP-REG-EVIDENCE-GAPS-005")
        self.assertEqual(by_name["source_diff"]["reason"], "missing_required_operation_binding")

        blocked = resolve_cross_repo_registry(
            [self.planfile_proj],
            [self.bindings[0], gap_binding],
            required_operations=PLANFILE_RECONCILE_OPERATIONS,
            allow_partial_gaps=False,
        )
        self.assertEqual(blocked["status"], "BLOCKED_BY_GAPS")

    def test_rejects_http_colliding_urns_and_bad_formats(self) -> None:
        http_binding = _binding("op", "owner/repo", process_urn="https://example.com/proc")
        self.assertIn("REG-XREPO-HTTP", {f["code"] for f in validate_three_urn_binding(http_binding)})

        http_rt = _binding("op", "owner/repo", runtime_ref="http://127.0.0.1:8080/run")
        self.assertIn("REG-XREPO-HTTP", {f["code"] for f in validate_three_urn_binding(http_rt)})

        collide = _binding(
            "op",
            "owner/repo",
            process_urn="urn:wellmanifest:same:v1",
            logic_urn="urn:wellmanifest:same:v1",
        )
        self.assertIn("REG-XREPO-URN", {f["code"] for f in validate_three_urn_binding(collide)})

        bad_meta = _binding("op", "not-a-repo", version="v1")
        codes = {f["code"] for f in validate_three_urn_binding(bad_meta)}
        self.assertIn("REG-XREPO-SHAPE", codes)

    def test_enforces_read_only_effects_and_zero_execution_authority(self) -> None:
        # Binding declares write effect -> INVALID.
        write_binding = _binding("resolve_registry", "semcod/planfile", effects=["write"])
        res_b = resolve_cross_repo_registry([self.planfile_proj], [write_binding])
        self.assertEqual(res_b["status"], "INVALID")
        self.assertIn("REG-XREPO-EFFECT", {f["code"] for f in res_b["results"][0]["findings"]})

        # Projection entry declares execute effect -> INVALID.
        exec_proj = _projection(
            "BAD_PROJ",
            [_entry("resolve_registry", "semcod/planfile", effects=["execute"])],
        )
        res_e = resolve_cross_repo_registry([exec_proj], [self.bindings[0]])
        self.assertEqual(res_e["status"], "INVALID")
        self.assertIn("REG-XREPO-EFFECT", {f["code"] for f in res_e["results"][0]["findings"]})

        # Projection claiming execution authority raises RegistryError.
        bad_auth = _projection("AUTH_PROJ", [], grants_execution_authority=True)
        with self.assertRaises(RegistryError) as caught:
            resolve_cross_repo_registry([bad_auth], [])
        self.assertEqual(caught.exception.code, "REG-XREPO-AUTH")

    def test_idempotent_dedupe_and_cross_projection_conflicts(self) -> None:
        # Duplicate identical binding is idempotent.
        res_ok = resolve_cross_repo_registry(
            [self.planfile_proj], [self.bindings[0], copy.deepcopy(self.bindings[0])]
        )
        self.assertEqual(res_ok["status"], "COMPLETE")
        self.assertEqual(res_ok["counts"]["deduped_bindings"], 1)

        # Conflicting content_sha256 for same URI across two projections -> CONFLICT.
        alt_proj = _projection(
            "PLANFILE_ALT",
            [_entry("resolve_registry", "semcod/planfile", sha_char="f")],
            semantic_sha="sha256:" + "e" * 64,
        )
        res_conf = resolve_cross_repo_registry([self.planfile_proj, alt_proj], [self.bindings[0]])
        self.assertEqual(res_conf["status"], "CONFLICT")
        self.assertEqual(res_conf["counts"]["conflicts"], 1)

        # Conflicting bindings for same logical_name -> CONFLICT.
        alt_binding = _binding("resolve_registry", "semcod/planfile", version="2.0.0")
        res_bconf = resolve_cross_repo_registry(
            [self.planfile_proj], [self.bindings[0], alt_binding]
        )
        self.assertEqual(res_bconf["status"], "CONFLICT")
        self.assertEqual(res_bconf["counts"]["conflicts"], 1)


if __name__ == "__main__":
    unittest.main()
