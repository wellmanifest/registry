"""Tests for read-only cross-repo 3-URN registry resolver and DockURI parity adapter."""

from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from wellmanifest_registry.cross_repo import (
    DOCKURI_MANIFEST_SCHEMA,
    PARITY_REPORT_SCHEMA,
    PLANFILE_RECONCILE_OPERATIONS,
    RESOLVER_SCHEMA,
    adapt_dockuri_manifest,
    compare_resolver_outputs,
    load_and_resolve_cross_repo,
    load_and_resolve_dockuri_manifests,
    resolve_cross_repo_registry,
    resolve_dockuri_manifests_via_registry,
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


def _dockuri_op(
    op_id: str,
    app: str,
    *,
    effects: list[str] | None = None,
    runtime_ref: str = "standard/reference.py:validate",
    uri: str | None = None,
) -> dict[str, Any]:
    return {
        "id": op_id,
        "name": op_id,
        "uri": uri or f"proc://{app}/{op_id.replace('_', '-')}/v1",
        "effects": effects if effects is not None else ["pure"],
        "runtimeRef": runtime_ref,
        "inputSchema": {"type": "object"},
        "outputSchema": {"type": "object"},
    }


def _dockuri_manifest(
    app: str,
    repo: str,
    operations: list[dict[str, Any]],
    **overrides: Any,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema": DOCKURI_MANIFEST_SCHEMA,
        "app": app,
        "repository": repo,
        "authority": "catalog_only_no_execution_grant",
        "grants_execution_authority": False,
        "operations": operations,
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

        out_collide = _binding(
            "op",
            "owner/repo",
            output_schema_urn="urn:wellmanifest:schema:op:v1",
        )
        self.assertIn("REG-XREPO-URN", {f["code"] for f in validate_three_urn_binding(out_collide)})

        bad_meta = _binding("op", "not-a-repo", version="v1")
        codes = {f["code"] for f in validate_three_urn_binding(bad_meta)}
        self.assertIn("REG-XREPO-SHAPE", codes)

    def test_enforces_read_only_effects_and_zero_execution_authority(self) -> None:
        write_binding = _binding("resolve_registry", "semcod/planfile", effects=["write"])
        res_b = resolve_cross_repo_registry([self.planfile_proj], [write_binding])
        self.assertEqual(res_b["status"], "INVALID")
        self.assertIn("REG-XREPO-EFFECT", {f["code"] for f in res_b["results"][0]["findings"]})

        exec_proj = _projection(
            "BAD_PROJ",
            [_entry("resolve_registry", "semcod/planfile", effects=["execute"])],
        )
        res_e = resolve_cross_repo_registry([exec_proj], [self.bindings[0]])
        self.assertEqual(res_e["status"], "INVALID")
        self.assertIn("REG-XREPO-EFFECT", {f["code"] for f in res_e["results"][0]["findings"]})

        bad_auth = _projection("AUTH_PROJ", [], grants_execution_authority=True)
        with self.assertRaises(RegistryError) as caught:
            resolve_cross_repo_registry([bad_auth], [])
        self.assertEqual(caught.exception.code, "REG-XREPO-AUTH")

    def test_idempotent_dedupe_and_cross_projection_conflicts(self) -> None:
        res_ok = resolve_cross_repo_registry(
            [self.planfile_proj], [self.bindings[0], copy.deepcopy(self.bindings[0])]
        )
        self.assertEqual(res_ok["status"], "COMPLETE")
        self.assertEqual(res_ok["counts"]["deduped_bindings"], 1)

        alt_proj = _projection(
            "PLANFILE_ALT",
            [_entry("resolve_registry", "semcod/planfile", sha_char="f")],
            semantic_sha="sha256:" + "e" * 64,
        )
        res_conf = resolve_cross_repo_registry([self.planfile_proj, alt_proj], [self.bindings[0]])
        self.assertEqual(res_conf["status"], "CONFLICT")
        self.assertEqual(res_conf["counts"]["conflicts"], 1)

        alt_binding = _binding("resolve_registry", "semcod/planfile", version="2.0.0")
        res_bconf = resolve_cross_repo_registry(
            [self.planfile_proj], [self.bindings[0], alt_binding]
        )
        self.assertEqual(res_bconf["status"], "CONFLICT")
        self.assertEqual(res_bconf["counts"]["conflicts"], 1)

    def test_adapt_and_resolve_dockuri_manifests_happy_path_and_gaps(self) -> None:
        manifests = [
            _dockuri_manifest(
                "semcod-planfile",
                "semcod/planfile",
                [
                    _dockuri_op("read_ticket_proposals", "semcod-planfile", effects=["read"]),
                    _dockuri_op("compare_three_snapshots", "semcod-planfile", effects=["pure"]),
                ],
            ),
            _dockuri_manifest(
                "wellmanifest-urg",
                "https://github.com/wellmanifest/urg",
                [_dockuri_op("read_evidence_gaps", "wellmanifest-urg", effects=["pure"])],
            ),
        ]
        res = resolve_dockuri_manifests_via_registry(manifests)
        self.assertEqual(res["status"], "COMPLETE")
        self.assertEqual(res["counts"]["resolved"], 3)
        self.assertEqual(res["adapted_manifest_count"], 2)
        self.assertFalse(res["grants_execution_authority"])
        self.assertFalse(res["end_to_end_verified"])
        self.assertEqual(res["production_gate"], "HOLD")

        by_name = {item["logical_name"]: item for item in res["results"]}
        self.assertEqual(by_name["read_evidence_gaps"]["repository"], "wellmanifest/urg")
        self.assertEqual(
            by_name["read_evidence_gaps"]["logic_urn"],
            "urn:wellmanifest:logic:wellmanifest-urg:read-evidence-gaps:v1",
        )
        self.assertEqual(
            by_name["read_evidence_gaps"]["schema_urn"],
            "urn:wellmanifest:schema:wellmanifest-urg:read-evidence-gaps:input:v1",
        )
        self.assertEqual(
            by_name["read_evidence_gaps"]["output_schema_urn"],
            "urn:wellmanifest:schema:wellmanifest-urg:read-evidence-gaps:output:v1",
        )
        self.assertEqual(by_name["read_evidence_gaps"]["effects"], ["pure"])

        partial = resolve_dockuri_manifests_via_registry(
            manifests, required_operations=["read_evidence_gaps", "missing_op"], allow_partial_gaps=True
        )
        self.assertEqual(partial["status"], "PARTIAL_WITH_GAPS")
        self.assertEqual(partial["counts"]["gaps"], 1)

        blocked = resolve_dockuri_manifests_via_registry(
            manifests, required_operations=["read_evidence_gaps", "missing_op"], allow_partial_gaps=False
        )
        self.assertEqual(blocked["status"], "BLOCKED_BY_GAPS")

    def test_dockuri_adapter_rejects_authority_secrets_http_unsafe_effects_and_limits(self) -> None:
        bad_auth = _dockuri_manifest("app", "owner/repo", [], grants_execution_authority=True)
        proj, _, findings = adapt_dockuri_manifest(bad_auth)
        self.assertIsNone(proj)
        self.assertIn("REG-XREPO-AUTH", {f["code"] for f in findings})

        bad_effect = _dockuri_manifest(
            "app", "owner/repo", [_dockuri_op("mut_op", "app", effects=["write"])]
        )
        res_eff = resolve_dockuri_manifests_via_registry([bad_effect])
        self.assertEqual(res_eff["status"], "INVALID")
        self.assertIn("REG-XREPO-EFFECT", {f["code"] for f in res_eff["adapter_findings"]})

        bad_http = _dockuri_manifest(
            "app",
            "owner/repo",
            [_dockuri_op("web_op", "app", uri="https://example.com/op")],
        )
        _, _, http_findings = adapt_dockuri_manifest(bad_http)
        self.assertIn("REG-XREPO-HTTP", {f["code"] for f in http_findings})

        bad_rt = _dockuri_manifest(
            "app",
            "owner/repo",
            [_dockuri_op("trav_op", "app", runtime_ref="../escape.py:run")],
        )
        _, _, rt_findings = adapt_dockuri_manifest(bad_rt)
        self.assertIn("REG-XREPO-SHAPE", {f["code"] for f in rt_findings})

        # Dynamically construct synthetic secret-like values to avoid literal prefixes in source.
        fake_val = "sk" + "-" + "AbCdEf123456"
        secret_val_doc = _dockuri_manifest(
            "app", "owner/repo", [_dockuri_op("sec_op", "app")], description=fake_val
        )
        proj_s, _, sec_findings = adapt_dockuri_manifest(secret_val_doc)
        self.assertIsNone(proj_s)
        self.assertIn("REG-XREPO-SECRET", {f["code"] for f in sec_findings})

        secret_key_doc = _dockuri_manifest("app", "owner/repo", [], api_token="abc")
        proj_k, _, key_findings = adapt_dockuri_manifest(secret_key_doc)
        self.assertIsNone(proj_k)
        self.assertIn("REG-XREPO-SECRET", {f["code"] for f in key_findings})

        m1 = _dockuri_manifest("a", "owner/a", [_dockuri_op("op_a", "a")])
        m2 = _dockuri_manifest("b", "owner/b", [_dockuri_op("op_b", "b")])
        limit_m = resolve_dockuri_manifests_via_registry([m1, m2], max_manifests=1)
        self.assertEqual(limit_m["status"], "INVALID")
        self.assertIn("REG-XREPO-LIMIT", {f["code"] for f in limit_m["adapter_findings"]})

        limit_op = resolve_dockuri_manifests_via_registry([m1, m2], max_operations=1)
        self.assertEqual(limit_op["status"], "INVALID")
        self.assertIn("REG-XREPO-LIMIT", {f["code"] for f in limit_op["adapter_findings"]})

    def test_dockuri_adapter_surfaces_duplicate_uri_and_logical_name_conflicts(self) -> None:
        shared_uri = "proc://shared/dup/v1"
        m1 = _dockuri_manifest("a", "owner/a", [_dockuri_op("op_one", "a", uri=shared_uri)])
        m2 = _dockuri_manifest("b", "owner/b", [_dockuri_op("op_two", "b", uri=shared_uri)])
        dup_uri = resolve_dockuri_manifests_via_registry([m1, m2])
        self.assertEqual(dup_uri["status"], "CONFLICT")
        self.assertIn("REG-XREPO-CONFLICT", {c["code"] for c in dup_uri["conflicts"]})

        n1 = _dockuri_manifest("a", "owner/a", [_dockuri_op("same_name", "a")])
        n2 = _dockuri_manifest("b", "owner/b", [_dockuri_op("same_name", "b")])
        dup_name = resolve_dockuri_manifests_via_registry([n1, n2])
        self.assertEqual(dup_name["status"], "CONFLICT")
        self.assertIn("REG-XREPO-CONFLICT", {c["code"] for c in dup_name["conflicts"]})

    def test_load_and_resolve_dockuri_manifests_disk_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            good_path = base / "dockuri.json"
            good_path.write_text(
                json.dumps(
                    _dockuri_manifest("sample", "owner/sample", [_dockuri_op("read_x", "sample")])
                ),
                encoding="utf-8",
            )
            ok = load_and_resolve_dockuri_manifests([good_path])
            self.assertEqual(ok["status"], "COMPLETE")
            self.assertEqual(ok["counts"]["resolved"], 1)

            link_path = base / "link.json"
            link_path.symlink_to(good_path)
            sym = load_and_resolve_dockuri_manifests([link_path])
            self.assertEqual(sym["status"], "INVALID")
            self.assertIn("REG-XREPO-IO", {f["code"] for f in sym["adapter_findings"]})

            big = load_and_resolve_dockuri_manifests([good_path], max_file_bytes=16)
            self.assertEqual(big["status"], "INVALID")
            self.assertIn("REG-XREPO-LIMIT", {f["code"] for f in big["adapter_findings"]})

            dup_path = base / "dup.json"
            dup_path.write_text('{"schema": "x", "schema": "y"}', encoding="utf-8")
            dup = load_and_resolve_dockuri_manifests([dup_path])
            self.assertEqual(dup["status"], "INVALID")
            self.assertIn("REG-XREPO-IO", {f["code"] for f in dup["adapter_findings"]})

    def test_compare_resolver_outputs_parity_pass_diff_and_authority_violation(self) -> None:
        manifest = _dockuri_manifest(
            "wellmanifest-urg",
            "wellmanifest/urg",
            [_dockuri_op("read_evidence_gaps", "wellmanifest-urg", effects=["pure"])],
        )
        reg = resolve_dockuri_manifests_via_registry(
            [manifest], required_operations=["read_evidence_gaps", "missing_op"]
        )
        urp = {
            "operations": [
                {
                    "id": "read_evidence_gaps",
                    "uri": "proc://wellmanifest-urg/read-evidence-gaps/v1",
                    "effects": ["pure"],
                    "urns": {
                        "logic_urn": "urn:wellmanifest:logic:wellmanifest-urg:read-evidence-gaps:v1",
                        "input_schema_urn": "urn:wellmanifest:schema:wellmanifest-urg:read-evidence-gaps:input:v1",
                        "output_schema_urn": "urn:wellmanifest:schema:wellmanifest-urg:read-evidence-gaps:output:v1",
                    },
                }
            ],
            "unresolved_logical_names": ["missing_op"],
            "logical_name_collisions": {},
            "authority": False,
            "auto_import": False,
            "execution_allowed": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        }
        pass_rep = compare_resolver_outputs(reg, urp)
        self.assertEqual(pass_rep["schema"], PARITY_REPORT_SCHEMA)
        self.assertEqual(pass_rep["status"], "PARITY_PASS")
        self.assertEqual(pass_rep["matched_uris"], ["proc://wellmanifest-urg/read-evidence-gaps/v1"])
        self.assertFalse(pass_rep["end_to_end_verified"])

        # URN, effect, gap, and collision policy diffs.
        urp_diff = copy.deepcopy(urp)
        urp_diff["operations"][0]["urns"]["logic_urn"] = "urn:wellmanifest:logic:other:v1"
        urp_diff["operations"][0]["effects"] = ["read"]
        urp_diff["unresolved_logical_names"] = ["other_gap"]
        urp_diff["logical_name_collisions"] = {
            "shared_name": ["proc://a/shared-name/v1", "proc://b/shared-name/v1"]
        }
        diff_rep = compare_resolver_outputs(reg, urp_diff)
        self.assertEqual(diff_rep["status"], "PARITY_DIFF")
        self.assertEqual(len(diff_rep["urn_mismatches"]), 1)
        self.assertEqual(len(diff_rep["effect_mismatches"]), 1)
        self.assertEqual(diff_rep["gap_parity"]["registry_only"], ["missing_op"])
        self.assertEqual(diff_rep["gap_parity"]["uriprocess_only"], ["other_gap"])
        self.assertEqual(diff_rep["collision_policy_diff"][0]["logical_name"], "shared_name")

        # Authority violation when uriprocess omits production_gate=HOLD or enables execution.
        urp_auth = copy.deepcopy(urp)
        urp_auth["execution_allowed"] = True
        urp_auth["production_gate"] = "OPEN"
        auth_rep = compare_resolver_outputs(reg, urp_auth)
        self.assertEqual(auth_rep["status"], "AUTHORITY_VIOLATION")
        self.assertIn("uriprocess_authority_boundary_violation", auth_rep["authority_findings"])

    def test_bare_mode_remains_fail_closed_and_explicit_aliases_disambiguate_collision(self) -> None:
        report_manifest = _dockuri_manifest(
            "wellmanifest-report",
            "https://github.com/wellmanifest/report",
            [
                _dockuri_op(
                    "validate_return_package",
                    "wellmanifest-report",
                    effects=["pure"],
                    uri="proc://wellmanifest-report/validate-return-package/v1",
                )
            ],
        )
        attest_manifest = _dockuri_manifest(
            "wellmanifest-validation-attestation",
            "https://github.com/wellmanifest/validation-attestation",
            [
                _dockuri_op(
                    "validate_return_package",
                    "wellmanifest-validation-attestation",
                    effects=["pure"],
                    uri="proc://wellmanifest-validation-attestation/validate-return-package/v1",
                )
            ],
        )
        manifests = [report_manifest, attest_manifest]
        rep_uri = "proc://wellmanifest-report/validate-return-package/v1"
        att_uri = "proc://wellmanifest-validation-attestation/validate-return-package/v1"

        # Simulated uriprocess resolver output with logical_name_collisions.
        urp = {
            "operations": [
                {
                    "id": "validate_return_package",
                    "uri": rep_uri,
                    "effects": ["pure"],
                    "urns": {
                        "logic_urn": "urn:wellmanifest:logic:wellmanifest-report:validate-return-package:v1",
                        "input_schema_urn": "urn:wellmanifest:schema:wellmanifest-report:validate-return-package:input:v1",
                        "output_schema_urn": "urn:wellmanifest:schema:wellmanifest-report:validate-return-package:output:v1",
                    },
                },
                {
                    "id": "validate_return_package",
                    "uri": att_uri,
                    "effects": ["pure"],
                    "urns": {
                        "logic_urn": "urn:wellmanifest:logic:wellmanifest-validation-attestation:validate-return-package:v1",
                        "input_schema_urn": "urn:wellmanifest:schema:wellmanifest-validation-attestation:validate-return-package:input:v1",
                        "output_schema_urn": "urn:wellmanifest:schema:wellmanifest-validation-attestation:validate-return-package:output:v1",
                    },
                },
            ],
            "unresolved_logical_names": [],
            "logical_name_collisions": {
                "validate_return_package": [rep_uri, att_uri],
            },
            "authority": False,
            "auto_import": False,
            "execution_allowed": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        }

        # Default bare mode without aliases stays fail-closed CONFLICT -> PARITY_DIFF.
        bare_reg = resolve_dockuri_manifests_via_registry(manifests)
        self.assertEqual(bare_reg["status"], "CONFLICT")
        self.assertEqual(bare_reg["namespace_mode"], "bare")
        bare_parity = compare_resolver_outputs(bare_reg, urp)
        self.assertEqual(bare_parity["status"], "PARITY_DIFF")
        self.assertEqual(len(bare_parity["collision_policy_diff"]), 1)
        self.assertEqual(bare_parity["collision_policy_diff"][0]["logical_name"], "validate_return_package")
        self.assertEqual(bare_parity["disambiguated_collisions"], [])

        # Explicit contract aliases resolve both URIs cleanly -> PARITY_PASS.
        aliases = {
            rep_uri: "report_validate_return_package",
            att_uri: "attestation_validate_return_package",
        }
        aliased_reg = resolve_dockuri_manifests_via_registry(
            manifests, logical_name_aliases=aliases
        )
        self.assertEqual(aliased_reg["status"], "COMPLETE")
        self.assertEqual(aliased_reg["counts"]["resolved"], 2)
        self.assertEqual(aliased_reg["counts"]["conflicts"], 0)
        self.assertEqual(aliased_reg["applied_aliases"], aliases)
        self.assertEqual(aliased_reg["unused_aliases"], [])

        aliased_parity = compare_resolver_outputs(aliased_reg, urp)
        self.assertEqual(aliased_parity["status"], "PARITY_PASS")
        self.assertEqual(aliased_parity["matched_uris"], sorted([rep_uri, att_uri]))
        self.assertEqual(aliased_parity["collision_policy_diff"], [])
        self.assertEqual(
            aliased_parity["disambiguated_collisions"],
            [
                {
                    "logical_name": "validate_return_package",
                    "uriprocess_collision_uris": [rep_uri, att_uri],
                    "registry_status": "RESOLVED_DISAMBIGUATED",
                    "registry_logical_names_by_uri": aliases,
                }
            ],
        )

    def test_app_qualified_namespace_mode_and_ambiguous_bare_required_op_fails_closed(self) -> None:
        report_manifest = _dockuri_manifest(
            "wellmanifest-report",
            "https://github.com/wellmanifest/report",
            [
                _dockuri_op("validate_return_package", "wellmanifest-report"),
                _dockuri_op("validate_report_v2", "wellmanifest-report"),
            ],
        )
        attest_manifest = _dockuri_manifest(
            "wellmanifest-validation-attestation",
            "https://github.com/wellmanifest/validation-attestation",
            [_dockuri_op("validate_return_package", "wellmanifest-validation-attestation")],
        )
        manifests = [report_manifest, attest_manifest]

        # App-qualified resolves all 3 cleanly; unambiguous bare required op passes.
        ok = resolve_dockuri_manifests_via_registry(
            manifests,
            namespace_mode="app_qualified",
            required_operations=["validate_report_v2"],
        )
        self.assertEqual(ok["status"], "COMPLETE")
        self.assertEqual(ok["counts"]["resolved"], 3)
        names = {item["logical_name"] for item in ok["results"]}
        self.assertEqual(
            names,
            {
                "wellmanifest-report:validate_return_package",
                "wellmanifest-report:validate_report_v2",
                "wellmanifest-validation-attestation:validate_return_package",
            },
        )

        # Explicitly qualified required operations pass.
        ok_qual = resolve_dockuri_manifests_via_registry(
            manifests,
            namespace_mode="app_qualified",
            required_operations=[
                "wellmanifest-report:validate_return_package",
                "wellmanifest-validation-attestation:validate_return_package",
            ],
        )
        self.assertEqual(ok_qual["status"], "COMPLETE")

        # Ambiguous bare required operation fails closed as CONFLICT.
        ambig = resolve_dockuri_manifests_via_registry(
            manifests,
            namespace_mode="app_qualified",
            required_operations=["validate_return_package"],
        )
        self.assertEqual(ambig["status"], "CONFLICT")
        self.assertTrue(
            any(c["key"] == "validate_return_package" for c in ambig["conflicts"])
        )

    def test_invalid_namespace_mode_and_conflicting_or_malformed_aliases_rejected(self) -> None:
        manifest = _dockuri_manifest("a", "owner/a", [_dockuri_op("op_a", "a")])
        bad_mode = resolve_dockuri_manifests_via_registry([manifest], namespace_mode="auto")
        self.assertEqual(bad_mode["status"], "INVALID")
        self.assertIn("REG-XREPO-SHAPE", {f["code"] for f in bad_mode["adapter_findings"]})

        dup_target = resolve_dockuri_manifests_via_registry(
            [manifest],
            logical_name_aliases={
                "proc://a/op-one/v1": "same_alias",
                "proc://b/op-two/v1": "same_alias",
            },
        )
        self.assertEqual(dup_target["status"], "CONFLICT")
        self.assertIn("REG-XREPO-CONFLICT", {f["code"] for f in dup_target["adapter_findings"]})

        http_key = resolve_dockuri_manifests_via_registry(
            [manifest],
            logical_name_aliases={"https://example.com/op": "web_op"},
        )
        self.assertEqual(http_key["status"], "INVALID")
        self.assertIn("REG-XREPO-HTTP", {f["code"] for f in http_key["adapter_findings"]})

        empty_target = resolve_dockuri_manifests_via_registry(
            [manifest],
            logical_name_aliases={"proc://a/op-a/v1": "   "},
        )
        self.assertEqual(empty_target["status"], "INVALID")
        self.assertIn("REG-XREPO-SHAPE", {f["code"] for f in empty_target["adapter_findings"]})

        unused = resolve_dockuri_manifests_via_registry(
            [manifest],
            logical_name_aliases={"proc://other/missing-op/v1": "unused_alias"},
        )
        self.assertEqual(unused["status"], "COMPLETE")
        self.assertEqual(unused["applied_aliases"], {})
        self.assertEqual(unused["unused_aliases"], ["proc://other/missing-op/v1"])


if __name__ == "__main__":
    unittest.main()
