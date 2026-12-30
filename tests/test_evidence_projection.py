# SPDX-License-Identifier: Apache-2.0
"""Contract tests for wellmanifest_registry.evidence_projection."""

from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path
from typing import Any

from wellmanifest_registry.cross_repo import RESOLVER_SCHEMA, resolve_dockuri_manifests_via_registry
from wellmanifest_registry.evidence_projection import (
    AUTHORITY,
    EVIDENCE_PROJECTION_SCHEMA,
    TARGET_EVIDENCE_VIEW_SCHEMA,
    CatalogEvidenceProjectionError,
    project_resolution_to_evidence_metadata,
)

_REV = "a" * 40
_OBSERVED_AT = "2026-12-30T09:40:00Z"


def _repo_dockuri_manifest() -> dict[str, Any]:
    path = Path(__file__).resolve().parents[1] / "operations" / "dockuri.json"
    return json.loads(path.read_text(encoding="utf-8"))


def _resolution_envelope(results: list[dict[str, Any]], **overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "schema": RESOLVER_SCHEMA,
        "status": "PARTIAL_WITH_GAPS",
        "results": results,
        "authority": AUTHORITY,
        "grants_execution_authority": False,
        "auto_import": False,
    }
    body.update(overrides)
    return body


class CatalogEvidenceProjectionTests(unittest.TestCase):
    def _assert_code(self, expected: str, fn: Any) -> None:
        with self.assertRaises(CatalogEvidenceProjectionError) as ctx:
            fn()
        self.assertEqual(ctx.exception.code, expected)

    def test_projects_live_registry_dockuri_manifest_deterministically(self) -> None:
        resolution = resolve_dockuri_manifests_via_registry([_repo_dockuri_manifest()])
        self.assertEqual(resolution["status"], "COMPLETE")

        first = project_resolution_to_evidence_metadata(
            resolution,
            scope="catalog:wellmanifest/registry",
            observed_at=_OBSERVED_AT,
        )
        second = project_resolution_to_evidence_metadata(
            resolution,
            scope="catalog:wellmanifest/registry",
            observed_at=_OBSERVED_AT,
        )
        self.assertEqual(first, second)
        self.assertEqual(first["schema"], EVIDENCE_PROJECTION_SCHEMA)
        self.assertEqual(first["target_schema"], TARGET_EVIDENCE_VIEW_SCHEMA)
        self.assertEqual(first["source_resolution_status"], "COMPLETE")
        self.assertEqual(first["authority"], AUTHORITY)
        self.assertIs(first["grants_execution_authority"], False)
        self.assertIs(first["execution_allowed"], False)
        self.assertIs(first["auto_import"], False)
        self.assertIs(first["acceptance_granted"], False)
        self.assertEqual(first["production_gate"], "HOLD")
        self.assertGreater(first["record_count"], 0)
        self.assertEqual(first["declared_count"], first["record_count"])
        self.assertEqual(first["unknown_count"], 0)
        for rec in first["records"]:
            self.assertEqual(rec["source_identity"], "wellmanifest/registry")
            self.assertTrue(rec["uri_namespace"].startswith("proc://"))
            self.assertTrue(rec["evidence_digest"].startswith("sha256:"))
            self.assertTrue(rec["observed_revision"].startswith("sha256:"))
            self.assertEqual(rec["qualification_state"], "declared")
            self.assertEqual(rec["missing_capabilities"], [])
            self.assertEqual(rec["observed_at"], _OBSERVED_AT)
            self.assertEqual(rec["authority"], AUTHORITY)
            self.assertIs(rec["grants_execution_authority"], False)
            self.assertIs(rec["acceptance_granted"], False)

        unsigned = {k: v for k, v in first.items() if k != "projection_digest"}
        expected_digest = (
            "sha256:"
            + hashlib.sha256(
                json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
        )
        self.assertEqual(first["projection_digest"], expected_digest)

        with_gap = project_resolution_to_evidence_metadata(
            resolution,
            scope="catalog:wellmanifest/registry",
            observed_revision=_REV,
            include_runtime_observation_gap=True,
        )
        self.assertTrue(
            all(rec["missing_capabilities"] == ["runtime_observation"] for rec in with_gap["records"])
        )
        self.assertTrue(all(rec["observed_revision"] == _REV for rec in with_gap["records"]))

    def test_downgrades_unresolved_conflict_and_invalid_items(self) -> None:
        env = _resolution_envelope(
            [
                {"logical_name": "missing_op", "status": "GAP_UNRESOLVED"},
                {
                    "logical_name": "dup:op",
                    "status": "CONFLICT",
                    "repository": "wellmanifest/report",
                    "process_urn": "proc://wellmanifest-report/dup/v1",
                },
                {"logical_name": "bad_op", "status": "INVALID"},
            ]
        )
        proj = project_resolution_to_evidence_metadata(
            env,
            scope="catalog:audit",
            observed_revision=_REV,
            include_runtime_observation_gap=True,
        )
        self.assertEqual(proj["record_count"], 3)
        self.assertEqual(proj["declared_count"], 0)
        self.assertEqual(proj["unknown_count"], 3)
        by_ns = {rec["uri_namespace"]: rec for rec in proj["records"]}
        self.assertEqual(
            by_ns["urn:wellmanifest-registry:unresolved:missing_op"]["missing_capabilities"],
            ["gap_unresolved", "runtime_observation"],
        )
        self.assertEqual(
            by_ns["proc://wellmanifest-report/dup/v1"]["missing_capabilities"],
            ["binding_conflict", "runtime_observation"],
        )
        self.assertEqual(
            by_ns["urn:wellmanifest-registry:unresolved:bad_op"]["missing_capabilities"],
            ["binding_invalid", "runtime_observation"],
        )

    def test_rejects_overclaims_authority_escalation_and_hygiene_violations(self) -> None:
        valid = _resolution_envelope([])
        for overclaim in ("source_tested", "native_tested", "independent_acceptance"):
            self._assert_code(
                "catalog_state_overclaim_forbidden",
                lambda s=overclaim: project_resolution_to_evidence_metadata(
                    valid, scope="catalog:audit", catalog_state=s
                ),
            )
        self._assert_code(
            "catalog_state_invalid",
            lambda: project_resolution_to_evidence_metadata(
                valid, scope="catalog:audit", catalog_state="mystery"
            ),
        )
        self._assert_code(
            "resolution_not_mapping",
            lambda: project_resolution_to_evidence_metadata(
                ["bad"], scope="catalog:audit"  # type: ignore[arg-type]
            ),
        )
        self._assert_code(
            "invalid_resolution_schema",
            lambda: project_resolution_to_evidence_metadata(
                _resolution_envelope([], schema="other/v1"), scope="catalog:audit"
            ),
        )
        for field, bad_val in (
            ("authority", "admin"),
            ("grants_execution_authority", True),
            ("auto_import", True),
        ):
            self._assert_code(
                "authority_escalation_forbidden",
                lambda f=field, v=bad_val: project_resolution_to_evidence_metadata(
                    _resolution_envelope([], **{f: v}), scope="catalog:audit"
                ),
            )
        self._assert_code(
            "invalid_revision",
            lambda: project_resolution_to_evidence_metadata(
                valid, scope="catalog:audit", observed_revision="short"
            ),
        )
        self._assert_code(
            "invalid_observed_at",
            lambda: project_resolution_to_evidence_metadata(
                valid, scope="catalog:audit", observed_at="2026-12-30T09:00:00+01:00"
            ),
        )
        for unsafe in (
            "/h" + "ome/alice/private.json",
            "s" + "k-" + ("C" * 24),
            "bad\nline",
        ):
            self._assert_code(
                "hygiene_violation",
                lambda u=unsafe: project_resolution_to_evidence_metadata(
                    valid, scope=u
                ),
            )
            self._assert_code(
                "hygiene_violation",
                lambda u=unsafe: project_resolution_to_evidence_metadata(
                    _resolution_envelope([{"logical_name": u, "status": "GAP_UNRESOLVED"}]),
                    scope="catalog:audit",
                ),
            )

    def test_module_stays_read_only(self) -> None:
        src_path = (
            Path(__file__).resolve().parents[1]
            / "src"
            / "wellmanifest_registry"
            / "evidence_projection.py"
        )
        source = src_path.read_text(encoding="utf-8")
        for forbidden in ("open(", "subprocess", "sqlite3", "requests.", "shutil."):
            self.assertNotIn(forbidden, source)


if __name__ == "__main__":
    unittest.main()
