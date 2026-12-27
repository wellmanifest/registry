"""Tests for dynamic Policy DSL v1.1 registry evaluation, workspace-ci discovery, and live resolution."""

from __future__ import annotations

from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "standard"))

import registry_check as S1  # noqa: E402
from wellmanifest_registry import (  # noqa: E402
    RegistryError,
    load_projection,
    resolve_projection,
    resolve_projection_report,
    verify_projection,
)
from wellmanifest_registry.cli import main as cli_main  # noqa: E402
from wellmanifest_registry.emitter import run_registry_pipeline  # noqa: E402
from wellmanifest_registry.parser import compile_registry_spec  # noqa: E402


def _write_repo_git(repo_dir: Path, required_checks: list[str] | None = None, workflows: dict[str, str] | None = None) -> None:
    (repo_dir / ".git").mkdir(parents=True, exist_ok=True)
    if required_checks is not None:
        gov = repo_dir / ".governance"
        gov.mkdir(parents=True, exist_ok=True)
        (gov / "required-checks.json").write_text(
            json.dumps(
                {
                    "schema": "new-project.required-checks/v1",
                    "version": 1,
                    "requiredChecks": [{"name": name} for name in required_checks],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    if workflows:
        wf_dir = repo_dir / ".github" / "workflows"
        wf_dir.mkdir(parents=True, exist_ok=True)
        for fname, content in workflows.items():
            (wf_dir / fname).write_text(content, encoding="utf-8")


class DynamicRegistryTest(unittest.TestCase):
    def test_profile_defaults_apply_profile_and_unknown_profile_rejection(self) -> None:
        valid_spec = (
            'DOCUMENT PROF_TEST\nVERSION 1\nMODE STRICT\n'
            'DEFAULTS BASE\n  SCHEDULED_SCAN = TRUE\n  ALLOWED_BASE_BRANCHES = ["main"]\nEND\n'
            'PROFILE ONEDEV\n  REQUIRED_CHECKS = ["onedev/local-verify"]\nEND\n'
            'SOURCE S1\n  KIND = "fleet-policy"\n  ADAPTER = "workspace-ci@v1"\n  ROOTS = ["ws"]\nEND\n'
            'PROJECTION P1\n  SCHEMA = "wellmanifest.registry/fleet-policy/v1"\n  OUTPUT = "out/p1.json"\nEND\n'
            'RULE R1\nWHEN ENTRY.ID != ""\nDO APPLY_PROFILE ONEDEV\nDO SET POLICY_SOURCE = "prof"\nDO INCLUDE TARGET = P1\n'
            'ASSERT ALL_HAVE(P1, ["required_checks", "allowed_base_branches", "policy_source"])\n'
        )
        compiled = compile_registry_spec(valid_spec)
        self.assertEqual(1, len(compiled["profiles"]))
        self.assertEqual(1, len(compiled["defaults"]))

        bad_spec = valid_spec.replace("DO APPLY_PROFILE ONEDEV", "DO APPLY_PROFILE NO_SUCH_PROFILE")
        with self.assertRaisesRegex(RegistryError, "REG-SPEC-002"):
            compile_registry_spec(bad_spec)

    def test_workspace_ci_resolve_cache_hit_and_auto_rebuild_on_new_repo_or_ttl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "onedev").mkdir(parents=True, exist_ok=True)
            (root / "onedev/repositories.toml").write_text(
                '[pull_request_verification]\n[[pull_request_verification.account_groups]]\nname = "local"\nowners = ["semcod"]\n',
                encoding="utf-8",
            )
            _write_repo_git(
                root / "ws/wellmanifest/sample",
                workflows={
                    "ci.yml": "name: ci\non:\n  pull_request:\njobs:\n  lint:\n    name: governance / enforce\n    runs-on: ubuntu-latest\n"
                },
            )
            spec = root / "fleet.registry.policy"
            spec.write_text(
                'DOCUMENT LIVE_FLEET\nVERSION 1\nMODE STRICT\n'
                'PROFILE ONEDEV_LOCAL\n  ALLOWED_BASE_BRANCHES = ["main"]\n  REQUIRED_CHECKS = ["onedev/local-verify"]\n  SCHEDULED_SCAN = TRUE\nEND\n'
                'PROFILE WORKFLOW_CI\n  ALLOWED_BASE_BRANCHES = ["main"]\n  SCHEDULED_SCAN = TRUE\nEND\n'
                'SOURCE WS\n  KIND = "fleet-policy"\n  ADAPTER = "workspace-ci@v1"\n  ROOTS = ["ws"]\n  ONEDEV_CONFIG = "onedev/repositories.toml"\nEND\n'
                'PROJECTION FLEET_V1\n  SCHEMA = "wellmanifest.registry/fleet-policy/v1"\n  FORMAT = "repo-json@1"\n  OUTPUT = "generated/fleet.json"\n  REFRESH = "on-source-change"\n  TTL = "PT60S"\n  SORT_BY = ["id"]\nEND\n'
                'RULE SEC TYPE FORBIDDEN\nWHEN ENTRY.HAS_SECRET_LITERAL = TRUE OR ENTRY.IS_SYMLINK = TRUE\nFORBID INCLUDE TARGET = FLEET_V1\n'
                'RULE R_OD\nWHEN ENTRY.IS_SYMLINK = FALSE AND ENTRY.HAS_SECRET_LITERAL = FALSE AND ENTRY.HAS_ONEDEV = TRUE\nDO APPLY_PROFILE ONEDEV_LOCAL\nDO SET POLICY_SOURCE = "onedev-group"\nDO INCLUDE TARGET = FLEET_V1\n'
                'RULE R_WF\nWHEN ENTRY.IS_SYMLINK = FALSE AND ENTRY.HAS_SECRET_LITERAL = FALSE AND ENTRY.HAS_ONEDEV = FALSE AND ENTRY.HAS_WORKFLOWS = TRUE\nDO APPLY_PROFILE WORKFLOW_CI\nDO SET REQUIRED_CHECKS = ENTRY.WORKFLOW_JOBS\nDO SET POLICY_SOURCE = "workflow-jobs"\nDO INCLUDE TARGET = FLEET_V1\n'
                'ASSERT UNIQUE(FLEET_V1, "id")\n'
                'ASSERT ALL_HAVE(FLEET_V1, ["id", "required_checks", "policy_source"])\n',
                encoding="utf-8",
            )

            # First resolve builds projection
            first = resolve_projection_report(spec, root=root, check_ttl=True)
            self.assertFalse(first["summary"]["cacheHit"])
            self.assertTrue(first["summary"]["rebuilt"])
            self.assertEqual(["wellmanifest/sample"], first["projection"].ids())
            self.assertEqual(["governance / enforce"], first["projection"].by_id("wellmanifest/sample")["required_checks"])

            # Second resolve without changes is a zero-write cache hit
            second = resolve_projection_report(spec, root=root, check_ttl=True)
            self.assertTrue(second["summary"]["cacheHit"])
            self.assertFalse(second["summary"]["rebuilt"])

            # Adding semcod/gitev dynamically triggers rebuild and derives OneDev policy
            _write_repo_git(root / "ws/semcod/gitev", required_checks=["governance / enforce"])
            third = resolve_projection_report(spec, root=root, check_ttl=True)
            self.assertFalse(third["summary"]["cacheHit"])
            self.assertTrue(third["summary"]["rebuilt"])
            self.assertEqual(["semcod/gitev", "wellmanifest/sample"], third["projection"].ids())
            self.assertEqual(["onedev/local-verify"], third["projection"].by_id("semcod/gitev")["required_checks"])

            # S1 checker and runtime --check-sources pass on freshly rebuilt artifacts
            self.assertEqual([], S1.check_repository(root, require_present=True))
            verified = verify_projection(root / "generated/fleet.json", root=root, check_sources=True, check_ttl=True)
            self.assertGreaterEqual(verified["summary"]["verifiedSources"], 4)

            # Mutating tracked source breaks --check-sources fail-closed with REG-DRIFT-001
            decl = root / "ws/semcod/gitev/.governance/required-checks.json"
            orig = decl.read_bytes()
            decl.write_bytes(orig + b"\n")
            with self.assertRaisesRegex(RegistryError, "REG-DRIFT-001"):
                load_projection(root / "generated/fleet.json", root=root, check_sources=True)
            self.assertTrue(any(f["code"] == "REG-DRIFT-001" for f in S1.check_repository(root, require_present=True)))
            decl.write_bytes(orig)

            # Expired TTL fails check_ttl=True and causes resolve_projection_report to rebuild
            future_now = time.time() + 120.0
            with self.assertRaisesRegex(RegistryError, "REG-DRIFT-001"):
                load_projection(root / "generated/fleet.json", root=root, check_ttl=True, now=future_now)
            rebuilt_ttl = resolve_projection_report(spec, root=root, check_ttl=True, now=future_now)
            self.assertTrue(rebuilt_ttl["summary"]["rebuilt"])

            # CLI resolve subcommand succeeds
            self.assertEqual(0, cli_main(["resolve", str(spec), "--root", str(root), "--check-ttl"]))

    def test_live_resolution_enforces_declared_ttl_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_repo_git(root / "ws/org/sample", required_checks=["ci"])
            spec = root / "fleet.registry.policy"
            spec.write_text(
                'DOCUMENT LIVE\nVERSION 1\nMODE STRICT\n'
                'SOURCE WS\n  KIND = "fleet-policy"\n  ADAPTER = "workspace-ci@v1"\n  ROOTS = ["ws"]\nEND\n'
                'PROJECTION OUT\n  SCHEMA = "wellmanifest.registry/fleet-policy/v1"\n'
                '  OUTPUT = "out.json"\n  TTL = "PT1H"\nEND\n'
                'RULE MATCH\nWHEN ENTRY.ID != ""\nDO INCLUDE TARGET = OUT\n',
                encoding="utf-8",
            )
            out = root / "out.json"
            resolve_projection(spec, root=root)
            stamp = out.stat().st_mtime
            self.assertTrue(resolve_projection_report(spec, root=root, now=stamp + 3599)["summary"]["cacheHit"])
            self.assertFalse(resolve_projection_report(spec, root=root, now=stamp + 3600)["summary"]["cacheHit"])
            for via_cli in (False, True):
                expired = time.time() - 3700
                os.utime(out, (expired, expired))
                if via_cli:
                    with redirect_stdout(StringIO()) as buf:
                        self.assertEqual(0, cli_main(["resolve", str(spec), "--root", str(root)]))
                    self.assertTrue(json.loads(buf.getvalue())["rebuilt"])
                else:
                    resolve_projection(spec, root=root)
                self.assertGreater(out.stat().st_mtime, expired + 1)
            previous = out.read_bytes()
            spec.write_text(spec.read_text().replace("PT1H", "invalid"))
            with self.assertRaisesRegex(RegistryError, "REG-SPEC-002"):
                resolve_projection(spec, root=root, force=True)
            self.assertEqual(previous, out.read_bytes())

    def test_workspace_ci_rejects_symlinks_and_s1_scans_legacy_rules_dsl_alongside_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_repo_git(root / "ws/semcod/clean-repo", required_checks=["ci"])
            secret_target = root / "secret_dir"
            secret_target.mkdir(parents=True, exist_ok=True)
            os.symlink(secret_target, root / "ws/semcod/symlinked-repo")

            spec = root / "sec.registry.policy"
            spec.write_text(
                'DOCUMENT SEC\nVERSION 1\nMODE STRICT\n'
                'SOURCE WS\n  KIND = "fleet-policy"\n  ADAPTER = "workspace-ci@v1"\n  ROOTS = ["ws"]\nEND\n'
                'PROJECTION P1\n  SCHEMA = "wellmanifest.registry/fleet-policy/v1"\n  OUTPUT = "generated/p1.json"\nEND\n'
                'RULE SEC TYPE FORBIDDEN\nWHEN ENTRY.IS_SYMLINK = TRUE\nFORBID INCLUDE TARGET = P1\n'
                'RULE OK\nWHEN ENTRY.IS_SYMLINK = FALSE\nDO INCLUDE TARGET = P1\n',
                encoding="utf-8",
            )
            report = run_registry_pipeline(spec, root=root, write=True, check=False)
            self.assertEqual(1, report["projections"][0]["entry_count"])
            rejected = [row for row in report["explain"] if row["id"] == "semcod/symlinked-repo"]
            self.assertEqual(1, len(rejected))
            self.assertTrue(rejected[0]["rejected"])

            # S1 check must still scan *.rules.dsl even when *.registry.policy exists
            (root / "legacy.rules.dsl").write_text('TOKEN = "sk-abcdefghijklmnopqrstuvwxyz1234"\n', encoding="utf-8")
            findings = S1.check_repository(root, require_present=True)
            self.assertTrue(any(f["code"] == "REG-SEC-001" and f["path"] == "legacy.rules.dsl" for f in findings))

    def test_checked_in_dynamic_fleet_example_and_cli_check_sources(self) -> None:
        ex_root = ROOT / "examples"
        spec = ex_root / "dynamic-fleet.registry.policy"
        proj_path = ex_root / "generated/dynamic-fleet.json"
        self.assertEqual(0, cli_main(["check", str(spec), "--root", str(ex_root)]))
        self.assertEqual(0, cli_main(["verify", str(proj_path), "--root", str(ex_root), "--check-sources"]))
        proj = load_projection(proj_path, root=ex_root, check_sources=True)
        self.assertEqual(["semcod/gitev", "wellmanifest/sample"], proj.ids())
        self.assertEqual(["onedev/local-verify"], proj.by_id("semcod/gitev")["required_checks"])

    def test_validate_dynamic_artifacts_against_json_schemas_when_jsonschema_installed(self) -> None:
        try:
            import jsonschema  # type: ignore
        except ImportError:
            self.skipTest("jsonschema not installed")
        ex_root = ROOT / "examples"
        spec_ir = compile_registry_spec((ex_root / "dynamic-fleet.registry.policy").read_text(encoding="utf-8"))
        spec_schema = json.loads((ROOT / "schemas/registry-spec.schema.json").read_text(encoding="utf-8"))
        proj_schema = json.loads((ROOT / "schemas/registry-projection.schema.json").read_text(encoding="utf-8"))
        sidecar_schema = json.loads((ROOT / "schemas/registry-sidecar.schema.json").read_text(encoding="utf-8"))

        jsonschema.validate(spec_ir, spec_schema)
        jsonschema.validate(json.loads((ex_root / "generated/dynamic-fleet.json").read_text(encoding="utf-8")), proj_schema)
        jsonschema.validate(json.loads((ex_root / "generated/dynamic-fleet.json.meta.json").read_text(encoding="utf-8")), sidecar_schema)

    def test_resolve_scans_workspace_once_on_miss_and_hit(self) -> None:
        from unittest.mock import patch
        from wellmanifest_registry import adapters

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_repo_git(root / "ws/org/one", required_checks=["ci"])
            spec = root / "fleet.registry.policy"
            spec.write_text(
                'DOCUMENT ONCE\nVERSION 1\nMODE STRICT\n'
                'SOURCE WS\n  KIND = "fleet-policy"\n  ADAPTER = "workspace-ci@v1"\n  ROOTS = ["ws"]\nEND\n'
                'PROJECTION OUT\n  SCHEMA = "wellmanifest.registry/fleet-policy/v1"\n'
                '  OUTPUT = "generated/out.json"\n  REFRESH = "on-source-change"\n  TTL = "PT1H"\nEND\n'
                'RULE MATCH\nWHEN ENTRY.ID != ""\nDO INCLUDE TARGET = OUT\n',
                encoding="utf-8",
            )
            orig = adapters._discover_workspace_ci_repos
            calls = 0

            def counting(*args, **kwargs):
                nonlocal calls
                calls += 1
                return orig(*args, **kwargs)

            with patch.object(adapters, "_discover_workspace_ci_repos", side_effect=counting):
                cold = resolve_projection_report(spec, root=root, check_ttl=True)
                self.assertFalse(cold["summary"]["cacheHit"])
                self.assertEqual(1, calls)
                warm = resolve_projection_report(spec, root=root, check_ttl=True)
                self.assertTrue(warm["summary"]["cacheHit"])
                self.assertEqual(2, calls)

    def test_onedev_config_missing_fails_closed_and_respects_excludes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_repo_git(root / "ws/semcod/included", required_checks=["ci"])
            _write_repo_git(root / "ws/semcod/excluded", required_checks=["ci"])
            spec = root / "fleet.registry.policy"
            spec.write_text(
                'DOCUMENT OD\nVERSION 1\nMODE STRICT\n'
                'SOURCE WS\n  KIND = "fleet-policy"\n  ADAPTER = "workspace-ci@v1"\n'
                '  ROOTS = ["ws"]\n  ONEDEV_CONFIG = "onedev/repositories.toml"\nEND\n'
                'PROJECTION OUT\n  SCHEMA = "wellmanifest.registry/fleet-policy/v1"\n  OUTPUT = "out.json"\nEND\n'
                'RULE MATCH\nWHEN ENTRY.ID != ""\nDO INCLUDE TARGET = OUT\n',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(RegistryError, "REG-DRIFT-001"):
                run_registry_pipeline(spec, root=root, write=False)

            (root / "onedev").mkdir(parents=True, exist_ok=True)
            (root / "onedev/repositories.toml").write_text(
                '[pull_request_verification]\n'
                '[[pull_request_verification.account_groups]]\n'
                'name = "local"\nowners = ["semcod"]\nexclude = ["semcod/excluded"]\n',
                encoding="utf-8",
            )
            proj = resolve_projection(spec, root=root)
            self.assertTrue(proj.by_id("semcod/included")["has_onedev"])
            self.assertFalse(proj.by_id("semcod/excluded")["has_onedev"])

    def test_extract_workflow_pr_checks_ignores_branch_named_pull_request(self) -> None:
        from wellmanifest_registry.adapters import _extract_workflow_pr_checks

        push_only = (
            "name: push\non:\n  push:\n    branches: [pull_request]\n"
            "jobs:\n  build:\n    runs-on: ubuntu-latest\n"
        )
        self.assertEqual([], _extract_workflow_pr_checks(push_only, frozenset()))
        inline_list = (
            "name: ci\non: [push, pull_request]\n"
            "jobs:\n  test:\n    name: unit\n    runs-on: ubuntu-latest\n"
        )
        self.assertEqual(["unit"], _extract_workflow_pr_checks(inline_list, frozenset()))

    def test_parser_validates_all_declared_block_field_types(self) -> None:
        for bad_line in (
            "ENABLED : BOOLEAN = 1",
            "RATIO : NUMBER = \"1.5\"",
            "LABEL : STRING = 42",
            "OWNERS : LIST = \"a\"",
        ):
            with self.subTest(bad_line=bad_line):
                spec = (
                    "DOCUMENT TYPED\nVERSION 1\nMODE STRICT\n"
                    f"SOURCE S1\n  KIND = \"fleet-policy\"\n  ADAPTER = \"workspace-ci@v1\"\n  {bad_line}\nEND\n"
                    "PROJECTION P1\n  SCHEMA = \"wellmanifest.registry/fleet-policy/v1\"\n  OUTPUT = \"out.json\"\nEND\n"
                )
                with self.assertRaisesRegex(RegistryError, "REG-SPEC-002"):
                    compile_registry_spec(spec)
        ok_spec = (
            "DOCUMENT TYPED_OK\nVERSION 1\nMODE STRICT\n"
            "SOURCE S1\n  KIND = \"fleet-policy\"\n  ADAPTER = \"workspace-ci@v1\"\n"
            "  ENABLED : BOOLEAN = TRUE\n  RATIO : NUMBER = 1.5\n"
            "  LABEL : STRING = \"ok\"\n  OWNERS : LIST = [\"semcod\"]\nEND\n"
            "PROJECTION P1\n  SCHEMA = \"wellmanifest.registry/fleet-policy/v1\"\n  OUTPUT = \"out.json\"\nEND\n"
        )
        self.assertEqual("wellmanifest.registry/spec/v1", compile_registry_spec(ok_spec)["schema"])


if __name__ == "__main__":
    unittest.main()
