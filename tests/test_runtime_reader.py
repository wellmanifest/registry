"""Tests for fail-closed Phase 2 Python runtime reader and CLI verify/read."""

from __future__ import annotations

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

from wellmanifest_registry import RegistryError, load_projection, verify_projection  # noqa: E402
from wellmanifest_registry.cli import main as cli_main  # noqa: E402


class RuntimeReaderTest(unittest.TestCase):
    def test_load_and_cli_verify_read_on_example_projection(self):
        proj_path = ROOT / "examples/generated/poa-registry.json"
        ex_root = ROOT / "examples"

        proj = load_projection(
            proj_path,
            root=ex_root,
            expected_target_schema="wellmanifest.poa/registry/v1",
        )
        self.assertEqual("POA_MENU_V1", proj.projection_id)
        self.assertEqual(1, proj.entry_count)
        self.assertEqual("catalog_only_no_execution_grant", proj.authority)
        self.assertFalse(proj.grants_execution_authority)
        self.assertEqual(["poa:paxlet-verify"], proj.ids())
        self.assertEqual(["proc://dockuri/paxlet/verify/v1"], proj.uris())

        by_id = proj.by_id("poa:paxlet-verify")
        self.assertIsNotNone(by_id)
        by_id["id"] = "mutated-local-copy"
        self.assertEqual(["poa:paxlet-verify"], proj.ids())

        self.assertEqual(1, len(proj.filter_effects({"pure", "read"})))
        self.assertEqual(0, len(proj.filter_effects({"write"})))

        self.assertEqual(0, cli_main(["verify", str(proj_path), "--root", str(ex_root)]))
        self.assertEqual(
            0,
            cli_main(["read", str(proj_path), "--root", str(ex_root), "--uri", "proc://dockuri/paxlet/verify/v1"]),
        )
        self.assertEqual(
            1,
            cli_main(["read", str(proj_path), "--root", str(ex_root), "--id", "missing-id"]),
        )

    def test_fail_closed_on_tampered_projection_sidecar_extra_spec_auth_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            ex_dir = Path(tmp) / "examples"
            shutil.copytree(ROOT / "examples", ex_dir)
            shutil.rmtree(ex_dir / "invalid", ignore_errors=True)
            proj_path = ex_dir / "generated/poa-registry.json"

            # Valid baseline
            summary = verify_projection(proj_path, root=ex_dir)["summary"]
            self.assertEqual("REGISTRY-RUNTIME-PASS", summary["status"])

            # Wrong expected target schema -> REG-SPEC-002
            with self.assertRaisesRegex(RegistryError, "REG-SPEC-002"):
                load_projection(proj_path, root=ex_dir, expected_target_schema="wrong/schema/v1")

            # Tampered .toon extra artifact -> REG-DRIFT-001
            toon_path = ex_dir / "generated/poa-registry.toon"
            orig_toon = toon_path.read_bytes()
            toon_path.write_bytes(orig_toon + b"\n")
            with self.assertRaisesRegex(RegistryError, "REG-DRIFT-001"):
                load_projection(proj_path, root=ex_dir)
            toon_path.write_bytes(orig_toon)

            # Tampered source spec -> REG-DRIFT-001
            spec_path = ex_dir / "ecosystem.registry.policy"
            orig_spec = spec_path.read_bytes()
            spec_path.write_bytes(orig_spec + b"\n")
            with self.assertRaisesRegex(RegistryError, "REG-DRIFT-001"):
                load_projection(proj_path, root=ex_dir)
            spec_path.write_bytes(orig_spec)

            # Tampered projection bytes -> REG-DRIFT-001
            orig_proj = proj_path.read_bytes()
            proj_path.write_bytes(orig_proj + b"\n")
            with self.assertRaisesRegex(RegistryError, "REG-DRIFT-001"):
                load_projection(proj_path, root=ex_dir)
            proj_path.write_bytes(orig_proj)

            # Tampered grants_execution_authority -> REG-AUTH-001
            doc = json.loads(orig_proj.decode("utf-8"))
            doc["grants_execution_authority"] = True
            proj_path.write_text(json.dumps(doc), encoding="utf-8")
            with self.assertRaisesRegex(RegistryError, "REG-AUTH-001"):
                load_projection(proj_path, root=ex_dir)
            proj_path.write_bytes(orig_proj)

            # Symlinked projection refused -> REG-SEC-001
            sym_proj = ex_dir / "generated/sym-poa.json"
            os.symlink(proj_path, sym_proj)
            with self.assertRaisesRegex(RegistryError, "REG-SEC-001"):
                load_projection(sym_proj, root=ex_dir)


if __name__ == "__main__":
    unittest.main()
