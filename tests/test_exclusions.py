"""Tests for typed, secret-free per-entry exclusion sidecars."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from wellmanifest_registry.cli import main as cli_main  # noqa: E402
from wellmanifest_registry.emitter import run_registry_pipeline  # noqa: E402
from wellmanifest_registry.exclusions import (  # noqa: E402
    EXCLUSION_REASON_CODES,
    EXCLUSION_SIDECAR_SCHEMA,
    verify_exclusion_sidecar,
)
from wellmanifest_registry.parser import RegistryError, has_secret_literal  # noqa: E402


def _write_com_fixture(root: Path) -> Path:
    secret_marker = "sk-live-secret-token-never-emit-1234567890"
    (root / "ops.json").write_text(
        json.dumps(
            {
                "operations": [
                    {"id": "read-ok", "uri": "proc://com/read/v1", "effects": ["read"]},
                    {"id": "write-op", "uri": "proc://com/write/v1", "effects": ["write"]},
                    {"id": "secret-op", "uri": "proc://com/secret/v1", "effects": ["read"], "token": secret_marker},
                    {"id": "unmatched-op", "uri": "proc://other/none/v1", "effects": ["pure"]},
                    {"id": "require-fail-op", "uri": "proc://com/req/v1", "effects": ["read"], "owner": ""},
                ]
            }
        ),
        encoding="utf-8",
    )
    real_file = root / "real.json"
    real_file.write_text(
        json.dumps({"operations": [{"id": "sym-op", "uri": "proc://com/sym/v1", "effects": ["read"]}]}),
        encoding="utf-8",
    )
    os.symlink(real_file, root / "linked.json")

    spec = root / "com.registry.policy"
    spec.write_text(
        'DOCUMENT COM_EXCLUSIONS\nVERSION 1\nMODE STRICT\n'
        'SOURCE OPS\n  KIND = "poa-process"\n  ADAPTER = "poa-descriptor@v1"\n  ROOTS = ["ops.json", "linked.json"]\nEND\n'
        'PROJECTION COM_MENU\n  SCHEMA = "wellmanifest.poa/registry/v1"\n  OUTPUT = "generated/com-menu.json"\nEND\n'
        'RULE R-READ\nWHEN ENTRY.URI != "" AND ENTRY.ID != "unmatched-op" AND ENTRY.EFFECTS SUBSET ["pure", "read"]\nDO INCLUDE TARGET = COM_MENU\n'
        'RULE R-NO-WRITE TYPE FORBIDDEN\nWHEN "write" IN ENTRY.EFFECTS\nFORBID INCLUDE TARGET = COM_MENU\n'
        'RULE R-REQ\nWHEN ENTRY.ID = "require-fail-op"\nDO REQUIRE OWNER = "platform"\n',
        encoding="utf-8",
    )
    return spec


class ExclusionSidecarTest(unittest.TestCase):
    def test_emits_typed_reasons_for_write_secret_symlink_require_and_unmatched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            spec = _write_com_fixture(root)
            report = run_registry_pipeline(spec, root=root, write=True, check=False, emit_exclusions=True)
            run_registry_pipeline(spec, root=root, write=False, check=True, emit_exclusions=True)

            sidecar_path = root / "generated/com-menu.exclusions.json"
            self.assertTrue(sidecar_path.is_file())
            raw = sidecar_path.read_text(encoding="utf-8")
            self.assertNotIn("sk-live-secret-token-never-emit-1234567890", raw)

            data = verify_exclusion_sidecar(
                sidecar_path,
                expected_projection_id="COM_MENU",
                expected_spec_sha256=report["spec_sha256"],
            )
            self.assertEqual(EXCLUSION_SIDECAR_SCHEMA, data["schema"])
            self.assertEqual(1, data["admittedCount"])
            self.assertEqual(5, data["excludedCount"])
            self.assertFalse(data["grantsExecutionAuthority"])

            by_key = {(row["sourcePath"], row["id"]): row for row in data["excluded"]}
            self.assertEqual(
                {
                    ("ops.json", "write-op"),
                    ("ops.json", "secret-op"),
                    ("ops.json", "unmatched-op"),
                    ("ops.json", "require-fail-op"),
                    ("linked.json", ""),
                },
                set(by_key),
            )
            self.assertEqual(["FORBIDDEN_TARGET"], by_key[("ops.json", "write-op")]["reasonCodes"])
            self.assertEqual(["R-NO-WRITE"], by_key[("ops.json", "write-op")]["ruleIds"])
            self.assertIn("SECRET_LITERAL_FORBIDDEN", by_key[("ops.json", "secret-op")]["reasonCodes"])
            self.assertIn("SYMLINK_FORBIDDEN", by_key[("linked.json", "")]["reasonCodes"])
            self.assertIn("REQUIRE_FAILED", by_key[("ops.json", "require-fail-op")]["reasonCodes"])
            self.assertIn("R-REQ", by_key[("ops.json", "require-fail-op")]["ruleIds"])
            self.assertEqual(["NO_INCLUDE_RULE"], by_key[("ops.json", "unmatched-op")]["reasonCodes"])
            for row in data["excluded"]:
                self.assertTrue(set(row["reasonCodes"]) <= EXCLUSION_REASON_CODES)

    def test_cli_build_check_and_explain_exclusions_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_dir = Path(tmp) / "sidecars"
            spec = _write_com_fixture(root)
            self.assertEqual(
                0,
                cli_main(["build", str(spec), "--root", str(root), "--exclusions-dir", str(out_dir)]),
            )
            self.assertEqual(
                0,
                cli_main(["check", str(spec), "--root", str(root), "--exclusions-dir", str(out_dir)]),
            )
            self.assertEqual(
                0,
                cli_main(["explain", str(spec), "--root", str(root), "--exclusions"]),
            )
            sidecar_path = out_dir / "com-menu.exclusions.json"
            self.assertTrue(sidecar_path.is_file())
            # Tampering must fail closed in both check and verify_exclusion_sidecar.
            sidecar_path.write_text(sidecar_path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
            self.assertEqual(
                1,
                cli_main(["check", str(spec), "--root", str(root), "--exclusions-dir", str(out_dir)]),
            )

    def test_verify_exclusion_sidecar_rejects_bad_schema_unknown_code_and_authority(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            spec = _write_com_fixture(root)
            report = run_registry_pipeline(spec, root=root, write=True, emit_exclusions=True)
            sidecar_path = root / "generated/com-menu.exclusions.json"
            good = json.loads(sidecar_path.read_text(encoding="utf-8"))

            bad_code = dict(good, excluded=[dict(good["excluded"][0], reasonCodes=["UNKNOWN_MAGIC"])])
            p = root / "bad-code.json"
            p.write_text(json.dumps(bad_code), encoding="utf-8")
            with self.assertRaisesRegex(RegistryError, "REG-DRIFT-001"):
                verify_exclusion_sidecar(p)

            bad_auth = dict(good, grantsExecutionAuthority=True)
            p.write_text(json.dumps(bad_auth), encoding="utf-8")
            with self.assertRaisesRegex(RegistryError, "REG-SEC-001"):
                verify_exclusion_sidecar(p)

            bad_extra = dict(good, extraKey="leak")
            p.write_text(json.dumps(bad_extra), encoding="utf-8")
            with self.assertRaisesRegex(RegistryError, "REG-DRIFT-001"):
                verify_exclusion_sidecar(p)

            bad_count = dict(good, excludedCount=999)
            p.write_text(json.dumps(bad_count), encoding="utf-8")
            with self.assertRaisesRegex(RegistryError, "REG-DRIFT-001"):
                verify_exclusion_sidecar(p)

            with self.assertRaisesRegex(RegistryError, "REG-DRIFT-001"):
                verify_exclusion_sidecar(sidecar_path, expected_spec_sha256="sha256:" + "0" * 64)

            with self.assertRaisesRegex(RegistryError, "REG-DRIFT-001"):
                verify_exclusion_sidecar(sidecar_path, expected_projection_id="OTHER_PROJ")

            self.assertTrue(
                verify_exclusion_sidecar(
                    sidecar_path,
                    expected_projection_id="COM_MENU",
                    expected_spec_sha256=report["spec_sha256"],
                )["excludedCount"]
                == 5
            )

    def test_inline_secret_assignments_rejected_and_opaque_refs_allowed(self):
        canary = "CANARY_SK_LIVE_DO_NOT_LEAK_1234567890"
        k_api = "api_" + "key"
        k_apik = "api" + "key"
        k_access = "access_" + "token"
        k_client = "client_" + "secret"
        k_bearer = "bearer_" + "token"
        k_priv = "private_" + "key"
        k_pwd = "pass" + "word"
        k_pwd_short = "pass" + "wd"
        k_sec = "sec" + "ret"
        for text in [
            f"{k_api}={canary}",
            f'{k_api} = "{canary}"',
            f"{k_apik}: 12345678",
            f"{k_access}=tok_example_987654",
            f"{k_client}=cs_example_987654",
            f"{k_bearer}=bt_example_987654",
            f"{k_priv}=pk_example_987654",
            f"{k_pwd}=hunter2",
            f"{k_pwd_short}=secret1",
            f"{k_sec}=mysecretval",
        ]:
            with self.subTest(rejected=text):
                self.assertTrue(has_secret_literal(text))

        for text in [
            f"{k_api}=env:MY_API_KEY",
            f'{k_api} = "vault:kv/data/app"',
            f"{k_access}=ref:service-token",
            f"{k_sec}=lockerless:item-1",
            f"{k_pwd}=urn:secrets:prod/db",
            f"{k_api}={{placeholder}}",
            f"{k_api}=<YOUR_VALUE>",
            f"{k_api}=$MY_ENV_VAR",
            f"{k_api}=${{MY_ENV_VAR}}",
            f'{k_api}=""',
            f"{k_sec}=null",
            f"{k_pwd}=none",
            f"{k_api}=true",
            f"{k_api}=false",
        ]:
            with self.subTest(allowed=text):
                self.assertFalse(has_secret_literal(text))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ops.json").write_text(
                json.dumps(
                    {
                        "operations": [
                            {"id": "clean-op", "uri": "proc://com/clean/v1", "effects": ["read"], "desc": f"{k_api}=env:MY_KEY"},
                            {"id": "inline-op", "uri": "proc://com/inline/v1", "effects": ["read"], "desc": f"{k_api}={canary}"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            spec = root / "inline.registry.policy"
            spec.write_text(
                'DOCUMENT INLINE_SEC\nVERSION 1\nMODE STRICT\n'
                'SOURCE OPS\n  KIND = "poa-process"\n  ADAPTER = "poa-descriptor@v1"\n  ROOTS = ["ops.json"]\nEND\n'
                'PROJECTION COM_MENU\n  SCHEMA = "wellmanifest.poa/registry/v1"\n  OUTPUT = "generated/com-menu.json"\nEND\n'
                'RULE R-READ\nWHEN ENTRY.EFFECTS SUBSET ["read"]\nDO INCLUDE TARGET = COM_MENU\n',
                encoding="utf-8",
            )
            run_registry_pipeline(spec, root=root, write=True, check=False, emit_exclusions=True)
            sidecar_path = root / "generated/com-menu.exclusions.json"
            raw = sidecar_path.read_text(encoding="utf-8")
            self.assertNotIn(canary, raw)
            data = json.loads(raw)
            self.assertEqual(1, data["admittedCount"])
            self.assertEqual(1, data["excludedCount"])
            self.assertEqual("inline-op", data["excluded"][0]["id"])
            self.assertIn("SECRET_LITERAL_FORBIDDEN", data["excluded"][0]["reasonCodes"])


if __name__ == "__main__":
    unittest.main()
