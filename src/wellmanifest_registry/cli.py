"""CLI entrypoint for wellmanifest-registry."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Iterable

from .emitter import run_registry_pipeline
from .parser import RegistryError, compile_registry_spec


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Wellmanifest Registry DSL compiler and verifier")
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate a *.registry.policy specification")
    p_val.add_argument("spec", type=Path)

    p_ir = sub.add_parser("ir", help="Emit compiled wellmanifest.registry/spec/v1 IR JSON")
    p_ir.add_argument("spec", type=Path)

    p_build = sub.add_parser("build", help="Compile projections and .meta.json sidecars from DSL")
    p_build.add_argument("spec", type=Path)
    p_build.add_argument("--root", type=Path, default=None)
    p_build.add_argument("--check", action="store_true", help="Fail closed if files differ instead of writing")

    p_check = sub.add_parser("check", help="Verify generated projections match DSL without writing")
    p_check.add_argument("spec", type=Path)
    p_check.add_argument("--root", type=Path, default=None)

    p_exp = sub.add_parser("explain", help="Print per-entry rule admission/rejection trace")
    p_exp.add_argument("spec", type=Path)
    p_exp.add_argument("--root", type=Path, default=None)

    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "validate":
            compile_registry_spec(args.spec.read_text(encoding="utf-8"))
            print("REGISTRY-SPEC-PASS")
        elif args.command == "ir":
            spec = compile_registry_spec(args.spec.read_text(encoding="utf-8"))
            print(json.dumps(spec, ensure_ascii=False, indent=2, sort_keys=True))
        elif args.command == "build":
            if args.check:
                report = run_registry_pipeline(args.spec, root=args.root, write=False, check=True)
                print("REGISTRY-CHECK-PASS")
            else:
                report = run_registry_pipeline(args.spec, root=args.root, write=True, check=False)
                print(json.dumps({k: v for k, v in report.items() if k != "explain"}, indent=2, sort_keys=True))
        elif args.command == "check":
            run_registry_pipeline(args.spec, root=args.root, write=False, check=True)
            print("REGISTRY-CHECK-PASS")
        elif args.command == "explain":
            report = run_registry_pipeline(args.spec, root=args.root, write=False, check=False)
            print(json.dumps(report["explain"], ensure_ascii=False, indent=2, sort_keys=True))
    except (OSError, json.JSONDecodeError, RegistryError) as err:
        print(err, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
