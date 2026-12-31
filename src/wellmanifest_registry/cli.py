"""CLI entrypoint for wellmanifest-registry."""

from __future__ import annotations

import argparse
import json
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as package_version
from pathlib import Path
import sys
from typing import Iterable

from . import __version__
from .emitter import run_registry_pipeline
from .parser import RegistryError, compile_registry_spec
from .runtime import load_projection, resolve_projection_report, verify_projection


def _version_string() -> str:
    try:
        installed = package_version("wellmanifest-registry")
    except PackageNotFoundError:
        installed = "not-installed"
    return f"wellmanifest-registry {__version__} (installed: {installed})"


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Wellmanifest Registry DSL compiler and verifier")
    parser.add_argument("--version", action="version", version=_version_string())
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate a *.registry.policy specification")
    p_val.add_argument("spec", type=Path)

    p_ir = sub.add_parser("ir", help="Emit compiled wellmanifest.registry/spec/v1 IR JSON")
    p_ir.add_argument("spec", type=Path)

    p_build = sub.add_parser("build", help="Compile projections and .meta.json sidecars from DSL")
    p_build.add_argument("spec", type=Path)
    p_build.add_argument("--root", type=Path, default=None)
    p_build.add_argument("--check", action="store_true", help="Fail closed if files differ instead of writing")
    p_build.add_argument("--exclusions", action="store_true", help="Also emit typed *.exclusions.json sidecars")
    p_build.add_argument("--exclusions-dir", type=Path, default=None, help="Directory for typed *.exclusions.json sidecars")

    p_check = sub.add_parser("check", help="Verify generated projections match DSL without writing")
    p_check.add_argument("spec", type=Path)
    p_check.add_argument("--root", type=Path, default=None)
    p_check.add_argument("--exclusions", action="store_true", help="Also verify typed *.exclusions.json sidecars")
    p_check.add_argument("--exclusions-dir", type=Path, default=None, help="Directory for typed *.exclusions.json sidecars")

    p_exp = sub.add_parser("explain", help="Print per-entry rule admission/rejection trace")
    p_exp.add_argument("spec", type=Path)
    p_exp.add_argument("--root", type=Path, default=None)
    p_exp.add_argument("--exclusions", action="store_true", help="Print typed per-projection exclusion records")

    p_verify = sub.add_parser("verify", help="Verify a generated projection + sidecar fail-closed for runtime use")
    p_verify.add_argument("projection", type=Path)
    p_verify.add_argument("--root", type=Path, default=None)
    p_verify.add_argument("--spec", type=Path, default=None)
    p_verify.add_argument("--target-schema", default=None)
    p_verify.add_argument("--no-extra", action="store_true", help="Skip SHA-256 verification of extraArtifacts")
    p_verify.add_argument("--check-sources", action="store_true", help="Verify tracked sourceDigests/sourceFingerprint")
    p_verify.add_argument("--check-ttl", action="store_true", help="Fail closed if projection TTL has expired")

    p_read = sub.add_parser("read", help="Verify and emit entries (or lookup by --id / --uri) from a projection")
    p_read.add_argument("projection", type=Path)
    p_read.add_argument("--root", type=Path, default=None)
    p_read.add_argument("--spec", type=Path, default=None)
    p_read.add_argument("--target-schema", default=None)
    p_read.add_argument("--id", dest="entry_id", default=None)
    p_read.add_argument("--uri", default=None)
    p_read.add_argument("--check-sources", action="store_true", help="Verify tracked sourceDigests/sourceFingerprint")
    p_read.add_argument("--check-ttl", action="store_true", help="Fail closed if projection TTL has expired")

    p_resolve = sub.add_parser("resolve", help="Load cached projection or rebuild atomically when sources/DSL/TTL drift")
    p_resolve.add_argument("spec", type=Path)
    p_resolve.add_argument("--root", type=Path, default=None)
    p_resolve.add_argument("--projection", default=None)
    p_resolve.add_argument("--target-schema", default=None)
    p_resolve.add_argument("--check-ttl", action="store_true", default=True, help="Enforce declared TTL (default)")
    p_resolve.add_argument("--force", action="store_true")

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
                run_registry_pipeline(
                    args.spec,
                    root=args.root,
                    write=False,
                    check=True,
                    emit_exclusions=args.exclusions,
                    exclusions_dir=args.exclusions_dir,
                )
                print("REGISTRY-CHECK-PASS")
            else:
                report = run_registry_pipeline(
                    args.spec,
                    root=args.root,
                    write=True,
                    check=False,
                    emit_exclusions=args.exclusions,
                    exclusions_dir=args.exclusions_dir,
                )
                print(
                    json.dumps(
                        {k: v for k, v in report.items() if k not in {"explain", "exclusions"}},
                        indent=2,
                        sort_keys=True,
                    )
                )
        elif args.command == "check":
            run_registry_pipeline(
                args.spec,
                root=args.root,
                write=False,
                check=True,
                emit_exclusions=args.exclusions,
                exclusions_dir=args.exclusions_dir,
            )
            print("REGISTRY-CHECK-PASS")
        elif args.command == "explain":
            report = run_registry_pipeline(args.spec, root=args.root, write=False, check=False)
            payload = report["exclusions"] if args.exclusions else report["explain"]
            print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
        elif args.command == "verify":
            res = verify_projection(
                args.projection,
                root=args.root,
                spec_path=args.spec,
                expected_target_schema=args.target_schema,
                verify_extra_artifacts=not args.no_extra,
                check_sources=args.check_sources,
                check_ttl=args.check_ttl,
            )
            print(json.dumps(res["summary"], ensure_ascii=False, indent=2, sort_keys=True))
        elif args.command == "read":
            proj = load_projection(
                args.projection,
                root=args.root,
                spec_path=args.spec,
                expected_target_schema=args.target_schema,
                check_sources=args.check_sources,
                check_ttl=args.check_ttl,
            )
            if args.entry_id is not None:
                item = proj.by_id(args.entry_id)
                if item is None:
                    raise RegistryError("REG-DRIFT-001", f"entry id not found: {args.entry_id}")
                print(json.dumps(item, ensure_ascii=False, indent=2, sort_keys=True))
            elif args.uri is not None:
                item = proj.by_uri(args.uri)
                if item is None:
                    raise RegistryError("REG-DRIFT-001", f"entry uri not found: {args.uri}")
                print(json.dumps(item, ensure_ascii=False, indent=2, sort_keys=True))
            else:
                print(json.dumps(list(proj.entries), ensure_ascii=False, indent=2, sort_keys=True))
        elif args.command == "resolve":
            res = resolve_projection_report(
                args.spec,
                projection_id=args.projection,
                root=args.root,
                expected_target_schema=args.target_schema,
                check_ttl=args.check_ttl,
                force=args.force,
            )
            print(json.dumps(res["summary"], ensure_ascii=False, indent=2, sort_keys=True))
    except (OSError, json.JSONDecodeError, RegistryError) as err:
        print(err, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
