"""Build an explicitly pinned package, render README.md or detect drift."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import zipfile
from pathlib import Path

from ..parser import RegistryError
from . import digest, require, static_svg, update
from .catalog import build, unpack
from .render import description, publish_local, static_asset


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schemas", type=Path, required=True, help="trusted Registry schemas directory")
    commands = parser.add_subparsers(dest="action", required=True)
    pack = commands.add_parser("bundle")
    pack.add_argument("--admit", action="append", required=True, metavar="SHA256=MANIFEST")
    pack.add_argument("--repo", action="append", required=True, metavar="OWNER/NAME=CHECKOUT")
    pack.add_argument("--previous", metavar="SHA256=ZIP")
    pack.add_argument("--output", type=Path, required=True)
    for action in ("render", "check", "verify", "asset"):
        command = commands.add_parser(action)
        command.add_argument("--package", required=True, metavar="SHA256=ZIP")
        if action == "asset":
            command.add_argument("--uri", required=True, help="Static artifact URI, outputs SVG to stdout")
            command.add_argument(
                "--menu", action="store_true", help="Decorative currentColor icon for a labelled menu"
            )
        if action != "verify":
            command.add_argument("--project-schema", required=True, type=Path)
            command.add_argument("--project", required=True, help="Registry artifact URI")
        if action in ("render", "check"):
            command.add_argument("--root", required=True, type=Path)
            command.add_argument("--template", required=True, help="Registry artifact URI")
        if action == "render":
            command.add_argument("--replace-sha256", help="Reviewed digest of the README being migrated")

    def pinned(pair):
        pin, path = pair.split("=", 1)
        require(not Path(path).is_symlink(), "symlink input")
        return Path(path).read_bytes(), pin

    args = parser.parse_args()
    try:
        if args.action == "bundle":
            repos = dict(pair.split("=", 1) for pair in args.repo)
            require(len(repos) == len(args.repo), "duplicate repository")
            previous = pinned(args.previous) if args.previous else None
            blob, report = build([pinned(m) for m in args.admit], repos, args.schemas, previous=previous)
            require(args.output.suffix == ".zip", "expected ZIP output")
            report.update(sha256=digest(blob), changed=update(args.output, blob))
        elif args.action == "asset":
            blob, pin = pinned(args.package)
            files, index = unpack(blob, args.schemas, pin)
            project, rows = description(files, index, args.project, args.project_schema.read_bytes())
            svg = static_asset(files, index, args.uri, args.project, project, rows)
            static_svg(svg)
            if args.menu:
                from .icons import menu_icon

                require(index[args.uri]["kind"] == "icon.svg", "menu requires a registered icon")
                svg = menu_icon(args.uri, svg)
            sys.stdout.buffer.write(svg)
            return 0
        elif args.action == "verify":
            blob, pin = pinned(args.package)
            _, index = unpack(blob, args.schemas, pin)
            report = {"sha256": pin, "verified": sorted(index), "execution_allowed": False}
        else:
            report = publish_local(
                args.root,
                *pinned(args.package),
                args.schemas,
                args.project_schema.read_bytes(),
                args.project,
                args.template,
                check=args.action == "check",
                replace_sha256=getattr(args, "replace_sha256", None),
            )
        print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    except (
        ValueError,
        RegistryError,
        OSError,
        subprocess.SubprocessError,
        zipfile.BadZipFile,
        KeyError,
        TypeError,
        RecursionError,
    ) as error:
        print(f"Documentation error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
