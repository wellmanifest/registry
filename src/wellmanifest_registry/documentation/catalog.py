"""Federate explicitly admitted Git objects into an offline Registry projection."""

from __future__ import annotations

import io
import posixpath
import re
import subprocess
import tempfile
import zipfile
from pathlib import Path
from urllib.parse import unquote, urlsplit

from ..emitter import run_registry_pipeline
from ..runtime import verify_projection
from . import (
    LICENSE,
    LIMIT,
    PROJECTION,
    SIDECAR,
    decode,
    digest,
    encode,
    project_document,
    public_text,
    read,
    relative,
    require,
    static_svg,
    validate,
)

POLICY = "artifacts.registry.policy"
INDEX = "catalog.json"
META = INDEX + ".meta.json"
KINDS = {
    "icon.svg",
    "illustration.svg",
    "diagram",
    "infographic",
    "markdown",
    "section",
    "schema",
    "dsl",
    "template",
    "script",
    "ui-component",
    "manifest",
    "api",
}
FIELDS = {
    "id",
    "kind",
    "name",
    "repository",
    "revision",
    "path",
    "sha256",
    "license",
    "language",
    "version",
    "dependencies",
    "sensitivity",
    "role",
}
RECORD = ("path", "license", "language", "version", "dependencies", "role")
MAX_BYTES = 16 * 1024 * 1024


def git_blob(checkout, repo, revision, path):
    """No working tree reads, git filters, lazy network fetches or ref guessing."""

    def git(*args):
        return subprocess.check_output(
            ["git", "--no-replace-objects", "--no-lazy-fetch", "-C", str(checkout), *args],
            env={
                "PATH": "/usr/bin:/bin",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_ALLOW_PROTOCOL": "",
            },
            timeout=15,
            stderr=subprocess.DEVNULL,
        )

    origin = git("config", "--local", "--get", "remote.origin.url").decode().strip()
    require(
        origin.removesuffix(".git") in ("https://github.com/" + repo, "git@github.com:" + repo),
        "repository identity mismatch",
    )
    require(git("cat-file", "-t", revision) == b"commit\n", "expected a commit")
    item = git("ls-tree", "-l", revision, "--", path).decode().split()
    require(
        len(item) == 5
        and item[0] in ("100644", "100755")
        and item[1] == "blob"
        and int(item[3]) <= LIMIT
        and item[4] == path,
        f"missing or unsafe Git source: {path}",
    )
    return git("cat-file", "blob", item[2])


def records(entries):
    require(isinstance(entries, list) and 0 < len(entries) <= 64, "expected 1–64 public artifacts")
    by_id, origins = {}, set()
    for row in entries:
        require(isinstance(row, dict) and set(row) == FIELDS, "artifact schema mismatch")
        require(
            all(isinstance(row[k], str) and 0 < len(row[k]) <= 240 for k in FIELDS - {"dependencies"}),
            "invalid artifact fields",
        )
        require(
            row["sensitivity"] == "public" and row["license"] == "Apache-2.0",
            "private or unlicensed export",
        )
        key = str(relative(row["id"]))
        require(key == key.lower() and "/" in key and key not in by_id, "duplicate or invalid id")
        require(
            re.fullmatch(r"[a-z0-9-]+/[A-Za-z0-9_.-]+", row["repository"])
            and re.fullmatch(r"[a-f0-9]{40}", row["revision"])
            and re.fullmatch(r"[a-f0-9]{64}", row["sha256"]),
            "invalid source pin",
        )
        require(
            row["kind"] in KINDS and re.fullmatch(r"[a-z]{2,3}(-[A-Za-z0-9]+)*", row["language"]),
            "unsupported kind or language",
        )
        require(
            re.fullmatch(r"[a-zA-Z0-9 ._+/-]+", row["name"])
            and re.fullmatch(r"[a-zA-Z0-9._+-]+", row["version"])
            and re.fullmatch(r"[a-z][a-z-]+", row["role"]),
            "invalid metadata",
        )
        source = relative(row["path"])
        require(
            source.parts[0]
            in (
                "docs",
                "schemas",
                "tests",
                "standard",
                "examples",
                "dsl-manifest.json",
                "README.md",
                "README.dsl",
                "README.template.md",
            ),
            "source outside public documentation",
        )
        require(
            not re.search(
                r"(^|[./_-])(secret|private|internal|sessions?|logs?|credentials?|env|keys?)([./_-]|$)",
                str(source),
                re.IGNORECASE,
            ),
            "forbidden source",
        )
        origin = (row["repository"], row["path"])
        require(origin not in origins, "duplicate artifact source")
        origins.add(origin)
        deps = row["dependencies"]
        require(
            isinstance(deps, list) and all(isinstance(d, str) for d in deps) and deps == sorted(set(deps)),
            "invalid dependencies",
        )
        by_id[key] = row
    seen = set()

    def visit(key, ancestors):
        require(key in by_id, "missing dependency")
        require(key not in ancestors, "cyclic dependency")
        if key not in seen:
            for dep in by_id[key]["dependencies"]:
                visit(dep, ancestors | {key})
            seen.add(key)

    for key in by_id:
        visit(key, set())
    for key in by_id:
        require(
            not any(
                str(p) in by_id or str(p) in {POLICY, INDEX, META, "entries.json", "components.json"}
                for p in relative(key).parents
            ),
            "artifact path collision",
        )
    return dict(sorted(by_id.items()))


def policy(rows, files):
    # Derive native clauses rather than teaching the Registry parser a new syntax.
    def literal(value):
        import json

        return json.dumps(value, ensure_ascii=False)

    text = [
        "DOCUMENT PUBLIC_ARTIFACTS",
        "VERSION 1",
        "LANGUAGE EN",
        "MODE STRICT",
        'PURPOSE "Read-only reviewed documentation"',
        'POLICY "wellmanifest.registry/policy/v1"',
        "SOURCE FILES",
        '  KIND = "artifact"',
        '  ADAPTER = "workspace-artifacts@v1"',
        "  ROOTS = " + literal(list(rows)),
        '  SYMLINKS = "forbid"',
        "END",
        "PROJECTION DOCS",
        '  SCHEMA = "wellmanifest.registry/projection/v1"',
        '  FORMAT = "repo-json@1"',
        f'  OUTPUT = "{INDEX}"',
        '  SORT_BY = ["uri"]',
        "  TRACK_SOURCES = TRUE",
        "END",
    ]
    for i, (key, row) in enumerate(rows.items()):
        text += [
            f"RULE PUBLIC-{i:03d} TYPE REQUIRED",
            f'WHEN ENTRY.ID = "{key}" AND ENTRY.CONTENT_SHA256 = "sha256:{row["sha256"]}"',
        ]
        for field in ("repository", "revision", "kind", "name", "sensitivity"):
            text.append(f"DO SET {field.upper()} = {literal(row[field])}")
        for field in RECORD:
            text.append(f"DO RECORD {field.upper()} = {literal(row[field])}")
        if row["kind"] in {"markdown", "section", "template", "api"}:
            from .markdown import sections

            children = sections(files[key].decode())
            require(len(children) <= 256, "too many Markdown children")
            if children:
                for field, values in {
                    "CHILDREN": [f"artifact://{key}#{x['id']}" for x in children],
                    "CHILD_DIGESTS": ["sha256:" + x["sha256"] for x in children],
                    "CHILD_SPANS": [f"{x['start']}:{x['end']}" for x in children],
                    "CHILD_BYTE_SPANS": [f"{x['byte_start']}:{x['byte_end']}" for x in children],
                    "CHILD_KINDS": [x["kind"] for x in children],
                    "CHILD_PARENTS": [x["parent"] or "" for x in children],
                    "CHILD_IDENTITY": [x["identity"] for x in children],
                }.items():
                    text.append(f"DO RECORD {field} = {literal(values)}")
        text += ['DO RECORD STATUS = "VERIFIED_BYTES"', "DO INCLUDE TARGET = DOCS"]
    text += ['ASSERT UNIQUE(DOCS, "uri")', f"ASSERT COUNT(DOCS) = {len(rows)}"]
    return ("\n".join(text) + "\n").encode()


def inspect_payload(row, raw):
    require(0 < len(raw) <= LIMIT and digest(raw) == row["sha256"], "source digest mismatch")
    text = public_text(raw)
    kind = row["kind"]
    suffix = relative(row["id"]).suffix
    if kind in {"icon.svg", "illustration.svg", "diagram", "infographic"}:
        require(suffix == ".svg", "only static SVG images")
        if kind == "icon.svg":
            from .icons import icon_source

            icon_source(raw)
        else:
            static_svg(raw)
    elif kind == "dsl":
        require(suffix in {".json", ".dsl"}, "unknown DSL representation")
        project_document(raw)
    elif kind in {"schema", "manifest", "ui-component", "script"}:
        require(suffix == ".json" and isinstance(decode(raw), dict), "only inert JSON descriptors")
        public_text(encode(decode(raw)))
    else:
        from .markdown import rewrite

        require(suffix == ".md", "expected Markdown")

        def inspect_destination(url, is_image, raw, block):
            public_text(unquote(url, errors="strict").encode())
            if url.startswith("artifact://"):
                dep = url.removeprefix("artifact://").split("#", 1)[0]
                require(dep in row["dependencies"], "undeclared reference")
            else:
                require(
                    not is_image
                    and not url.startswith("/")
                    and (":" not in url or url.startswith("https://")),
                    "unsafe Markdown destination",
                )
                target = urlsplit(url)
                if target.scheme:
                    require(target.hostname and target.username is None, "unsafe HTTPS link")
                elif target.path:
                    base = "" if kind == "template" else posixpath.dirname(row["path"])
                    relative(posixpath.normpath(posixpath.join(base, unquote(target.path))))
            return url, False

        rewrite(text, inspect_destination)


def compile_catalog(rows, files, schemas):
    """Run the actual compiler and verifier in a bounded scratch tree."""
    with tempfile.TemporaryDirectory(prefix="registry-docs-") as directory:
        root = Path(directory)
        for key in rows:
            inspect_payload(rows[key], files[key])
            dest = root / key
            dest.parent.mkdir(exist_ok=True, parents=True)
            dest.write_bytes(files[key])
        spec = root / POLICY
        spec.write_bytes(policy(rows, files))
        run_registry_pipeline(spec, root=root, write=True)
        verify_projection(root / INDEX, root=root, spec_path=spec, check_sources=True)
        generated = {key: read(root, key) for key in (POLICY, INDEX, META)}
        doc = decode(generated[INDEX])
        validate(doc, read(schemas, "registry-projection.schema.json"), PROJECTION)
        validate(decode(generated[META]), read(schemas, "registry-sidecar.schema.json"), SIDECAR)
        require(
            [entry["uri"] for entry in doc["entries"]] == ["artifact://" + k for k in rows],
            "Registry did not admit exactly the requested entries",
        )
        generated["components.json"] = encode(
            {
                "system": "documentation",
                "components": [
                    {
                        "id": e["id"],
                        "uri": e["uri"],
                        "name": e["name"],
                        "repository": e["repository"],
                        "revision": e["revision"],
                        "kind": e["kind"],
                        "definition_kind": "component",
                        "render_mode": "svg_image",
                        "layout_engine": "svg",
                        "effects": ["read"],
                        "cache_policy": "none",
                        "themes": ["light", "dark"],
                        "desc": static_svg(files[e["id"]]),
                        "tags": [e["content_sha256"]],
                    }
                    for e in doc["entries"]
                    if e["id"].endswith(".svg")
                ],
            }
        )
        return generated


def zip_bytes(files):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, payload in sorted(files.items()):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, payload)
    require(stream.tell() <= MAX_BYTES, "oversized package")
    return stream.getvalue()


def unpack(data, schemas, expected):
    require(len(data) <= MAX_BYTES and digest(data) == expected, "package pin mismatch")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members = archive.infolist()
        require(len(members) <= 70 and sum(i.file_size for i in members) <= MAX_BYTES, "oversized package")
        files = {}
        for member in members:
            name = str(relative(member.filename))
            require(
                name not in files
                and member.compress_type == zipfile.ZIP_STORED
                and member.file_size <= LIMIT,
                "duplicate or unsafe member",
            )
            files[name] = archive.read(member)
    require(
        {"LICENSE", "entries.json", "components.json", INDEX, META, POLICY} <= files.keys(),
        "incomplete package",
    )
    require(zip_bytes(files) == data, "noncanonical archive or hidden metadata")
    require(digest(files["LICENSE"]) == LICENSE, "license drift")
    public_text(files["entries.json"])
    rows = records(decode(files["entries.json"])["entries"])
    require(
        set(files) == set(rows) | {"LICENSE", "entries.json", "components.json", INDEX, META, POLICY},
        "missing or unexpected member",
    )
    require(files["entries.json"] == encode({"entries": list(rows.values())}), "manifest drift")
    for key, raw in compile_catalog(rows, files, schemas).items():
        require(files[key] == raw, f"Registry drift: {key}")
    return files, {e["uri"]: e for e in decode(files[INDEX])["entries"]}


def build(manifests, checkouts, schemas, *, previous=None, loader=git_blob):
    """A trusted caller pins each permitted manifest, independently of the files."""
    entries = []
    for raw, pin in manifests:
        require(digest(raw) == pin and len(raw) <= LIMIT, "admission pin mismatch")
        public_text(raw)
        data = decode(raw)
        require(
            isinstance(data, dict) and set(data) == {"entries"} and isinstance(data["entries"], list),
            "expected an entries manifest",
        )
        entries.extend(data["entries"])
    rows = records(entries)
    old = {}
    if previous:
        old, _ = unpack(previous[0], schemas, previous[1])
    existing = records(decode(old["entries.json"])["entries"]) if old else {}
    files = {"entries.json": encode({"entries": list(rows.values())})}
    public_text(files["entries.json"])
    verified, reused = set(), []
    for key, row in rows.items():
        repo, rev = row["repository"], row["revision"]
        require(repo in checkouts, "source repository not admitted")
        if (repo, rev) not in verified:
            license_text = loader(checkouts[repo], repo, rev, "LICENSE")
            require(digest(license_text) == LICENSE, "unknown license text")
            files["LICENSE"] = license_text
            verified.add((repo, rev))
        if existing.get(key) == row:
            files[key] = old[key]
            reused.append(key)
        else:
            files[key] = loader(checkouts[repo], repo, rev, row["path"])
    require(sum(len(b) for b in files.values()) <= MAX_BYTES, "oversized package")
    files.update(compile_catalog(rows, files, schemas))
    return zip_bytes(files), {
        "reused": reused,
        "loaded": sorted(set(rows) - set(reused)),
        "removed": sorted(set(existing) - set(rows)),
    }
