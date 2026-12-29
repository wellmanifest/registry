"""Read-only resolution and drift checks. Rendering writes only README.md."""

from __future__ import annotations

import posixpath
import re
from urllib.parse import urlsplit

from . import (
    LIMIT,
    PROJECT,
    decode,
    digest,
    path_in,
    project_document,
    public_text,
    read,
    relative,
    require,
    static_svg,
    update,
    validate,
)
from .catalog import unpack
from .governance import dependencies, diagram, table
from .markdown import MD, MENU, check_links, rewrite, sections, select, toc

HEADER = "<!-- GENERATED — edytuj README.template.md, źródła w docs/ lub formalny manifest -->"


def metadata(entry):
    return {i["key"]: i["value"] for i in entry["recorded"]}


def description(files, index, project_uri, schema):
    require(project_uri in index and index[project_uri]["kind"] == "dsl", "missing project DSL")
    project = project_document(files[index[project_uri]["id"]])
    validate(project, schema, PROJECT)
    require(not project.get("unconfirmed"), "unconfirmed project identity")
    require(project["schema"].endswith("/v1") or "capability" in project, "missing v2 capability")
    require(
        project["policy"]["readmeAuthority"] == "generated_from_document"
        and not any(not c.get("resolvedBy") for c in project.get("conflicts", [])),
        "unresolved project description",
    )
    repo = index[project_uri]["repository"]
    require(
        any(x["id"] == "github:" + repo for x in project["owners"] if x["kind"] == "repository"),
        "project owner mismatch",
    )
    if "adopt" in project["placement"]:
        require(
            sorted(project["placement"]["adopt"]) == sorted(a["standard"] for a in project["adopted"]),
            "inconsistent project adoption",
        )
    sources = {metadata(e)["path"]: e for e in index.values() if e["repository"] == repo}
    seen, proof = set(), []
    declared = metadata(index[project_uri])["dependencies"]
    require(project["version"] == metadata(index[project_uri])["version"], "project version drift")
    for item in project["evidence"]:
        require(item["id"] not in seen, "duplicate evidence id")
        seen.add(item["id"])
        path = item["path"]
        require(path in sources, f"missing evidence: {path}")
        entry = sources[path]
        require(entry["id"] in declared, "undeclared evidence source")
        require(entry["content_sha256"] == item.get("digest"), f"stale evidence: {path}")
        if entry["kind"] in {"manifest", "schema"}:
            data = decode(files[entry["id"]])
            if item["kind"] == "dsl-manifest":
                require(data.get("schema") == "wellmanifest.dsl/manifest/v1", "unknown DSL manifest")
                for artifact in data.get("artifacts", []):
                    if artifact["path"] in sources:
                        require(
                            artifact["digest"] == sources[artifact["path"]]["content_sha256"],
                            "stale manifest artifact",
                        )
            proof.append((item["kind"], path, data))
    for item in project.get("capability", {}).get("outputs", []):
        if "path" in item:
            require(item["path"] in sources, "missing output contract")
            if "schema" in item:
                definition = decode(files[sources[item["path"]]["id"]])
                require(
                    definition.get("properties", {}).get("schema", {}).get("const") == item["schema"],
                    "output schema identity mismatch",
                )
    return project, dependencies(project, proof, metadata(index[project_uri])["path"])


def static_asset(files, index, uri, project_uri, project, rows):
    """Emit one approved image. The governance diagram is derived from verified edges."""
    require(uri in index, "missing static asset")
    candidate = index[uri]
    kind = candidate["kind"]
    require(kind in {"icon.svg", "illustration.svg", "diagram", "infographic"}, "expected a static image")
    if kind == "diagram" and metadata(candidate)["role"] == "governance":
        require(
            candidate["repository"] == index[project_uri]["repository"]
            and index[project_uri]["id"] in metadata(candidate)["dependencies"],
            "diagram must reference this project",
        )
        return diagram(project, rows)
    return files[candidate["id"]]


def render(root, archive, pin, schemas, schema, project_uri, template_uri):
    files, index = unpack(archive, schemas, pin)
    project, rows = description(files, index, project_uri, schema)
    owner = index[project_uri]["repository"]
    require(
        template_uri in index
        and index[template_uri]["kind"] == "template"
        and index[template_uri]["repository"] == owner,
        "missing or foreign template",
    )
    # Local files are checked against the trusted archive, never used to override it.
    for entry in index.values():
        if entry["repository"] == owner:
            source = metadata(entry)["path"]
            require(source.casefold() != "readme.md", "cyclic projection: README output is an input")
            require(read(root, source) == files[entry["id"]], f"source drift: {source}, rebuild package")
    trace, assets, references = [], {}, []
    remaining = 128

    def expand(uri, chain):
        nonlocal remaining
        remaining -= 1
        require(remaining >= 0 and len(chain) < 16, "expansion limit")
        require(uri not in chain, "cyclic Markdown inclusion")
        base, _, fragment = uri.partition("#")
        require(base in index, "missing Registry reference")
        entry = index[base]
        key, origin = entry["id"], metadata(entry)["path"]
        text = select(public_text(files[key]), fragment)
        anchors = {x.get("anchor") for x in sections(text)}
        trace.append(
            {
                "uri": uri,
                "source": origin,
                "revision": entry["revision"],
                "sha256": digest(text.encode()),
                "children": sections(text),
            }
        )

        def resolve(dest, image, raw, block):
            target, sep, part = dest.partition("#")
            if not dest.startswith("artifact://"):
                parsed = urlsplit(dest)
                if parsed.scheme:
                    require(not image and parsed.scheme == "https", "external fetch forbidden")
                    return dest, False
                require(not image and not parsed.netloc and not dest.startswith("/"), "unregistered resource")
                if chain and not target and part and part not in anchors:
                    require(entry["repository"] == owner, "missing local fragment projection")
                    return origin + sep + part, False
                if target and chain:
                    require(entry["repository"] == owner, "relative link has no local projection")
                    target = posixpath.normpath(posixpath.join(posixpath.dirname(origin), target))
                    relative(target)
                return target + sep + part, False
            require(target in index, f"unresolved Registry reference: {target}")
            candidate = index[target]
            name, kind = candidate["id"], candidate["kind"]
            require(name in metadata(entry)["dependencies"], f"undeclared reference: {name}")
            source = metadata(candidate)["path"]
            references.append(
                {
                    "from": uri,
                    "to": dest,
                    "source": source,
                    "mode": ("link" if not image else kind),
                    "revision": candidate["revision"],
                    "sha256": candidate["content_sha256"],
                }
            )
            if not image:
                require(candidate["repository"] == owner, "cross-project links need a local projection")
                if part and kind in {"markdown", "section", "template", "api"}:
                    for child in sections(files[name].decode()):
                        if part == child["id"] and child["kind"] == "section":
                            part = child["anchor"]
                return source + sep + part, False
            if kind in {"section", "markdown", "template"}:
                require(block, "inclusions must occupy a paragraph")
                return expand(dest, chain + [uri]).rstrip("\n"), True
            if kind == "dsl":
                require(target == project_uri, "unexpected data source")
                if part == "/adopted":
                    require(block, "governance table must occupy a paragraph")
                    return table(rows), True
                require(part in ("/version", "/name", "/purpose"), "unsupported public field")
                value = project[part[1:]]
                require(re.fullmatch(r"[\w .,/:+_-]+", value), "unsafe Markdown data")
                return value, True
            require(not sep, "image fragments are unsupported")
            require(
                files[name] == static_asset(files, index, target, project_uri, project, rows),
                "governance diagram drift",
            )
            alt = static_svg(files[name])
            require(not re.search(r"[\[\]\\\n]", alt), "unsafe alt text")
            path = "docs/assets/" + name
            assets[path] = files[name]
            require(read(root, path) == files[name], f"static asset drift: {path}")
            return f"![{alt}]({path})", True

        rendered = rewrite(text, resolve)
        require(len(rendered.encode()) <= LIMIT, "oversized expansion")
        return rendered

    body = expand(template_uri, [])
    markers = [t for t in MD.parse(body) if t.type == "html_block" and t.content.strip() == MENU]
    require(len(markers) <= 1, "duplicate menu slot")
    if markers:
        lines = body.splitlines(keepends=True)
        lines[markers[0].map[0]] = toc(body) + "\n"
        body = "".join(lines)
    text = HEADER + "\n\n" + body.rstrip("\n") + "\n"
    public_text(text.encode())
    links = check_links(root, body)
    return text.encode(), {
        "source_map": trace,
        "output_sections": sections(text),
        "references": references,
        "links": links,
        "governance": rows,
        "assets": sorted(assets),
        "sha256": digest(text.encode()),
    }


def publish_local(root, *args, check=False, replace_sha256=None):
    data, report = render(root, *args)
    report["changed"] = update(
        path_in(root, "README.md"),
        data,
        check,
        header=(HEADER + "\n").encode(),
        replace_sha256=replace_sha256,
    )
    return report
