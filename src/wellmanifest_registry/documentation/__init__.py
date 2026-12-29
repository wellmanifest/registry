"""Optional, offline documentation projection for Wellmanifest Registry.

No import from the source project, Markdown interpreter or remote schema lookup.
Install the three optional readers only in the documentation environment.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path, PurePosixPath

from ..parser import has_secret_literal

PROJECT = "b29839363dca3321147ae624183a304da93b22222b2bcc6cf09a2164b33d1c51"
PROJECTION = "911441a2c07431484e5fe95ff6e8b5db82324100d9f6331ea232d5607d8cab9c"
SIDECAR = "9e9741eb18bdb255f3c70d188a3ff6da0f60c72599611e875a0562719b3dde8d"
LICENSE = "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4"
LIMIT = 2 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode()


def decode(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result

    def invalid(_):
        raise ValueError("non-finite JSON number")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=invalid)


def project_document(raw):
    """Use the existing project-ssot parser, never code from the package."""
    text = public_text(raw)
    if not text.lstrip().startswith("DOCUMENT PROJECT"):
        project = decode(raw)
        require(isinstance(project, dict), "expected a project document")
        public_text(encode(project))
        return project
    from importlib.util import find_spec

    spec = find_spec("project_ssot")
    require(spec and spec.origin, "provision the pinned project-ssot reader")
    source = Path(spec.origin)
    require(
        source.name == "project_ssot.py"
        and digest(source.read_bytes()) == "c334afd88f7aee28e4ee9d7af80fa02260cf9a0b795bf936994c3c19f56a80f8"
        and digest(read(source.parent.parent, "registry/homes.json"))
        == "95e6cfb74586e07a3b115c44d7095fb10f63e1d9e98ec627d22e4070da7f8b8b",
        "project-ssot reader pin mismatch",
    )
    from project_ssot import parse_dsl, render_dsl, validate_decision

    document = parse_dsl(text)
    require(not validate_decision(document), "project-ssot validation failed")
    require(render_dsl(document) == text, "lossy or noncanonical DOCUMENT PROJECT")
    public_text(encode(document))
    return document


def validate(data, schema, pin):
    from jsonschema import Draft202012Validator

    require(digest(schema) == pin, "schema pin mismatch")
    # Only independently pinned, self-contained schemas are admitted.
    validator = Draft202012Validator(decode(schema))
    error = next(validator.iter_errors(data), None)
    if error:
        raise ValueError(f"schema mismatch at {error.json_path} ({error.validator})")


def relative(name):
    require(
        isinstance(name, str)
        and 0 < len(name) <= 240
        and all(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", part) for part in name.split("/")),
        "unsafe relative path",
    )
    return PurePosixPath(name)


def no_symlinks(path):
    absolute = path.absolute()
    require(not any(p.is_symlink() for p in (absolute, *absolute.parents)), "symlink in path")


def path_in(root, name):
    path = Path(root)
    no_symlinks(path)
    require(path.is_dir(), "invalid root")
    for part in relative(name).parts:
        path /= part
        require(not path.is_symlink(), f"symlink in {name}")
    return path


def read(root, name):
    path = path_in(root, name)
    require(path.is_file() and path.stat().st_size <= LIMIT, f"missing or oversized: {name}")
    return path.read_bytes()


def update(path, data, check=False, *, header=None, replace_sha256=None):
    """Only replace the requested regular target. Avoid churn on a second pass."""
    no_symlinks(path)
    original = None
    if path.exists():
        require(path.is_file(), "not a regular output")
        original = path.read_bytes()
        if original == data:
            return False
    if check:
        raise ValueError(f"drift: {path.name}. Edit README.template.md, docs/ or README.dsl")
    if replace_sha256 is not None:
        require(original is not None and digest(original) == replace_sha256, "baseline SHA-256 mismatch")
    elif original is not None and header is not None:
        require(original.startswith(header), "manual README needs a reviewed --replace-sha256")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(data)
            out.flush()
            os.fchmod(out.fileno(), 0o644)
            no_symlinks(path)
            require(
                (path.read_bytes() if path.exists() else None) == original, "output changed during render"
            )
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)
    return True


def public_text(raw):
    text = raw.decode("utf-8")
    require(
        not has_secret_literal(text)
        and not re.search(
            r"(?i)(?:/home/|/Users/|\b[A-Z]:[\\/]|\bfile:(?=\S)|/tmp/|/root/|/run/user/|/var/log/|\.subactor/|"
            r"\b(?:password|passwd|secret|access[_-]?token|api[_-]?key)\b[\"']?\s*[:=]\s*\S|"
            r"\b(?:gh[ousr]_|github_pat_)[a-z0-9_]{12,}|https?://[^/\s]+@|"
            r"[\x00-\x08\x0b\x0c\x0e-\x1f\x85\u2028-\u202e\u2066-\u2069])",
            text,
        ),
        "non-public or unsafe text",
    )
    return text


def static_svg(raw):
    """Small positive list for image-mode diagrams and icons, never active XML."""
    from xml.etree.ElementTree import ParseError

    from defusedxml.common import DefusedXmlException
    from defusedxml.ElementTree import fromstring

    text = public_text(raw)
    require(not any(s in text for s in ("<!", "<?", "xmlns:")), "XML directives forbidden")
    try:
        root = fromstring(raw, forbid_dtd=True)
    except (ParseError, DefusedXmlException) as exc:
        raise ValueError("invalid SVG document") from exc
    ns = "{http://www.w3.org/2000/svg}"
    title = root.find(ns + "title")
    require(
        root.tag == ns + "svg"
        and title is not None
        and (title.text or "").strip()
        and root.get("role") == "img"
        and root.get("aria-labelledby")
        and title.get("id") == root.get("aria-labelledby"),
        "SVG needs a labelled title",
    )
    box = root.get("viewBox", "").split()
    require(
        len(box) == 4
        and box[:2] == ["0", "0"]
        and all(
            x.isdigit() and 0 < int(x) <= 2048
            for x in [*box[2:], root.get("width", ""), root.get("height", "")]
        ),
        "invalid SVG size",
    )
    tags = {
        ns + t for t in ["svg", "title", "desc", "path", "circle", "rect", "line", "polyline", "g", "text"]
    }
    attrs = {
        "id",
        "role",
        "aria-labelledby",
        "viewBox",
        "width",
        "height",
        "x",
        "y",
        "x1",
        "y1",
        "x2",
        "y2",
        "cx",
        "cy",
        "r",
        "rx",
        "ry",
        "d",
        "points",
        "fill",
        "stroke",
        "stroke-width",
        "stroke-linecap",
        "stroke-linejoin",
        "font-size",
        "font-weight",
        "font-family",
        "text-anchor",
    }
    ids = set()
    for element in root.iter():
        require(element.tag in tags and set(element.attrib) <= attrs, "active or unknown SVG")
        for key, value in element.attrib.items():
            require(re.fullmatch(r"[a-zA-Z0-9 #.,+_-]+", value), "unsafe SVG value")
            if key in ("stroke", "fill"):
                require(
                    re.fullmatch(r"none|#[a-fA-F0-9]{3}(?:[a-fA-F0-9]{3})?", value),
                    "SVG paint must be a local color",
                )
            if key == "id":
                require(value not in ids, "duplicate SVG id")
                ids.add(value)
    return title.text.strip()
