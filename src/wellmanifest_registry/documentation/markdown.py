"""Lossless GFM source spans. Only explicit Markdown link destinations change."""

from __future__ import annotations

import re
from urllib.parse import unquote, urlsplit

from markdown_it import MarkdownIt
from markdown_it.rules_inline import image, link

from . import digest, path_in, require

MENU = "<!-- TOC -->"
# Accept existing Docs markers and the portable conversation-protocol comment.
SECTION = re.compile(r"<!--(?: docs:section |\s*artifact-id:\s*)([A-Za-z0-9][A-Za-z0-9._:-]*)\s*-->")
MD = MarkdownIt("commonmark").enable(["table", "strikethrough"])


def _track(rule):
    def tracked(state, silent):
        start, before = state.pos, len(state.tokens)
        ok = rule(state, silent)
        if ok and not silent:
            # state positions refer to the current inline token, not rendered HTML.
            token = next(t for t in state.tokens[before:] if t.type in ("link_open", "image"))
            token.meta["span"] = start, state.pos
        return ok

    return tracked


MD.inline.ruler.at("link", _track(link))
MD.inline.ruler.at("image", _track(image))


def sections(text):
    """Heading and fenced-block identities include exact source bytes, in order."""
    lines = text.splitlines(keepends=True)
    tokens = MD.parse(text)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line.encode("utf-8")))
    slugs, explicit, result, stack = set(), set(), [], []
    markers = {}
    for token in tokens:
        if token.type == "html_block" and (marker := SECTION.fullmatch(token.content.strip())):
            require(marker[1] not in explicit, "duplicate section id")
            explicit.add(marker[1])
            markers[token.map[0]] = marker[1]
    for i, t in enumerate(tokens):
        if t.type not in ("heading_open", "fence"):
            continue
        start, end = t.map
        identity = markers.get(start - 1)
        if t.type == "heading_open":
            level = int(t.tag[1:])
            while stack and stack[-1]["level"] >= level:
                stack.pop()["end"] = start - bool(identity)
            title = "".join(
                x.content for x in tokens[i + 1].children if x.type in {"text", "code_inline", "image"}
            ).strip()
            base = re.sub(r"[^\w -]", "", title.lower()).replace(" ", "-")
            slug, n = base, 0
            while slug in slugs:
                n += 1
                slug = f"{base}-{n}"
            slugs.add(slug)
            item = {
                "kind": "section",
                "title": title,
                "anchor": slug,
                "level": level,
                "start": start,
                "end": len(lines),
                "id": identity or slug,
            }
        else:
            item = {
                "kind": "code",
                "info": t.info,
                "start": start,
                "end": end,
                "id": identity or f"block-{start + 1}",
            }
        item.update(parent=stack[-1]["id"] if stack else None, identity="explicit" if identity else "derived")
        result.append(item)
        if t.type == "heading_open":
            stack.append(item)
    seen = set()
    for item in result:
        require(item["id"] not in seen, "duplicate child id")
        seen.add(item["id"])
        raw = "".join(lines[item["start"] : item["end"]]).encode()
        item["byte_start"], item["byte_end"] = offsets[item["start"]], offsets[item["end"]]
        item["sha256"] = digest(raw)
    require(all(i["id"] == i.get("anchor") or i["id"] not in slugs for i in result), "ambiguous section id")
    return result


def select(text, fragment):
    children = sections(text)
    if not fragment:
        return text
    hits = [i for i in children if fragment in (i["id"], i.get("anchor"))]
    require(len(hits) == 1, "missing or ambiguous fragment")
    item = hits[0]
    return "".join(text.splitlines(keepends=True)[item["start"] : item["end"]])


def toc(text):
    lines = []
    for item in sections(text):
        if item["kind"] == "section" and item["level"] > 1:
            label = re.sub(r"([\\\[\]])", r"\\\1", item["title"])
            require(item["anchor"], "heading without an addressable anchor")
            lines.append("  " * (item["level"] - 2) + f"- [{label}](#{item['anchor']})")
    return "\n".join(lines)


def rewrite(text, resolve):
    """Retain the original bytes around AST-proven spans, including code fences."""
    lines = text.splitlines(keepends=True)
    edits = []
    env = {}
    tokens = MD.parse(text, env)
    require(not env.get("references"), "reference-style links require explicit migration")
    for t in tokens:
        if t.type == "html_block":
            require(t.content.strip() == MENU or SECTION.fullmatch(t.content.strip()), "raw HTML blocked")
        if t.type != "inline":
            continue
        for child in t.children:
            require(child.type != "html_inline", "inline HTML blocked")
            if child.type == "text":
                require(
                    not re.search(r"\]\(\s*(?:javascript|file|data|vbscript):", child.content, re.IGNORECASE),
                    "unsafe link scheme",
                )
                require("artifact://" not in child.content, "malformed artifact reference")
            if child.type not in ("image", "link_open"):
                continue
            is_image = child.type == "image"
            dest = child.attrs["src" if is_image else "href"]
            span = child.meta.get("span")
            if not span:
                require(dest.startswith("https://"), "unsupported autolink")
                resolve(dest, is_image, "", False)
                continue
            start, end = span
            raw = t.content[start:end]
            offset = raw.rfind("](" + dest + ")")
            require(offset >= 0, "use explicit inline destinations without titles")
            replacement, whole = resolve(dest, is_image, raw, t.content.strip() == raw)
            if not whole:
                start += offset + 2
                end -= 1
            if replacement == t.content[start:end]:
                continue
            lo, hi = t.map
            source = "".join(lines[lo:hi])
            require(source.count(t.content) == 1, "ambiguous multiline link position")
            base = sum(map(len, lines[:lo])) + source.index(t.content)
            edits.append((base + start, base + end, replacement))
    previous = len(text)
    for start, end, value in sorted(edits, reverse=True):
        require(end <= previous, "overlapping Markdown replacements")
        text = text[:start] + value + text[end:]
        previous = start
    return text


def check_links(root, text):
    checked = []

    def check(url, is_image, raw, block):
        parsed = urlsplit(url)
        if parsed.scheme:
            require(
                not is_image and parsed.scheme == "https" and parsed.hostname and parsed.username is None,
                "unsafe external reference",
            )
        else:
            require(not parsed.netloc and not parsed.query and not url.startswith("/"), "unsafe link")
            name = unquote(parsed.path)
            target = path_in(root, name) if name else None
            if target:
                require(target.is_file(), f"broken local link: {name}")
            if parsed.fragment:
                source = target.read_text(encoding="utf-8") if target else text
                anchors = {item.get("anchor") for item in sections(source)}
                require(unquote(parsed.fragment) in anchors, f"broken anchor: {url}")
            if is_image:
                require(name.endswith(".svg") and raw[2 : raw.index("]")].strip(), "missing image alt")
        checked.append(url)
        return url, False

    rewrite(text, check)
    return checked
