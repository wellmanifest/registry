"""Adapt reviewed image-mode glyphs to the decorative Wellmanifest Menu profile."""

from __future__ import annotations

import re
from xml.etree import ElementTree as ET

from . import require, static_svg

BOX = "0 0 24 24"
NS = "{http://www.w3.org/2000/svg}"


def icon_source(raw):
    from defusedxml.ElementTree import fromstring

    static_svg(raw)
    root = fromstring(raw, forbid_dtd=True)
    require(root.get("viewBox") == BOX, "icon needs a 24-unit viewBox")
    return root


def menu_icon(uri, raw):
    """Keep the geometry, outline each path, and let the item supply its label."""
    require(re.fullmatch(r"artifact://icons/[a-z0-9][a-z0-9-]*\.svg", uri), "invalid menu icon id")
    source = icon_source(raw)
    result = ET.Element(
        "svg",
        {
            "xmlns": "http://www.w3.org/2000/svg",
            "viewBox": BOX,
            "aria-hidden": "true",
            "focusable": "false",
            "fill": "none",
            "stroke": "currentColor",
            "stroke-linecap": "round",
            "stroke-linejoin": "round",
        },
    )
    for node in source:
        if node.tag in (NS + "title", NS + "desc"):
            continue
        require(node.tag == NS + "path" and node.get("d") and not len(node), "menu needs flat paths")
        ET.SubElement(result, "path", {"d": node.get("d"), "stroke-width": node.get("stroke-width", "2")})
    require(len(result), "empty menu icon")
    return ET.tostring(result, encoding="utf-8") + b"\n"
