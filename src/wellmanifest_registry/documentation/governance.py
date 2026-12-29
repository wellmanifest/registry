"""Project statements are weaker than observed validation of an exact input."""

from __future__ import annotations

import re
from html import escape

from .. import __version__
from . import require


def dependencies(project, evidence, project_path):
    """Call only after verifying the Registry package and project JSON Schema."""
    rows = []
    mappings, declared, adoptions, lenses = {}, set(), {}, {}
    for kind, path, data in evidence:
        if isinstance(data.get("adopt"), list):
            for standard in data["adopt"]:
                adoptions[standard] = path
        if data.get("schema") == "wellmanifest.webpage/standard/v1":
            for lens in data.get("lenses", []):
                if lens.get("adopt"):
                    require(re.fullmatch(r"[a-z0-9-]+", lens["id"]), "invalid audit lens")
                    lenses.setdefault(lens["adopt"], []).append(lens["id"])
        if kind == "dsl-manifest":
            require(
                data.get("id") == project["id"] and data.get("version") == project["version"],
                "stale or foreign DSL manifest",
            )
            for item in data.get("mappings", []):
                key = item["standard"]
                require(key not in mappings, "duplicate mapping")
                mappings[key] = (item["version"], path)
    proof = {
        "wellmanifest/registry": ("Documentation", __version__, "Compile and verify the artifact index"),
        "wellmanifest/project-ssot": (
            "Governance",
            project["schema"].rsplit("/", 1)[1],
            "Validate the public description",
        ),
    }
    for item in project["adopted"]:
        repo = item["standard"]
        require(
            re.fullmatch(r"[a-z0-9-]+/[a-z0-9.-]+", repo) and repo not in declared,
            "duplicate or invalid dependency",
        )
        declared.add(repo)
        url = item.get("uri", "")
        match = re.fullmatch(re.escape("https://github.com/" + repo) + r"(?:/tree/([a-f0-9]{40}))?", url)
        require(match, "dependency identity mismatch")
        revision = match[1]
        if repo in proof:
            group, version, purpose = proof[repo]
            source, status = project_path, "USED"
        elif repo in mappings:
            version, source = mappings[repo]
            group, purpose, status = "Governance", "Manifest mapping", "DECLARED"
        else:
            group = "Build/test" if repo == "wellmanifest/new-project" else "Governance"
            version = revision or "unknown"
            purpose = "Change validation" if group == "Build/test" else "Adoption statement"
            source = project_path if revision else adoptions.get(repo, project_path)
            status = "DECLARED"
        if repo in lenses and status == "DECLARED":
            purpose = "Audit " + ", ".join(lenses[repo])
            source = adoptions.get(repo, source)
        rows.append((group, repo, version, purpose, source, status))
    for _, path, data in evidence:
        for service in data.values():
            if isinstance(service, dict) and {"home", "application", "function"} <= service.keys():
                repo = service["home"]
                require(re.fullmatch(r"[a-z0-9-]+/[a-z0-9.-]+", repo), "invalid service identity")
                route = service["application"] + "/" + service["function"]
                rows.append(("Runtime", repo, route, "Service route", path, "DECLARED"))
    for row in rows:
        require(re.fullmatch(r"[a-zA-Z0-9./_+-]+", row[2]), "unsafe contract label")
    return rows


def table(rows):
    lines = [
        "| Scope | Dependency | Contract | Role | Evidence | Status |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for group, repo, version, purpose, path, status in rows:
        url = f"https://github.com/{repo}"
        if re.fullmatch(r"[a-f0-9]{40}", version):
            url += "/tree/" + version
            version = version[:12]
        label = "Standard" if path.startswith("standard/") else path.rsplit("/", 1)[-1]
        lines.append(
            f"| {group} | [{repo}]({url}) | `{version}` | {purpose} | [{label}]({path}) | {status} |"
        )
    return "\n".join(lines)


def diagram(project, rows):
    """An image has exactly the same edges as the textual description."""
    used = [repo for _, repo, _, _, _, status in rows if status == "USED"]
    require(used and len(used) <= 8, "diagram requires 1–8 verified dependencies")
    name = project["name"]
    require(re.fullmatch(r"[a-zA-Z0-9 ./_-]{1,28}", name), "unsafe project label")
    title = f"{name} uses " + " and ".join(used) + " to generate its README"
    height = 68 * len(used) + 32
    mid = height // 2
    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="650" height="{height}" viewBox="0 0 650 {height}" role="img" aria-labelledby="usage">',
        f'  <title id="usage">{escape(title)}</title>',
        f'  <rect x="1" y="1" width="648" height="{height - 2}" rx="14" fill="#f3f7fa" stroke="#64748b"/>',
        f'  <rect x="20" y="{mid - 24}" width="246" height="48" rx="8" fill="#133452"/>',
        f'  <text x="143" y="{mid + 5}" font-size="15" font-weight="600" font-family="sans-serif" text-anchor="middle" fill="#fff">{escape(name)}</text>',
    ]
    for i, repo in enumerate(used):
        y = 50 + 68 * i
        svg += [
            f'  <path d="M266 {mid} H300 V{y} H339 M333 {y - 5} L339 {y} L333 {y + 5}" stroke="#136269" stroke-width="2" fill="none"/>',
            f'  <rect x="342" y="{y - 24}" width="286" height="48" rx="8" fill="#d8f3ee" stroke="#136269"/>',
            f'  <text x="485" y="{y + 5}" font-family="sans-serif" font-size="15" text-anchor="middle" fill="#133452">{escape(repo)}</text>',
        ]
    return ("\n".join([*svg, "</svg>"]) + "\n").encode()
