"""No cloning, credentials, shell examples or network required."""

import os
import sys
import tempfile
import unittest
from importlib.util import find_spec
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
READERS = all(find_spec(m) for m in ("markdown_it", "jsonschema", "defusedxml"))

from wellmanifest_registry.documentation import decode, digest, encode, static_svg
from wellmanifest_registry.documentation.catalog import build, unpack

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "schemas"
ICON = (ROOT / "tests/fixtures/documentation/policy.svg").read_bytes()
REPO = "example/docs"


def entry(key="icons/policy.svg", raw=ICON, kind="icon.svg", **extra):
    return dict(
        {
            "id": key,
            "kind": kind,
            "name": "Policy check",
            "language": "en",
            "repository": REPO,
            "path": "docs/" + key,
            "revision": "1" * 40,
            "version": "1.0.0",
            "sha256": digest(raw),
            "license": "Apache-2.0",
            "dependencies": [],
            "sensitivity": "public",
            "role": "documentation",
        },
        **extra,
    )


def pack(entries, files=None, previous=None):
    raw = encode({"entries": entries})

    def load(_, repo, rev, path):
        if path == "LICENSE":
            return (ROOT / path).read_bytes()
        return (files or {"icons/policy.svg": ICON})[path.removeprefix("docs/")]

    return build([(raw, digest(raw))], {REPO: ROOT}, SCHEMAS, loader=load, previous=previous)


@unittest.skipUnless(READERS, "install the documentation extra")
class DocumentationTest(unittest.TestCase):
    def test_menu_keeps_path_geometry_and_uses_the_item_label(self):
        from defusedxml.ElementTree import fromstring

        from wellmanifest_registry.documentation.icons import icon_source, menu_icon

        package, _ = pack([entry()])
        files, index = unpack(package, SCHEMAS, digest(package))
        uri = "artifact://icons/policy.svg"
        raw = files[index[uri]["id"]]
        view = menu_icon(uri, raw)
        self.assertEqual(view, menu_icon(uri, raw))
        self.assertNotIn(b"#", view)
        menu = fromstring(view)
        self.assertEqual(menu.get("aria-hidden"), "true")
        self.assertEqual(menu.get("focusable"), "false")
        self.assertEqual(menu.get("stroke"), "currentColor")
        self.assertEqual([p.get("d") for p in icon_source(raw) if p.get("d")], [p.get("d") for p in menu])

    def test_menu_rejects_bad_names_non_paths_and_unexpected_viewbox(self):
        from wellmanifest_registry.documentation.icons import menu_icon

        key = "artifact://icons/policy.svg"
        with self.assertRaisesRegex(ValueError, "icon id"):
            menu_icon("artifact://bad/path.svg", ICON)
        with self.assertRaisesRegex(ValueError, "flat paths"):
            menu_icon(key, ICON.replace(b"</svg>", b"<circle/></svg>"))
        raw = ICON.replace(b"0 0 24 24", b"0 0 30 30")
        with self.assertRaisesRegex(ValueError, "viewBox"):
            pack([entry(raw=raw)], {"icons/policy.svg": raw})

    def test_roundtrip(self):
        blob, _ = pack([entry()])
        data, index = unpack(blob, SCHEMAS, digest(blob))
        self.assertEqual(data["icons/policy.svg"], ICON)
        self.assertEqual(index["artifact://icons/policy.svg"]["revision"], "1" * 40)
        self.assertEqual(blob, pack([entry()])[0])

    def test_native_registry_recompiles_and_tracks_markdown(self):
        from wellmanifest_registry.emitter import run_registry_pipeline

        raw = b"# Start\n\n## End\n"
        doc = entry("guides/start.md", raw, "markdown")
        blob, _ = pack([doc], {doc["id"]: raw})
        files, index = unpack(blob, SCHEMAS, digest(blob))
        item = index["artifact://guides/start.md"]
        meta = {r["key"]: r["value"] for r in item["recorded"]}
        self.assertEqual(
            meta["children"], ["artifact://guides/start.md#start", "artifact://guides/start.md#end"]
        )
        self.assertEqual(meta["child_digests"][1], "sha256:" + digest(b"## End\n"))
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            for key, value in files.items():
                target = base / key
                target.parent.mkdir(exist_ok=True, parents=True)
                target.write_bytes(value)
            run_registry_pipeline(base / "artifacts.registry.policy", root=base, check=True)

    def test_allowlist_and_pins(self):
        with self.assertRaisesRegex(ValueError, "admission"):
            build([(b"{}", "0" * 64)], {}, SCHEMAS)
        for override in [
            {"sensitivity": "private"},
            {"sensitivity": "unknown"},
            {"license": "UNKNOWN"},
            {"revision": "main"},
            {"id": "../escape.svg"},
            {"id": "test/../other.svg"},
            {"path": "/test/a"},
            {"path": "docs/.env"},
            {"path": "docs/credentials/keys.json"},
            {"path": "docs/sub/../../a"},
            {"path": "sessions/output"},
            {"sha256": "0" * 64},
            {"unknown": "value"},
            {"kind": "unknown"},
            {"name": 'a"\nDO INCLUDE'},
            {"dependencies": ["icons/missing.svg"]},
        ]:
            with self.subTest(case=override), self.assertRaises(ValueError):
                pack([entry(**override)])
        with self.assertRaisesRegex(ValueError, "duplicate JSON"):
            decode(b'{"entries":[],"entries":[]}')
        with self.assertRaisesRegex(ValueError, "license"):
            raw = encode({"entries": [entry()]})
            build([(raw, digest(raw))], {REPO: ROOT}, SCHEMAS, loader=lambda *args: b"no")

    def test_dependency_graph(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            pack([entry(), entry()])
        with self.assertRaisesRegex(ValueError, "duplicate artifact source"):
            pack([entry(), entry("other/policy.svg", path="docs/icons/policy.svg")])
        with self.assertRaisesRegex(ValueError, "cyclic"):
            pack(
                [
                    entry(dependencies=["icons/b.svg"]),
                    entry("icons/b.svg", dependencies=["icons/policy.svg"]),
                ]
            )

    def test_no_hidden_or_tampered_member(self):
        from wellmanifest_registry.documentation.catalog import zip_bytes

        blob, _ = pack([entry()])
        with self.assertRaisesRegex(ValueError, "package pin"):
            unpack(blob, SCHEMAS, "0" * 64)
        files, _ = unpack(blob, SCHEMAS, digest(blob))
        for key in (
            "catalog.json",
            "catalog.json.meta.json",
            "artifacts.registry.policy",
            "components.json",
            "icons/policy.svg",
            "surprise.txt",
            "LICENSE",
        ):
            damaged = zip_bytes({**files, key: b"surprise"})
            with self.subTest(key=key), self.assertRaises(ValueError):
                unpack(damaged, SCHEMAS, digest(damaged))
        del files["icons/policy.svg"]
        missing = zip_bytes(files)
        with self.assertRaisesRegex(ValueError, "missing"):
            unpack(missing, SCHEMAS, digest(missing))

    def test_incremental_reuse_and_deletion(self):
        raw = b"# Chapter\n"
        before = entry("guides/a.md", raw, "markdown")
        files = {before["id"]: raw, "icons/policy.svg": ICON}
        blob, _ = pack([before, entry()], files)
        self.assertEqual(blob, pack([entry(), before], files)[0])
        updated = raw + b"\nNew.\n"
        files[before["id"]] = updated
        new = entry("guides/a.md", updated, "markdown")
        now, delta = pack([new, entry()], files, (blob, digest(blob)))
        self.assertEqual(delta, {"reused": ["icons/policy.svg"], "loaded": ["guides/a.md"], "removed": []})
        old, _ = unpack(blob, SCHEMAS, digest(blob))
        current, _ = unpack(now, SCHEMAS, digest(now))
        self.assertEqual(current["components.json"], old["components.json"])
        self.assertNotEqual(current["catalog.json"], old["catalog.json"])
        result, delta = pack([entry()], files, (now, digest(now)))
        self.assertEqual(delta["removed"], ["guides/a.md"])
        self.assertNotIn("guides/a.md", unpack(result, SCHEMAS, digest(result))[0])

    def test_svg_is_inert_and_accessible(self):
        self.assertEqual(static_svg(ICON), "Policy check")
        for extra in [
            b"<script/>",
            b"<foreignObject/>",
            b'<image href="https://example.com"/>',
            b"<style/>",
            b"<use/>",
            b'<g onload="start"/>',
            b'<rect fill="url(x)"/>',
            b'<g style="display:none"/>',
            b"<animate/>",
            b'<path id="policy-title"/>',
        ]:
            with self.subTest(tag=extra), self.assertRaises(ValueError):
                static_svg(ICON.replace(b"</svg>", extra + b"</svg>"))
        for raw in [
            b"<!DOCTYPE svg>" + ICON,
            ICON.replace(b"viewBox", b"viewbox"),
            ICON.replace(b"Policy check", b""),
            ICON.replace(b'role="img"', b""),
        ]:
            with self.assertRaises(ValueError):
                static_svg(raw)

    def test_ordinary_file_label_and_zip_boundary(self):
        raw = b"Generated file: documentation.md"
        blob, _ = pack([entry("docs/x.md", raw, "markdown")], {"docs/x.md": raw})
        hidden = blob + b"hidden"
        with self.assertRaisesRegex(ValueError, "hidden metadata"):
            unpack(hidden, SCHEMAS, digest(hidden))

    def test_private_and_active_content(self):
        for raw in [
            b"/home/example/hidden",
            b"file:///private",
            b"[escape](../../../readme.md)",
            b"[escape](%2e%2e/%2e%2e/%2e%2e/doc)",
            b"file:relative.txt",
            b"api_key = sensitive",
            b"ghp_" + b"0" * 28,
            b"<script>bad</script>",
            b"![load](https://example.com/a.svg)",
            b"[link](javascript:bad)",
            b"![include](artifact://missing/x.md)",
        ]:
            with self.subTest(raw=raw[:12]), self.assertRaises(ValueError):
                pack([entry("docs/x.md", raw, "markdown")], {"docs/x.md": raw})

    def test_source_spans_fences_duplicates_and_unicode(self):
        from wellmanifest_registry.documentation.markdown import (
            rewrite,
            sections,
            select,
        )

        body = (
            "# Intro\r\n\r\n<!-- docs:section cost -->\r\n## Żółć\r\n"
            "\r\n```python markpact:file path=x.py\r\n# Hidden\r\n```\r\n"
            "### Deep\r\n\r\n## Żółć\r\n"
        )
        records = sections(body)
        self.assertEqual([x.get("anchor") for x in records], ["intro", "żółć", None, "deep", "żółć-1"])
        self.assertEqual(records[2]["parent"], "cost")
        self.assertEqual(records[1]["sha256"], digest(select(body, "cost").encode()))
        self.assertIn("### Deep", select(body, "cost"))
        self.assertEqual(rewrite(body, lambda *_: self.fail()), body)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            sections(body.replace("### Deep", "<!-- docs:section cost -->\r\n### Deep"))
        with self.assertRaisesRegex(ValueError, "fragment"):
            select(body, "absent")

    def test_artifact_index_comments_share_ids_and_utf8_ranges(self):
        from wellmanifest_registry.documentation.markdown import (
            rewrite,
            sections,
            select,
        )

        text = (
            "<!-- artifact-id: sec:1 -->\r\n# Zażółć\r\n\r\n"
            "<!-- artifact-id: demo-file -->\r\n```text\r\n<!-- artifact-id: sec:1 -->\r\n```\r\n"
            "<!-- docs:section next -->\r\n# Other\r\n"
        )
        records = sections(text)
        self.assertEqual([x["id"] for x in records], ["sec:1", "demo-file", "next"])
        self.assertEqual(records[1]["parent"], "sec:1")
        self.assertEqual(rewrite(text, lambda *_: self.fail()), text)
        for record in records:
            raw = text.encode()[record["byte_start"] : record["byte_end"]]
            self.assertEqual(raw, select(text, record["id"]).encode())
            self.assertEqual(digest(raw), record["sha256"])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            sections(text.replace("docs:section next", "artifact-id: sec:1"))

    def test_filesystem_bounds(self):
        from wellmanifest_registry.documentation import read, update

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "alias").symlink_to(root)
            (root / "file").write_bytes(b"safe")
            with self.assertRaisesRegex(ValueError, "symlink"):
                read(root, "alias/file")
            with self.assertRaisesRegex(ValueError, "symlink"):
                update(root / "alias", b"bad")
            with self.assertRaisesRegex(ValueError, "missing"):
                read(root, "absent")
            self.assertEqual((root / "file").read_bytes(), b"safe")

    def test_encoded_private_descriptor(self):
        raw = b'{"detail":"\\u002fhome/example/docs"}'
        with self.assertRaisesRegex(ValueError, "non-public"):
            pack([entry("docs/x.json", raw, "script")], {"docs/x.json": raw})

    def test_symlink_ancestor_of_output_directory(self):
        from wellmanifest_registry.documentation import read, update

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "alias").symlink_to(root)
            (root / "nested").mkdir()
            (root / "nested/file").write_bytes(b"safe")
            with self.assertRaisesRegex(ValueError, "symlink"):
                read(root / "alias/nested", "file")
            with self.assertRaisesRegex(ValueError, "symlink"):
                update(root / "alias/nested/file", b"changed")
            self.assertEqual((root / "nested/file").read_bytes(), b"safe")

    def test_escaped_nonpublic_markdown(self):
        for dest in ("%2Fhome%2Falice%2Fproject", "https://example.org/%2Fhome%2Falice"):
            raw = f"[link]({dest})".encode()
            with self.subTest(dest=dest), self.assertRaises(ValueError):
                pack([entry("docs/x.md", raw, "markdown")], {"docs/x.md": raw})

    def test_broken_links(self):
        from wellmanifest_registry.documentation.markdown import check_links

        for url in [
            "../secret",
            "unknown.md",
            "#no-such-anchor",
            "%2e%2e/f",
            "https://user@example.com",
            "//example.com",
            "data:bad",
        ]:
            with self.subTest(url=url), self.assertRaises(ValueError):
                check_links(ROOT, f"[stub]({url})")


@unittest.skipUnless(os.environ.get("DOCS_PROJECT_SCHEMA"), "requires pinned external project-ssot schema")
@unittest.skipUnless(READERS, "install the documentation extra")
class RenderTest(unittest.TestCase):
    def setUp(self):
        from wellmanifest_registry.documentation.render import publish_local

        self.publish = publish_local
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.schema = Path(os.environ["DOCS_PROJECT_SCHEMA"]).read_bytes()
        self.project = {
            "schema": "wellmanifest.project-ssot/v1",
            "id": "example.docs",
            "name": "Documentation",
            "version": "1.0.0",
            "purpose": "Show documentation.",
            "placement": {"home": "example", "shape": "domain_pack"},
            "owners": [{"kind": "repository", "id": "github:" + REPO}],
            "policy": {
                "kind": "project_policy",
                "descriptionIsProjection": True,
                "readmeAuthority": "generated_from_document",
                "unknownPolicy": "reject",
                "effectModel": "propose-only",
                "analyzerTreatAsDebtUntilInterview": False,
                "adoptDoesNotImplyHome": True,
                "forbid": [
                    "treat_readme_as_authority",
                    "treat_analyzer_as_debt",
                    "infer_home_from_adopt",
                    "runtime_service_in_wellmanifest",
                    "crawl_live_repository",
                    "copy_adopted_standard",
                ],
            },
            "adopted": [
                {"standard": repo, "relation": "maps-to", "uri": "https://github.com/" + repo}
                for repo in ["wellmanifest/registry", "example/other"]
            ],
            "evidence": [],
            "relations": [],
            "questions": [],
        }
        self.template = (
            b"# Project\n\n<!-- TOC -->\n\n"
            b"Version ![Version](artifact://m/project.dsl#/version)\n\n"
            b"![Chapter](artifact://m/note.md#topic)\n\n"
            b"![Governance](artifact://m/project.dsl#/adopted)\n"
        )
        self.note = (
            b"# Cover\n\n## Topic\n\n[more](../extra.md#yes)\n\n"
            b"```sh markpact:run\ntouch sentinel\n![inert](artifact://x/y)\n```\n\n"
            b"### Detail\n\nText.\n\n## Unrelated\n"
        )
        (self.root / "docs").mkdir()
        (self.root / "docs/extra.md").write_text("## Yes\n")

    def inputs(self):
        files = {
            "m/note.md": self.note,
            "m/template.md": self.template,
            "m/project.dsl": encode(self.project),
        }
        entries = [
            entry(k, v, kind, dependencies=deps)
            for (k, v), kind, deps in zip(
                files.items(), ["markdown", "template", "dsl"], [[], ["m/note.md", "m/project.dsl"], []]
            )
        ]
        for k, v in files.items():
            dest = self.root / "docs" / k
            dest.parent.mkdir(exist_ok=True)
            dest.write_bytes(v)
        blob, _ = pack(entries, files)
        return (
            self.root,
            blob,
            digest(blob),
            SCHEMAS,
            self.schema,
            "artifact://m/project.dsl",
            "artifact://m/template.md",
        )

    def test_end_to_end_and_drift(self):
        inputs = self.inputs()
        readme = self.root / "README.md"
        self.assertTrue(self.publish(*inputs)["changed"])
        original = readme.read_bytes()
        self.assertIn(b"[Topic](#topic)", original)
        self.assertIn(b"[more](docs/extra.md#yes)", original)
        self.assertIn(b"touch sentinel", original)
        self.assertNotIn(b"Unrelated", original)
        self.assertIn(b"DECLARED", original)
        self.assertEqual(original.count(b"USED"), 1)
        self.assertFalse(self.publish(*inputs, check=True)["changed"])
        self.assertFalse(self.publish(*inputs)["changed"])
        self.assertEqual(original, readme.read_bytes())
        self.assertEqual(sorted(x.name for x in self.root.iterdir()), ["README.md", "docs"])
        readme.write_bytes(original + b"manual")
        with self.assertRaisesRegex(ValueError, "README.template.md"):
            self.publish(*inputs, check=True)
        self.assertEqual(readme.read_bytes(), original + b"manual")
        (self.root / "docs/m/note.md").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "source drift"):
            self.publish(*inputs)
        self.note = self.note.replace(b"Text.", b"Updated.")
        self.publish(*self.inputs())
        self.assertEqual(original.replace(b"Text.", b"Updated."), readme.read_bytes())

    def test_links_outside_fragment_keep_their_source(self):
        self.note = self.note.replace(b"Text.", b"[here](#detail) [there](#unrelated)")
        self.publish(*self.inputs())
        self.assertIn(
            b"[here](#detail) [there](docs/m/note.md#unrelated)", (self.root / "README.md").read_bytes()
        )

    def test_migration_requires_the_reviewed_manual_readme(self):
        inputs = self.inputs()
        readme = self.root / "README.md"
        manual = b"# Original\n\nLegal notice.\n"
        readme.write_bytes(manual)
        with self.assertRaisesRegex(ValueError, "manual README"):
            self.publish(*inputs)
        with self.assertRaisesRegex(ValueError, "baseline"):
            self.publish(*inputs, replace_sha256="0" * 64)
        self.assertEqual(readme.read_bytes(), manual)
        self.assertTrue(self.publish(*inputs, replace_sha256=digest(manual))["changed"])
        self.assertFalse(self.publish(*inputs, replace_sha256=digest(manual))["changed"])
        readme.unlink()
        with self.assertRaisesRegex(ValueError, "baseline"):
            self.publish(*inputs, replace_sha256=digest(manual))
        self.assertFalse(readme.exists())

    def test_output_is_never_an_input(self):
        self.note = b"# Cover\n\n## Topic\n\nOriginal text.\n"
        args = list(self.inputs())
        data, _ = unpack(args[1], SCHEMAS, args[2])
        rows = decode(data["entries.json"])["entries"]
        row = next(item for item in rows if item["id"] == "m/note.md")
        row["path"] = "README.md"
        data["README.md"] = data[row["id"]]
        readme = self.root / "README.md"
        readme.write_bytes(self.note)
        args[1], _ = pack(rows, data)
        args[2] = digest(args[1])
        with self.assertRaisesRegex(ValueError, "output is an input"):
            self.publish(*args, replace_sha256=digest(self.note))
        self.assertEqual(readme.read_bytes(), self.note)

    @unittest.skipUnless(find_spec("project_ssot"), "requires the pinned project-ssot reader")
    def test_native_document_project(self):
        import project_ssot

        from wellmanifest_registry.documentation import project_document

        self.project["placement"]["home"] = "wellmanifest"
        raw = project_ssot.render_dsl(self.project).encode()
        self.assertEqual(project_document(raw)["id"], self.project["id"])
        with self.assertRaises(ValueError):
            project_document(raw + b"UNKNOWN field\n")

    def test_static_asset_requires_binding(self):
        from wellmanifest_registry.documentation.render import static_asset

        project_uri = "artifact://m/project.dsl"
        uri = "artifact://m/governance.svg"
        row = {
            "kind": "diagram",
            "repository": REPO,
            "recorded": [{"key": "role", "value": "governance"}, {"key": "dependencies", "value": []}],
        }
        index = {uri: row, project_uri: {"repository": REPO, "id": "m/project.dsl", "kind": "dsl"}}
        roles = [("Documentation", "wellmanifest/registry", "0.3.0", "Index", "docs/project.dsl", "USED")]
        with self.assertRaisesRegex(ValueError, "diagram must reference"):
            static_asset({}, index, uri, project_uri, self.project, roles)
        with self.assertRaisesRegex(ValueError, "static image"):
            static_asset({}, index, project_uri, project_uri, self.project, roles)
        row["recorded"][1]["value"].append(index[project_uri]["id"])
        self.assertIn(
            "uses wellmanifest/registry",
            static_svg(static_asset({}, index, uri, project_uri, self.project, roles)),
        )
        with self.assertRaisesRegex(ValueError, "invalid SVG"):
            static_svg(b"<svg>")

    def test_declared_lens_is_not_proof_of_execution(self):
        from wellmanifest_registry.documentation.governance import dependencies

        standard = {
            "schema": "wellmanifest.webpage/standard/v1",
            "adopt": ["example/other"],
            "lenses": [{"id": "layout", "adopt": "example/other"}],
        }
        rows = dependencies(self.project, [("other", "standard/one.json", standard)], "docs/example.json")
        self.assertEqual(rows[1][3:], ("Audit layout", "standard/one.json", "DECLARED"))
        standard["lenses"][0]["id"] = "a|b"
        with self.assertRaisesRegex(ValueError, "audit lens"):
            dependencies(self.project, [("other", "standard/one.json", standard)], "docs/example.json")

    def test_pinned_declarations_do_not_become_used(self):
        revision = "a" * 40
        self.project["adopted"][1]["uri"] += "/tree/" + revision
        self.publish(*self.inputs())
        text = (self.root / "README.md").read_text()
        self.assertIn("https://github.com/example/other/tree/" + revision, text)
        self.assertIn("DECLARED", next(l for l in text.splitlines() if revision in l))
        self.project["adopted"][1]["uri"] += "/more"
        with self.assertRaisesRegex(ValueError, "identity mismatch"):
            self.publish(*self.inputs())

    def test_version_drift(self):
        self.project["version"] = "2.0.0"
        with self.assertRaisesRegex(ValueError, "project version"):
            self.publish(*self.inputs())

    def test_failures_leave_destination_intact(self):
        readme = self.root / "README.md"
        readme.write_bytes(b"protected")
        with self.assertRaisesRegex(ValueError, "schema pin"):
            args = list(self.inputs())
            args[4] = b"{}"
            self.publish(*args)
        self.project["extra"] = "denied"
        with self.assertRaisesRegex(ValueError, "schema mismatch"):
            self.publish(*self.inputs())
        del self.project["extra"]
        self.project["unconfirmed"] = ["version"]
        with self.assertRaisesRegex(ValueError, "unconfirmed"):
            self.publish(*self.inputs())
        self.assertEqual(readme.read_bytes(), b"protected")
