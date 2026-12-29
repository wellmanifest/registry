---
{
  "schema": "wellmanifest.docs/document/v1",
  "id": "documentation-projection",
  "kind": "information",
  "version": 1,
  "title": "Offline documentation projections",
  "status": "proposed",
  "owner": "wellmanifest/registry",
  "scope": "repository",
  "created": "2026-12-29",
  "updated": "2026-12-29",
  "review_after": "2027-03-29",
  "source_revision": "361260ff194888939a72aaf15504d2e98b0c81b4",
  "affected_repositories": ["wellmanifest/registry", "wellmanifest/webpage"],
  "evidence": ["repo://spec/REGISTRY_STANDARD.md", "repo://operations/dockuri.json"]
}
---

# Offline documentation projections

<!-- docs:section purpose -->
## Purpose

Generate one Markdown overview from reviewed public Git objects. Authors maintain
the template, documentation and formal project description. A byte comparison
protects the generated file from accidental edits.

<!-- docs:section scope -->
## Scope

This optional profile accompanies the documentation adapter in ticket-021.
Install the `documentation` extra in the enrolled tool environment. The base CLI
and its dependencies stay unchanged. Publication and execution require separate
decisions. Use this profile on a staging tree before adopting it.

<!-- docs:section evidence -->
## Evidence

The [Registry standard](../../spec/REGISTRY_STANDARD.md) owns Policy DSL v1.1
sources, sidecars and drift. The
[project schema](https://github.com/wellmanifest/project-ssot/blob/26760c928d40f9e93247e26e4ee165caa62afb41/schemas/project-ssot.schema.json)
accepts v1 and v2 JSON AST. Prefer v2 for capabilities. Schema bytes are pinned
independently of the candidate. A release must qualify any new pin.

For a native `README.dsl`, provision the pinned project-ssot checkout's `src`
on the trusted interpreter path. Keep its `registry/homes.json` in place.
The adapter checks the reader and homes file hashes, then uses the native
`parse_dsl`, `validate_decision` and `render_dsl`. An exact round trip protects
against silently ignored clauses. Store JSON AST in a `.json` file for tools
that infer syntax from the extension. Keep one editable description.

<!-- docs:section content -->
## Content

Each repository supplies a reviewed JSON `entries` array. Use the existing
artifact ID convention, for example `icons/policy.svg` becomes
`artifact://icons/policy.svg`. Specify `kind`, `name`, `id`, `repository`
(owner/name), `revision` (full commit), `path`, `sha256` (hex file digest),
`license`, `language`, `version`, sorted `dependencies` (IDs), `role` and
`sensitivity`. Roots, admitted manifest hashes and the schema directory come
from the operator. Inspect rights and contents before approving each digest.
Never calculate approval from an incoming file in the consuming job.

Use the same pinned environment for each command. Supply one `--admit` and
`--repo` per source. A trusted job may provide `--previous SHA256=ZIP` to
reuse unchanged objects. Read the removal list before replacing a prior catalog.

```sh
python -m wellmanifest_registry.documentation --schemas "$SCHEMAS" bundle \
  --admit "$ALLOW_A=$MANIFEST_A" --repo "$REPO_A=$CHECKOUT_A" \
  --admit "$ALLOW_B=$MANIFEST_B" --repo "$REPO_B=$CHECKOUT_B" \
  --output "$OUT/public.zip"
python -m wellmanifest_registry.documentation --schemas "$SCHEMAS" verify \
  --package "$DIGEST=$OUT/public.zip"
python -m wellmanifest_registry.documentation --schemas "$SCHEMAS" check \
  --package "$DIGEST=$OUT/public.zip" --root "$CONSUMER" \
  --project-schema "$PROJECT_SCHEMA" --project artifact://webpage/readme.dsl \
  --template artifact://webpage/template.md
```

Replace `check` with `render` to update only the consumer's `README.md`.
When migrating a manual README, supply `--replace-sha256` with its exact
reviewed SHA-256. A changed baseline stops the migration. Keep this value
independent of the working copy. A missing destination or a file carrying the
generated header can be rendered without that flag. Use `check` for routine
verification. The consumer's output cannot also be a source in the catalog.
The `asset` command sends one static SVG to stdout. Pass `--package`,
`--project-schema` and `--project` as above, plus
`--uri artifact://diagrams/governance.svg` or `--uri artifact://icons/policy.svg`.
The diagram is regenerated from the project's verified dependencies. Inspect
the bytes, then stage approved images separately at `docs/assets/<id>`.
The ordinary README command never writes assets. Refresh changed
sources and evidence pins before rebuilding. The template uses root-relative
Markdown destinations. Included documents use their own directories.
Keep each functional icon on a `0 0 24 24` viewBox. For a labelled
[Wellmanifest Menu](https://github.com/wellmanifest/menu/blob/3bcc8b445d4df1b00e8d6b8fd558149c004de212/docs/standard/POLICY.md)
item, `asset --menu` projects a registered flat path icon as an outline with
`currentColor`, `aria-hidden="true"` and `focusable="false"`. Check that the
menu ID is available before adoption. Keep the labelled, fixed-contrast SVG
and equivalent alt text for Markdown. Review the two views visually.

An ordinary link points to a file. A standalone image of Markdown includes
its content or selected heading subtree, for example
`![Severity](artifact://webpage/reader.md#severity)`. A DSL image selects
a public JSON pointer (`/name`, `/version`, `/purpose` or `/adopted`).
The latter generates an evidence table. An image of static SVG uses the
verified title as alt text. Insert one `<!-- TOC -->` slot for the final
heading order. Code fences and inline code remain inert.
The JSON result contains sources, link targets, governance and output digest.
Line and UTF-8 byte ranges are zero-based and end-exclusive. A section
covers its heading through the end of its subtree. A fenced block includes
both fences. The digest covers that exact slice. Place an existing Docs
section marker immediately before its heading. For portable IDs across tools, use the conversation-protocol
comment `<!-- artifact-id: evidence -->` before a heading or fence.
Choose one marker per node. A derived slug or fence position requires review
when the text moves.

For an independent check, pin the published conversation-protocol operation
`proc://wellmanifest-conversation-protocol/index-markdown-artifacts/v1`
and the Report operation
`proc://wellmanifest-report/validate-markdown-artifact-receipt/v1`.
Run both readers on the exact output and bind the digest and revision.
Compare the receipt's heading line with the first line of the Registry
subtree. Fence ranges must agree exactly. Neither operation grants execution
or acceptance. The adapter tracks references and checks the local
images before it attempts an atomic README replacement.
Only an observed compilation or schema check can yield `USED` in this
profile. The remaining adoptions and service routes stay `DECLARED`.
A locked dependency may use its full GitHub tree URL. The table shows the
short revision and retains the complete pin in the link.

<!-- docs:section limitations -->
## Limitations

This profile admits up to 64 explicitly reviewed artifacts, 2 MiB each,
16 MiB per archive, and a known Apache-2.0 license text. Inline HTML,
unreviewed variants, symlinks, active SVG, unknown fields and unresolved
dependencies fail closed. Use local inline Markdown links without titles.
Review reference-style links and complex lists before migration.
A script entry describes inert JSON metadata. No renderer executes examples.

For CoTutorial the existing read operation is
`proc://wellmanifest-registry/projection/verify/v1` in the
[operation manifest](../../operations/dockuri.json). Pin the manifest and
resolve it with `wellmanifest_registry.cross_repo.adapt_dockuri_manifest`.
Confirm the resulting input, logic and output URNs with
`validate_three_urn_binding` before any invocation. Check the Registry and
URIProcess read results for parity. Rendering
writes a file and is outside that read operation. A catalog entry does not
grant permission to execute. The companion CLI is an explicit local interface.

<!-- docs:section next_actions -->
## Next actions

Review the two related changes together. Compare two clean runs, inspect
the source map and keep the original README revision for rollback. Migrate
one consumer at a time. For an already generated README, run only the drift
check. Do not infer deployment or independent acceptance from local results.
