import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { loadProjection, verifyProjectionStrict } from "../js/registry-reader.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("loadProjection verifies dual-hash, spec, and extraArtifacts on example projection", () => {
  const exRoot = path.join(ROOT, "examples");
  const projPath = path.join(exRoot, "generated/poa-registry.json");

  const summary = verifyProjectionStrict(projPath, {
    root: exRoot,
    expectedTargetSchema: "wellmanifest.poa/registry/v1",
  }).summary;
  assert.equal(summary.status, "REGISTRY-RUNTIME-PASS");
  assert.equal(summary.verifiedExtraArtifacts, 2);

  const proj = loadProjection(projPath, { root: exRoot });
  assert.equal(proj.projectionId, "POA_MENU_V1");
  assert.equal(proj.entryCount, 1);
  assert.deepEqual(proj.ids(), ["poa:paxlet-verify"]);
  assert.deepEqual(proj.uris(), ["proc://dockuri/paxlet/verify/v1"]);
  assert.equal(proj.filterEffects(["pure", "read"]).length, 1);
  assert.equal(proj.filterEffects(["write"]).length, 0);

  const item = proj.byId("poa:paxlet-verify");
  assert.ok(item);
  item.id = "mutated";
  assert.deepEqual(proj.ids(), ["poa:paxlet-verify"]);
});

test("loadProjection fails closed on drift, authority tampering, and wrong schema", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "wm-reg-js-"));
  try {
    const exDir = path.join(tmp, "examples");
    fs.cpSync(path.join(ROOT, "examples"), exDir, { recursive: true });
    const projPath = path.join(exDir, "generated/poa-registry.json");
    const toonPath = path.join(exDir, "generated/poa-registry.toon");

    assert.throws(
      () => loadProjection(projPath, { root: exDir, expectedTargetSchema: "wrong/schema/v1" }),
      /REG-SPEC-002/,
    );

    const origToon = fs.readFileSync(toonPath);
    fs.writeFileSync(toonPath, Buffer.concat([origToon, Buffer.from("\n")]));
    assert.throws(() => loadProjection(projPath, { root: exDir }), /REG-DRIFT-001/);
    fs.writeFileSync(toonPath, origToon);

    const origProj = fs.readFileSync(projPath);
    fs.writeFileSync(projPath, Buffer.concat([origProj, Buffer.from("\n")]));
    assert.throws(() => loadProjection(projPath, { root: exDir }), /REG-DRIFT-001/);

    const doc = JSON.parse(origProj.toString("utf8"));
    doc.grants_execution_authority = true;
    fs.writeFileSync(projPath, JSON.stringify(doc));
    assert.throws(() => loadProjection(projPath, { root: exDir }), /REG-AUTH-001/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("loadProjection enforces checkSources and checkTtl on dynamic fleet projection", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "wm-reg-dyn-js-"));
  try {
    const exDir = path.join(tmp, "examples");
    fs.cpSync(path.join(ROOT, "examples"), exDir, { recursive: true });
    const projPath = path.join(exDir, "generated/dynamic-fleet.json");

    const loaded = loadProjection(projPath, {
      root: exDir,
      expectedTargetSchema: "wellmanifest.registry/fleet-policy/v1",
      checkSources: true,
      checkTtl: true,
      nowMs: fs.statSync(projPath).mtimeMs + 5000,
    });
    assert.deepEqual(loaded.ids(), ["semcod/gitev", "wellmanifest/sample"]);

    assert.throws(
      () =>
        loadProjection(projPath, {
          root: exDir,
          checkSources: true,
          checkTtl: true,
          nowMs: fs.statSync(projPath).mtimeMs + 4000 * 1000,
        }),
      /REG-DRIFT-001/,
    );

    const decl = path.join(exDir, "fixtures/fleet-workspace/semcod/gitev/.governance/required-checks.json");
    fs.writeFileSync(decl, `${fs.readFileSync(decl, "utf8")}\n`);
    assert.throws(() => loadProjection(projPath, { root: exDir, checkSources: true }), /REG-DRIFT-001/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
