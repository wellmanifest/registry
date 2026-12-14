#!/usr/bin/env node
/**
 * Zero-dependency ESM verifier for wellmanifest/registry projections and sidecars.
 * Ensures generated catalog JSON matches its .meta.json SHA-256 and carries no
 * execution authority grant.
 */

import {createHash} from "node:crypto";
import {readFileSync, existsSync} from "node:fs";
import {resolve} from "node:path";

function sha256(buf) {
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

export function verifyProjection(projectionPath) {
  const abs = resolve(projectionPath);
  const metaPath = `${abs}.meta.json`;
  if (!existsSync(abs)) {
    throw new Error(`REG-DRIFT-001: missing projection ${abs}`);
  }
  if (!existsSync(metaPath)) {
    throw new Error(`REG-DRIFT-001: missing sidecar ${metaPath}`);
  }
  const raw = readFileSync(abs);
  const doc = JSON.parse(raw.toString("utf8"));
  const meta = JSON.parse(readFileSync(metaPath, "utf8"));

  if (doc.schema !== "wellmanifest.registry/projection/v1") {
    throw new Error(`REG-SPEC-002: invalid projection schema ${doc.schema}`);
  }
  if (doc.authority !== "catalog_only_no_execution_grant" || doc.grants_execution_authority !== false) {
    throw new Error("REG-AUTH-001: registry projection must not grant execution authority");
  }
  if (meta.schema !== "wellmanifest.registry/sidecar/v1") {
    throw new Error(`REG-DRIFT-001: invalid sidecar schema ${meta.schema}`);
  }
  const actualSha = sha256(raw);
  if (meta.artifactSha256 !== actualSha) {
    throw new Error(`REG-DRIFT-001: artifactSha256 mismatch (${actualSha} != ${meta.artifactSha256})`);
  }
  if (meta.specSha256 !== doc.spec_sha256) {
    throw new Error("REG-DRIFT-001: specSha256 mismatch between projection and sidecar");
  }
  return {
    projectionId: doc.projection_id,
    entryCount: doc.entry_count,
    artifactSha256: actualSha,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const target = process.argv[2];
  if (!target) {
    console.error("Usage: node js/registry-check.mjs <projection.json>");
    process.exit(2);
  }
  try {
    const info = verifyProjection(target);
    console.log(JSON.stringify({status: "REGISTRY-JS-PASS", ...info}));
  } catch (err) {
    console.error(err.message);
    process.exit(1);
  }
}
