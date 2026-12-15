/**
 * Fail-closed Phase 2 Node.js ESM runtime reader for verified wellmanifest/registry projections.
 * Builds on js/registry-check.mjs without altering it.
 */

import { createHash } from "node:crypto";
import { existsSync, lstatSync, readFileSync, statSync } from "node:fs";
import { basename, dirname, isAbsolute, resolve } from "node:path";
import { verifyProjection } from "./registry-check.mjs";

const ISO_DURATION_RE =
  /^P(?:([0-9]+)W|(?:([0-9]+)D)?(?:T(?:([0-9]+)H)?(?:([0-9]+)M)?(?:([0-9]+(?:\.[0-9]+)?)S)?)?)$/;

function parseIsoDurationMs(ttl) {
  const raw = String(ttl).trim();
  const m = ISO_DURATION_RE.exec(raw);
  if (
    !m ||
    (!m[1] && !m[2] && !m[3] && !m[4] && !m[5]) ||
    (raw.includes("T") && !m[3] && !m[4] && !m[5])
  ) {
    throw new Error(`REG-SPEC-002: invalid ISO-8601 TTL duration: ${ttl}`);
  }
  const sec =
    Number(m[1] || 0) * 7 * 86400 +
    Number(m[2] || 0) * 86400 +
    Number(m[3] || 0) * 3600 +
    Number(m[4] || 0) * 60 +
    Number(m[5] || 0);
  return sec * 1000;
}

function sha256(buf) {
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",") + "]";
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return "{" + keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",") + "}";
}

function assertNotSymlink(filePath, label, allowSymlinks) {
  if (!allowSymlinks && existsSync(filePath) && lstatSync(filePath).isSymbolicLink()) {
    throw new Error(`REG-SEC-001: refusing symlinked ${label}: ${filePath}`);
  }
}

function resolveBaseRoot(projAbs, meta, rootOpt) {
  if (rootOpt) {
    return resolve(rootOpt);
  }
  const target = String(meta.target || "").replace(/^\/+|\/+$/g, "");
  if (target) {
    const suffix = "/" + target;
    if (projAbs.endsWith(suffix)) {
      return projAbs.slice(0, projAbs.length - suffix.length) || "/";
    }
  }
  return null;
}

function resolveExtraPath(projAbs, extraRel, baseRoot) {
  if (isAbsolute(extraRel)) {
    throw new Error(`REG-SEC-001: extra artifact must be relative: ${extraRel}`);
  }
  if (baseRoot) {
    const candidate = resolve(baseRoot, extraRel);
    const prefix = baseRoot.endsWith("/") ? baseRoot : baseRoot + "/";
    if (candidate !== baseRoot && !candidate.startsWith(prefix)) {
      throw new Error(`REG-SEC-001: extra artifact escapes root: ${extraRel}`);
    }
    return candidate;
  }
  return resolve(dirname(projAbs), basename(extraRel));
}

export function verifyProjectionStrict(projectionPath, options = {}) {
  const {
    root = null,
    specPath = null,
    expectedTargetSchema = null,
    verifyExtraArtifacts = true,
    allowSymlinks = false,
    checkSources = false,
    checkTtl = false,
    nowMs = Date.now(),
  } = options;

  const projAbs = resolve(projectionPath);
  const metaAbs = `${projAbs}.meta.json`;
  assertNotSymlink(projAbs, "projection", allowSymlinks);
  assertNotSymlink(metaAbs, "sidecar", allowSymlinks);

  const basic = verifyProjection(projAbs);
  const rawProj = readFileSync(projAbs);
  const doc = JSON.parse(rawProj.toString("utf8"));
  const meta = JSON.parse(readFileSync(metaAbs, "utf8"));

  if (!Array.isArray(doc.entries)) {
    throw new Error("REG-SPEC-002: projection entries must be an array");
  }
  const actualSemanticSha = sha256(Buffer.from(canonicalJson(doc), "utf8"));
  if (meta.semanticSha256 !== actualSemanticSha) {
    throw new Error(`REG-DRIFT-001: semanticSha256 mismatch (${actualSemanticSha} != ${meta.semanticSha256})`);
  }
  if (meta.projectionId !== doc.projection_id) {
    throw new Error("REG-DRIFT-001: projectionId mismatch between projection and sidecar");
  }
  if (meta.targetSchema !== doc.target_schema) {
    throw new Error("REG-DRIFT-001: targetSchema mismatch between projection and sidecar");
  }
  if (doc.entry_count !== doc.entries.length || meta.entryCount !== doc.entries.length) {
    throw new Error("REG-DRIFT-001: entryCount mismatch between projection, entries, and sidecar");
  }
  if (expectedTargetSchema !== null && doc.target_schema !== expectedTargetSchema) {
    throw new Error(`REG-SPEC-002: unexpected target_schema ${doc.target_schema} != ${expectedTargetSchema}`);
  }

  const baseRoot = resolveBaseRoot(projAbs, meta, root);
  let resolvedSpec = specPath ? resolve(specPath) : null;
  if (!resolvedSpec && root && doc.source_dsl) {
    const candidateSpec = resolve(root, String(doc.source_dsl));
    if (existsSync(candidateSpec)) {
      resolvedSpec = candidateSpec;
    }
  }
  if (resolvedSpec !== null) {
    assertNotSymlink(resolvedSpec, "spec", allowSymlinks);
    if (!existsSync(resolvedSpec)) {
      throw new Error(`REG-DRIFT-001: missing source DSL spec: ${resolvedSpec}`);
    }
    const specSha = sha256(readFileSync(resolvedSpec));
    if (specSha !== meta.specSha256) {
      throw new Error(`REG-DRIFT-001: specSha256 mismatch (${specSha} != ${meta.specSha256})`);
    }
  }

  const extras = Array.isArray(meta.extraArtifacts) ? meta.extraArtifacts : [];
  if (verifyExtraArtifacts) {
    for (const extra of extras) {
      if (!extra || !extra.path) {
        throw new Error("REG-DRIFT-001: invalid extraArtifacts entry in sidecar");
      }
      const extraAbs = resolveExtraPath(projAbs, String(extra.path), baseRoot);
      assertNotSymlink(extraAbs, `extra artifact ${extra.path}`, allowSymlinks);
      if (!existsSync(extraAbs)) {
        throw new Error(`REG-DRIFT-001: missing extra projection artifact: ${extraAbs}`);
      }
      const extraSha = sha256(readFileSync(extraAbs));
      if (extraSha !== extra.artifactSha256) {
        throw new Error(
          `REG-DRIFT-001: extra artifact SHA-256 mismatch for ${extra.path}: ${extraSha} != ${extra.artifactSha256}`
        );
      }
    }
  }

  if (checkTtl && doc.ttl !== null && doc.ttl !== undefined) {
    const ttlMs = parseIsoDurationMs(doc.ttl);
    const ageMs = Number(nowMs) - statSync(projAbs).mtimeMs;
    if (ageMs > ttlMs) {
      throw new Error(`REG-DRIFT-001: projection TTL expired (${(ageMs / 1000).toFixed(1)}s > ${(ttlMs / 1000).toFixed(1)}s)`);
    }
  }

  let verifiedSources = 0;
  if (checkSources) {
    if (!Array.isArray(meta.sourceDigests) || typeof meta.sourceFingerprint !== "string" || !meta.sourceFingerprint) {
      throw new Error("REG-DRIFT-001: sidecar missing sourceDigests/sourceFingerprint for checkSources");
    }
    const actualFp = sha256(Buffer.from(canonicalJson(meta.sourceDigests), "utf8"));
    if (actualFp !== meta.sourceFingerprint) {
      throw new Error(`REG-DRIFT-001: sourceFingerprint mismatch (${actualFp} != ${meta.sourceFingerprint})`);
    }
    for (const item of meta.sourceDigests) {
      if (!item || !item.path || !item.sha256) {
        throw new Error("REG-DRIFT-001: invalid sourceDigests entry in sidecar");
      }
      const rel = String(item.path);
      if (rel.startsWith("repo:")) {
        verifiedSources += 1;
        continue;
      }
      if (!baseRoot) {
        throw new Error(`REG-DRIFT-001: root required to verify source path ${rel}`);
      }
      const srcAbs = resolveExtraPath(projAbs, rel, baseRoot);
      assertNotSymlink(srcAbs, `source file ${rel}`, allowSymlinks);
      if (!existsSync(srcAbs)) {
        throw new Error(`REG-DRIFT-001: missing tracked source file: ${rel}`);
      }
      const srcSha = sha256(readFileSync(srcAbs));
      if (srcSha !== item.sha256) {
        throw new Error(`REG-DRIFT-001: source file changed since projection build: ${rel} (${srcSha} != ${item.sha256})`);
      }
      verifiedSources += 1;
    }
  }

  return {
    doc,
    meta,
    summary: {
      status: "REGISTRY-RUNTIME-PASS",
      ...basic,
      targetSchema: doc.target_schema,
      sourceDsl: doc.source_dsl,
      specSha256: meta.specSha256,
      semanticSha256: actualSemanticSha,
      verifiedExtraArtifacts: verifyExtraArtifacts ? extras.length : 0,
      verifiedSources,
      sourceFingerprint: meta.sourceFingerprint ?? null,
    },
  };
}

export function loadProjection(projectionPath, options = {}) {
  const { doc, meta } = verifyProjectionStrict(projectionPath, options);
  const frozenEntries = Object.freeze(doc.entries.map((entry) => structuredClone(entry)));
  return Object.freeze({
    projectionId: doc.projection_id,
    targetSchema: doc.target_schema,
    sourceDsl: doc.source_dsl,
    specSha256: meta.specSha256,
    artifactSha256: meta.artifactSha256,
    semanticSha256: meta.semanticSha256,
    entryCount: doc.entry_count,
    ttl: doc.ttl ?? null,
    authority: doc.authority,
    grantsExecutionAuthority: doc.grants_execution_authority,
    entries: frozenEntries,
    ids() {
      return frozenEntries.filter((e) => e.id).map((e) => String(e.id));
    },
    uris() {
      return frozenEntries.filter((e) => e.uri).map((e) => String(e.uri));
    },
    byId(id) {
      const hit = frozenEntries.find((e) => e.id === id);
      return hit ? structuredClone(hit) : null;
    },
    byUri(uri) {
      const hit = frozenEntries.find((e) => e.uri === uri);
      return hit ? structuredClone(hit) : null;
    },
    filterEffects(allowedEffects) {
      const allowed = new Set(allowedEffects);
      return frozenEntries
        .filter((e) => Array.isArray(e.effects) && e.effects.every((eff) => allowed.has(eff)))
        .map((e) => structuredClone(e));
    },
  });
}
