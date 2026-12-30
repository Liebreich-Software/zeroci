"use strict";

/**
 * Realpath-jailed workspace file discovery for GitHub Actions, Dockerfiles, and Compose files.
 * Strictly blocks symlink escapes, null bytes, oversized files, and excessive depth.
 */
const fs = require("fs");
const path = require("path");

const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  ".venv",
  "venv",
  "dist",
  "build",
  "out",
  "target",
  ".next",
  "__pycache__",
  "vendor",
]);

const MAX_DEPTH = 8;

function isInsideRoot(rootReal, candidateReal) {
  if (candidateReal === rootReal) return true;
  const prefix = rootReal.endsWith(path.sep) ? rootReal : rootReal + path.sep;
  return candidateReal.startsWith(prefix);
}

function assertContainedFile(rootDir, targetPath, maxBytes) {
  if (typeof rootDir !== "string" || typeof targetPath !== "string") {
    throw new Error("invalid_path_input");
  }
  if (rootDir.includes("\0") || targetPath.includes("\0")) {
    throw new Error("null_byte_in_path");
  }
  const rootReal = fs.realpathSync(rootDir);
  const absTarget = path.resolve(rootReal, targetPath);
  const lstat = fs.lstatSync(absTarget);
  if (lstat.isSymbolicLink()) {
    const resolvedTarget = fs.realpathSync(absTarget);
    if (!isInsideRoot(rootReal, resolvedTarget)) {
      throw new Error("symlink_escape_refused");
    }
    throw new Error("symlink_file_refused");
  }
  if (!lstat.isFile()) {
    throw new Error("not_a_regular_file");
  }
  const targetReal = fs.realpathSync(absTarget);
  if (!isInsideRoot(rootReal, targetReal)) {
    throw new Error("path_escape_refused");
  }
  const limit = maxBytes || 512 * 1024;
  if (lstat.size > limit) {
    throw new Error("file_too_large");
  }
  return { rootReal, targetReal, relPath: path.relative(rootReal, targetReal).split(path.sep).join("/") };
}

function classifyFile(relPath) {
  const norm = relPath.split(path.sep).join("/");
  const base = path.posix.basename(norm);
  const lower = base.toLowerCase();

  if (/(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(norm)) {
    return "gha_workflow";
  }
  if (lower === "action.yml" || lower === "action.yaml") {
    return "gha_action";
  }
  if (
    lower === "dockerfile" ||
    /^dockerfile\.[a-z0-9._-]+$/i.test(base) ||
    /^[a-z0-9._-]+\.dockerfile$/i.test(base)
  ) {
    return "dockerfile";
  }
  if (
    /^(?:docker-)?compose(?:\.[a-z0-9._-]+)?\.ya?ml$/i.test(base)
  ) {
    return "compose";
  }
  return null;
}

function discoverTargets(rootDir, options) {
  const opts = options || {};
  const maxFiles = opts.maxFiles || 500;
  const maxFileBytes = opts.maxFileBytes || 512 * 1024;
  const rootReal = fs.realpathSync(rootDir);
  const files = [];
  const skipped = [];

  function walk(dir, depth) {
    if (depth > MAX_DEPTH || files.length >= maxFiles) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (_e) {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      if (files.length >= maxFiles) return;
      const full = path.join(dir, ent.name);
      if (ent.isSymbolicLink()) {
        const rel = path.relative(rootReal, full).split(path.sep).join("/");
        skipped.push({ relPath: rel, reason: "symlink_skipped" });
        continue;
      }
      if (ent.isDirectory()) {
        if (SKIP_DIRS.has(ent.name)) continue;
        // Never skip .github directory
        if (ent.name.startsWith(".") && ent.name !== ".github") continue;
        walk(full, depth + 1);
      } else if (ent.isFile()) {
        const rel = path.relative(rootReal, full).split(path.sep).join("/");
        const kind = classifyFile(rel);
        if (!kind) continue;
        try {
          const st = fs.statSync(full);
          if (st.size > maxFileBytes) {
            skipped.push({ relPath: rel, reason: "file_too_large" });
            continue;
          }
          const real = fs.realpathSync(full);
          if (!isInsideRoot(rootReal, real)) {
            skipped.push({ relPath: rel, reason: "path_escape_refused" });
            continue;
          }
          files.push({ kind, relPath: rel, fullPath: real, size: st.size });
        } catch (_e) {
          skipped.push({ relPath: rel, reason: "unreadable" });
        }
      }
    }
  }

  walk(rootReal, 0);
  return { rootReal, files, skipped };
}

module.exports = {
  isInsideRoot,
  assertContainedFile,
  classifyFile,
  discoverTargets,
};
