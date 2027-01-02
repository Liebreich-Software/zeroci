"use strict";

/**
 * ZeroCI unified O(N) streaming workspace scanner.
 * Orchestrates realpath-jailed discovery + 28 rules (GHA, Dockerfile, Compose)
 * + streaming chunked file I/O & incremental SHA-256 manifest (bounded RAM even on 20-50 MB files!).
 */
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { StringDecoder } = require("string_decoder");
const { discoverTargets } = require("./pathJail");
const { normalizePolicy } = require("./policy");
const { scanWorkflow, scanWorkflowTokens } = require("./rulesGha");
const { scanDockerfile, scanDockerfileStream } = require("./rulesDocker");
const { scanCompose, scanComposeTokens } = require("./rulesCompose");
const { stripInlineComment, getIndent } = require("./yamlLite");

const CHUNK_BYTES = 256 * 1024; // Reusable 256 KiB read slab (1 syscall for normal files, O(1) RAM for 50 MB files)
const SHARED_READ_BUF = Buffer.allocUnsafe(CHUNK_BYTES);
const OPEN_FLAGS = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);

function canonicalStringify(val) {
  if (Array.isArray(val)) return "[" + val.map(canonicalStringify).join(",") + "]";
  if (val && typeof val === "object") {
    const keys = Object.keys(val).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalStringify(val[k])).join(",") + "}";
  }
  return JSON.stringify(val);
}

/**
 * Streams canonical JSON directly into a crypto Hash without allocating a giant string.
 * Bit-for-bit identical digest to `canonicalStringify(val)`.
 */
function hashCanonical(hash, val) {
  if (Array.isArray(val)) {
    hash.update("[");
    for (let i = 0; i < val.length; i++) {
      if (i > 0) hash.update(",");
      hashCanonical(hash, val[i]);
    }
    hash.update("]");
    return;
  }
  if (val && typeof val === "object") {
    const keys = Object.keys(val).sort();
    hash.update("{");
    for (let i = 0; i < keys.length; i++) {
      if (i > 0) hash.update(",");
      hash.update(JSON.stringify(keys[i]) + ":");
      hashCanonical(hash, val[keys[i]]);
    }
    hash.update("}");
    return;
  }
  hash.update(JSON.stringify(val));
}

const SUPPORTED_TARGETS_LABEL = ".github/workflows/*.{yml,yaml}, action.{yml,yaml}, Dockerfile*, *compose*.{yml,yaml}";

function computeScore(summary) {
  if (!summary || summary.filesScanned === 0) return null;
  const penalty = summary.errors * 16 + summary.warnings * 5 + summary.info * 1;
  return Math.max(0, Math.min(100, 100 - penalty));
}

function hasNoSupportedFiles(report) {
  if (!report || !report.summary) return true;
  return report.summary.filesScanned === 0 || report.summary.status === "no_supported_files";
}

/**
 * Streams UTF-8 lines from an already-opened fd in bounded CHUNK_BYTES slabs while
 * computing the exact raw-byte SHA-256 hash in the same single pass.
 */
function streamFileLinesAndHash(fd, onLine) {
  const hash = crypto.createHash("sha256");
  const decoder = new StringDecoder("utf8");
  let leftoverParts = [];
  let lineNo = 1;
  let totalBytes = 0;

  // True O(N) chunked line splitter: scans ONLY the newly-read 256 KiB chunk for '\n'
  // so 20-50 MB single-line files NEVER trigger O(N^2) string rope flattening!
  const emitChunkText = (chunkText) => {
    const len = chunkText.length;
    if (len === 0) return;
    let start = 0;
    let nl = chunkText.indexOf("\n", start);
    if (nl === -1) {
      leftoverParts.push(chunkText);
      return;
    }
    while (nl !== -1) {
      let line;
      if (leftoverParts.length > 0) {
        leftoverParts.push(chunkText.slice(start, nl));
        line = leftoverParts.join("");
        leftoverParts = [];
      } else {
        line = chunkText.slice(start, nl);
      }
      if (line.length > 0 && line.charCodeAt(line.length - 1) === 13) {
        line = line.slice(0, -1);
      }
      onLine(line, lineNo++);
      start = nl + 1;
      nl = chunkText.indexOf("\n", start);
    }
    if (start < len) {
      leftoverParts.push(chunkText.slice(start));
    }
  };

  while (true) {
    const bytesRead = fs.readSync(fd, SHARED_READ_BUF, 0, CHUNK_BYTES, null);
    if (bytesRead === 0) break;
    totalBytes += bytesRead;
    const slice = SHARED_READ_BUF.subarray(0, bytesRead);
    hash.update(slice);
    emitChunkText(decoder.write(slice));
  }
  const tail = decoder.end();
  if (tail) emitChunkText(tail);
  if (leftoverParts.length > 0) {
    let line = leftoverParts.length === 1 ? leftoverParts[0] : leftoverParts.join("");
    if (line.length > 0 && line.charCodeAt(line.length - 1) === 13) {
      line = line.slice(0, -1);
    }
    onLine(line, lineNo++);
  }
  return { sha256: hash.digest("hex"), bytes: totalBytes };
}

function scanWorkspace(rootDir, options) {
  const opts = options || {};
  const policy = normalizePolicy(opts.policy || null);
  const scanPolicy = Object.assign({}, policy, {
    _approvedActionOwnersSet:
      policy.approvedActionOwners.length > 0 ? new Set(policy.approvedActionOwners) : null,
    _approvedRegistriesSet:
      policy.approvedRegistries.length > 0 ? new Set(policy.approvedRegistries) : null,
  });

  const disabled = new Set(policy.disabledRules || []);
  const overrides = policy.severityOverrides || {};
  const discovery = discoverTargets(rootDir, {
    maxFiles: policy.maxFiles,
    maxFileBytes: policy.maxFileBytes,
  });

  const findings = [];
  const inventory = { actions: [], images: [] };
  const workflows = [];
  const fileHashes = [];
  const maxFileBytes = policy.maxFileBytes > 0 ? policy.maxFileBytes : Infinity;

  let errCount = 0;
  let warnCount = 0;
  let infoCount = 0;

  const pushFinding = (raw) => {
    if (!raw || disabled.has(raw.ruleId)) return;
    const sev = overrides[raw.ruleId] || raw.severity;
    if (sev === "off") return;
    if (sev === "error") errCount++;
    else if (sev === "warning") warnCount++;
    else if (sev === "info") infoCount++;
    findings.push({
      ruleId: raw.ruleId,
      severity: sev,
      category: raw.category,
      cwe: raw.cwe || "",
      file: raw.file,
      line: Math.max(1, Number(raw.line) || 1),
      title: raw.title,
      message: raw.message,
      remediation: raw.remediation,
    });
  };

  for (let fi = 0; fi < discovery.files.length; fi++) {
    const f = discovery.files[fi];
    let fd = -1;
    try {
      fd = fs.openSync(f.fullPath, OPEN_FLAGS);
      const st = fs.fstatSync(fd);
      if (!st.isFile()) {
        discovery.skipped.push({ relPath: f.relPath, reason: "read_error" });
        continue;
      }
      if (st.size > maxFileBytes) {
        discovery.skipped.push({ relPath: f.relPath, reason: "file_too_large" });
        continue;
      }

      if (st.size <= CHUNK_BYTES) {
        // Fast 1-syscall path into reusable slab (0 extra Buffer allocation)
        let bytesRead = 0;
        while (bytesRead < st.size) {
          const n = fs.readSync(fd, SHARED_READ_BUF, bytesRead, st.size - bytesRead, null);
          if (n === 0) break;
          bytesRead += n;
        }
        const slice = SHARED_READ_BUF.subarray(0, bytesRead);
        const sha256 = crypto.createHash("sha256").update(slice).digest("hex");
        const content = slice.toString("utf8");
        fileHashes.push({ file: f.relPath, kind: f.kind, bytes: bytesRead, sha256 });

        if (f.kind === "gha_workflow" || f.kind === "gha_action") {
          const wf = scanWorkflow(content, f.relPath, f.kind, scanPolicy, pushFinding, inventory);
          workflows.push({ file: f.relPath, kind: f.kind, triggers: wf.triggers, jobs: wf.dagJobs });
        } else if (f.kind === "dockerfile") {
          scanDockerfile(content, f.relPath, scanPolicy, pushFinding, inventory);
        } else if (f.kind === "compose") {
          scanCompose(content, f.relPath, scanPolicy, pushFinding, inventory);
        }
      } else if (f.kind === "dockerfile") {
        // Large Dockerfile (>256 KiB): true O(1)-RAM chunked line streaming!
        let meta = null;
        scanDockerfileStream(
          (onLine) => {
            meta = streamFileLinesAndHash(fd, onLine);
          },
          f.relPath,
          scanPolicy,
          pushFinding,
          inventory
        );
        fileHashes.push({ file: f.relPath, kind: f.kind, bytes: meta.bytes, sha256: meta.sha256 });
      } else {
        // Large YAML workflow/compose (>256 KiB): stream chunks -> tokenize incrementally (no whole-file buffer duplicate)
        const tokens = [];
        const meta = streamFileLinesAndHash(fd, (raw, lineNo) => {
          const clean = stripInlineComment(raw);
          const trimmed = clean.trim();
          tokens.push({
            lineNo,
            raw,
            clean,
            trimmed,
            indent: getIndent(raw),
            isBlank: trimmed.length === 0,
          });
        });
        fileHashes.push({ file: f.relPath, kind: f.kind, bytes: meta.bytes, sha256: meta.sha256 });
        if (f.kind === "gha_workflow" || f.kind === "gha_action") {
          const wf = scanWorkflowTokens(tokens, f.relPath, f.kind, scanPolicy, pushFinding, inventory);
          workflows.push({ file: f.relPath, kind: f.kind, triggers: wf.triggers, jobs: wf.dagJobs });
        } else if (f.kind === "compose") {
          scanComposeTokens(tokens, f.relPath, scanPolicy, pushFinding, inventory);
        }
      }
    } catch (_e) {
      discovery.skipped.push({ relPath: f.relPath, reason: "read_error" });
    } finally {
      if (fd !== -1) {
        try {
          fs.closeSync(fd);
        } catch (_e) {
          // ignore
        }
      }
    }
  }

  const sevRank = { error: 0, warning: 1, info: 2 };
  findings.sort((a, b) => {
    const sr = (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9);
    if (sr !== 0) return sr;
    if (a.file < b.file) return -1;
    if (a.file > b.file) return 1;
    return a.line - b.line;
  });

  let unpinnedActions = 0;
  for (let i = 0; i < inventory.actions.length; i++) {
    if (!inventory.actions[i].pinned) unpinnedActions++;
  }
  let unpinnedImages = 0;
  for (let i = 0; i < inventory.images.length; i++) {
    if (!inventory.images[i].pinned) unpinnedImages++;
  }

  const summary = {
    filesScanned: fileHashes.length,
    filesSkipped: discovery.skipped.length,
    workflows: workflows.length,
    totalFindings: findings.length,
    errors: errCount,
    warnings: warnCount,
    info: infoCount,
    actionsCount: inventory.actions.length,
    unpinnedActions,
    imagesCount: inventory.images.length,
    unpinnedImages,
  };
  summary.score = computeScore(summary);
  summary.status =
    summary.filesScanned === 0
      ? "no_supported_files"
      : summary.errors > 0
      ? "fail"
      : summary.warnings > 0
      ? "warn"
      : "pass";

  const manifestPayload = {
    tool: "zeroci",
    version: "1.2.1",
    files: fileHashes,
    summary,
    findings,
  };
  const manifestHash = crypto.createHash("sha256");
  hashCanonical(manifestHash, manifestPayload);
  const manifestSha256 = manifestHash.digest("hex");

  return {
    tool: "zeroci",
    version: "1.2.1",
    rootName: path.basename(discovery.rootReal),
    generatedAt: new Date().toISOString(),
    scopeNote:
      summary.filesScanned === 0
        ? `No supported files scanned (supported: ${SUPPORTED_TARGETS_LABEL}). Kubernetes YAML and Terraform HCL are not supported — this is NOT a passing audit.`
        : "Deterministic zero-egress static security audit (YAML-subset + Dockerfile + Compose). Not a full actionlint expression compiler or BuildKit parser.",
    policyLoaded: Boolean(opts.policyLoaded),
    manifestSha256,
    summary,
    fileHashes,
    skipped: discovery.skipped,
    workflows,
    inventory,
    findings,
  };
}

function shouldFail(report, failOn) {
  const mode = String(failOn || "error").toLowerCase();
  if (mode === "none") return false;
  if (mode === "info") return report.summary.totalFindings > 0;
  if (mode === "warning") return report.summary.errors > 0 || report.summary.warnings > 0;
  return report.summary.errors > 0;
}

module.exports = {
  SUPPORTED_TARGETS_LABEL,
  hasNoSupportedFiles,
  scanWorkspace,
  shouldFail,
  canonicalStringify,
};
