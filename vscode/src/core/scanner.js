"use strict";

/**
 * ZeroCI unified workspace scanner.
 * Orchestrates realpath-jailed discovery + 26 rules (GHA, Dockerfile, Compose)
 * + deterministic SHA-256 hash manifest (no fake client-side signing).
 */
const crypto = require("crypto");
const fs = require("fs");
const { discoverTargets } = require("./pathJail");
const { normalizePolicy } = require("./policy");
const { scanWorkflow } = require("./rulesGha");
const { scanDockerfile } = require("./rulesDocker");
const { scanCompose } = require("./rulesCompose");

function canonicalStringify(val) {
  if (Array.isArray(val)) return "[" + val.map(canonicalStringify).join(",") + "]";
  if (val && typeof val === "object") {
    const keys = Object.keys(val).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalStringify(val[k])).join(",") + "}";
  }
  return JSON.stringify(val);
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

function scanWorkspace(rootDir, options) {
  const opts = options || {};
  const policy = normalizePolicy(opts.policy || null);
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

  const pushFinding = (raw) => {
    if (!raw || disabled.has(raw.ruleId)) return;
    const sev = overrides[raw.ruleId] || raw.severity;
    if (sev === "off") return;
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

  for (const f of discovery.files) {
    let content;
    try {
      content = fs.readFileSync(f.fullPath, "utf8");
    } catch (_e) {
      discovery.skipped.push({ relPath: f.relPath, reason: "read_error" });
      continue;
    }
    const sha256 = crypto.createHash("sha256").update(content, "utf8").digest("hex");
    fileHashes.push({ file: f.relPath, kind: f.kind, bytes: f.size, sha256 });

    if (f.kind === "gha_workflow" || f.kind === "gha_action") {
      const wf = scanWorkflow(content, f.relPath, f.kind, policy, pushFinding, inventory);
      workflows.push({ file: f.relPath, kind: f.kind, triggers: wf.triggers, jobs: wf.dagJobs });
    } else if (f.kind === "dockerfile") {
      scanDockerfile(content, f.relPath, policy, pushFinding, inventory);
    } else if (f.kind === "compose") {
      scanCompose(content, f.relPath, policy, pushFinding, inventory);
    }
  }

  const sevRank = { error: 0, warning: 1, info: 2 };
  findings.sort((a, b) => {
    const sr = (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9);
    if (sr !== 0) return sr;
    const fr = a.file.localeCompare(b.file);
    if (fr !== 0) return fr;
    return a.line - b.line;
  });

  const summary = {
    filesScanned: fileHashes.length,
    filesSkipped: discovery.skipped.length,
    workflows: workflows.length,
    totalFindings: findings.length,
    errors: findings.filter((f) => f.severity === "error").length,
    warnings: findings.filter((f) => f.severity === "warning").length,
    info: findings.filter((f) => f.severity === "info").length,
    actionsCount: inventory.actions.length,
    unpinnedActions: inventory.actions.filter((a) => !a.pinned).length,
    imagesCount: inventory.images.length,
    unpinnedImages: inventory.images.filter((i) => !i.pinned).length,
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
    version: "1.0.3",
    files: fileHashes,
    summary,
    findings,
  };
  const manifestSha256 = crypto
    .createHash("sha256")
    .update(canonicalStringify(manifestPayload), "utf8")
    .digest("hex");

  return {
    tool: "zeroci",
    version: "1.0.3",
    rootName: require("path").basename(discovery.rootReal),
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
