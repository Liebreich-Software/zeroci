#!/usr/bin/env node
/**
 * ZeroCI Sticky PR-Comment Security Scorecard (zero dependencies, Node >= 18).
 *
 * Opt-in GitHub Action step ONLY — keeps `cli/` and `vscode/src/` 100% zero-egress.
 * Security & spam invariants:
 *   - Updates ONE single sticky comment (`<!-- zeroci-pr-scorecard -->`) per PR.
 *   - Validates GITHUB_REPOSITORY and integer PR number (strictly https://api.github.com).
 *   - Escapes all untrusted file paths / rule titles / messages for Markdown tables.
 *   - Graceful non-fatal skip on missing token, non-PR events, or read-only fork PR HTTP 403.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const COMMENT_MARKER = "<!-- zeroci-pr-scorecard -->";
export const MARKETPLACE_URL = "https://github.com/marketplace/actions/zeroci-offline-security-audit";
export const PRODUCT_URL = "https://liebreichsoftware.com/apps/zeroci/";
export const MAX_ROWS = 15;

export function escapeMdCell(value) {
  return String(value ?? "")
    .replaceAll("\r", " ")
    .replaceAll("\n", " ")
    .replaceAll("|", "\\|")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll("`", "'")
    .slice(0, 220);
}

export function buildScorecardMarkdown(report, opts = {}) {
  const s = (report && report.summary) || {};
  const findings = Array.isArray(report && report.findings) ? report.findings : [];
  const noFiles = s.filesScanned === 0 || s.status === "no_supported_files" || s.score == null;
  const statusLabel = noFiles
    ? "NO SUPPORTED FILES"
    : String(s.status || "pass").toUpperCase();
  const scoreLabel = noFiles ? "N/A (0 supported files)" : `${Number(s.score)}/100`;
  const actionsPinned = Math.max(0, Number(s.actionsCount || 0) - Number(s.unpinnedActions || 0));
  const imagesPinned = Math.max(0, Number(s.imagesCount || 0) - Number(s.unpinnedImages || 0));
  const marker = opts.marker || COMMENT_MARKER;

  const lines = [
    marker,
    `## ZeroCI Security Scorecard — **${statusLabel}**`,
    "",
    `> **Zero-Egress Audit** · Powered by [ZeroCI](${PRODUCT_URL}) · [GitHub Marketplace](${MARKETPLACE_URL})`,
    "",
    "| Metric | Value |",
    "| :--- | :--- |",
    `| Security Score | **${scoreLabel}** |`,
    `| Files Scanned | ${Number(s.filesScanned || 0)} (${Number(s.workflows || 0)} workflows, ${Number(s.filesSkipped || 0)} skipped) |`,
    `| Findings | ${Number(s.errors || 0)} error · ${Number(s.warnings || 0)} warning · ${Number(s.info || 0)} info |`,
    `| Action Pinning | ${actionsPinned}/${Number(s.actionsCount || 0)} SHA-pinned |`,
    `| Image Pinning | ${imagesPinned}/${Number(s.imagesCount || 0)} digest-pinned |`,
    "",
  ];

  if (noFiles) {
    lines.push(
      "No supported CI/CD or container files were scanned (`.github/workflows/*.{yml,yaml}`, `action.{yml,yaml}`, `Dockerfile*`, `*compose*.{yml,yaml}`).",
      "**This is NOT a passing security audit** — Kubernetes YAML and Terraform HCL are outside ZeroCI's static rule scope.",
      ""
    );
  } else if (findings.length === 0) {
    lines.push("No findings detected across all scanned CI/CD and container files.", "");
  } else {
    lines.push(`### Findings (showing ${Math.min(MAX_ROWS, findings.length)} of ${findings.length})`, "");
    lines.push("| Severity | Rule | Location | Title | Fix |");
    lines.push("| :--- | :--- | :--- | :--- | :--- |");
    for (const f of findings.slice(0, MAX_ROWS)) {
      const sev = escapeMdCell(String(f.severity || "info").toUpperCase());
      const ruleId = escapeMdCell(f.ruleId);
      const loc = `${escapeMdCell(f.file)}:${Math.max(1, Number(f.line) || 1)}`;
      const title = escapeMdCell(f.title);
      const fix = escapeMdCell(f.remediation || f.message);
      lines.push(`| **${sev}** | \`${ruleId}\` | \`${loc}\` | ${title} | ${fix} |`);
    }
    if (findings.length > MAX_ROWS) {
      lines.push("", `_${findings.length - MAX_ROWS} additional finding(s) omitted; inspect the uploaded SARIF/JSON report._`);
    }
    lines.push("");
  }

  lines.push(
    "---",
    `Manifest SHA-256: \`${escapeMdCell(report && report.manifestSha256)}\` · PR comments are opt-in (\`post-pr-comment: "false"\` by default for strict zero-egress) · [ZeroCI VS Code / Open VSX & Governance Packs](${PRODUCT_URL})`
  );
  return lines.join("\n") + "\n";
}

export function resolvePrNumber(eventPayload) {
  if (!eventPayload || typeof eventPayload !== "object") return null;
  const pr = eventPayload.pull_request && Number(eventPayload.pull_request.number);
  if (Number.isInteger(pr) && pr > 0) return pr;
  const issue = eventPayload.issue && eventPayload.issue.pull_request && Number(eventPayload.issue.number);
  if (Number.isInteger(issue) && issue > 0) return issue;
  return null;
}

export async function upsertStickyPrComment({
  token,
  repo,
  prNumber,
  body,
  marker = COMMENT_MARKER,
  fetchFn = globalThis.fetch,
  apiBase = "https://api.github.com",
}) {
  if (!token || !repo || !Number.isInteger(prNumber) || prNumber <= 0) {
    return { posted: false, reason: "missing_context" };
  }
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) {
    return { posted: false, reason: "invalid_repo" };
  }
  if (!/^https:\/\/api\.github\.com(?:\/|$)/.test(apiBase) && !/^http:\/\/127\.0\.0\.1:\d+(?:\/|$)/.test(apiBase)) {
    return { posted: false, reason: "disallowed_api_base" };
  }
  if (typeof fetchFn !== "function") {
    return { posted: false, reason: "fetch_unavailable" };
  }

  const headers = {
    Accept: "application/vnd.github+json",
    Authorization: `Bearer ${token}`,
    "User-Agent": "zeroci-action/1.2.1",
    "Content-Type": "application/json",
    "X-GitHub-Api-Version": "2022-11-28",
  };

  let existingId = null;
  for (let page = 1; page <= 5; page += 1) {
    const listUrl = `${apiBase.replace(/\/+$/, "")}/repos/${repo}/issues/${prNumber}/comments?per_page=100&page=${page}`;
    const listResp = await fetchFn(listUrl, { method: "GET", headers });
    if (!listResp.ok) {
      return { posted: false, reason: `list_http_${listResp.status}`, status: listResp.status };
    }
    const comments = await listResp.json();
    if (!Array.isArray(comments) || comments.length === 0) break;
    const hit = comments.find((c) => typeof c?.body === "string" && c.body.includes(marker));
    if (hit && Number.isInteger(hit.id)) {
      existingId = hit.id;
      break;
    }
    if (comments.length < 100) break;
  }

  if (existingId !== null) {
    const patchUrl = `${apiBase.replace(/\/+$/, "")}/repos/${repo}/issues/comments/${existingId}`;
    const patchResp = await fetchFn(patchUrl, {
      method: "PATCH",
      headers,
      body: JSON.stringify({ body }),
    });
    return {
      posted: patchResp.ok,
      updated: true,
      commentId: existingId,
      status: patchResp.status,
      reason: patchResp.ok ? "updated" : `patch_http_${patchResp.status}`,
    };
  }

  const postUrl = `${apiBase.replace(/\/+$/, "")}/repos/${repo}/issues/${prNumber}/comments`;
  const postResp = await fetchFn(postUrl, {
    method: "POST",
    headers,
    body: JSON.stringify({ body }),
  });
  let createdId = null;
  if (postResp.ok) {
    try {
      const json = await postResp.json();
      if (json && Number.isInteger(json.id)) createdId = json.id;
    } catch (_e) {
      createdId = null;
    }
  }
  return {
    posted: postResp.ok,
    updated: false,
    commentId: createdId,
    status: postResp.status,
    reason: postResp.ok ? "created" : `post_http_${postResp.status}`,
  };
}

function parseCliArgs(argv) {
  const out = { report: "", dryRun: false };
  for (let i = 2; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--report" && argv[i + 1]) out.report = argv[++i];
    else if (a === "--dry-run") out.dryRun = true;
  }
  return out;
}

async function main() {
  const args = parseCliArgs(process.argv);
  if (!args.report || !fs.existsSync(args.report)) {
    process.stderr.write("zeroci-pr-comment: report JSON missing, skipping PR comment.\n");
    process.exit(0);
  }
  const report = JSON.parse(fs.readFileSync(args.report, "utf8"));
  const body = buildScorecardMarkdown(report);
  if (args.dryRun) {
    process.stdout.write(body);
    process.exit(0);
  }

  const token = process.env.GITHUB_TOKEN || "";
  const repo = process.env.GITHUB_REPOSITORY || "";
  const eventPath = process.env.GITHUB_EVENT_PATH || "";
  if (!token || !repo || !eventPath || !fs.existsSync(eventPath)) {
    process.stderr.write("zeroci-pr-comment: not in PR context or missing token, skipping.\n");
    process.exit(0);
  }
  let eventPayload;
  try {
    eventPayload = JSON.parse(fs.readFileSync(eventPath, "utf8"));
  } catch (_e) {
    process.stderr.write("zeroci-pr-comment: unreadable event payload, skipping.\n");
    process.exit(0);
  }
  const prNumber = resolvePrNumber(eventPayload);
  if (!prNumber) {
    process.stderr.write("zeroci-pr-comment: non-PR event, skipping.\n");
    process.exit(0);
  }

  try {
    const res = await upsertStickyPrComment({ token, repo, prNumber, body });
    process.stderr.write(
      `zeroci-pr-comment: posted=${res.posted} updated=${Boolean(res.updated)} reason=${res.reason}\n`
    );
  } catch (err) {
    process.stderr.write(`zeroci-pr-comment: skipped (${err && err.message ? err.message : "network_error"})\n`);
  }
  process.exit(0);
}

const isDirectRun = (() => {
  try {
    return process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
  } catch (_e) {
    return false;
  }
})();

if (isDirectRun) {
  main();
}
