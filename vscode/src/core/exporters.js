"use strict";

/**
 * ZeroCI report exporters: SARIF 2.1.0, Markdown, standalone escaped HTML, and JSON.
 * All secret values are already masked upstream; HTML escapes 100% of dynamic content.
 */
const { escapeHtml } = require("./safeJson");

const INFO_URI = "https://liebreichsoftware.com/";
const SUPPORTED_TARGETS_LABEL = ".github/workflows/*.{yml,yaml}, action.{yml,yaml}, Dockerfile*, *compose*.{yml,yaml}";

function isNoSupportedFiles(report) {
  const s = (report && report.summary) || {};
  return s.filesScanned === 0 || s.status === "no_supported_files" || s.score == null;
}

function toSarifLevel(sev) {
  if (sev === "error") return "error";
  if (sev === "warning") return "warning";
  return "note";
}

function toSarif(report) {
  const ruleMap = new Map();
  for (const f of report.findings) {
    if (!ruleMap.has(f.ruleId)) {
      ruleMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.ruleId.replace(/-/g, ""),
        shortDescription: { text: f.title },
        fullDescription: { text: f.remediation || f.title },
        help: { text: f.remediation || f.title },
        defaultConfiguration: { level: toSarifLevel(f.severity) },
        properties: {
          tags: ["security", f.category, f.cwe].filter(Boolean),
        },
      });
    }
  }
  const noFiles = isNoSupportedFiles(report);
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ZeroCI",
            version: report.version,
            informationUri: INFO_URI,
            rules: Array.from(ruleMap.values()),
          },
        },
        ...(noFiles
          ? {
              invocations: [
                {
                  executionSuccessful: true,
                  toolExecutionNotifications: [
                    {
                      level: "warning",
                      descriptor: { id: "ZC-NO-TARGETS" },
                      message: {
                        text: `No supported ZeroCI targets found (supported: ${SUPPORTED_TARGETS_LABEL}). This is NOT a passing security audit.`,
                      },
                    },
                  ],
                },
              ],
            }
          : {}),
        properties: {
          manifestSha256: report.manifestSha256,
          status: report.summary.status || (noFiles ? "no_supported_files" : "pass"),
          filesScanned: report.summary.filesScanned,
          securityScore: noFiles ? null : report.summary.score,
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: toSarifLevel(f.severity),
          message: { text: `${f.message} Fix: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.line },
              },
            },
          ],
        })),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2) + "\n";
}

function toJson(report) {
  return JSON.stringify(report, null, 2) + "\n";
}

function mdCell(s) {
  return String(s || "").replace(/\|/g, "\\|").replace(/[\r\n]+/g, " ");
}

function toMarkdown(report) {
  const s = report.summary;
  const noFiles = isNoSupportedFiles(report);
  const lines = [
    `# ZeroCI Security Audit Report — ${report.rootName}`,
    "",
    `- **Status:** **${noFiles ? "NO SUPPORTED FILES" : String(s.status || "pass").toUpperCase()}**`,
    `- **Security Score:** **${noFiles ? "N/A (0 supported files scanned)" : `${s.score}/100`}**`,
    `- **Files Scanned:** ${s.filesScanned} (${s.workflows} workflows, ${s.filesSkipped} skipped)`,
    `- **Findings:** ${s.errors} error · ${s.warnings} warning · ${s.info} info`,
    `- **Pinning:** ${s.actionsCount - s.unpinnedActions}/${s.actionsCount} Actions SHA-pinned · ${s.imagesCount - s.unpinnedImages}/${s.imagesCount} Images digest-pinned`,
    `- **Manifest SHA-256:** \`${report.manifestSha256}\``,
    `- **Generated:** ${report.generatedAt}`,
    "",
    `> ${report.scopeNote}`,
    "",
  ];
  if (noFiles) {
    lines.push(`No supported files scanned (supported: \`${SUPPORTED_TARGETS_LABEL}\`). This is NOT a passing security audit.`);
  } else if (report.findings.length === 0) {
    lines.push("No findings detected.");
  } else {
    lines.push("| Severity | Rule | Location | Title | Message |");
    lines.push("| --- | --- | --- | --- | --- |");
    for (const f of report.findings) {
      lines.push(
        `| ${f.severity.toUpperCase()} | \`${f.ruleId}\` | \`${mdCell(f.file)}:${f.line}\` | ${mdCell(f.title)} | ${mdCell(f.message)} |`
      );
    }
  }
  lines.push("");
  return lines.join("\n");
}

function toHtml(report) {
  const s = report.summary;
  const noFiles = isNoSupportedFiles(report);
  const rows = report.findings
    .map(
      (f) => `<tr>
<td><span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span></td>
<td><code>${escapeHtml(f.ruleId)}</code></td>
<td><code>${escapeHtml(f.file)}:${escapeHtml(f.line)}</code></td>
<td>${escapeHtml(f.title)}<div class="dim">${escapeHtml(f.message)}</div><div class="fix">Fix: ${escapeHtml(f.remediation)}</div></td>
</tr>`
    )
    .join("\n");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
<title>ZeroCI Security Audit — ${escapeHtml(report.rootName)}</title>
<style>
body{font-family:-apple-system,Segoe UI,system-ui,sans-serif;background:#0b0f17;color:#e6edf7;margin:0;padding:28px;}
h1{margin:0 0 8px;font-size:22px;}
.meta{color:#94a3b8;font-size:13px;margin-bottom:20px;}
.cards{display:grid;grid-template-columns:repeat(4,minmax(120px,1fr));gap:12px;margin-bottom:20px;}
.card{background:#121a28;border:1px solid #1e293b;border-radius:10px;padding:14px;}
.card .num{font-size:26px;font-weight:700;}
.card .lbl{font-size:12px;color:#94a3b8;}
table{width:100%;border-collapse:collapse;background:#121a28;border:1px solid #1e293b;border-radius:10px;overflow:hidden;}
th,td{padding:10px 12px;border-bottom:1px solid #1e293b;text-align:left;vertical-align:top;font-size:13px;}
th{background:#0f172a;color:#94a3b8;font-size:11px;text-transform:uppercase;letter-spacing:.05em;}
.badge{display:inline-block;padding:2px 8px;border-radius:99px;font-size:11px;font-weight:700;}
.sev-error{background:rgba(239,68,68,.2);color:#fca5a5;}
.sev-warning{background:rgba(245,158,11,.2);color:#fcd34d;}
.sev-info{background:rgba(56,189,248,.2);color:#7dd3fc;}
.dim{color:#94a3b8;margin-top:3px;}
.fix{color:#6ee7b7;margin-top:3px;font-size:12px;}
code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;}
</style>
</head>
<body>
<h1>ZeroCI Security Audit — ${escapeHtml(report.rootName)}</h1>
<div class="meta">Manifest SHA-256: <code>${escapeHtml(report.manifestSha256)}</code> · ${escapeHtml(report.generatedAt)}</div>
<div class="cards">
<div class="card"><div class="num">${noFiles ? "N/A" : `${escapeHtml(s.score)}/100`}</div><div class="lbl">${noFiles ? "No Supported Files" : "Security Score"}</div></div>
<div class="card"><div class="num">${escapeHtml(s.errors)}</div><div class="lbl">Errors</div></div>
<div class="card"><div class="num">${escapeHtml(s.warnings)}</div><div class="lbl">Warnings</div></div>
<div class="card"><div class="num">${escapeHtml(s.unpinnedActions)}/${escapeHtml(s.actionsCount)}</div><div class="lbl">Unpinned Actions</div></div>
</div>
<table>
<thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Detail</th></tr></thead>
<tbody>${rows || (noFiles ? `<tr><td colspan="4">No supported files scanned (supported: <code>${escapeHtml(SUPPORTED_TARGETS_LABEL)}</code>). This is NOT a passing security audit.</td></tr>` : '<tr><td colspan="4">No findings detected.</td></tr>')}</tbody>
</table>
</body>
</html>
`;
}

function formatReport(report, format) {
  const f = String(format || "sarif").toLowerCase();
  if (f === "json") return toJson(report);
  if (f === "md" || f === "markdown") return toMarkdown(report);
  if (f === "html") return toHtml(report);
  return toSarif(report);
}

module.exports = {
  INFO_URI,
  toSarif,
  toJson,
  toMarkdown,
  toHtml,
  formatReport,
};
