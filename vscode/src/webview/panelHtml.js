"use strict";

/**
 * ZeroCI offline Webview Studio HTML generator.
 * Strict per-render nonce CSP, zero inline style= or on*= attributes, 100% HTML escaping,
 * and guarded `typeof acquireVsCodeApi === "function"` for standalone browser screenshot QA.
 */
const crypto = require("crypto");
const { escapeHtml } = require("../core/safeJson");

function buildDagSvg(workflows) {
  const wf = (workflows || []).find((w) => Array.isArray(w.jobs) && w.jobs.length > 0);
  if (!wf) {
    return '<div class="empty">No GitHub Actions workflow DAG found in this workspace.</div>';
  }
  const jobs = wf.jobs.slice(0, 10);
  const layers = new Map();
  const byId = new Map(jobs.map((j) => [j.id, j]));

  function getLayer(job, seen) {
    if (layers.has(job.id)) return layers.get(job.id);
    if (seen.has(job.id)) return 0;
    seen.add(job.id);
    let maxParent = -1;
    for (const dep of job.needs || []) {
      const parent = byId.get(dep);
      if (parent) maxParent = Math.max(maxParent, getLayer(parent, seen));
    }
    const lv = maxParent + 1;
    layers.set(job.id, lv);
    return lv;
  }

  jobs.forEach((j) => getLayer(j, new Set()));
  const cols = new Map();
  for (const j of jobs) {
    const lv = layers.get(j.id) || 0;
    if (!cols.has(lv)) cols.set(lv, []);
    cols.get(lv).push(j);
  }
  const maxCol = Math.max(...Array.from(cols.keys()), 0);
  const maxRows = Math.max(...Array.from(cols.values()).map((a) => a.length), 1);
  const nodeW = 190;
  const nodeH = 66;
  const gapX = 56;
  const gapY = 26;
  const padX = 24;
  const padY = 24;
  const width = Math.max(620, padX * 2 + (maxCol + 1) * nodeW + maxCol * gapX);
  const height = Math.max(150, padY * 2 + maxRows * nodeH + (maxRows - 1) * gapY);

  const pos = new Map();
  for (const [lv, arr] of cols.entries()) {
    arr.forEach((j, r) => {
      pos.set(j.id, {
        x: padX + lv * (nodeW + gapX),
        y: padY + r * (nodeH + gapY),
      });
    });
  }

  const edges = [];
  for (const j of jobs) {
    const to = pos.get(j.id);
    if (!to) continue;
    for (const dep of j.needs || []) {
      const from = pos.get(dep);
      if (!from) continue;
      const x1 = from.x + nodeW;
      const y1 = from.y + nodeH / 2;
      const x2 = to.x;
      const y2 = to.y + nodeH / 2;
      const mx = Math.round((x1 + x2) / 2);
      edges.push(`<path d="M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}" class="dag-edge"/>`);
    }
  }

  const nodes = jobs.map((j) => {
    const p = pos.get(j.id);
    const riskCls = j.writeAll ? "dag-node-err" : j.hasPermissions ? "dag-node-ok" : "dag-node-warn";
    const statusTxt = j.writeAll ? "WRITE-ALL" : j.hasPermissions ? "PERMS OK" : "NO PERMS";
    const label = j.id.length > 21 ? j.id.slice(0, 20) + "…" : j.id;
    const runner = (j.runsOn && j.runsOn[0]) ? String(j.runsOn[0]).slice(0, 22) : "reusable";
    return `<g class="dag-node ${riskCls}">
<rect x="${p.x}" y="${p.y}" width="${nodeW}" height="${nodeH}" rx="10"/>
<text x="${p.x + 14}" y="${p.y + 24}" class="dag-title">${escapeHtml(label)}</text>
<text x="${p.x + 14}" y="${p.y + 42}" class="dag-sub">${escapeHtml(runner)} · ${escapeHtml(j.stepCount)} ${j.stepCount === 1 ? "step" : "steps"}</text>
<text x="${p.x + 14}" y="${p.y + 57}" class="dag-badge">${escapeHtml(statusTxt)}</text>
</g>`;
  });

  return `<svg viewBox="0 0 ${width} ${height}" class="dag-svg" role="img" aria-label="Workflow job DAG">
${edges.join("")}
${nodes.join("")}
</svg>`;
}

function renderPanelHtml(state) {
  const nonce = state.nonce || crypto.randomBytes(16).toString("base64");
  const report = state.report || {
    rootName: "workspace",
    manifestSha256: "0".repeat(64),
    generatedAt: "",
    policyLoaded: false,
    summary: {
      filesScanned: 0,
      filesSkipped: 0,
      workflows: 0,
      totalFindings: 0,
      errors: 0,
      warnings: 0,
      info: 0,
      actionsCount: 0,
      unpinnedActions: 0,
      imagesCount: 0,
      unpinnedImages: 0,
      score: null,
      status: "no_supported_files",
    },
    workflows: [],
    inventory: { actions: [], images: [] },
    findings: [],
  };
  const ent = state.entitlements || { tier: "free" };
  const s = report.summary;
  const activeTab = state.activeTab || "overview";

  const noFiles = s.filesScanned === 0 || s.status === "no_supported_files" || s.score == null;
  const scoreCls = noFiles ? "score-warn" : s.score >= 85 ? "score-good" : s.score >= 55 ? "score-warn" : "score-bad";

  const findingsRows = report.findings
    .map(
      (f) => `<tr class="finding-row" data-sev="${escapeHtml(f.severity)}" data-cat="${escapeHtml(f.category)}">
<td><span class="pill pill-${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span></td>
<td><code>${escapeHtml(f.ruleId)}</code><div class="sub">${escapeHtml(f.cwe)}</div></td>
<td><button class="link-btn" data-cmd="openFile" data-file="${escapeHtml(f.file)}" data-line="${escapeHtml(f.line)}">${escapeHtml(f.file)}:${escapeHtml(f.line)}</button></td>
<td><strong>${escapeHtml(f.title)}</strong><div class="sub">${escapeHtml(f.message)}</div><div class="fix">Fix: ${escapeHtml(f.remediation)}</div></td>
</tr>`
    )
    .join("");

  const actionsRows = (report.inventory.actions || [])
    .map(
      (a) => `<tr>
<td><span class="pill ${a.pinned ? "pill-ok" : "pill-error"}">${a.pinned ? "SHA PINNED" : "UNPINNED"}</span></td>
<td class="sha-cell"><code>${escapeHtml(a.ref)}</code></td>
<td>${escapeHtml(a.owner)}</td>
<td><code>${escapeHtml(a.file)}:${escapeHtml(a.line)}</code></td>
</tr>`
    )
    .join("");

  const imagesRows = (report.inventory.images || [])
    .map(
      (im) => `<tr>
<td><span class="pill ${im.pinned ? "pill-ok" : "pill-warning"}">${im.pinned ? "DIGEST" : "MUTABLE"}</span></td>
<td><code>${escapeHtml(im.image)}</code></td>
<td>${escapeHtml(im.source)} · ${escapeHtml(im.registry)}</td>
<td><code>${escapeHtml(im.file)}:${escapeHtml(im.line)}</code></td>
</tr>`
    )
    .join("");

  const wfList = (report.workflows || [])
    .map(
      (w) => `<div class="wf-chip"><code>${escapeHtml(w.file)}</code><span class="sub">${escapeHtml((w.triggers || []).join(", ") || "composite")}</span></div>`
    )
    .join("");

  const payloadB64 = Buffer.from(
    JSON.stringify({ activeTab, tier: ent.tier }),
    "utf8"
  ).toString("base64");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'; img-src data:;">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ZeroCI Security Studio</title>
<style nonce="${nonce}">
:root{--bg:#0a0f1a;--panel:#11192a;--panel2:#0d1422;--line:#1e2b42;--txt:#e6eef9;--dim:#8fa3be;--acc:#22d3ee;--ok:#34d399;--warn:#fbbf24;--err:#f87171;}
*{box-sizing:border-box;}
body{margin:0;background:var(--bg);color:var(--txt);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;font-size:13px;line-height:1.45;}
.topbar{display:flex;align-items:center;justify-content:space-between;padding:14px 20px;border-bottom:1px solid var(--line);background:var(--panel2);gap:12px;}
.brand{display:flex;align-items:center;gap:10px;}
.logo{width:28px;height:28px;border-radius:8px;background:linear-gradient(135deg,#0891b2,#10b981);display:flex;align-items:center;justify-content:center;font-weight:800;font-size:13px;color:#04111a;}
.brand h1{margin:0;font-size:15px;font-weight:700;letter-spacing:.01em;}
.brand .sub{font-size:11px;color:var(--dim);}
.top-actions{display:flex;align-items:center;gap:8px;}
.btn{background:#162238;color:var(--txt);border:1px solid #283b5b;padding:6px 11px;border-radius:7px;font-size:12px;font-weight:600;cursor:pointer;}
.btn:hover{border-color:var(--acc);color:#fff;}
.btn-primary{background:#0e7490;border-color:#22d3ee;color:#fff;}
.tier-badge{padding:4px 9px;border-radius:99px;font-size:11px;font-weight:700;background:#17253d;border:1px solid #2c4368;color:#7dd3fc;}
.tabs{display:flex;gap:4px;padding:10px 20px 0;border-bottom:1px solid var(--line);background:var(--panel2);}
.tab{background:transparent;border:none;border-bottom:2px solid transparent;color:var(--dim);padding:9px 14px;font-size:12px;font-weight:600;cursor:pointer;}
.tab.active{color:var(--acc);border-bottom-color:var(--acc);}
.wrap{padding:18px 20px 28px;max-width:1240px;margin:0 auto;}
.tab-panel{display:none;}
.tab-panel.active{display:block;}
.kpis{display:grid;grid-template-columns:repeat(5,minmax(120px,1fr));gap:12px;margin-bottom:16px;}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:13px 14px;}
.kpi .val{font-size:24px;font-weight:800;line-height:1.15;}
.kpi .lbl{font-size:11px;color:var(--dim);margin-top:4px;text-transform:uppercase;letter-spacing:.04em;}
.score-good{color:var(--ok);}.score-warn{color:var(--warn);}.score-bad{color:var(--err);}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:15px;margin-bottom:14px;overflow-x:auto;}
.card h2{margin:0 0 10px;font-size:13px;font-weight:700;color:#cbd5e1;display:flex;align-items:center;justify-content:space-between;}
.dag-svg{width:100%;height:auto;max-height:310px;display:block;background:#0b1220;border:1px solid #1b2840;border-radius:8px;}
.dag-edge{fill:none;stroke:#38bdf8;stroke-width:2;stroke-opacity:.7;}
.dag-node rect{fill:#132038;stroke:#334155;stroke-width:1.6;}
.dag-node-ok rect{stroke:#10b981;}
.dag-node-warn rect{stroke:#f59e0b;}
.dag-node-err rect{stroke:#ef4444;}
.dag-title{fill:#f1f5f9;font-size:12px;font-weight:700;font-family:ui-monospace,Consolas,monospace;}
.dag-sub{fill:#94a3b8;font-size:10px;}
.dag-badge{fill:#22d3ee;font-size:9px;font-weight:700;letter-spacing:.05em;}
.wf-chips{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px;}
.wf-chip{background:#0b1220;border:1px solid #1e2d46;border-radius:7px;padding:6px 10px;display:flex;flex-direction:column;gap:2px;}
.toolbar{display:flex;gap:8px;align-items:center;margin-bottom:10px;flex-wrap:wrap;}
.select,.search{background:#0b1220;color:var(--txt);border:1px solid #263754;border-radius:7px;padding:6px 10px;font-size:12px;}
.search{min-width:220px;}
table{width:100%;border-collapse:collapse;}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid #1a263b;vertical-align:top;}
th{font-size:11px;text-transform:uppercase;color:var(--dim);letter-spacing:.04em;background:#0c1424;}
.pill{display:inline-block;padding:2px 7px;border-radius:99px;font-size:10px;font-weight:700;letter-spacing:.03em;}
.pill-error{background:rgba(248,113,113,.16);color:#fca5a5;border:1px solid rgba(248,113,113,.35);}
.pill-warning{background:rgba(251,191,36,.16);color:#fde68a;border:1px solid rgba(251,191,36,.35);}
.pill-info{background:rgba(56,189,248,.16);color:#bae6fd;border:1px solid rgba(56,189,248,.35);}
.pill-ok{background:rgba(52,211,153,.16);color:#a7f3d0;border:1px solid rgba(52,211,153,.35);}
.sub{font-size:11px;color:var(--dim);margin-top:2px;}
.fix{font-size:11px;color:#6ee7b7;margin-top:3px;}
.link-btn{background:transparent;border:none;color:#7dd3fc;font-family:ui-monospace,Consolas,monospace;font-size:11px;padding:0;cursor:pointer;text-align:left;}
.link-btn:hover{text-decoration:underline;}
code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:11.5px;}
.empty{color:var(--dim);padding:16px;text-align:center;}
.grid2{display:grid;grid-template-columns:1fr;gap:14px;}
.sha-cell{word-break:break-all;}
.hash-box{background:#0b1220;border:1px solid #1f3150;border-radius:7px;padding:9px 11px;font-family:ui-monospace,Consolas,monospace;font-size:11px;word-break:break-all;color:#7dd3fc;}
.export-row{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;}
.pricing{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-top:10px;}
.price-card{background:#0b1220;border:1px solid #1f3150;border-radius:8px;padding:11px;}
.price-card strong{font-size:13px;display:block;margin-bottom:2px;}
.price-num{font-size:18px;font-weight:800;color:var(--acc);margin-bottom:4px;}
</style>
</head>
<body>
<header class="topbar">
  <div class="brand">
    <div class="logo">ZC</div>
    <div>
      <h1>ZeroCI — Offline CI/CD &amp; Container Security Studio</h1>
      <div class="sub">${escapeHtml(report.rootName)} · 0 egress · 0 external binaries · 28 deterministic rules</div>
    </div>
  </div>
  <div class="top-actions">
    <span class="tier-badge">Tier: ${escapeHtml(String(ent.tier).toUpperCase())}${report.policyLoaded ? " · POLICY LOCKED" : ""}</span>
    <button class="btn btn-primary" data-cmd="rescan">Rescan Workspace</button>
    <button class="btn" data-cmd="export" data-fmt="sarif">Export SARIF</button>
  </div>
</header>

<nav class="tabs" role="tablist">
  <button class="tab ${activeTab === "overview" ? "active" : ""}" data-tab="overview">Overview &amp; DAG</button>
  <button class="tab ${activeTab === "findings" ? "active" : ""}" data-tab="findings">Findings (${escapeHtml(s.totalFindings)})</button>
  <button class="tab ${activeTab === "inventory" ? "active" : ""}" data-tab="inventory">Inventory (${escapeHtml(s.actionsCount + s.imagesCount)})</button>
  <button class="tab ${activeTab === "evidence" ? "active" : ""}" data-tab="evidence">Evidence &amp; Policy</button>
</nav>

<main class="wrap">
  <section id="tab-overview" class="tab-panel ${activeTab === "overview" ? "active" : ""}">
    <div class="kpis">
      <div class="kpi"><div class="val ${scoreCls}">${noFiles ? "N/A" : `${escapeHtml(s.score)}/100`}</div><div class="lbl">${noFiles ? "No Supported Files" : "Security Score"}</div></div>
      <div class="kpi"><div class="val score-bad">${escapeHtml(s.errors)}</div><div class="lbl">Critical Errors</div></div>
      <div class="kpi"><div class="val score-warn">${escapeHtml(s.warnings)}</div><div class="lbl">Warnings</div></div>
      <div class="kpi"><div class="val">${escapeHtml(s.actionsCount - s.unpinnedActions)}/${escapeHtml(s.actionsCount)}</div><div class="lbl">Actions SHA-Pinned</div></div>
      <div class="kpi"><div class="val">${escapeHtml(s.imagesCount - s.unpinnedImages)}/${escapeHtml(s.imagesCount)}</div><div class="lbl">Images Digest-Pinned</div></div>
    </div>
    <div class="card">
      <h2>Workflow Job Dependency DAG &amp; Permissions Heatmap <span class="sub">${escapeHtml(s.workflows)} workflow(s) · ${escapeHtml(s.filesScanned)} files scanned</span></h2>
      ${buildDagSvg(report.workflows)}
      <div class="wf-chips">${wfList || '<span class="sub">No workflows detected.</span>'}</div>
    </div>
    <div class="card">
      <h2>Scope Transparency</h2>
      <div class="sub">${escapeHtml(report.scopeNote)}</div>
    </div>
  </section>

  <section id="tab-findings" class="tab-panel ${activeTab === "findings" ? "active" : ""}">
    <div class="card">
      <div class="toolbar">
        <select id="sevFilter" class="select" aria-label="Filter by severity">
          <option value="all">All Severities</option>
          <option value="error">Errors only</option>
          <option value="warning">Warnings only</option>
          <option value="info">Info only</option>
        </select>
        <select id="catFilter" class="select" aria-label="Filter by category">
          <option value="all">All File Types</option>
          <option value="github-actions">GitHub Actions</option>
          <option value="dockerfile">Dockerfile</option>
          <option value="compose">Docker Compose</option>
        </select>
        <input id="textFilter" class="search" type="search" placeholder="Search rule, file, or message…">
      </div>
      <table>
        <thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Detail &amp; Remediation</th></tr></thead>
        <tbody id="findingsBody">${findingsRows || (noFiles ? '<tr><td colspan="4" class="empty">No supported files scanned (.github/workflows/*.{yml,yaml}, action.{yml,yaml}, Dockerfile*, *compose*.{yml,yaml}). Kubernetes YAML and Terraform HCL are not supported — this is NOT a passing audit.</td></tr>' : '<tr><td colspan="4" class="empty">Zero findings — all scanned files passed.</td></tr>')}</tbody>
      </table>
    </div>
  </section>

  <section id="tab-inventory" class="tab-panel ${activeTab === "inventory" ? "active" : ""}">
    <div class="grid2">
      <div class="card">
        <h2>GitHub Actions (${escapeHtml(s.actionsCount)})</h2>
        <table>
          <thead><tr><th>Status</th><th>Action Ref</th><th>Owner</th><th>Source</th></tr></thead>
          <tbody>${actionsRows || '<tr><td colspan="4" class="empty">No Actions referenced.</td></tr>'}</tbody>
        </table>
      </div>
      <div class="card">
        <h2>Container Images (${escapeHtml(s.imagesCount)})</h2>
        <table>
          <thead><tr><th>Status</th><th>Image</th><th>Registry</th><th>Source</th></tr></thead>
          <tbody>${imagesRows || '<tr><td colspan="4" class="empty">No images referenced.</td></tr>'}</tbody>
        </table>
      </div>
    </div>
  </section>

  <section id="tab-evidence" class="tab-panel ${activeTab === "evidence" ? "active" : ""}">
    <div class="card">
      <h2>Deterministic SHA-256 Evidence Manifest</h2>
      <div class="sub">Client-side SHA-256 canonical hash over scanned file digests, summary, and masked findings (no private keys bundled; zero network egress).</div>
      <div class="hash-box">${escapeHtml(report.manifestSha256)}</div>
      <div class="export-row">
        <button class="btn btn-primary" data-cmd="export" data-fmt="sarif">Export SARIF 2.1.0 (Free)</button>
        <button class="btn" data-cmd="export" data-fmt="json">Export JSON Manifest (Team)</button>
        <button class="btn" data-cmd="export" data-fmt="md">Export Markdown Report (Pro)</button>
        <button class="btn" data-cmd="export" data-fmt="html">Export HTML Report (Pro)</button>
      </div>
    </div>
    <div class="card">
      <h2>Offline Ed25519 License &amp; Managed Policy <span class="sub">kid: lb-ed25519-50b16adf70182856 · § 19 UStG</span></h2>
      <div class="sub">All 28 rules, quick-fixes, DAG Studio, IDE SARIF 2.1.0, and the Apache-2.0 CLI/GitHub Action are <strong>FREE FOREVER</strong>. Optional paid offline JWT licenses unlock IDE governance packs:</div>
      <div class="pricing">
        <div class="price-card"><strong>Dev Pro</strong><div class="price-num">€19</div><div class="sub">IDE Markdown &amp; HTML executive reports (1 yr JWT).</div></div>
        <div class="price-card"><strong>Team (≤15 seats)</strong><div class="price-num">€49</div><div class="sub">IDE JSON SHA-256 evidence manifests &amp; owner allow-lists.</div></div>
        <div class="price-card"><strong>Org Unlimited</strong><div class="price-num">€149</div><div class="sub">IDE managed JSON policy enforcement &amp; severity overrides.</div></div>
      </div>
      <div class="export-row">
        <button class="btn btn-primary" data-cmd="setLicense">Activate Offline License JWT</button>
        <button class="btn" data-cmd="upgradePro">Get Pro / Team / Org (€19–€149) ↗</button>
        <button class="btn" data-cmd="clearLicense">Clear License</button>
      </div>
    </div>
  </section>
</main>

<script nonce="${nonce}" data-init="${payloadB64}">
(function(){
  var vscode = (typeof acquireVsCodeApi === "function") ? acquireVsCodeApi() : null;
  function post(msg){ if (vscode) vscode.postMessage(msg); }
  var tabs = document.querySelectorAll(".tab");
  var panels = document.querySelectorAll(".tab-panel");
  tabs.forEach(function(btn){
    btn.addEventListener("click", function(){
      var target = btn.getAttribute("data-tab");
      tabs.forEach(function(t){ t.classList.toggle("active", t === btn); });
      panels.forEach(function(p){ p.classList.toggle("active", p.id === "tab-" + target); });
    });
  });
  document.querySelectorAll("[data-cmd]").forEach(function(el){
    el.addEventListener("click", function(){
      var cmd = el.getAttribute("data-cmd");
      if (cmd === "rescan") post({ type: "rescan" });
      else if (cmd === "export") post({ type: "export", format: el.getAttribute("data-fmt") || "sarif" });
      else if (cmd === "openFile") post({ type: "openFile", file: el.getAttribute("data-file"), line: Number(el.getAttribute("data-line") || 1) });
      else if (cmd === "setLicense") post({ type: "setLicense" });
      else if (cmd === "clearLicense") post({ type: "clearLicense" });
      else if (cmd === "upgradePro") post({ type: "upgradePro" });
    });
  });
  var sevEl = document.getElementById("sevFilter");
  var catEl = document.getElementById("catFilter");
  var txtEl = document.getElementById("textFilter");
  function applyFilters(){
    var s = sevEl ? sevEl.value : "all";
    var c = catEl ? catEl.value : "all";
    var q = txtEl ? txtEl.value.trim().toLowerCase() : "";
    document.querySelectorAll(".finding-row").forEach(function(row){
      var okS = s === "all" || row.getAttribute("data-sev") === s;
      var okC = c === "all" || row.getAttribute("data-cat") === c;
      var okQ = !q || row.textContent.toLowerCase().indexOf(q) !== -1;
      row.hidden = !(okS && okC && okQ);
    });
  }
  if (sevEl) sevEl.addEventListener("change", applyFilters);
  if (catEl) catEl.addEventListener("change", applyFilters);
  if (txtEl) txtEl.addEventListener("input", applyFilters);
})();
</script>
</body>
</html>
`;
}

module.exports = {
  renderPanelHtml,
  buildDagSvg,
};
