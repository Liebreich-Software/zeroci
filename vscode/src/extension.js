"use strict";

/**
 * ZeroCI VS Code / Open VSX extension entry point.
 * Zero network egress, zero child_process, zero telemetry.
 * Wires DiagnosticCollection, 3 CodeActionProvider Quick-Fixes, Studio Webview,
 * onDidChangeConfiguration, managed policy precedence, and ALL 4 report exports.
 */
const fs = require("fs");
const path = require("path");
const vscode = require("vscode");
const { scanWorkspace, hasNoSupportedFiles, SUPPORTED_TARGETS_LABEL } = require("./core/scanner");
const { loadPolicyFile, normalizePolicy } = require("./core/policy");
const { verifyLicenseToken, resolveEntitlements } = require("./core/license");
const { assertContainedFile } = require("./core/pathJail");
const { planQuickFix } = require("./core/quickFix");
const { formatReport } = require("./core/exporters");
const { renderPanelHtml } = require("./webview/panelHtml");

const SECRET_KEY = "zeroci.licenseToken";
const UPGRADE_URL = "https://liebreichsoftware.com/apps/zeroci/#pricing";

let lastActiveEditorUri = null;
let currentPanel = null;
let lastReport = null;
let diagnosticCollection = null;
let lastEntitlements = resolveEntitlements({ valid: false, tier: "free" });

function resolveWorkspaceRoot() {
  const folders = vscode.workspace.workspaceFolders || [];
  if (folders.length === 0) return null;
  if (lastActiveEditorUri) {
    const hit = vscode.workspace.getWorkspaceFolder(lastActiveEditorUri);
    if (hit) return hit.uri.fsPath;
  }
  const active = vscode.window.activeTextEditor && vscode.window.activeTextEditor.document.uri;
  if (active) {
    const hit = vscode.workspace.getWorkspaceFolder(active);
    if (hit) return hit.uri.fsPath;
  }
  return folders[0].uri.fsPath;
}

function getEffectivePolicy(entOverride) {
  const ent = entOverride || lastEntitlements;
  const cfg = vscode.workspace.getConfiguration("zeroci");
  const managedPath = String(cfg.get("managedPolicyPath", "") || "").trim();
  if (managedPath) {
    if (!ent || !ent.managedPolicy) {
      return {
        policy: normalizePolicy({
          requireShaPinning: cfg.get("requireShaPinning", true),
          maxFiles: cfg.get("maxFiles", 500),
        }),
        loaded: false,
        error: "org_license_required",
        path: managedPath,
      };
    }
    const loaded = loadPolicyFile(managedPath);
    if (loaded.loaded) {
      // Loaded managed policy strictly overrides package.json user defaults!
      return { policy: loaded.policy, loaded: true, error: null, path: loaded.path };
    }
    return {
      policy: normalizePolicy({
        requireShaPinning: cfg.get("requireShaPinning", true),
        maxFiles: cfg.get("maxFiles", 500),
      }),
      loaded: false,
      error: loaded.error,
      path: managedPath,
    };
  }
  return {
    policy: normalizePolicy({
      requireShaPinning: cfg.get("requireShaPinning", true),
      maxFiles: cfg.get("maxFiles", 500),
    }),
    loaded: false,
    error: null,
    path: null,
  };
}

async function getEntitlements(context) {
  let token = "";
  try {
    token = (await context.secrets.get(SECRET_KEY)) || "";
  } catch (_e) {
    token = "";
  }
  const ver = verifyLicenseToken(token);
  const entitlements = resolveEntitlements(ver);
  lastEntitlements = entitlements;
  return { ver, entitlements };
}

function toVscodeSeverity(sev) {
  if (sev === "error") return vscode.DiagnosticSeverity.Error;
  if (sev === "warning") return vscode.DiagnosticSeverity.Warning;
  return vscode.DiagnosticSeverity.Information;
}

function publishDiagnostics(rootDir, report) {
  if (!diagnosticCollection) return;
  diagnosticCollection.clear();
  const byFile = new Map();
  for (const f of report.findings) {
    const abs = path.join(rootDir, f.file);
    if (!byFile.has(abs)) byFile.set(abs, []);
    const lineIdx = Math.max(0, (Number(f.line) || 1) - 1);
    const range = new vscode.Range(lineIdx, 0, lineIdx, 200);
    const diag = new vscode.Diagnostic(range, `${f.title}: ${f.message} Fix: ${f.remediation}`, toVscodeSeverity(f.severity));
    diag.source = "ZeroCI";
    diag.code = f.ruleId;
    byFile.get(abs).push(diag);
  }
  for (const [abs, diags] of byFile.entries()) {
    diagnosticCollection.set(vscode.Uri.file(abs), diags);
  }
}

async function runScan(context, showNotice) {
  const rootDir = resolveWorkspaceRoot();
  if (!rootDir) {
    if (showNotice) vscode.window.showWarningMessage("ZeroCI: Open a workspace folder to scan.");
    return null;
  }
  const { entitlements } = await getEntitlements(context);
  const eff = getEffectivePolicy(entitlements);
  if (eff.error === "org_license_required" && showNotice) {
    vscode.window.showInformationMessage(
      `ZeroCI: zeroci.managedPolicyPath requires an Org Unlimited (€149) offline license (${UPGRADE_URL}). Using user defaults.`
    );
  }
  const report = scanWorkspace(rootDir, { policy: eff.policy, policyLoaded: eff.loaded });
  report._rootDir = rootDir;
  lastReport = report;
  publishDiagnostics(rootDir, report);
  if (currentPanel) {
    currentPanel.webview.html = renderPanelHtml({ report, entitlements });
  }
  if (showNotice) {
    if (hasNoSupportedFiles(report)) {
      vscode.window.showWarningMessage(
        `ZeroCI: No supported files found (${SUPPORTED_TARGETS_LABEL}). This is NOT a passing security audit.`
      );
    } else {
      vscode.window.showInformationMessage(
        `ZeroCI: Score ${report.summary.score}/100 (${report.summary.errors} errors, ${report.summary.warnings} warnings across ${report.summary.filesScanned} files).`
      );
    }
  }
  return report;
}

async function exportReport(context, fmt) {
  const format = String(fmt || "sarif").toLowerCase();
  const { entitlements } = await getEntitlements(context);
  // SARIF 2.1.0 is Free Forever in IDE; MD/HTML require Dev Pro (€19), JSON manifest requires Team (€49).
  if ((format === "md" || format === "html") && !entitlements.executiveReports) {
    vscode.window.showInformationMessage(
      `ZeroCI: IDE ${format.toUpperCase()} executive report export requires Dev Pro (€19, § 19 UStG): ${UPGRADE_URL} (SARIF 2.1.0 and the Apache-2.0 CLI remain free forever).`
    );
    return { blocked: true, requiredTier: "pro" };
  }
  if (format === "json" && !entitlements.evidenceManifest) {
    vscode.window.showInformationMessage(
      `ZeroCI: IDE JSON SHA-256 evidence manifest export requires Team (€49, ≤15 seats, § 19 UStG): ${UPGRADE_URL} (SARIF 2.1.0 and the Apache-2.0 CLI remain free forever).`
    );
    return { blocked: true, requiredTier: "team" };
  }
  const report = lastReport || (await runScan(context, false));
  if (!report) return null;
  const ext = format === "md" ? "md" : format === "html" ? "html" : format === "json" ? "json" : "sarif.json";
  const defaultUri = vscode.Uri.file(path.join(report._rootDir || resolveWorkspaceRoot() || "", `zeroci-report.${ext}`));
  const target = await vscode.window.showSaveDialog({
    defaultUri,
    saveLabel: `Save ZeroCI ${format.toUpperCase()} Report`,
  });
  if (!target) return;
  const out = formatReport(report, format);
  fs.writeFileSync(target.fsPath, out, "utf8");
  vscode.window.showInformationMessage(`ZeroCI: Saved ${format.toUpperCase()} report to ${path.basename(target.fsPath)}.`);
}

async function openFindingFile(relFile, lineNo) {
  const rootDir = (lastReport && lastReport._rootDir) || resolveWorkspaceRoot();
  if (!rootDir || !relFile) return;
  try {
    const safe = assertContainedFile(rootDir, relFile, 2 * 1024 * 1024);
    const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(safe.targetReal));
    const editor = await vscode.window.showTextDocument(doc);
    const l = Math.max(0, (Number(lineNo) || 1) - 1);
    const pos = new vscode.Position(l, 0);
    editor.selection = new vscode.Selection(pos, pos);
    editor.revealRange(new vscode.Range(pos, pos));
  } catch (e) {
    vscode.window.showErrorMessage(`ZeroCI: Refused unsafe file path (${e && e.message ? e.message : "blocked"}).`);
  }
}

async function openStudio(context, activeTab) {
  const report = lastReport || (await runScan(context, false));
  const { entitlements } = await getEntitlements(context);
  if (currentPanel) {
    currentPanel.reveal(vscode.ViewColumn.One);
    currentPanel.webview.html = renderPanelHtml({ report, entitlements, activeTab });
    return;
  }
  currentPanel = vscode.window.createWebviewPanel("zerociStudio", "ZeroCI Security Studio", vscode.ViewColumn.One, {
    enableScripts: true,
    retainContextWhenHidden: true,
    localResourceRoots: [],
  });
  currentPanel.webview.html = renderPanelHtml({ report, entitlements, activeTab });
  currentPanel.onDidDispose(() => {
    currentPanel = null;
  });
  currentPanel.webview.onDidReceiveMessage(async (msg) => {
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "rescan") {
      await runScan(context, true);
    } else if (msg.type === "export") {
      await exportReport(context, msg.format || "sarif");
    } else if (msg.type === "openFile") {
      await openFindingFile(msg.file, msg.line);
    } else if (msg.type === "setLicense") {
      await vscode.commands.executeCommand("zeroci.setLicense");
    } else if (msg.type === "clearLicense") {
      await vscode.commands.executeCommand("zeroci.clearLicense");
    } else if (msg.type === "upgradePro") {
      await vscode.commands.executeCommand("zeroci.upgradePro");
    }
  });
}

function createCodeActionProvider() {
  return {
    provideCodeActions(document, _range, context) {
      const actions = [];
      const content = document.getText();
      for (const diag of context.diagnostics || []) {
        if (diag.source !== "ZeroCI") continue;
        const ruleId = String(diag.code || "");
        const lineNo = diag.range.start.line + 1;
        const plan = planQuickFix(content, ruleId, lineNo);
        if (!plan) continue;
        const action = new vscode.CodeAction(plan.title, vscode.CodeActionKind.QuickFix);
        const edit = new vscode.WorkspaceEdit();
        for (const e of plan.edits) {
          const rng = new vscode.Range(e.startLine - 1, e.startCol, e.endLine - 1, e.endCol);
          edit.replace(document.uri, rng, e.newText);
        }
        action.edit = edit;
        action.diagnostics = [diag];
        action.isPreferred = true;
        actions.push(action);
      }
      return actions;
    },
  };
}

function activate(context) {
  diagnosticCollection = vscode.languages.createDiagnosticCollection("zeroci");
  context.subscriptions.push(diagnosticCollection);

  context.subscriptions.push(
    vscode.window.onDidChangeActiveTextEditor((ed) => {
      if (ed && ed.document && ed.document.uri) {
        lastActiveEditorUri = ed.document.uri;
      }
    }),
    vscode.workspace.onDidSaveTextDocument(() => {
      runScan(context, false);
    }),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration("zeroci")) {
        runScan(context, false);
      }
    }),
    vscode.languages.registerCodeActionsProvider(
      [{ scheme: "file", language: "yaml" }, { scheme: "file", pattern: "**/.github/workflows/*.{yml,yaml}" }],
      createCodeActionProvider(),
      { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }
    ),
    vscode.commands.registerCommand("zeroci.openStudio", () => openStudio(context, "overview")),
    vscode.commands.registerCommand("zeroci.scanWorkspace", () => runScan(context, true)),
    vscode.commands.registerCommand("zeroci.exportSarif", () => exportReport(context, "sarif")),
    vscode.commands.registerCommand("zeroci.exportJson", () => exportReport(context, "json")),
    vscode.commands.registerCommand("zeroci.exportMarkdown", () => exportReport(context, "md")),
    vscode.commands.registerCommand("zeroci.exportHtml", () => exportReport(context, "html")),
    vscode.commands.registerCommand("zeroci.setLicense", async () => {
      const val = await vscode.window.showInputBox({
        prompt: "Paste your ZeroCI offline Ed25519 license JWT",
        password: true,
        ignoreFocusOut: true,
      });
      if (!val) return;
      const ver = verifyLicenseToken(val);
      if (!ver.valid) {
        vscode.window.showErrorMessage(`ZeroCI: Invalid license (${ver.reason}).`);
        return;
      }
      await context.secrets.store(SECRET_KEY, val.trim());
      vscode.window.showInformationMessage(`ZeroCI: Activated '${ver.tier}' offline license.`);
      if (currentPanel) {
        const { entitlements } = await getEntitlements(context);
        currentPanel.webview.html = renderPanelHtml({ report: lastReport, entitlements, activeTab: "evidence" });
      }
    }),
    vscode.commands.registerCommand("zeroci.upgradePro", async () => {
      await vscode.env.openExternal(vscode.Uri.parse(UPGRADE_URL));
    }),
    vscode.commands.registerCommand("zeroci.clearLicense", async () => {
      await context.secrets.delete(SECRET_KEY);
      vscode.window.showInformationMessage("ZeroCI: License cleared (Free Forever tier active).");
      if (currentPanel) {
        const { entitlements } = await getEntitlements(context);
        currentPanel.webview.html = renderPanelHtml({ report: lastReport, entitlements, activeTab: "evidence" });
      }
    }),
    vscode.commands.registerCommand("zeroci.upgradePro", async () => {
      await vscode.env.openExternal(vscode.Uri.parse(UPGRADE_URL));
    })
  );

  runScan(context, false);
}

function deactivate() {
  if (diagnosticCollection) {
    diagnosticCollection.dispose();
    diagnosticCollection = null;
  }
  currentPanel = null;
  lastReport = null;
}

module.exports = {
  activate,
  deactivate,
  getEffectivePolicy,
  createCodeActionProvider,
};
