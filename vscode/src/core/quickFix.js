"use strict";

/**
 * Pure-JS one-click Quick-Fix edit planners for the 3 core GitHub Actions security findings:
 *  1) ZC-GHA-004: Add minimal 'permissions:\n  contents: read' (or replace write-all)
 *  2) ZC-GHA-006: Add 'persist-credentials: false' to actions/checkout (full-step scan!)
 *  3) ZC-GHA-003: Move untrusted ${{ github.event.* }} expression out of run: into env:
 *     - Quote-aware (never unquotes "$VAR" when already inside double quotes)
 *     - Handles `- run:` / `- run: |` dash-on-key safely (valid YAML!)
 *     - Scans full step for existing `env:` (before OR after `run:`) to prevent duplicate keys
 */
const { getIndent, parseKeyVal, tokenizeLines, findBlockEnd } = require("./yamlLite");

const UNTRUSTED_ONE_RE =
  /\$\{\{\s*(github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label))|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|head_commit\.message|commits\[[^\]]+\]\.message|pages\[[^\]]+\]\.page_name)|github\.head_ref)\s*\}\}/i;

function makeEnvVarName(expr) {
  const clean = expr
    .replace(/^github\.event\./i, "")
    .replace(/^github\./i, "")
    .replace(/[^A-Za-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toUpperCase();
  return `UNTRUSTED_${clean || "INPUT"}`;
}

/**
 * Determines quote context at character index `pos` inside a shell line.
 * Returns "double" | "single" | "none".
 */
function detectQuoteContext(line, pos) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < pos; i++) {
    const ch = line[i];
    if (ch === "\\" && inDouble) {
      i++;
      continue;
    }
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
  }
  if (inDouble) return "double";
  if (inSingle) return "single";
  return "none";
}

function replaceExprSafely(rawLine, fullExpr, varName) {
  const pos = rawLine.indexOf(fullExpr);
  if (pos === -1) return rawLine;
  // Determine shell quote context within the shell text (after `run:` if single-line)
  const colonRun = rawLine.match(/^(\s*(?:-\s+)?run\s*:\s*)/);
  const scanStart = colonRun ? colonRun[1].length : 0;
  // Unwrap outer YAML single quotes around the scalar value if the entire run value is single-quoted
  const valuePart = rawLine.slice(scanStart);
  const yamlSingleWrapped = valuePart.length >= 2 && valuePart.startsWith("'") && valuePart.endsWith("'");
  const ctx = yamlSingleWrapped
    ? detectQuoteContext(valuePart.slice(1, -1), Math.max(0, pos - scanStart - 1))
    : detectQuoteContext(valuePart, Math.max(0, pos - scanStart));
  let replacement;
  if (ctx === "double") replacement = `$${varName}`;
  else if (ctx === "single") replacement = `'"$${varName}"'`;
  else replacement = `"$${varName}"`;
  return rawLine.slice(0, pos) + replacement + rawLine.slice(pos + fullExpr.length);
}

/**
 * Finds the exact enclosing step bounds (`startIdx`, `endIdx`, `itemIndent`, `bodyIndent`).
 */
function findStepBounds(tokens, anchorIdx) {
  let startIdx = anchorIdx;
  while (startIdx >= 0) {
    const t = tokens[startIdx];
    if (!t.isBlank && t.trimmed.startsWith("-")) break;
    startIdx--;
  }
  if (startIdx < 0) startIdx = 0;
  const itemIndent = tokens[startIdx].trimmed.startsWith("-") ? tokens[startIdx].indent : 0;
  let endIdx = tokens.length;
  for (let i = startIdx + 1; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.isBlank) continue;
    if (t.indent < itemIndent) {
      endIdx = i;
      break;
    }
    if (t.indent === itemIndent && t.trimmed.startsWith("-")) {
      endIdx = i;
      break;
    }
  }
  // Detect body indent from first field after the dash line
  let bodyIndent = itemIndent + 2;
  for (let i = startIdx + 1; i < endIdx; i++) {
    const t = tokens[i];
    if (!t.isBlank && t.indent > itemIndent) {
      bodyIndent = t.indent;
      break;
    }
  }
  return { startIdx, endIdx, itemIndent, bodyIndent };
}

/**
 * Searches the full step [startIdx..endIdx) for a top-level step key (handles both `- key:` and `  key:`).
 */
function findStepKey(tokens, bounds, keyName) {
  const startTok = tokens[bounds.startIdx];
  if (startTok && startTok.trimmed.startsWith("-")) {
    const afterDash = startTok.trimmed.slice(1).trim();
    const kv0 = parseKeyVal(afterDash);
    if (kv0 && kv0.key === keyName) {
      const dashCol = startTok.raw.indexOf("-");
      const keyOffset = startTok.raw.indexOf(kv0.key, dashCol + 1);
      return { idx: bounds.startIdx, tok: startTok, kv: kv0, onDash: true, keyIndent: keyOffset >= 0 ? keyOffset : bounds.bodyIndent };
    }
  }
  for (let i = bounds.startIdx + 1; i < bounds.endIdx; i++) {
    const t = tokens[i];
    if (t.isBlank || t.indent !== bounds.bodyIndent || t.trimmed.startsWith("-")) continue;
    const kv = parseKeyVal(t.trimmed);
    if (kv && kv.key === keyName) {
      return { idx: i, tok: t, kv, onDash: false, keyIndent: t.indent };
    }
  }
  return null;
}

function appendAfterLine(tok, text) {
  return {
    startLine: tok.lineNo,
    startCol: tok.raw.length,
    endLine: tok.lineNo,
    endCol: tok.raw.length,
    newText: `\n${text}`,
  };
}

function formatFlowMapWithEntry(rawVal, key, valStr) {
  const s = String(rawVal || "").trim();
  const safeVal =
    /^(?:true|false|null|-?\d+(?:\.\d+)?)$/i.test(valStr) ? valStr : JSON.stringify(String(valStr));
  if (!s.startsWith("{") || !s.endsWith("}")) {
    return `{ ${key}: ${safeVal} }`;
  }
  const inner = s.slice(1, -1).trim();
  if (!inner) return `{ ${key}: ${safeVal} }`;
  // Preserve existing raw entries verbatim (keeps quoted strings like "1" intact)
  const cleaned = inner.replace(/,\s*$/, "");
  return `{ ${cleaned}, ${key}: ${safeVal} }`;
}

function planPermissionsFix(content, lineNo) {
  const tokens = tokenizeLines(content);
  const idx = Math.max(0, Math.min(tokens.length - 1, lineNo - 1));
  const raw = tokens[idx].raw;
  if (/permissions\s*:\s*["']?write-all["']?/i.test(raw)) {
    const ind = " ".repeat(getIndent(raw));
    return {
      title: "ZeroCI: Replace 'write-all' with least-privilege 'contents: read'",
      ruleId: "ZC-GHA-004",
      edits: [
        {
          startLine: lineNo,
          startCol: 0,
          endLine: lineNo,
          endCol: raw.length,
          newText: `${ind}permissions:\n${ind}  contents: read`,
        },
      ],
    };
  }
  const jobsTok = tokens.find((t) => t.indent === 0 && /^jobs\s*:/.test(t.trimmed));
  const insertLine = jobsTok ? jobsTok.lineNo : 1;
  return {
    title: "ZeroCI: Add top-level 'permissions: contents: read'",
    ruleId: "ZC-GHA-004",
    edits: [
      {
        startLine: insertLine,
        startCol: 0,
        endLine: insertLine,
        endCol: 0,
        newText: "permissions:\n  contents: read\n\n",
      },
    ],
  };
}

function planCheckoutPersistFix(content, lineNo) {
  const tokens = tokenizeLines(content);
  const idx = Math.max(0, Math.min(tokens.length - 1, lineNo - 1));
  const usesTok = tokens[idx];
  const bounds = findStepBounds(tokens, idx);
  const existingWith = findStepKey(tokens, bounds, "with");

  if (existingWith) {
    const wTok = existingWith.tok;
    const valTrim = existingWith.kv.val.trim();
    if (valTrim.startsWith("{") && valTrim.endsWith("}")) {
      const updated = formatFlowMapWithEntry(valTrim, "persist-credentials", "false");
      return {
        title: "ZeroCI: Set 'persist-credentials: false' in with:",
        ruleId: "ZC-GHA-006",
        edits: [
          {
            startLine: wTok.lineNo,
            startCol: 0,
            endLine: wTok.lineNo,
            endCol: wTok.raw.length,
            newText: wTok.raw.replace(valTrim, updated),
          },
        ],
      };
    }
    const wParentIndent = existingWith.onDash ? wTok.indent : existingWith.keyIndent;
    const wEnd = Math.min(findBlockEnd(tokens, existingWith.idx + 1, wParentIndent), bounds.endIdx);
    for (let w = existingWith.idx + 1; w < wEnd; w++) {
      const wt = tokens[w];
      if (/^persist-credentials\s*:/i.test(wt.trimmed)) {
        const wInd = " ".repeat(wt.indent);
        return {
          title: "ZeroCI: Set 'persist-credentials: false'",
          ruleId: "ZC-GHA-006",
          edits: [
            {
              startLine: wt.lineNo,
              startCol: 0,
              endLine: wt.lineNo,
              endCol: wt.raw.length,
              newText: `${wInd}persist-credentials: false`,
            },
          ],
        };
      }
    }
    const childIndent = " ".repeat(existingWith.keyIndent + 2);
    return {
      title: "ZeroCI: Add 'persist-credentials: false' to checkout with:",
      ruleId: "ZC-GHA-006",
      edits: [appendAfterLine(wTok, `${childIndent}persist-credentials: false`)],
    };
  }

  const fieldIndent = " ".repeat(bounds.bodyIndent);
  const childIndent = " ".repeat(bounds.bodyIndent + 2);
  return {
    title: "ZeroCI: Add 'with: persist-credentials: false'",
    ruleId: "ZC-GHA-006",
    edits: [appendAfterLine(usesTok, `${fieldIndent}with:\n${childIndent}persist-credentials: false`)],
  };
}

function planScriptInjectionFix(content, lineNo) {
  const tokens = tokenizeLines(content);
  const idx = Math.max(0, Math.min(tokens.length - 1, lineNo - 1));
  const targetTok = tokens[idx];
  const targetRaw = targetTok.raw;
  const m = UNTRUSTED_ONE_RE.exec(targetRaw);
  if (!m) return null;
  const fullExpr = m[0];
  const varName = makeEnvVarName(m[1]);
  const replacedLine = replaceExprSafely(targetRaw, fullExpr, varName);

  const bounds = findStepBounds(tokens, idx);
  const runHit = findStepKey(tokens, bounds, "run");
  if (!runHit) return null;
  const existingEnv = findStepKey(tokens, bounds, "env");

  // Case 1: Step already has an env: block (anywhere — before OR after run:!) -> merge into it
  if (existingEnv) {
    const eTok = existingEnv.tok;
    const valTrim = existingEnv.kv.val.trim();
    if (valTrim.startsWith("{") && valTrim.endsWith("}")) {
      const updated = formatFlowMapWithEntry(valTrim, varName, fullExpr);
      return {
        title: `ZeroCI: Move untrusted expression into env.${varName}`,
        ruleId: "ZC-GHA-003",
        edits: [
          {
            startLine: lineNo,
            startCol: 0,
            endLine: lineNo,
            endCol: targetRaw.length,
            newText: replacedLine,
          },
          {
            startLine: eTok.lineNo,
            startCol: 0,
            endLine: eTok.lineNo,
            endCol: eTok.raw.length,
            newText: eTok.raw.replace(valTrim, updated),
          },
        ],
      };
    }
    const envChild = " ".repeat(existingEnv.keyIndent + 2);
    return {
      title: `ZeroCI: Move untrusted expression into env.${varName}`,
      ruleId: "ZC-GHA-003",
      edits: [
        {
          startLine: lineNo,
          startCol: 0,
          endLine: lineNo,
          endCol: targetRaw.length,
          newText: replacedLine,
        },
        appendAfterLine(eTok, `${envChild}${varName}: ${fullExpr}`),
      ],
    };
  }

  // Case 2: No env: yet, and `run:` sits directly on the `- run:` dash line!
  if (runHit.onDash) {
    const dashInd = " ".repeat(runHit.tok.indent);
    const keyInd = " ".repeat(runHit.keyIndent);
    const envChild = " ".repeat(runHit.keyIndent + 2);
    if (lineNo === runHit.tok.lineNo) {
      // Single non-overlapping edit: rewrite `- run: ...` -> `- env:\n    VAR: ...\n  run: ...`
      const afterDash = replacedLine.replace(/^(\s*)-\s+/, "");
      return {
        title: `ZeroCI: Move untrusted expression into env.${varName}`,
        ruleId: "ZC-GHA-003",
        edits: [
          {
            startLine: runHit.tok.lineNo,
            startCol: 0,
            endLine: runHit.tok.lineNo,
            endCol: runHit.tok.raw.length,
            newText: `${dashInd}- env:\n${envChild}${varName}: ${fullExpr}\n${keyInd}${afterDash}`,
          },
        ],
      };
    }
    // Multiline `- run: |` where offending expression is on a body line
    const runHeader = runHit.tok.raw.replace(/^(\s*)-\s+/, "");
    return {
      title: `ZeroCI: Move untrusted expression into env.${varName}`,
      ruleId: "ZC-GHA-003",
      edits: [
        {
          startLine: lineNo,
          startCol: 0,
          endLine: lineNo,
          endCol: targetRaw.length,
          newText: replacedLine,
        },
        {
          startLine: runHit.tok.lineNo,
          startCol: 0,
          endLine: runHit.tok.lineNo,
          endCol: runHit.tok.raw.length,
          newText: `${dashInd}- env:\n${envChild}${varName}: ${fullExpr}\n${keyInd}${runHeader}`,
        },
      ],
    };
  }

  // Case 3: No env: yet, and `run:` is a normal indented step property
  const envInd = " ".repeat(runHit.keyIndent);
  const envChild = " ".repeat(runHit.keyIndent + 2);
  return {
    title: `ZeroCI: Move untrusted expression into env.${varName}`,
    ruleId: "ZC-GHA-003",
    edits: [
      {
        startLine: lineNo,
        startCol: 0,
        endLine: lineNo,
        endCol: targetRaw.length,
        newText: replacedLine,
      },
      {
        startLine: runHit.tok.lineNo,
        startCol: 0,
        endLine: runHit.tok.lineNo,
        endCol: 0,
        newText: `${envInd}env:\n${envChild}${varName}: ${fullExpr}\n`,
      },
    ],
  };
}

function planQuickFix(content, ruleId, lineNo) {
  if (ruleId === "ZC-GHA-004") return planPermissionsFix(content, lineNo);
  if (ruleId === "ZC-GHA-006") return planCheckoutPersistFix(content, lineNo);
  if (ruleId === "ZC-GHA-003") return planScriptInjectionFix(content, lineNo);
  return null;
}

module.exports = {
  planQuickFix,
  planPermissionsFix,
  planCheckoutPersistFix,
  planScriptInjectionFix,
  makeEnvVarName,
  replaceExprSafely,
};
