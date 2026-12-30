"use strict";

/**
 * Pure-JS line-preserving YAML subset helpers for GitHub Actions & Docker Compose.
 * Zero external dependencies. Preserves 1-based line numbers for diagnostics & quick-fixes.
 */

function stripInlineComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "\\" && inDouble) {
      i++;
      continue;
    }
    if (ch === "'" && !inDouble) {
      if (inSingle && line[i + 1] === "'") {
        i++;
        continue;
      }
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (ch === "#" && !inSingle && !inDouble) {
      if (i === 0 || /\s/.test(line[i - 1])) {
        return line.slice(0, i).replace(/\s+$/, "");
      }
    }
  }
  return line.replace(/\s+$/, "");
}

function unquoteYaml(raw) {
  const s = String(raw === undefined || raw === null ? "" : raw).trim();
  if (s.length >= 2 && s.startsWith('"') && s.endsWith('"')) {
    return s.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, "\\");
  }
  if (s.length >= 2 && s.startsWith("'") && s.endsWith("'")) {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  return s;
}

function getIndent(line) {
  let n = 0;
  while (n < line.length && line[n] === " ") n++;
  return n;
}

function parseKeyVal(text) {
  // Supports quoted keys ("on":, 'on':) and plain YAML keys (pull_request_target:, runs-on:)
  const m = text.match(/^(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_.*:/-]+))\s*:(?:\s(.*))?$/);
  if (!m) return null;
  const key = m[1] !== undefined ? m[1] : m[2] !== undefined ? m[2] : m[3];
  const val = m[4] !== undefined ? m[4] : "";
  return { key, val };
}

function isBlockScalarHeader(val) {
  return /^[|>][+-]?[1-9]?$/.test(String(val || "").trim());
}

/**
 * Splits raw YAML text into normalized lines with 1-based line numbers.
 */
function tokenizeLines(content) {
  const rawLines = String(content || "").replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
  const out = [];
  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i];
    const clean = stripInlineComment(raw);
    const trimmed = clean.trim();
    out.push({
      lineNo: i + 1,
      raw,
      clean,
      trimmed,
      indent: getIndent(raw),
      isBlank: trimmed.length === 0,
    });
  }
  return out;
}

/**
 * Reads a YAML block scalar starting at index `startIdx` (the header line with `|` or `>`).
 * Returns array of `{ lineNo, text, raw }`, plus `nextIdx`.
 */
function readBlockScalar(tokens, startIdx, parentIndent) {
  const body = [];
  let blockIndent = null;
  let i = startIdx + 1;
  while (i < tokens.length) {
    const t = tokens[i];
    if (t.raw.trim().length === 0) {
      if (blockIndent !== null) body.push({ lineNo: t.lineNo, text: "", raw: t.raw });
      i++;
      continue;
    }
    const ind = getIndent(t.raw);
    if (ind <= parentIndent) break;
    if (blockIndent === null) blockIndent = ind;
    if (ind < blockIndent) break;
    body.push({ lineNo: t.lineNo, text: t.raw.slice(blockIndent), raw: t.raw });
    i++;
  }
  return { body, nextIdx: i };
}

/**
 * Parses a YAML flow sequence like `[push, pull_request_target]`.
 */
function parseFlowList(val) {
  const s = String(val || "").trim();
  if (!s.startsWith("[") || !s.endsWith("]")) return null;
  const inner = s.slice(1, -1).trim();
  if (!inner) return [];
  return inner
    .split(",")
    .map((x) => unquoteYaml(x))
    .filter(Boolean);
}

/**
 * Parses a YAML flow mapping like `{ contents: read, pull-requests: write }`.
 */
function parseFlowMap(val) {
  const s = String(val || "").trim();
  if (!s.startsWith("{") || !s.endsWith("}")) return null;
  const inner = s.slice(1, -1).trim();
  const map = {};
  if (!inner) return map;
  for (const part of inner.split(",")) {
    const kv = parseKeyVal(part.trim());
    if (kv) map[kv.key] = unquoteYaml(kv.val);
  }
  return map;
}

/**
 * Finds the end index (exclusive) of an indented child block belonging to `parentIndent`.
 */
function findBlockEnd(tokens, startIdx, parentIndent) {
  let i = startIdx;
  while (i < tokens.length) {
    const t = tokens[i];
    if (!t.isBlank && t.indent <= parentIndent) break;
    i++;
  }
  return i;
}

/**
 * Parses a simple 1-level YAML map from tokens[startIdx..endIdx) at minimum indent >= minIndent.
 */
function parseFlatMap(tokens, startIdx, endIdx, expectedIndent) {
  const map = {};
  let baseIndent = expectedIndent === undefined ? null : expectedIndent;
  for (let i = startIdx; i < endIdx; i++) {
    const t = tokens[i];
    if (t.isBlank) continue;
    if (baseIndent === null) baseIndent = t.indent;
    if (t.indent !== baseIndent || t.trimmed.startsWith("-")) continue;
    const kv = parseKeyVal(t.trimmed);
    if (kv) {
      map[kv.key] = { value: unquoteYaml(kv.val), rawVal: kv.val, lineNo: t.lineNo, indent: t.indent, idx: i };
    }
  }
  return map;
}

module.exports = {
  stripInlineComment,
  unquoteYaml,
  getIndent,
  parseKeyVal,
  isBlockScalarHeader,
  tokenizeLines,
  readBlockScalar,
  parseFlowList,
  parseFlowMap,
  findBlockEnd,
  parseFlatMap,
};
