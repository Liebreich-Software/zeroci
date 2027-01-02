"use strict";

/**
 * Pure-JS O(N) zero-ReDoS line-preserving YAML subset helpers for GitHub Actions & Docker Compose.
 * Zero external dependencies. Preserves 1-based line numbers for diagnostics & quick-fixes.
 */

function isWsCode(c) {
  return c === 32 || c === 9 || c === 13 || c === 10 || c === 11 || c === 12;
}

function isPlainKeyCode(c) {
  // [A-Za-z0-9_.*:/-]
  return (
    (c >= 65 && c <= 90) ||
    (c >= 97 && c <= 122) ||
    (c >= 48 && c <= 57) ||
    c === 95 ||
    c === 46 ||
    c === 42 ||
    c === 58 ||
    c === 47 ||
    c === 45
  );
}

function stripInlineComment(line) {
  // Fast path: no '#' in line -> O(trailing whitespace) trimEnd (eliminates O(N^2) /\s+$/ ReDoS!)
  const hashPos = line.indexOf("#");
  if (hashPos === -1) return line.trimEnd();

  let inSingle = false;
  let inDouble = false;
  const len = line.length;
  for (let i = 0; i < len; i++) {
    const c = line.charCodeAt(i);
    if (c === 92 && inDouble) { // '\\'
      i++;
      continue;
    }
    if (c === 39 && !inDouble) { // '\''
      if (inSingle && i + 1 < len && line.charCodeAt(i + 1) === 39) {
        i++;
        continue;
      }
      inSingle = !inSingle;
      continue;
    }
    if (c === 34 && !inSingle) { // '"'
      inDouble = !inDouble;
      continue;
    }
    if (c === 35 && !inSingle && !inDouble) { // '#'
      if (i === 0 || isWsCode(line.charCodeAt(i - 1))) {
        return line.slice(0, i).trimEnd();
      }
    }
  }
  return line.trimEnd();
}

function unquoteYaml(raw) {
  const s = String(raw === undefined || raw === null ? "" : raw).trim();
  const len = s.length;
  if (len >= 2) {
    const first = s.charCodeAt(0);
    const last = s.charCodeAt(len - 1);
    if (first === 34 && last === 34) {
      return s.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, "\\");
    }
    if (first === 39 && last === 39) {
      return s.slice(1, -1).replace(/''/g, "'");
    }
  }
  return s;
}

function getIndent(line) {
  let n = 0;
  const len = line.length;
  while (n < len && line.charCodeAt(n) === 32) n++;
  return n;
}

/**
 * Guaranteed O(N) non-backtracking YAML key: val parser.
 * Supports quoted keys ("on":, 'on':) and plain YAML keys (pull_request_target:, runs-on:).
 */
function parseKeyVal(text) {
  const len = text.length;
  if (len === 0) return null;
  const first = text.charCodeAt(0);

  if (first === 34 || first === 39) {
    // Quoted key
    const closeIdx = text.indexOf(first === 34 ? '"' : "'", 1);
    if (closeIdx <= 1) return null;
    let p = closeIdx + 1;
    while (p < len && isWsCode(text.charCodeAt(p))) p++;
    if (p >= len || text.charCodeAt(p) !== 58) return null; // ':'
    p++;
    if (p === len) return { key: text.slice(1, closeIdx), val: "" };
    if (!isWsCode(text.charCodeAt(p))) return null;
    return { key: text.slice(1, closeIdx), val: text.slice(p + 1) };
  }

  // Plain key: scan valid key chars; ':' is valid inside plain keys only if NOT followed by EOL or whitespace
  let colonIdx = -1;
  let i = 0;
  while (i < len) {
    const c = text.charCodeAt(i);
    if (c === 58) { // ':'
      if (i > 0 && (i + 1 === len || isWsCode(text.charCodeAt(i + 1)))) {
        colonIdx = i;
        break;
      }
      i++;
      continue;
    }
    if (isWsCode(c)) {
      let j = i;
      while (j < len && isWsCode(text.charCodeAt(j))) j++;
      if (j < len && text.charCodeAt(j) === 58 && (j + 1 === len || isWsCode(text.charCodeAt(j + 1)))) {
        if (i === 0) return null;
        return {
          key: text.slice(0, i),
          val: j + 1 === len ? "" : text.slice(j + 2),
        };
      }
      return null;
    }
    if (!isPlainKeyCode(c)) return null;
    i++;
  }
  if (colonIdx <= 0) return null;
  return {
    key: text.slice(0, colonIdx),
    val: colonIdx + 1 === len ? "" : text.slice(colonIdx + 2),
  };
}

function isBlockScalarHeader(val) {
  const s = String(val || "").trim();
  const len = s.length;
  if (len === 0 || len > 3) return false;
  const c0 = s.charCodeAt(0);
  if (c0 !== 124 && c0 !== 62) return false; // '|' or '>'
  let p = 1;
  if (p < len && (s.charCodeAt(p) === 43 || s.charCodeAt(p) === 45)) p++; // '+' or '-'
  if (p < len && s.charCodeAt(p) >= 49 && s.charCodeAt(p) <= 57) p++; // '1'..'9'
  return p === len;
}

/**
 * Single-pass O(N) line tokenizer (zero whole-file regex copy overhead).
 */
function tokenizeLines(content) {
  const src = typeof content === "string" ? content : String(content || "");
  const out = [];
  const len = src.length;
  let pos = 0;
  let lineNo = 1;
  const hasCr = src.indexOf("\r") !== -1;

  while (pos <= len) {
    let nl = src.indexOf("\n", pos);
    let end;
    let nextPos;
    if (hasCr) {
      const cr = src.indexOf("\r", pos);
      if (cr !== -1 && (nl === -1 || cr < nl)) {
        end = cr;
        nextPos = cr + 1 < len && src.charCodeAt(cr + 1) === 10 ? cr + 2 : cr + 1;
      } else if (nl !== -1) {
        end = nl;
        nextPos = nl + 1;
      } else {
        end = len;
        nextPos = len + 1;
      }
    } else if (nl !== -1) {
      end = nl;
      nextPos = nl + 1;
    } else {
      end = len;
      nextPos = len + 1;
    }

    const raw = src.slice(pos, end);
    const clean = stripInlineComment(raw);
    const trimmed = clean.trim();
    out.push({
      lineNo,
      raw,
      clean,
      trimmed,
      indent: getIndent(raw),
      isBlank: trimmed.length === 0,
    });
    lineNo++;
    pos = nextPos;
    if (pos > len) break;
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
  const n = tokens.length;
  while (i < n) {
    const t = tokens[i];
    if (t.raw.trim().length === 0) {
      if (blockIndent !== null) body.push({ lineNo: t.lineNo, text: "", raw: t.raw });
      i++;
      continue;
    }
    const ind = t.indent;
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
  const parts = inner.split(",");
  const out = [];
  for (let i = 0; i < parts.length; i++) {
    const u = unquoteYaml(parts[i]);
    if (u) out.push(u);
  }
  return out;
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
  const parts = inner.split(",");
  for (let i = 0; i < parts.length; i++) {
    const kv = parseKeyVal(parts[i].trim());
    if (kv) map[kv.key] = unquoteYaml(kv.val);
  }
  return map;
}

/**
 * Finds the end index (exclusive) of an indented child block belonging to `parentIndent`.
 */
function findBlockEnd(tokens, startIdx, parentIndent) {
  let i = startIdx;
  const n = tokens.length;
  while (i < n) {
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
