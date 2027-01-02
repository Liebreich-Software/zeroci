"use strict";

/**
 * Strict O(N) zero-ReDoS secret masking & placeholder detection.
 * Never exposes raw secret characters or reversible hash prefixes.
 */
const SECRET_KEY_RE =
  /(?:^|_|-)(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?token|db[_-]?pass|credential|webhook[_-]?secret)(?:$|_|-)/i;

const KNOWN_SECRET_VALUE_RE =
  /(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{16,}|AIza[0-9A-Za-z_-]{30,}|-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)/;

const NON_SECRET_LITERALS = new Set([
  "",
  "true",
  "false",
  "null",
  "none",
  "changeme",
  "change_me",
  "placeholder",
  "example",
  "your_token_here",
  "your_secret_here",
  "your_password_here",
  "<secret>",
  "<token>",
  "todo",
  "xxx",
  "****",
  "redacted",
]);

function isIdentStart(c) {
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
}

function isIdentChar(c) {
  return isIdentStart(c) || (c >= 48 && c <= 57);
}

function maskSecretValue(val) {
  const s = String(val === undefined || val === null ? "" : val);
  return `[REDACTED len=${s.length}]`;
}

function unquote(val) {
  const s = String(val === undefined || val === null ? "" : val).trim();
  if (s.length >= 2 && ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'")))) {
    return s.slice(1, -1);
  }
  return s;
}

/**
 * Linear O(N) check whether `v` consists SOLELY of `${VAR}` / `${{ ... }}` template
 * substitutions and whitespace. Eliminates O(N^2) `\$\{\{[^}]+\}\}` ReDoS on unclosed `${{`.
 */
function isOnlyTemplateSubstitutions(v) {
  const len = v.length;
  let i = 0;
  while (i < len) {
    const c = v.charCodeAt(i);
    if (c === 32 || c === 9 || c === 10 || c === 13) {
      i++;
      continue;
    }
    if (c === 36 && i + 1 < len && v.charCodeAt(i + 1) === 123) { // "${"
      if (i + 2 < len && v.charCodeAt(i + 2) === 123) { // "${{"
        const close = v.indexOf("}}", i + 3);
        if (close === -1 || close === i + 3) return false;
        // Must not contain unescaped '}' inside
        const singleBrace = v.indexOf("}", i + 3);
        if (singleBrace < close) return false;
        i = close + 2;
        continue;
      }
      // "${VAR}"
      if (i + 2 >= len || !isIdentStart(v.charCodeAt(i + 2))) return false;
      let j = i + 3;
      while (j < len && isIdentChar(v.charCodeAt(j))) j++;
      if (j < len && v.charCodeAt(j) === 125) { // '}'
        i = j + 1;
        continue;
      }
      return false;
    }
    return false;
  }
  return true;
}

function isSafePlaceholder(raw) {
  const v = unquote(raw).trim();
  if (!v) return true;
  if (v.length <= 32 && NON_SECRET_LITERALS.has(v.toLowerCase())) return true;
  if (v.charCodeAt(0) !== 36) return false; // Must start with '$' to be pure env/template substitution

  // Pure env interpolation: $VAR
  if (v.length >= 2 && isIdentStart(v.charCodeAt(1))) {
    let allIdent = true;
    for (let i = 2; i < v.length; i++) {
      if (!isIdentChar(v.charCodeAt(i))) {
        allIdent = false;
        break;
      }
    }
    if (allIdent) return true;
  }

  // ${{ secrets.FOO }} / ${{ vars.FOO }} / ${{ env.FOO }}
  if (v.startsWith("${{") && v.endsWith("}}")) {
    const inner = v.slice(3, -2).trim();
    if (/^(?:secrets|vars|env)\.[A-Za-z0-9_.-]+$/.test(inner)) return true;
  }

  // ${VAR}, ${VAR:?msg}, ${VAR+}, ${VAR-}, ${VAR:-default}
  if (v.startsWith("${") && v.endsWith("}") && v.length >= 4 && isIdentStart(v.charCodeAt(2))) {
    let p = 3;
    const end = v.length - 1;
    while (p < end && isIdentChar(v.charCodeAt(p))) p++;
    if (p === end) return true;
    if (v.charCodeAt(p) === 58) p++; // optional ':'
    if (p < end) {
      const op = v[p];
      if (op === "?" || op === "+") return true;
      if (op === "-" || op === "=") {
        const rhs = v.slice(p + 1, end).trim();
        if (!rhs || NON_SECRET_LITERALS.has(rhs.toLowerCase()) || rhs.charCodeAt(0) === 36) return true;
        return false;
      }
    }
  }

  return isOnlyTemplateSubstitutions(v);
}

function isSecretKeyName(key) {
  return SECRET_KEY_RE.test(String(key || ""));
}

function containsKnownSecretValue(val) {
  const s = String(val || "");
  if (s.length < 20) return false;
  return KNOWN_SECRET_VALUE_RE.test(s);
}

module.exports = {
  maskSecretValue,
  unquote,
  isSafePlaceholder,
  isSecretKeyName,
  containsKnownSecretValue,
};
