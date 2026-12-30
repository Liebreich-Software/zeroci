"use strict";

/**
 * Strict secret masking & placeholder detection.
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

function isSafePlaceholder(raw) {
  const v = unquote(raw).trim();
  if (!v) return true;
  if (NON_SECRET_LITERALS.has(v.toLowerCase())) return true;
  // Pure env interpolation: $VAR, ${VAR}, ${VAR:?msg}, ${VAR+}, ${VAR-}, or ${{ secrets.FOO }}
  if (/^\$[A-Za-z_][A-Za-z0-9_]*$/.test(v)) return true;
  if (/^\$\{\{\s*(?:secrets|vars|env)\.[A-Za-z0-9_.-]+\s*\}\}$/.test(v)) return true;
  const braced = v.match(/^\$\{[A-Za-z_][A-Za-z0-9_]*(?::?([?+\-=])(.*))?\}$/);
  if (braced) {
    const op = braced[1];
    const rhs = (braced[2] || "").trim();
    // ? / + are error messages or alternate flags; :- / = default with literal could be a real secret
    if (!op || op === "?" || op === "+") return true;
    if (!rhs || NON_SECRET_LITERALS.has(rhs.toLowerCase()) || /^\$/.test(rhs)) return true;
    return false;
  }
  // Reject values that contain only template substitutions
  const stripped = v.replace(/\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$\{\{[^}]+\}\}/g, "").trim();
  if (!stripped) return true;
  return false;
}

function isSecretKeyName(key) {
  return SECRET_KEY_RE.test(String(key || ""));
}

function containsKnownSecretValue(val) {
  return KNOWN_SECRET_VALUE_RE.test(String(val || ""));
}

module.exports = {
  maskSecretValue,
  unquote,
  isSafePlaceholder,
  isSecretKeyName,
  containsKnownSecretValue,
};
