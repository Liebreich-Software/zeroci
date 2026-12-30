"use strict";

/**
 * Prototype-pollution-safe JSON parser and XML/HTML escaping helpers.
 * Zero external dependencies, zero network egress.
 */
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function sanitizeJsonValue(val) {
  if (Array.isArray(val)) return val.map(sanitizeJsonValue);
  if (!isPlainObject(val)) return val;
  const out = Object.create(null);
  for (const key of Object.keys(val)) {
    if (FORBIDDEN_KEYS.has(key)) continue;
    out[key] = sanitizeJsonValue(val[key]);
  }
  return out;
}

function parseJsonSafe(raw, options) {
  const maxBytes = (options && options.maxBytes) || 2 * 1024 * 1024;
  if (typeof raw !== "string") throw new Error("json_input_not_string");
  if (Buffer.byteLength(raw, "utf8") > maxBytes) throw new Error("json_too_large");
  const parsed = JSON.parse(raw);
  return sanitizeJsonValue(parsed);
}

function escapeHtml(s) {
  return String(s === undefined || s === null ? "" : s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function escapeXml(s) {
  return escapeHtml(s);
}

module.exports = {
  isPlainObject,
  parseJsonSafe,
  escapeHtml,
  escapeXml,
};
