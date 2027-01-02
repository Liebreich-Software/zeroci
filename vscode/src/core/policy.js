"use strict";

/**
 * Enterprise managed policy parser for ZeroCI (`zeroci_managed_policy.json`).
 * Zero network egress; loaded managed policies strictly override user defaults.
 * Default maxFiles=0 and maxFileBytes=0 enable unbounded O(N) monorepo & streaming scans.
 */
const fs = require("fs");
const { parseJsonSafe, isPlainObject } = require("./safeJson");

const VALID_SEVERITIES = new Set(["error", "warning", "info", "off"]);

const DEFAULT_POLICY = Object.freeze({
  requireShaPinning: true,
  approvedActionOwners: [],
  approvedRegistries: [],
  severityOverrides: {},
  disabledRules: [],
  maxFiles: 0,
  maxFileBytes: 0,
});

function sanitizeTokenList(arr, re) {
  if (!Array.isArray(arr)) return [];
  const out = [];
  const seen = new Set();
  for (const item of arr) {
    if (typeof item !== "string") continue;
    const v = item.trim().toLowerCase();
    if (re.test(v) && !seen.has(v)) {
      seen.add(v);
      out.push(v);
    }
    if (out.length >= 100) break;
  }
  return out;
}

function clampInt(n, min, max, fallback) {
  const num = Number(n);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(num)));
}

function clampOptionalCap(n, minPositive, maxPositive, fallback) {
  if (n === undefined || n === null || n === 0) return fallback;
  const num = Number(n);
  if (!Number.isFinite(num) || num <= 0) return fallback;
  return Math.max(minPositive, Math.min(maxPositive, Math.floor(num)));
}

function normalizePolicy(rawObj) {
  if (!isPlainObject(rawObj)) {
    return Object.assign({}, DEFAULT_POLICY, {
      approvedActionOwners: [],
      approvedRegistries: [],
      severityOverrides: {},
      disabledRules: [],
    });
  }
  const severityOverrides = {};
  if (isPlainObject(rawObj.severityOverrides)) {
    for (const key of Object.keys(rawObj.severityOverrides)) {
      if (!/^ZC-(?:GHA|DKR|CMP)-\d{3}$/.test(key)) continue;
      const sev = String(rawObj.severityOverrides[key] || "").trim().toLowerCase();
      if (VALID_SEVERITIES.has(sev)) severityOverrides[key] = sev;
    }
  }
  return {
    requireShaPinning:
      rawObj.requireShaPinning === undefined ? true : Boolean(rawObj.requireShaPinning),
    approvedActionOwners: sanitizeTokenList(rawObj.approvedActionOwners, /^[a-z0-9][a-z0-9._-]{0,63}$/),
    approvedRegistries: sanitizeTokenList(rawObj.approvedRegistries, /^[a-z0-9][a-z0-9.:_-]{1,120}$/),
    severityOverrides,
    disabledRules: Array.isArray(rawObj.disabledRules)
      ? rawObj.disabledRules.filter((r) => typeof r === "string" && /^ZC-(?:GHA|DKR|CMP)-\d{3}$/.test(r))
      : [],
    maxFiles: clampOptionalCap(rawObj.maxFiles, 10, 1000000, DEFAULT_POLICY.maxFiles),
    maxFileBytes: clampOptionalCap(rawObj.maxFileBytes, 1024, 512 * 1024 * 1024, DEFAULT_POLICY.maxFileBytes),
  };
}

function loadPolicyFile(filePath) {
  if (!filePath || typeof filePath !== "string" || !filePath.trim()) {
    return { loaded: false, path: null, policy: normalizePolicy(null), error: null };
  }
  try {
    const trimmed = filePath.trim();
    if (trimmed.includes("\0")) {
      return { loaded: false, path: trimmed, policy: normalizePolicy(null), error: "null_byte_in_policy_path" };
    }
    const stat = fs.lstatSync(trimmed);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      return { loaded: false, path: trimmed, policy: normalizePolicy(null), error: "policy_not_regular_file" };
    }
    if (stat.size > 256 * 1024) {
      return { loaded: false, path: trimmed, policy: normalizePolicy(null), error: "policy_too_large" };
    }
    const raw = fs.readFileSync(trimmed, "utf8");
    const parsed = parseJsonSafe(raw, { maxBytes: 256 * 1024 });
    return { loaded: true, path: trimmed, policy: normalizePolicy(parsed), error: null };
  } catch (e) {
    return {
      loaded: false,
      path: String(filePath),
      policy: normalizePolicy(null),
      error: e && e.message ? e.message : "policy_load_failed",
    };
  }
}

module.exports = {
  DEFAULT_POLICY,
  VALID_SEVERITIES,
  clampInt,
  normalizePolicy,
  loadPolicyFile,
};
