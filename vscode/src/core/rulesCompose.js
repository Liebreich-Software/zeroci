"use strict";

/**
 * O(N) zero-ReDoS Docker Compose static security rules (`ZC-CMP-001` .. `ZC-CMP-006`).
 * Treats localhost/127.0.0.1/[::1] bindings and ${VAR}/bare env pass-through as SAFE.
 * Masks 100% of literal secret values across all outputs.
 */
const { unquoteYaml, parseKeyVal, parseFlowList, parseFlowMap, tokenizeLines, findBlockEnd } = require("./yamlLite");
const { maskSecretValue, isSafePlaceholder, isSecretKeyName, containsKnownSecretValue } = require("./secretMask");
const { hasImageTag } = require("./rulesDocker");

const SENSITIVE_PORTS = new Set([2375, 2376, 3306, 5432, 5672, 6379, 9200, 27017]);
const DIGEST64_RE = /@sha256:[0-9a-f]{64}$/i;

function extractRegistry(imageRef) {
  const ref = String(imageRef || "").trim();
  const firstSlash = ref.indexOf("/");
  if (firstSlash === -1) return "docker.io";
  const prefix = ref.slice(0, firstSlash);
  if (prefix.includes(".") || prefix.includes(":") || prefix === "localhost") {
    return prefix.toLowerCase();
  }
  return "docker.io";
}

function isLoopbackHost(host) {
  const h = String(host || "").trim().toLowerCase();
  return h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "[::1]";
}

function hasDockerSocketRef(s) {
  const lower = String(s || "").toLowerCase();
  return lower.includes("docker.sock") || lower.includes("docker_engine");
}

function checkShortPortBinding(spec) {
  const clean = unquoteYaml(spec).replace(/\/(?:tcp|udp)$/i, "").trim();
  if (!clean) return null;
  if (clean.startsWith("[")) {
    const closeIdx = clean.indexOf("]");
    if (closeIdx !== -1) {
      const host = clean.slice(0, closeIdx + 1);
      const rest = clean.slice(closeIdx + 1).replace(/^:/, "");
      const parts = rest.split(":");
      const containerPort = parseInt((parts[parts.length - 1] || "").split("-")[0], 10);
      if (!isLoopbackHost(host) && SENSITIVE_PORTS.has(containerPort)) {
        return { host, port: containerPort };
      }
      return null;
    }
  }
  const parts = clean.split(":");
  if (parts.length >= 3) {
    const host = parts.slice(0, parts.length - 2).join(":");
    const containerPort = parseInt((parts[parts.length - 1] || "").split("-")[0], 10);
    if (!isLoopbackHost(host) && SENSITIVE_PORTS.has(containerPort)) {
      return { host, port: containerPort };
    }
    return null;
  }
  const containerPort = parseInt((parts[parts.length - 1] || "").split("-")[0], 10);
  if (SENSITIVE_PORTS.has(containerPort)) {
    return { host: "0.0.0.0", port: containerPort };
  }
  return null;
}

function scanComposeTokens(tokens, relPath, policy, pushFinding, inventory) {
  let servicesStart = -1;
  let servicesEnd = -1;

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.isBlank || t.indent !== 0 || t.trimmed.startsWith("-")) continue;
    const kv = parseKeyVal(t.trimmed);
    if (kv && kv.key === "services") {
      servicesStart = i + 1;
      servicesEnd = findBlockEnd(tokens, i + 1, 0);
      break;
    }
  }
  if (servicesStart === -1) return;

  let svcIndent = null;
  for (let i = servicesStart; i < servicesEnd; i++) {
    const t = tokens[i];
    if (t.isBlank) continue;
    if (svcIndent === null) svcIndent = t.indent;
    if (t.indent !== svcIndent || t.trimmed.startsWith("-")) continue;
    const skv = parseKeyVal(t.trimmed);
    if (!skv) continue;
    const svcName = skv.key;
    const sEnd = Math.min(findBlockEnd(tokens, i + 1, svcIndent), servicesEnd);

    let propIndent = null;
    for (let j = i + 1; j < sEnd; j++) {
      const pt = tokens[j];
      if (pt.isBlank) continue;
      if (propIndent === null) propIndent = pt.indent;
      if (pt.indent !== propIndent || pt.trimmed.startsWith("-")) continue;
      const pkv = parseKeyVal(pt.trimmed);
      if (!pkv) continue;
      const pEnd = Math.min(findBlockEnd(tokens, j + 1, propIndent), sEnd);
      const valLower = unquoteYaml(pkv.val).toLowerCase();

      if (pkv.key === "privileged" && valLower === "true") {
        pushFinding({
          ruleId: "ZC-CMP-001",
          severity: "error",
          category: "compose",
          cwe: "CWE-250",
          file: relPath,
          line: pt.lineNo,
          title: `Service '${svcName}' runs privileged: true`,
          message: `Service '${svcName}' disables container isolation via 'privileged: true'.`,
          remediation: "Remove 'privileged: true' and grant only minimal Linux capabilities via 'cap_add:'.",
        });
      } else if (pkv.key === "volumes") {
        const inlineVols = parseFlowList(pkv.val) || [];
        for (let vi = 0; vi < inlineVols.length; vi++) {
          if (hasDockerSocketRef(inlineVols[vi])) {
            pushFinding({
              ruleId: "ZC-CMP-002",
              severity: "error",
              category: "compose",
              cwe: "CWE-269",
              file: relPath,
              line: pt.lineNo,
              title: `Service '${svcName}' mounts Docker socket`,
              message: `Service '${svcName}' mounts the host Docker daemon socket (root-equivalent host access).`,
              remediation: "Remove the docker.sock mount or place a read-only scoped socket proxy in front of it.",
            });
          }
        }
        for (let v = j + 1; v < pEnd; v++) {
          const vt = tokens[v];
          if (vt.isBlank) continue;
          if (hasDockerSocketRef(vt.trimmed)) {
            pushFinding({
              ruleId: "ZC-CMP-002",
              severity: "error",
              category: "compose",
              cwe: "CWE-269",
              file: relPath,
              line: vt.lineNo,
              title: `Service '${svcName}' mounts Docker socket`,
              message: `Service '${svcName}' mounts the host Docker daemon socket (root-equivalent host access).`,
              remediation: "Remove the docker.sock mount or place a read-only scoped socket proxy in front of it.",
            });
          }
        }
      } else if ((pkv.key === "network_mode" || pkv.key === "pid" || pkv.key === "ipc") && valLower === "host") {
        pushFinding({
          ruleId: "ZC-CMP-003",
          severity: "error",
          category: "compose",
          cwe: "CWE-250",
          file: relPath,
          line: pt.lineNo,
          title: `Service '${svcName}' shares host ${pkv.key} namespace`,
          message: `Service '${svcName}' sets '${pkv.key}: host', weakening container isolation.`,
          remediation: `Use an isolated bridge network / private ${pkv.key} namespace.`,
        });
      } else if (pkv.key === "ports") {
        const inlinePorts = parseFlowList(pkv.val) || [];
        for (let pi = 0; pi < inlinePorts.length; pi++) {
          const bad = checkShortPortBinding(inlinePorts[pi]);
          if (bad) {
            pushFinding({
              ruleId: "ZC-CMP-004",
              severity: "warning",
              category: "compose",
              cwe: "CWE-200",
              file: relPath,
              line: pt.lineNo,
              title: `Sensitive port ${bad.port} exposed on non-loopback interface`,
              message: `Service '${svcName}' exposes database/admin port ${bad.port} on '${bad.host}'.`,
              remediation: `Bind to '127.0.0.1:${bad.port}:${bad.port}' or keep the service internal without 'ports:'.`,
            });
          }
        }
        let curHostIp = "";
        let curTarget = null;
        const flushLongPort = (ln) => {
          if (curTarget !== null && SENSITIVE_PORTS.has(curTarget) && !isLoopbackHost(curHostIp || "0.0.0.0")) {
            pushFinding({
              ruleId: "ZC-CMP-004",
              severity: "warning",
              category: "compose",
              cwe: "CWE-200",
              file: relPath,
              line: ln,
              title: `Sensitive port ${curTarget} exposed on non-loopback interface`,
              message: `Service '${svcName}' binds port ${curTarget} on '${curHostIp || "0.0.0.0"}'.`,
              remediation: `Bind to '127.0.0.1:${curTarget}:${curTarget}' or omit 'ports:' for internal Docker-network-only access.`,
            });
          }
          curHostIp = "";
          curTarget = null;
        };
        for (let p = j + 1; p < pEnd; p++) {
          const ptt = tokens[p];
          if (ptt.isBlank) continue;
          if (ptt.trimmed.startsWith("-")) {
            flushLongPort(ptt.lineNo);
            const item = ptt.trimmed.slice(1).trim();
            const lkv = parseKeyVal(item);
            if (lkv && (lkv.key === "target" || lkv.key === "published" || lkv.key === "host_ip")) {
              if (lkv.key === "target") curTarget = parseInt(unquoteYaml(lkv.val), 10);
              if (lkv.key === "host_ip") curHostIp = unquoteYaml(lkv.val);
            } else {
              const bad = checkShortPortBinding(item);
              if (bad) {
                pushFinding({
                  ruleId: "ZC-CMP-004",
                  severity: "warning",
                  category: "compose",
                  cwe: "CWE-200",
                  file: relPath,
                  line: ptt.lineNo,
                  title: `Sensitive port ${bad.port} exposed on non-loopback interface`,
                  message: `Service '${svcName}' exposes database/admin port ${bad.port} on '${bad.host}'.`,
                  remediation: `Bind to '127.0.0.1:${bad.port}:${bad.port}' or keep the service internal without 'ports:'.`,
                });
              }
            }
          } else {
            const lkv = parseKeyVal(ptt.trimmed);
            if (lkv && lkv.key === "target") curTarget = parseInt(unquoteYaml(lkv.val), 10);
            if (lkv && lkv.key === "host_ip") curHostIp = unquoteYaml(lkv.val);
          }
        }
        flushLongPort(pt.lineNo);
      } else if (pkv.key === "environment") {
        const checkEnvEntry = (key, val, ln) => {
          if (!key || !val || isSafePlaceholder(val)) return;
          if (isSecretKeyName(key) || containsKnownSecretValue(val)) {
            pushFinding({
              ruleId: "ZC-CMP-005",
              severity: "error",
              category: "compose",
              cwe: "CWE-798",
              file: relPath,
              line: ln,
              title: `Plaintext secret in Compose service '${svcName}'`,
              message: `Environment variable '${key}' contains a hardcoded secret (${maskSecretValue(val)}).`,
              remediation: "Reference '${VAR}' from an untracked .env file or Docker/orchestrator secrets.",
            });
          }
        };
        const inlineList = parseFlowList(pkv.val);
        if (inlineList) {
          for (let ei = 0; ei < inlineList.length; ei++) {
            const item = inlineList[ei];
            const eqIdx = item.indexOf("=");
            if (eqIdx === -1) continue;
            checkEnvEntry(item.slice(0, eqIdx).trim(), unquoteYaml(item.slice(eqIdx + 1)), pt.lineNo);
          }
        }
        const inlineMap = parseFlowMap(pkv.val);
        if (inlineMap) {
          const keys = Object.keys(inlineMap);
          for (let ei = 0; ei < keys.length; ei++) {
            const k = keys[ei];
            checkEnvEntry(k, unquoteYaml(inlineMap[k]), pt.lineNo);
          }
        }
        for (let e = j + 1; e < pEnd; e++) {
          const et = tokens[e];
          if (et.isBlank) continue;
          let key = "";
          let val = "";
          if (et.trimmed.startsWith("-")) {
            const rawItem = unquoteYaml(et.trimmed.slice(1).trim());
            const eqIdx = rawItem.indexOf("=");
            if (eqIdx === -1) continue; // bare pass-through `- DB_PASSWORD` -> SAFE!
            key = rawItem.slice(0, eqIdx).trim();
            val = unquoteYaml(rawItem.slice(eqIdx + 1));
          } else {
            const ekv = parseKeyVal(et.trimmed);
            if (!ekv) continue;
            key = ekv.key;
            val = unquoteYaml(ekv.val);
          }
          checkEnvEntry(key, val, et.lineNo);
        }
      } else if (pkv.key === "image" && pkv.val.trim()) {
        const img = unquoteYaml(pkv.val);
        if (!img.startsWith("$")) {
          const reg = extractRegistry(img);
          const hasDigest = DIGEST64_RE.test(img);
          const hasLatestOrNoTag = /:latest$/i.test(img) || (!hasDigest && !hasImageTag(img));
          inventory.images.push({ image: img, registry: reg, pinned: hasDigest, file: relPath, line: pt.lineNo, source: "compose" });
          if (hasLatestOrNoTag) {
            pushFinding({
              ruleId: "ZC-CMP-006",
              severity: "warning",
              category: "compose",
              cwe: "CWE-829",
              file: relPath,
              line: pt.lineNo,
              title: `Service '${svcName}' uses unpinned/latest image`,
              message: `Image '${img}' uses ':latest' or omits an explicit version tag.`,
              remediation: "Pin to an explicit immutable version tag and ideally '@sha256:<64-hex-digest>'.",
            });
          }
        }
      }
      // O(N) jump past property block!
      if (pEnd > j + 1) j = pEnd - 1;
    }
    // O(N) jump past service block!
    if (sEnd > i + 1) i = sEnd - 1;
  }
  void policy;
}

function scanCompose(content, relPath, policy, pushFinding, inventory) {
  const tokens = tokenizeLines(content);
  return scanComposeTokens(tokens, relPath, policy, pushFinding, inventory);
}

module.exports = {
  scanCompose,
  scanComposeTokens,
  checkShortPortBinding,
};
