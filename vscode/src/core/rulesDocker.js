"use strict";

/**
 * Dockerfile static security rules (`ZC-DKR-001` .. `ZC-DKR-008`).
 * Joins backslash line continuations cleanly and evaluates non-root USER ONLY on the final stage.
 */
const { maskSecretValue, isSafePlaceholder, isSecretKeyName, containsKnownSecretValue, unquote } = require("./secretMask");

const DIGEST64_RE = /@sha256:[0-9a-f]{64}$/i;
const PIPE_SHELL_RE = /\b(?:curl|wget)\b[^\n|]{1,240}\|\s*(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:sh|bash|zsh|ash|dash)\b/i;
const CHMOD_777_RE = /\bchmod\b(?:\s+-[A-Za-z]+)*\s+(?:0?777|a\+rwx)\b/i;
const RISKY_PORTS = new Set([22, 23, 3389, 5432, 3306, 6379, 27017, 2375, 2376]);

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

function parseDockerfileInstructions(content) {
  const lines = String(content || "").replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
  const instructions = [];
  let i = 0;
  while (i < lines.length) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      i++;
      continue;
    }
    const startLine = i + 1;
    let buf = trimmed;
    while (buf.endsWith("\\") && i + 1 < lines.length) {
      buf = buf.slice(0, -1).trimEnd() + " ";
      i++;
      const next = lines[i].trim();
      if (!next || next.startsWith("#")) {
        if (i + 1 < lines.length && lines[i].trim().startsWith("#")) {
          // keep continuing across inline comment lines
          buf += "\\";
        }
        continue;
      }
      buf += next;
    }
    buf = buf.replace(/\\$/, "").trim();
    const m = buf.match(/^([A-Za-z]+)\s+([\s\S]*)$/);
    if (m) {
      instructions.push({ op: m[1].toUpperCase(), args: m[2].trim(), line: startLine });
    }
    i++;
  }
  return instructions;
}

function isNonRootUser(userArg) {
  const u = unquote(userArg).trim().split(":")[0].trim().toLowerCase();
  if (!u) return false;
  if (u === "root" || u === "0") return false;
  return true;
}

function isNonRootDistroless(imageRef) {
  return /(?:^|[:-])nonroot(?:$|@)/i.test(String(imageRef || ""));
}

function checkEnvOrArgSecrets(op, args, relPath, line, pushFinding) {
  // Handle both "KEY=VAL KEY2=VAL2" and legacy "KEY VAL"
  const pairs = [];
  if (args.includes("=")) {
    const re = /([A-Za-z_][A-Za-z0-9_]*)=("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\S*)/g;
    let m;
    while ((m = re.exec(args)) !== null) {
      pairs.push({ key: m[1], val: unquote(m[2]) });
    }
  } else {
    const m = args.match(/^([A-Za-z_][A-Za-z0-9_]*)(?:\s+([\s\S]+))?$/);
    if (m) pairs.push({ key: m[1], val: unquote(m[2] || "") });
  }
  for (const p of pairs) {
    if (!p.val) continue; // empty ARG TOKEN is safe
    if (isSafePlaceholder(p.val)) continue;
    if (isSecretKeyName(p.key) || containsKnownSecretValue(p.val)) {
      pushFinding({
        ruleId: "ZC-DKR-003",
        severity: "error",
        category: "dockerfile",
        cwe: "CWE-798",
        file: relPath,
        line,
        title: `Hardcoded secret literal in Dockerfile ${op}`,
        message: `${op} '${p.key}' contains a literal value (${maskSecretValue(p.val)}).`,
        remediation: "Inject secrets at runtime via orchestrator secrets or BuildKit '--mount=type=secret'.",
      });
    }
  }
}

function scanDockerfile(content, relPath, policy, pushFinding, inventory) {
  const instructions = parseDockerfileInstructions(content);
  const stageNames = new Set();
  const stages = [];
  let current = null;

  for (const inst of instructions) {
    if (inst.op === "FROM") {
      // Strip optional flags like --platform=...
      const cleaned = inst.args.replace(/^(?:--[a-z-]+=\S+\s+)+/i, "").trim();
      const parts = cleaned.split(/\s+/);
      const image = parts[0] || "";
      const asIdx = parts.findIndex((p) => p.toLowerCase() === "as");
      const alias = asIdx !== -1 && parts[asIdx + 1] ? parts[asIdx + 1].toLowerCase() : null;
      const isStageRef = stageNames.has(image.toLowerCase());
      const isScratch = image.toLowerCase() === "scratch";
      if (alias) stageNames.add(alias);
      current = { image, alias, line: inst.line, lastUser: null, isScratch, isStageRef, inheritedNonRoot: false };
      if (isStageRef) {
        const parent = stages.find((s) => s.alias === image.toLowerCase());
        if (parent && (parent.lastUser ? isNonRootUser(parent.lastUser) : isNonRootDistroless(parent.image))) {
          current.inheritedNonRoot = true;
        }
      }
      stages.push(current);

      if (!isScratch && !isStageRef && !image.startsWith("$")) {
        const reg = extractRegistry(image);
        const hasDigest = DIGEST64_RE.test(image);
        const hasLatestOrNoTag = /:latest$/i.test(image) || (!hasDigest && !/:[^/]+$/.test(image));
        inventory.images.push({ image, registry: reg, pinned: hasDigest, file: relPath, line: inst.line, source: "dockerfile" });
        if (hasLatestOrNoTag || (!hasDigest && policy.requireShaPinning)) {
          pushFinding({
            ruleId: "ZC-DKR-001",
            severity: "warning",
            category: "dockerfile",
            cwe: "CWE-829",
            file: relPath,
            line: inst.line,
            title: "Unpinned Dockerfile FROM base image",
            message: `Base image '${image}' is not pinned to an immutable @sha256 digest (or uses :latest/no tag).`,
            remediation: "Pin the base image to an explicit version tag plus '@sha256:<64-hex-digest>'.",
          });
        }
        if (policy.approvedRegistries && policy.approvedRegistries.length > 0 && !policy.approvedRegistries.includes(reg)) {
          pushFinding({
            ruleId: "ZC-DKR-001",
            severity: "warning",
            category: "dockerfile",
            cwe: "CWE-829",
            file: relPath,
            line: inst.line,
            title: "Dockerfile registry outside org allowlist",
            message: `Base image registry '${reg}' is not in approvedRegistries policy.`,
            remediation: "Use a base image from an approved internal or trusted registry.",
          });
        }
      }
    } else if (inst.op === "USER") {
      if (current) current.lastUser = inst.args;
    } else if (inst.op === "ENV" || inst.op === "ARG") {
      checkEnvOrArgSecrets(inst.op, inst.args, relPath, inst.line, pushFinding);
    } else if (inst.op === "RUN") {
      if (PIPE_SHELL_RE.test(inst.args)) {
        pushFinding({
          ruleId: "ZC-DKR-004",
          severity: "error",
          category: "dockerfile",
          cwe: "CWE-494",
          file: relPath,
          line: inst.line,
          title: "Remote script piped directly to shell in RUN",
          message: "RUN downloads a remote script via curl/wget and pipes it straight into a shell.",
          remediation: "Download to a temp file, verify SHA-256 checksum, execute, then remove.",
        });
      }
      if (CHMOD_777_RE.test(inst.args)) {
        pushFinding({
          ruleId: "ZC-DKR-006",
          severity: "error",
          category: "dockerfile",
          cwe: "CWE-732",
          file: relPath,
          line: inst.line,
          title: "World-writable chmod 777 in Dockerfile",
          message: "RUN grants world-readable/writable/executable permissions (777 / a+rwx).",
          remediation: "Grant minimal ownership via 'chown' and restrictive mode (e.g. 0750/0640).",
        });
      }
    } else if (inst.op === "ADD") {
      const cleaned = inst.args.replace(/^(?:--[a-z-]+=\S+\s+)+/i, "").trim();
      if (/^https?:\/\//i.test(cleaned)) {
        pushFinding({
          ruleId: "ZC-DKR-005",
          severity: "warning",
          category: "dockerfile",
          cwe: "CWE-829",
          file: relPath,
          line: inst.line,
          title: "Remote URL fetched with ADD",
          message: "ADD fetches an unverified remote HTTP(S) URL without explicit checksum verification.",
          remediation: "Use RUN with curl/wget plus SHA-256 verification instead of remote ADD.",
        });
      } else if (/^\.\s+\.(?:\/|\s|$)/.test(cleaned)) {
        pushFinding({
          ruleId: "ZC-DKR-008",
          severity: "info",
          category: "dockerfile",
          cwe: "CWE-200",
          file: relPath,
          line: inst.line,
          title: "Broad 'ADD . .' copies full build context",
          message: "Copying the entire build context may pull .env, .git, or private keys into the image.",
          remediation: "Use explicit COPY paths and maintain a strict .dockerignore file.",
        });
      }
    } else if (inst.op === "COPY") {
      const cleaned = inst.args.replace(/^(?:--[a-z-]+=\S+\s+)+/i, "").trim();
      if (/^\.(?:\/)?\s+\.(?:\/)?$/.test(cleaned)) {
        pushFinding({
          ruleId: "ZC-DKR-008",
          severity: "info",
          category: "dockerfile",
          cwe: "CWE-200",
          file: relPath,
          line: inst.line,
          title: "Broad 'COPY . .' copies full build context",
          message: "Copying the entire build context risks bundling secrets or .git metadata.",
          remediation: "Copy only required manifests/source directories and enforce a .dockerignore.",
        });
      }
    } else if (inst.op === "EXPOSE") {
      const toks = inst.args.split(/\s+/);
      for (const tok of toks) {
        const portNum = parseInt(tok.split("/")[0], 10);
        if (Number.isFinite(portNum) && RISKY_PORTS.has(portNum)) {
          pushFinding({
            ruleId: "ZC-DKR-007",
            severity: "warning",
            category: "dockerfile",
            cwe: "CWE-200",
            file: relPath,
            line: inst.line,
            title: `Exposes sensitive service port ${portNum}`,
            message: `Dockerfile exposes sensitive administrative/database port ${portNum}.`,
            remediation: "Remove unnecessary SSH/admin/DB port exposures from container images.",
          });
        }
      }
    }
  }

  // ZC-DKR-002: Evaluate non-root USER ONLY on the final stage!
  if (stages.length > 0) {
    const finalStage = stages[stages.length - 1];
    const safeByUser = finalStage.lastUser !== null ? isNonRootUser(finalStage.lastUser) : false;
    const safeByImage = finalStage.lastUser === null && (finalStage.isScratch || isNonRootDistroless(finalStage.image) || finalStage.inheritedNonRoot);
    if (!safeByUser && !safeByImage) {
      pushFinding({
        ruleId: "ZC-DKR-002",
        severity: "error",
        category: "dockerfile",
        cwe: "CWE-250",
        file: relPath,
        line: finalStage.line,
        title: "Final stage runs as root",
        message: finalStage.lastUser
          ? `Final stage sets privileged 'USER ${unquote(finalStage.lastUser)}'.`
          : "Final stage does not define a non-root USER instruction.",
        remediation: "Add a dedicated non-root user (e.g. 'USER 10001:10001') or use a ':nonroot' distroless base image.",
      });
    }
  }
}

module.exports = {
  scanDockerfile,
  parseDockerfileInstructions,
};
