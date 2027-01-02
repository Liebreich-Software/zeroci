"use strict";

/**
 * O(N) zero-ReDoS Dockerfile static security rules (`ZC-DKR-001` .. `ZC-DKR-008`).
 * Joins backslash line continuations in O(N) (array segments, never O(N^2) string rope flattening)
 * and evaluates non-root USER ONLY on the final stage.
 */
const { maskSecretValue, isSafePlaceholder, isSecretKeyName, containsKnownSecretValue, unquote } = require("./secretMask");

const DIGEST64_RE = /@sha256:[0-9a-f]{64}$/i;
const SHELL_BIN_RE = /^(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:sh|bash|zsh|ash|dash)(?:\s|$|[;&|)])/i;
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

/**
 * O(1)-reverse-scan replacement for `/:[^/]+$/` (eliminates O(N^2) ReDoS on `:`×50,000 + `/`).
 */
function hasImageTag(image) {
  const lastColon = image.lastIndexOf(":");
  if (lastColon === -1 || lastColon === image.length - 1) return false;
  const lastSlash = image.lastIndexOf("/");
  return lastColon > lastSlash;
}

/**
 * O(N) non-backtracking leading `--flag=value` stripper for FROM/ADD/COPY.
 */
function stripLeadingFlags(args) {
  const len = args.length;
  let i = 0;
  while (i < len) {
    while (i < len && (args.charCodeAt(i) === 32 || args.charCodeAt(i) === 9)) i++;
    if (i + 2 >= len || args.charCodeAt(i) !== 45 || args.charCodeAt(i + 1) !== 45) break;
    let j = i + 2;
    while (j < len) {
      const c = args.charCodeAt(j);
      if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 45) j++;
      else break;
    }
    if (j === i + 2 || j >= len || args.charCodeAt(j) !== 61) break; // '='
    j++;
    const valStart = j;
    while (j < len && args.charCodeAt(j) > 32) j++;
    if (j === valStart || j >= len || args.charCodeAt(j) > 32) break;
    i = j;
  }
  return args.slice(i).trim();
}

/**
 * O(N) zero-copy curl/wget piped-to-shell detector without whole-string lowercasing or regex backtracking.
 */
function hasPipeToShell(text) {
  let pipePos = text.indexOf("|");
  if (pipePos === -1) return false;
  while (pipePos !== -1) {
    let r = pipePos + 1;
    while (r < text.length && (text.charCodeAt(r) === 32 || text.charCodeAt(r) === 9)) r++;
    const rhs = text.slice(r, Math.min(text.length, r + 48));
    if (SHELL_BIN_RE.test(rhs)) {
      const winStart = Math.max(0, pipePos - 240);
      const prevPipe = text.lastIndexOf("|", pipePos - 1);
      const prevNl = text.lastIndexOf("\n", pipePos - 1);
      const start = Math.max(winStart, prevPipe + 1, prevNl + 1);
      const lhs = text.slice(start, pipePos);
      if (/\b(?:curl|wget)\b/i.test(lhs)) return true;
    }
    pipePos = text.indexOf("|", pipePos + 1);
  }
  return false;
}

/**
 * O(N) zero-copy chmod 777 / a+rwx detector (fast-rejects 20 MB lines without allocating a lowercased copy).
 */
function hasChmod777(text) {
  if (text.indexOf("777") === -1 && !/a\+rwx/i.test(text)) return false;
  const lower = text.toLowerCase();
  let pos = lower.indexOf("chmod");
  while (pos !== -1) {
    const beforeOk = pos === 0 || !/[a-z0-9_]/.test(lower[pos - 1]);
    const afterPos = pos + 5;
    const afterOk = afterPos < lower.length && /\s/.test(lower[afterPos]);
    if (beforeOk && afterOk) {
      let i = afterPos;
      const len = lower.length;
      while (i < len) {
        while (i < len && (lower.charCodeAt(i) === 32 || lower.charCodeAt(i) === 9)) i++;
        if (i >= len) break;
        let end = i;
        while (end < len && lower.charCodeAt(end) > 32) end++;
        const tok = lower.slice(i, end);
        if (tok === "777" || tok === "0777" || tok === "a+rwx") return true;
        if (tok.charCodeAt(0) === 45 && /^-[a-z]+$/.test(tok)) {
          i = end;
          continue;
        }
        break;
      }
    }
    pos = lower.indexOf("chmod", pos + 5);
  }
  return false;
}

function isIdentStart(c) {
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
}

function isIdentChar(c) {
  return isIdentStart(c) || (c >= 48 && c <= 57);
}

/**
 * Single-pass O(N) Dockerfile line-continuation assembler.
 * Accepts either a string OR an iterator callback driver `streamLines(onLine)`.
 */
function parseDockerfileStream(feedLines, onInstruction) {
  let pendingParts = null;
  let pendingLine = 0;

  const flush = () => {
    if (!pendingParts) return;
    let buf = pendingParts.length === 1 ? pendingParts[0] : pendingParts.join(" ");
    pendingParts = null;
    if (buf.endsWith("\\")) buf = buf.slice(0, -1);
    buf = buf.trim();
    if (!buf) return;
    // Extract leading ASCII instruction verb without regex backtracking
    let sp = 0;
    const len = buf.length;
    while (sp < len) {
      const c = buf.charCodeAt(sp);
      if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) sp++;
      else break;
    }
    if (sp > 0 && sp < len && buf.charCodeAt(sp) <= 32) {
      const op = buf.slice(0, sp).toUpperCase();
      const args = buf.slice(sp + 1).trim();
      onInstruction({ op, args, line: pendingLine });
    }
  };

  feedLines((raw, lineNo) => {
    const trimmed = raw.trim();
    if (pendingParts === null) {
      if (!trimmed || trimmed.charCodeAt(0) === 35) return; // empty or '#'
      pendingLine = lineNo;
      if (trimmed.charCodeAt(trimmed.length - 1) === 92) { // '\\'
        pendingParts = [trimmed.slice(0, -1).trimEnd()];
      } else {
        pendingParts = [trimmed];
        flush();
      }
    } else {
      if (!trimmed || trimmed.charCodeAt(0) === 35) {
        // Keep continuing across inline comments inside a backslash-continued instruction
        return;
      }
      if (trimmed.charCodeAt(trimmed.length - 1) === 92) {
        pendingParts.push(trimmed.slice(0, -1).trimEnd());
      } else {
        pendingParts.push(trimmed);
        flush();
      }
    }
  });

  flush();
}

function feedStringLines(content, onLine) {
  const src = typeof content === "string" ? content : String(content || "");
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
    onLine(src.slice(pos, end), lineNo);
    lineNo++;
    pos = nextPos;
    if (pos > len) break;
  }
}

function parseDockerfileInstructions(content) {
  const instructions = [];
  parseDockerfileStream((cb) => feedStringLines(content, cb), (inst) => instructions.push(inst));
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

/**
 * True O(N) ENV / ARG key=val parser — eliminates O(N^2) backtracking on `ENV a×50000 B=1`.
 */
function checkEnvOrArgSecrets(op, args, relPath, line, pushFinding) {
  const pairs = [];
  const len = args.length;
  if (args.indexOf("=") !== -1) {
    let i = 0;
    while (i < len) {
      while (i < len && args.charCodeAt(i) <= 32) i++;
      if (i >= len) break;
      if (isIdentStart(args.charCodeAt(i))) {
        const keyStart = i;
        i++;
        while (i < len && isIdentChar(args.charCodeAt(i))) i++;
        if (i < len && args.charCodeAt(i) === 61) { // '='
          const key = args.slice(keyStart, i);
          i++; // skip '='
          let val = "";
          if (i < len && (args.charCodeAt(i) === 34 || args.charCodeAt(i) === 39)) {
            const quote = args.charCodeAt(i);
            const valStart = i;
            i++;
            while (i < len) {
              const c = args.charCodeAt(i);
              if (c === 92 && i + 1 < len) { // '\\'
                i += 2;
                continue;
              }
              if (c === quote) {
                i++;
                break;
              }
              i++;
            }
            val = unquote(args.slice(valStart, i));
          } else {
            const valStart = i;
            while (i < len && args.charCodeAt(i) > 32) i++;
            val = unquote(args.slice(valStart, i));
          }
          pairs.push({ key, val });
          continue;
        }
      }
      // Not a KEY=VAL token: skip to next whitespace in O(token) without backtracking!
      while (i < len && args.charCodeAt(i) > 32) i++;
    }
  } else {
    let i = 0;
    if (len > 0 && isIdentStart(args.charCodeAt(0))) {
      i = 1;
      while (i < len && isIdentChar(args.charCodeAt(i))) i++;
      const key = args.slice(0, i);
      let val = "";
      if (i < len && args.charCodeAt(i) <= 32) {
        val = unquote(args.slice(i).trim());
      } else if (i < len) {
        // Invalid key format
        return;
      }
      pairs.push({ key, val });
    }
  }

  for (let pIdx = 0; pIdx < pairs.length; pIdx++) {
    const p = pairs[pIdx];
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

function createDockerfileScanner(relPath, policy, pushFinding, inventory) {
  const stageByAlias = new Map();
  let finalStage = null;
  const approvedRegs =
    policy && policy._approvedRegistriesSet
      ? policy._approvedRegistriesSet
      : policy && policy.approvedRegistries && policy.approvedRegistries.length > 0
      ? new Set(policy.approvedRegistries)
      : null;

  const onInstruction = (inst) => {
    if (inst.op === "FROM") {
      const cleaned = stripLeadingFlags(inst.args);
      const parts = cleaned.split(/\s+/);
      const image = parts[0] || "";
      let alias = null;
      for (let p = 1; p < parts.length - 1; p++) {
        if (parts[p].toLowerCase() === "as") {
          alias = parts[p + 1].toLowerCase();
          break;
        }
      }
      const imgLower = image.toLowerCase();
      const parent = stageByAlias.get(imgLower) || null;
      const isStageRef = parent !== null;
      const isScratch = imgLower === "scratch";
      const current = { image, alias, line: inst.line, lastUser: null, isScratch, isStageRef, inheritedNonRoot: false };
      if (parent && (parent.lastUser ? isNonRootUser(parent.lastUser) : isNonRootDistroless(parent.image))) {
        current.inheritedNonRoot = true;
      }
      if (alias) stageByAlias.set(alias, current);
      finalStage = current;

      if (!isScratch && !isStageRef && !image.startsWith("$")) {
        const reg = extractRegistry(image);
        const hasDigest = DIGEST64_RE.test(image);
        const hasLatestOrNoTag = /:latest$/i.test(image) || (!hasDigest && !hasImageTag(image));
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
        if (approvedRegs && !approvedRegs.has(reg)) {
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
      if (finalStage) finalStage.lastUser = inst.args;
    } else if (inst.op === "ENV" || inst.op === "ARG") {
      checkEnvOrArgSecrets(inst.op, inst.args, relPath, inst.line, pushFinding);
    } else if (inst.op === "RUN") {
      if (hasPipeToShell(inst.args)) {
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
      if (hasChmod777(inst.args)) {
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
      const cleaned = stripLeadingFlags(inst.args);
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
      const cleaned = stripLeadingFlags(inst.args);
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
      for (let t = 0; t < toks.length; t++) {
        const portNum = parseInt(toks[t].split("/")[0], 10);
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
  };

  const finalize = () => {
    // ZC-DKR-002: Evaluate non-root USER ONLY on the final stage!
    if (finalStage) {
      const safeByUser = finalStage.lastUser !== null ? isNonRootUser(finalStage.lastUser) : false;
      const safeByImage =
        finalStage.lastUser === null &&
        (finalStage.isScratch || isNonRootDistroless(finalStage.image) || finalStage.inheritedNonRoot);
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
  };

  return { onInstruction, finalize };
}

function scanDockerfileStream(feedLines, relPath, policy, pushFinding, inventory) {
  const scanner = createDockerfileScanner(relPath, policy, pushFinding, inventory);
  parseDockerfileStream(feedLines, scanner.onInstruction);
  scanner.finalize();
}

function scanDockerfile(content, relPath, policy, pushFinding, inventory) {
  scanDockerfileStream((cb) => feedStringLines(content, cb), relPath, policy, pushFinding, inventory);
}

module.exports = {
  scanDockerfile,
  scanDockerfileStream,
  parseDockerfileInstructions,
  hasImageTag,
  hasPipeToShell,
};
