"use strict";

/**
 * O(N) zero-ReDoS GitHub Actions static security rules (`ZC-GHA-001` .. `ZC-GHA-014`) + workflow DAG builder.
 * Pure JS, zero deps, zero network egress.
 * Includes 2027-01 AI-Reviewer CI supply-chain defenses (`ZC-GHA-013`, `ZC-GHA-014`) and hardened
 * `ZC-GHA-001..012` checks (`issue_comment`/`workflow_run` pwn-requests, compound expression injection,
 * `actions/github-script`, multiline `curl|sh`/`bash <(curl)`/`irm|iex`, `docker pull` unpinned images).
 * Note: Heuristic static security audit — not a full actionlint expression type-checker.
 */
const {
  unquoteYaml,
  parseKeyVal,
  isBlockScalarHeader,
  tokenizeLines,
  readBlockScalar,
  parseFlowList,
  parseFlowMap,
  findBlockEnd,
} = require("./yamlLite");
const { maskSecretValue } = require("./secretMask");
const { hasPipeToShell } = require("./rulesDocker");

const SHA40_RE = /^[0-9a-f]{40}$/i;
const DIGEST64_RE = /@sha256:[0-9a-f]{64}$/i;
const MUTABLE_BRANCH_RE = /^(?:main|master|head|dev|develop|latest|nightly|canary|beta|edge|trunk)$/i;

// Non-backtracking token matcher applied ONLY to bounded `${{ ... }}` slices (<= 512 chars -> strictly O(N)!)
const UNTRUSTED_TOKEN_RE =
  /\b(github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label|repo\.(?:default_branch|name|full_name)))|comment\.body|review\.body|review_comment\.(?:body|diff_hunk)|discussion\.(?:title|body)|head_commit\.(?:message|author\.(?:name|email))|workflow_run\.(?:head_branch|display_title|head_commit\.message))|github\.head_ref)\b/i;

const SECRET_ECHO_CMD_RE = /\b(?:echo|printf|cat|print|console\.log)\b/i;
const SECRET_INNER_RE = /^secrets\.[A-Za-z0-9_.-]+$/i;
const DEPRECATED_CMD_RE = /::(?:set-output|save-state|add-path|set-env)\s/i;

const EOL_ACTION_RE =
  /^(?:actions\/checkout@v[12](?:\.|$)|actions\/upload-artifact@v[123](?:\.|$)|actions\/download-artifact@v[123](?:\.|$))/i;

const GH_PR_CHECKOUT_RE = /(?:^|[;&|\s])gh\s+pr\s+checkout\b/i;
const GIT_FETCH_PR_RE = /(?:^|[;&|\s])git\s+fetch\b[^\n]{0,160}\bpull\/[^\s/]+\/(?:head|merge)\b/i;
const SLASH_DISPATCH_RE = /slash-command-dispatch@/i;
const AI_ACTION_RE =
  /(?:claude-code-action|codex-action|run-gemini-cli|gemini-cli-action|copilot-swe|pr-agent|coderabbit|aider|ai-pr-review|ai-review)/i;
const AI_CLI_RE = /(?:^|[;&|\s])(?:claude|codex|gemini|aider|opencode|goose)(?:\s|$)/i;
const UNSAFE_AI_FLAG_RE =
  /(?:--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--approval-mode(?:=|\s+)yolo|--yolo\b)/i;
const AI_PROMPT_KEYS = [
  "prompt",
  "direct_prompt",
  "custom_instructions",
  "instructions",
  "system_prompt",
  "user_prompt",
  "message",
];
const ACTOR_AUTH_GUARD_RE =
  /(?:author_association|github\.actor\s*[!=]=|github\.triggering_actor\s*[!=]=|outputs\.dispatched|check-permission|has_write|is_maintainer|is_member|is_collaborator|team_membership|authorized)/i;

/**
 * Strictly O(N) helper for indexed commit/page arrays inside bounded `${{ ... }}` slices.
 */
function findUntrustedIndexedToken(inner) {
  const lower = inner.toLowerCase();
  const cIdx = lower.indexOf("github.event.commits[");
  if (cIdx !== -1) {
    const close = lower.indexOf("]", cIdx + 21);
    if (close !== -1 && close - cIdx <= 64) {
      const tail = lower.slice(close + 1);
      if (tail.startsWith(".message") || tail.startsWith(".author.name") || tail.startsWith(".author.email")) {
        const suffixLen = tail.startsWith(".message") ? 8 : tail.startsWith(".author.name") ? 12 : 13;
        return inner.slice(cIdx, close + 1 + suffixLen);
      }
    }
  }
  const pIdx = lower.indexOf("github.event.pages[");
  if (pIdx !== -1) {
    const close = lower.indexOf("]", pIdx + 19);
    if (close !== -1 && close - pIdx <= 64) {
      if (lower.slice(close + 1).startsWith(".page_name")) {
        return inner.slice(pIdx, close + 11);
      }
    }
  }
  return null;
}

/**
 * Strictly O(N) scanner for untrusted `${{ github.event.* }}` / `${{ github.head_ref }}` expressions,
 * including compound expressions (`a || b`, `format(...)`, `toJSON(...)`).
 * Returns `{ full, expr }` or `null`. Eliminates O(N^2) backtracking on unclosed `${{ github.event.commits[`.
 */
function findUntrustedExpr(text) {
  let pos = text.indexOf("${{");
  while (pos !== -1) {
    const end = text.indexOf("}}", pos + 3);
    if (end === -1) return null; // No closing '}}' anywhere ahead -> O(N) immediate exit!
    // Advance to innermost '${{' before '}}' in case of unclosed leading '${{'
    const lastOpen = text.lastIndexOf("${{", end - 3);
    const start = lastOpen > pos ? lastOpen : pos;
    const inner = text.slice(start + 3, end).trim();
    if (inner.length <= 512 && (inner.indexOf("github.") !== -1 || inner.indexOf("GITHUB.") !== -1 || /github\./i.test(inner))) {
      const m = UNTRUSTED_TOKEN_RE.exec(inner);
      if (m) {
        return { full: text.slice(start, end + 2), expr: m[1] };
      }
      const indexed = findUntrustedIndexedToken(inner);
      if (indexed) {
        return { full: text.slice(start, end + 2), expr: indexed };
      }
    }
    pos = text.indexOf("${{", end + 2);
  }
  return null;
}

/**
 * Strictly O(N) scanner for untrusted PR head checkout ref expressions.
 * Eliminates O(N^2) ReDoS on repeated unclosed `refs/pull/${{`.
 */
function hasUntrustedHeadRef(refVal) {
  const lower = String(refVal || "").toLowerCase();
  if (
    lower.includes("github.event.pull_request.head.sha") ||
    lower.includes("github.event.pull_request.head.ref") ||
    lower.includes("github.event.pull_request.head.label") ||
    lower.includes("github.event.pull_request.merge_commit_sha") ||
    lower.includes("github.head_ref")
  ) {
    return true;
  }
  let pos = lower.indexOf("refs/pull/${{");
  while (pos !== -1) {
    const close = lower.indexOf("}}", pos + 13);
    if (close === -1) return false; // Immediate O(N) exit!
    const singleBrace = lower.indexOf("}", pos + 13);
    if (singleBrace === close && close > pos + 13) {
      const after = lower.slice(close + 2, close + 8);
      if (after.startsWith("/head") || after.startsWith("/merge")) return true;
    }
    pos = lower.indexOf("refs/pull/${{", close + 2);
  }
  return false;
}

/**
 * Strictly O(N) scanner for fork PR repository checkout (`with.repository: ${{ github.event.pull_request.head.repo.* }}`).
 */
function hasUntrustedHeadRepo(repoVal) {
  const lower = String(repoVal || "").toLowerCase();
  return lower.includes("github.event.pull_request.head.repo");
}

function hasActorAuthGuard(expr) {
  if (!expr) return false;
  return ACTOR_AUTH_GUARD_RE.test(String(expr));
}

function hasAnyWriteScope(perms) {
  if (!perms) return false;
  if (perms.writeAll || perms.contentsWrite) return true;
  const scopes = perms.scopes || {};
  const keys = Object.keys(scopes);
  for (let i = 0; i < keys.length; i++) {
    if (scopes[keys[i]] === "write") return true;
  }
  return false;
}

/**
 * O(N) backslash-continuation joiner for shell `run:` lines; skips pure `#` comment lines.
 */
function joinShellContinuations(runLines) {
  const out = [];
  let parts = null;
  let startLine = 0;
  const flush = () => {
    if (!parts) return;
    const joined = parts.length === 1 ? parts[0] : parts.join(" ");
    parts = null;
    if (joined.trim()) out.push({ lineNo: startLine, text: joined });
  };
  for (let i = 0; i < runLines.length; i++) {
    const rl = runLines[i];
    const trimmed = rl.text.trim();
    if (!trimmed || trimmed.charCodeAt(0) === 35) {
      if (parts === null) continue;
      continue;
    }
    if (parts === null) {
      startLine = rl.lineNo;
      if (trimmed.charCodeAt(trimmed.length - 1) === 92) {
        parts = [trimmed.slice(0, -1).trimEnd()];
      } else {
        out.push({ lineNo: rl.lineNo, text: rl.text });
      }
    } else if (trimmed.charCodeAt(trimmed.length - 1) === 92) {
      parts.push(trimmed.slice(0, -1).trimEnd());
    } else {
      parts.push(trimmed);
      flush();
    }
  }
  flush();
  return out;
}

/**
 * Strictly O(N) unpinned `docker pull` / `podman pull` detector inside shell `run:` lines (closes zizmor#738).
 * Skips dynamic shell/expression variables (`$VAR`, `${{`) to guarantee 0% false positives.
 */
function findUnpinnedDockerPull(line) {
  if (line.indexOf("docker") === -1 && line.indexOf("podman") === -1) {
    if (!/(?:docker|podman)/i.test(line)) return null;
  }
  const lower = line.toLowerCase();
  let pos = 0;
  while (pos < lower.length) {
    const dIdx = lower.indexOf("docker", pos);
    const pIdx = lower.indexOf("podman", pos);
    let idx = -1;
    if (dIdx !== -1 && (pIdx === -1 || dIdx < pIdx)) idx = dIdx;
    else if (pIdx !== -1) idx = pIdx;
    if (idx === -1) return null;

    const beforeOk = idx === 0 || !/[a-z0-9_/-]/.test(lower[idx - 1]);
    let cur = idx + 6;
    if (beforeOk && cur < lower.length && (lower.charCodeAt(cur) === 32 || lower.charCodeAt(cur) === 9)) {
      while (cur < lower.length && (lower.charCodeAt(cur) === 32 || lower.charCodeAt(cur) === 9)) cur++;
      if (lower.startsWith("pull", cur) && (cur + 4 === lower.length || lower.charCodeAt(cur + 4) <= 32)) {
        cur += 4;
        // Skip up to 12 CLI flags (e.g. --platform linux/amd64, -q, --quiet)
        for (let step = 0; step < 12 && cur < line.length; step++) {
          while (cur < line.length && (line.charCodeAt(cur) === 32 || line.charCodeAt(cur) === 9)) cur++;
          if (cur >= line.length) break;
          const ch = line.charCodeAt(cur);
          if (ch === 59 || ch === 38 || ch === 124 || ch === 41 || ch === 35) break; // ; & | ) #
          const tStart = cur;
          while (cur < line.length) {
            const c = line.charCodeAt(cur);
            if (c <= 32 || c === 59 || c === 38 || c === 124 || c === 41) break;
            cur++;
          }
          const tok = line.slice(tStart, cur);
          if (!tok) break;
          if (tok.startsWith("-")) {
            // If flag takes separate value (e.g. `--platform linux/amd64`), skip value token too
            if (tok === "--platform" || tok === "--policy" || tok === "--authfile") {
              while (cur < line.length && (line.charCodeAt(cur) === 32 || line.charCodeAt(cur) === 9)) cur++;
              while (cur < line.length && line.charCodeAt(cur) > 32) cur++;
            }
            continue;
          }
          // Found image reference token
          const cleaned = unquoteYaml(tok);
          if (!cleaned || cleaned.includes("$") || cleaned.includes("`")) break;
          if (!isPinnedContainerImage(cleaned)) return cleaned;
          break;
        }
      }
    }
    pos = idx + 6;
  }
  return null;
}

/**
 * Strictly O(N) scanner for printing `${{ secrets.* }}` via echo/printf/cat/print/console.log.
 */
function hasSecretEcho(text) {
  if (text.indexOf("secrets.") === -1 && text.indexOf("SECRETS.") === -1) {
    if (!/secrets\./i.test(text)) return false;
  }
  let pos = text.indexOf("${{");
  while (pos !== -1) {
    const end = text.indexOf("}}", pos + 3);
    if (end === -1) return false;
    const lastOpen = text.lastIndexOf("${{", end - 3);
    const start = lastOpen > pos ? lastOpen : pos;
    const inner = text.slice(start + 3, end).trim();
    if (inner.length <= 128 && SECRET_INNER_RE.test(inner)) {
      const winStart = Math.max(0, start - 175);
      const prevNl = text.lastIndexOf("\n", start - 1);
      const lhs = text.slice(Math.max(winStart, prevNl + 1), start);
      if (SECRET_ECHO_CMD_RE.test(lhs)) return true;
    }
    pos = text.indexOf("${{", end + 2);
  }
  return false;
}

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

function isPinnedContainerImage(imageRef) {
  const ref = String(imageRef || "").trim();
  if (!ref) return true;
  if (DIGEST64_RE.test(ref)) return true;
  return false;
}

function parseTriggers(tokens, idx, endIdx, inlineVal) {
  const triggers = new Set();
  const pushBranches = [];
  const trimmed = String(inlineVal || "").trim();
  if (trimmed) {
    const flow = parseFlowList(trimmed);
    if (flow) {
      for (let i = 0; i < flow.length; i++) triggers.add(flow[i].toLowerCase());
    } else if (trimmed.startsWith("{")) {
      const fMap = parseFlowMap(trimmed);
      if (fMap) {
        const keys = Object.keys(fMap);
        for (let i = 0; i < keys.length; i++) triggers.add(keys[i].toLowerCase());
      }
    } else {
      triggers.add(unquoteYaml(trimmed).toLowerCase());
    }
    return { triggers, pushBranches };
  }
  let baseIndent = null;
  let inPush = false;
  let pushIndent = -1;
  let inBranches = false;
  let branchesIndent = -1;
  for (let i = idx + 1; i < endIdx; i++) {
    const t = tokens[i];
    if (t.isBlank) continue;
    if (baseIndent === null) baseIndent = t.indent;
    if (t.indent === baseIndent && !t.trimmed.startsWith("-")) {
      const kv = parseKeyVal(t.trimmed);
      if (kv) {
        const k = kv.key.toLowerCase();
        triggers.add(k);
        inPush = k === "push";
        pushIndent = t.indent;
        inBranches = false;
      }
    } else if (inPush && t.indent > pushIndent) {
      const kv = parseKeyVal(t.trimmed);
      if (kv && kv.key === "branches") {
        inBranches = true;
        branchesIndent = t.indent;
        const flow = parseFlowList(kv.val);
        if (flow) {
          for (let b = 0; b < flow.length; b++) pushBranches.push(flow[b]);
        }
      } else if (inBranches && t.indent >= branchesIndent && t.trimmed.startsWith("-")) {
        pushBranches.push(unquoteYaml(t.trimmed.slice(1)));
      }
    }
  }
  return { triggers, pushBranches };
}

function parsePermissionsBlock(tokens, idx, endIdx, inlineVal) {
  const trimmed = String(inlineVal || "").trim();
  const perms = { present: true, raw: trimmed, writeAll: false, contentsWrite: false, scopes: {} };
  if (trimmed) {
    const lower = unquoteYaml(trimmed).toLowerCase();
    if (lower === "write-all") {
      perms.writeAll = true;
      return perms;
    }
    if (lower === "read-all") {
      return perms;
    }
    if (trimmed.startsWith("{")) {
      const fMap = parseFlowMap(trimmed) || {};
      const keys = Object.keys(fMap);
      for (let i = 0; i < keys.length; i++) {
        const k = keys[i];
        const lv = String(fMap[k]).toLowerCase();
        const lk = k.toLowerCase();
        perms.scopes[lk] = lv;
        if (lk === "contents" && lv === "write") perms.contentsWrite = true;
      }
      return perms;
    }
    return perms;
  }
  let hasChild = false;
  for (let i = idx + 1; i < endIdx; i++) {
    const t = tokens[i];
    if (t.isBlank) continue;
    const kv = parseKeyVal(t.trimmed);
    if (kv) {
      hasChild = true;
      const lv = unquoteYaml(kv.val).toLowerCase();
      const lk = kv.key.toLowerCase();
      perms.scopes[lk] = lv;
      if (lk === "contents" && lv === "write") perms.contentsWrite = true;
    }
  }
  if (!hasChild) perms.scopes = {};
  return perms;
}

function parseRunsOn(tokens, idx, endIdx, inlineVal) {
  const out = [];
  const trimmed = String(inlineVal || "").trim();
  if (trimmed) {
    const flow = parseFlowList(trimmed);
    if (flow) return flow;
    return [unquoteYaml(trimmed)];
  }
  for (let i = idx + 1; i < endIdx; i++) {
    const t = tokens[i];
    if (t.isBlank) continue;
    if (t.trimmed.startsWith("-")) {
      out.push(unquoteYaml(t.trimmed.slice(1)));
    } else {
      const kv = parseKeyVal(t.trimmed);
      if (kv && kv.key === "labels") {
        const flow = parseFlowList(kv.val);
        if (flow) {
          for (let f = 0; f < flow.length; f++) out.push(flow[f]);
        }
      }
    }
  }
  return out;
}

function parseNeeds(tokens, idx, endIdx, inlineVal) {
  const trimmed = String(inlineVal || "").trim();
  if (trimmed) {
    const flow = parseFlowList(trimmed);
    if (flow) return flow;
    return [unquoteYaml(trimmed)];
  }
  const out = [];
  for (let i = idx + 1; i < endIdx; i++) {
    const t = tokens[i];
    if (!t.isBlank && t.trimmed.startsWith("-")) {
      out.push(unquoteYaml(t.trimmed.slice(1)));
    }
  }
  return out;
}

function parseSteps(tokens, startIdx, endIdx, stepsKeyIndent, isComposite) {
  const steps = [];
  let stepItemIndent = null;
  let i = startIdx;
  while (i < endIdx) {
    const t = tokens[i];
    if (t.isBlank) {
      i++;
      continue;
    }
    if (t.trimmed.startsWith("-")) {
      if (stepItemIndent === null) stepItemIndent = t.indent;
      if (t.indent === stepItemIndent) {
        const step = {
          startIdx: i,
          startLine: t.lineNo,
          itemIndent: t.indent,
          id: "",
          name: "",
          ifExpr: "",
          uses: null,
          usesLine: t.lineNo,
          runLines: [],
          withMap: {},
          withIndent: -1,
          withLine: -1,
        };
        const afterDash = t.trimmed.slice(1).trim();
        const firstFieldIndent = t.indent + 2;
        let j = i + 1;
        while (j < endIdx) {
          const nt = tokens[j];
          if (!nt.isBlank && nt.indent < stepItemIndent) break;
          if (!nt.isBlank && nt.indent === stepItemIndent && nt.trimmed.startsWith("-")) break;
          j++;
        }
        step.endIdx = j;

        const processKeyVal = (kv, lineIdx, fieldIndent) => {
          const k = kv.key;
          if (k === "id") {
            step.id = unquoteYaml(kv.val);
          } else if (k === "name") {
            step.name = unquoteYaml(kv.val);
          } else if (k === "if") {
            step.ifExpr = unquoteYaml(kv.val);
          } else if (k === "uses") {
            step.uses = unquoteYaml(kv.val);
            step.usesLine = tokens[lineIdx].lineNo;
          } else if (k === "run") {
            if (isBlockScalarHeader(kv.val)) {
              const blk = readBlockScalar(tokens, lineIdx, fieldIndent);
              for (let b = 0; b < blk.body.length; b++) step.runLines.push(blk.body[b]);
              return blk.nextIdx - 1;
            }
            if (kv.val.trim()) {
              step.runLines.push({ lineNo: tokens[lineIdx].lineNo, text: unquoteYaml(kv.val), raw: tokens[lineIdx].raw });
            }
          } else if (k === "with") {
            step.withIndent = fieldIndent;
            step.withLine = tokens[lineIdx].lineNo;
            const inlineWith = parseFlowMap(kv.val);
            if (inlineWith) {
              const keys = Object.keys(inlineWith);
              for (let idxW = 0; idxW < keys.length; idxW++) {
                const wk = keys[idxW];
                const wv = inlineWith[wk];
                const uVal = unquoteYaml(wv);
                step.withMap[wk.toLowerCase()] = {
                  val: uVal,
                  rawVal: wv,
                  lineNo: tokens[lineIdx].lineNo,
                  lines: [{ lineNo: tokens[lineIdx].lineNo, text: uVal }],
                };
              }
            }
            const wEnd = findBlockEnd(tokens, lineIdx + 1, fieldIndent);
            const boundedEnd = Math.min(wEnd, j);
            let wBase = null;
            for (let w = lineIdx + 1; w < boundedEnd; w++) {
              const wt = tokens[w];
              if (wt.isBlank) continue;
              if (wBase === null) wBase = wt.indent;
              if (wt.indent !== wBase || wt.trimmed.startsWith("-")) continue;
              const wkv = parseKeyVal(wt.trimmed);
              if (wkv) {
                if (isBlockScalarHeader(wkv.val)) {
                  const blk = readBlockScalar(tokens, w, wBase);
                  const blkLines = [];
                  for (let b = 0; b < blk.body.length; b++) {
                    blkLines.push({ lineNo: blk.body[b].lineNo, text: blk.body[b].text });
                  }
                  step.withMap[wkv.key.toLowerCase()] = {
                    val: blkLines.map((x) => x.text).join("\n"),
                    rawVal: wkv.val,
                    lineNo: wt.lineNo,
                    lines: blkLines,
                  };
                  if (blk.nextIdx - 1 > w) w = Math.min(boundedEnd - 1, blk.nextIdx - 1);
                } else {
                  const uVal = unquoteYaml(wkv.val);
                  step.withMap[wkv.key.toLowerCase()] = {
                    val: uVal,
                    rawVal: wkv.val,
                    lineNo: wt.lineNo,
                    lines: [{ lineNo: wt.lineNo, text: uVal }],
                  };
                }
              }
            }
            return boundedEnd - 1;
          }
          return lineIdx;
        };

        let bodyIndent = firstFieldIndent;
        let scanStart = i + 1;
        if (afterDash) {
          const kv0 = parseKeyVal(afterDash);
          if (kv0) {
            const consumed = processKeyVal(kv0, i, t.indent + 2);
            if (consumed > i) scanStart = consumed + 1;
          }
        }
        let detectedBodyIndent = null;
        for (let k = scanStart; k < j; k++) {
          const kt = tokens[k];
          if (kt.isBlank) continue;
          if (detectedBodyIndent === null) {
            detectedBodyIndent = kt.indent;
            bodyIndent = detectedBodyIndent;
          }
          if (kt.indent !== bodyIndent || kt.trimmed.startsWith("-")) continue;
          const kv = parseKeyVal(kt.trimmed);
          if (kv) {
            const nextK = processKeyVal(kv, k, bodyIndent);
            if (nextK > k) k = nextK;
          }
        }
        steps.push(step);
        i = j;
        continue;
      }
    }
    if (!isComposite && t.indent <= stepsKeyIndent) break;
    i++;
  }
  return steps;
}

function scanActionRef(usesStr, lineNo, relPath, addFinding, policy, inventory, approvedOwnersSet) {
  const ref = String(usesStr || "").trim();
  if (!ref) return;
  if (ref.startsWith("./")) {
    inventory.actions.push({ ref, owner: "(local)", pinned: true, file: relPath, line: lineNo });
    return;
  }
  if (ref.startsWith("docker://")) {
    const img = ref.slice("docker://".length);
    const pinned = isPinnedContainerImage(img);
    inventory.actions.push({ ref, owner: extractRegistry(img), pinned, file: relPath, line: lineNo });
    if (!pinned) {
      addFinding({
        ruleId: "ZC-GHA-001",
        severity: policy.requireShaPinning ? "error" : "warning",
        category: "github-actions",
        cwe: "CWE-829",
        file: relPath,
        line: lineNo,
        title: "Unpinned Docker Action image",
        message: `Docker action '${ref}' is not pinned to an immutable @sha256 digest.`,
        remediation: "Pin to docker://<image>@sha256:<64-hex-digest> to prevent supply-chain tampering.",
      });
    }
    return;
  }
  const atIdx = ref.lastIndexOf("@");
  if (atIdx <= 0) {
    inventory.actions.push({ ref, owner: ref.split("/")[0].toLowerCase(), pinned: false, file: relPath, line: lineNo });
    addFinding({
      ruleId: "ZC-GHA-001",
      severity: policy.requireShaPinning ? "error" : "warning",
      category: "github-actions",
      cwe: "CWE-829",
      file: relPath,
      line: lineNo,
      title: "Action missing immutable SHA pin",
      message: `Action '${ref}' does not specify a 40-character commit SHA.`,
      remediation: "Pin to owner/repo@<40-char-commit-sha> # vX.Y.Z.",
    });
    return;
  }
  const namePart = ref.slice(0, atIdx);
  const tagPart = ref.slice(atIdx + 1);
  const slashIdx = namePart.indexOf("/");
  const owner = (slashIdx === -1 ? namePart : namePart.slice(0, slashIdx)).toLowerCase();
  const pinned = SHA40_RE.test(tagPart);
  inventory.actions.push({ ref, owner, pinned, file: relPath, line: lineNo });
  if (!pinned) {
    const isMutableBranch = MUTABLE_BRANCH_RE.test(tagPart);
    addFinding({
      ruleId: "ZC-GHA-001",
      severity: policy.requireShaPinning ? "error" : "warning",
      category: "github-actions",
      cwe: "CWE-829",
      file: relPath,
      line: lineNo,
      title: isMutableBranch
        ? "Unpinned third-party Action using mutable branch ref"
        : "Unpinned third-party Action mutable tag",
      message: isMutableBranch
        ? `Action '${ref}' tracks mutable branch '${tagPart}' instead of an immutable 40-character commit SHA.`
        : `Action '${ref}' uses mutable ref '${tagPart}' instead of a 40-character commit SHA.`,
      remediation: `Pin '${namePart}@<40-char-commit-sha> # ${tagPart}' (keep trailing '# ${tagPart}' comment for readability; mitigates tj-actions-class tag/branch hijacking).`,
    });
  }
  if (approvedOwnersSet && !approvedOwnersSet.has(owner)) {
    addFinding({
      ruleId: "ZC-GHA-001",
      severity: "warning",
      category: "github-actions",
      cwe: "CWE-829",
      file: relPath,
      line: lineNo,
      title: "Action owner outside org allowlist",
      message: `Action owner '${owner}' is not in approvedActionOwners policy.`,
      remediation: "Obtain security approval or replace with an approved action owner.",
    });
  }
  if (EOL_ACTION_RE.test(ref)) {
    addFinding({
      ruleId: "ZC-GHA-009",
      severity: "warning",
      category: "github-actions",
      cwe: "CWE-1104",
      file: relPath,
      line: lineNo,
      title: "Deprecated/EOL GitHub Action major version",
      message: `Action '${ref}' uses an end-of-life major version with deprecated Node runtime or known risks.`,
      remediation: "Upgrade to the current supported major version and pin by 40-char commit SHA.",
    });
  }
}

function scanStepsSecurity(steps, ctx) {
  const {
    relPath,
    addFinding,
    policy,
    inventory,
    isPrTarget,
    isIssueComment,
    isWorkflowRun,
    isUntrustedTrigger,
    hasWriteAll,
    hasElevatedWrite,
    hasJobAuthGuard,
    approvedOwnersSet,
    approvedRegsSet,
  } = ctx;
  let hasCacheOrDownload = false;
  let cacheLine = 0;
  let hasRunAfterCache = false;
  let runAfterLine = 0;
  let sawSlashDispatch = false;
  let slashDispatchWarned = false;
  let unauthCommentFlagged = false;

  const isPrivilegedTrigger = isPrTarget || isIssueComment || isWorkflowRun;

  for (let sIdx = 0; sIdx < steps.length; sIdx++) {
    const step = steps[sIdx];
    const stepHasAuthGuard = hasJobAuthGuard || hasActorAuthGuard(step.ifExpr);

    // ZC-GHA-013 (Case A): Step executing after slash-command-dispatch without outputs.dispatched/actor guard (gemini-cli#30778)
    if (sawSlashDispatch && !slashDispatchWarned && !stepHasAuthGuard) {
      slashDispatchWarned = true;
      addFinding({
        ruleId: "ZC-GHA-013",
        severity: "error",
        category: "github-actions",
        cwe: "CWE-863",
        file: relPath,
        line: step.startLine,
        title: "Unauthenticated step after slash-command-dispatch",
        message:
          "slash-command-dispatch exits 0 when the commenter lacks write permission; subsequent step runs without guarding 'steps.<id>.outputs.dispatched' or 'author_association'.",
        remediation:
          "Add 'if: steps.<dispatch-id>.outputs.dispatched == \"true\"' (or restrict job 'if:' via github.event.comment.author_association).",
      });
    }

    if (step.uses) {
      scanActionRef(step.uses, step.usesLine, relPath, addFinding, policy, inventory, approvedOwnersSet);
      const lowerUses = step.uses.toLowerCase();
      if (SLASH_DISPATCH_RE.test(lowerUses)) {
        sawSlashDispatch = true;
      }
      if (lowerUses.startsWith("actions/checkout@")) {
        const pc = step.withMap["persist-credentials"];
        const isDisabled = pc && pc.val.toLowerCase() === "false";
        if (!isDisabled) {
          addFinding({
            ruleId: "ZC-GHA-006",
            severity: isPrTarget || hasWriteAll ? "error" : "warning",
            category: "github-actions",
            cwe: "CWE-522",
            file: relPath,
            line: step.usesLine,
            title: "actions/checkout persists GITHUB_TOKEN credentials",
            message: `Step '${step.name || step.uses}' does not set 'persist-credentials: false'.`,
            remediation: "Add 'with: persist-credentials: false' unless a later step explicitly pushes to Git.",
          });
        }
        const refEntry = step.withMap.ref;
        const repoEntry = step.withMap.repository;
        const refVal = refEntry ? refEntry.val : "";
        const repoVal = repoEntry ? repoEntry.val : "";
        if (isPrTarget && ((refVal && hasUntrustedHeadRef(refVal)) || (repoVal && hasUntrustedHeadRepo(repoVal)))) {
          addFinding({
            ruleId: "ZC-GHA-002",
            severity: "error",
            category: "github-actions",
            cwe: "CWE-94",
            file: relPath,
            line: (refVal && hasUntrustedHeadRef(refVal) ? refEntry.lineNo : repoEntry.lineNo) || step.usesLine,
            title: "pull_request_target checks out untrusted PR head",
            message: "Workflow combines privileged 'pull_request_target' trigger with untrusted PR head/fork checkout (pwn request).",
            remediation: "Use 'pull_request' with read-only permissions, or never checkout/execute untrusted head refs or fork repositories under 'pull_request_target'.",
          });
        } else if (isIssueComment && !stepHasAuthGuard && refVal && hasUntrustedHeadRef(refVal)) {
          addFinding({
            ruleId: "ZC-GHA-002",
            severity: "error",
            category: "github-actions",
            cwe: "CWE-94",
            file: relPath,
            line: refEntry.lineNo || step.usesLine,
            title: "issue_comment checks out untrusted PR head without actor gate",
            message: "Workflow triggers on 'issue_comment' and checks out untrusted PR head code without restricting commenter author_association.",
            remediation: "Guard the job with github.event.comment.author_association (OWNER/MEMBER/COLLABORATOR) and minimize GITHUB_TOKEN permissions.",
          });
        }
      }

      // ZC-GHA-003 inside actions/github-script with.script
      if (lowerUses.startsWith("actions/github-script@") && step.withMap.script) {
        const scriptLines = step.withMap.script.lines || [{ lineNo: step.withMap.script.lineNo, text: step.withMap.script.val }];
        for (let sl = 0; sl < scriptLines.length; sl++) {
          const hit = findUntrustedExpr(scriptLines[sl].text);
          if (hit) {
            addFinding({
              ruleId: "ZC-GHA-003",
              severity: "error",
              category: "github-actions",
              cwe: "CWE-78",
              file: relPath,
              line: scriptLines[sl].lineNo,
              title: "Untrusted expression interpolated in github-script",
              message: `Expression '${hit.full}' is interpolated directly into JavaScript source inside actions/github-script (code injection risk).`,
              remediation: "Read PR/issue fields from 'context.payload' or pass them via step 'env:' and read 'process.env.*'.",
            });
            break;
          }
        }
      }

      // ZC-GHA-014 & ZC-GHA-013 for AI-Reviewer / Coding-Agent Actions
      if (AI_ACTION_RE.test(lowerUses)) {
        if (isIssueComment && !stepHasAuthGuard && !unauthCommentFlagged) {
          unauthCommentFlagged = true;
          addFinding({
            ruleId: "ZC-GHA-013",
            severity: "error",
            category: "github-actions",
            cwe: "CWE-863",
            file: relPath,
            line: step.usesLine,
            title: "Unauthenticated issue_comment triggers AI-reviewer action",
            message: `Step '${step.uses}' runs on 'issue_comment' without verifying commenter authorization (author_association / permission gate).`,
            remediation: "Restrict job 'if:' to OWNER/MEMBER/COLLABORATOR via github.event.comment.author_association and enforce read-only permissions.",
          });
        }
        // Check unsafe permission-bypass inputs in AI Action `with:`
        const dsp = step.withMap["dangerously_skip_permissions"] || step.withMap["dangerously-skip-permissions"];
        if (dsp && dsp.val.toLowerCase() === "true") {
          addFinding({
            ruleId: "ZC-GHA-014",
            severity: isUntrustedTrigger || hasElevatedWrite ? "error" : "warning",
            category: "github-actions",
            cwe: "CWE-77",
            file: relPath,
            line: dsp.lineNo,
            title: "AI coding agent disables permission/sandbox checks in CI",
            message: `Action '${step.uses}' enables 'dangerously_skip_permissions: true' in CI.`,
            remediation: "Disable permission bypass flags and enforce an explicit read-only tool allowlist.",
          });
        }
        const withKeys = Object.keys(step.withMap);
        for (let wk = 0; wk < withKeys.length; wk++) {
          const entry = step.withMap[withKeys[wk]];
          if (entry && UNSAFE_AI_FLAG_RE.test(entry.val)) {
            addFinding({
              ruleId: "ZC-GHA-014",
              severity: isUntrustedTrigger || hasElevatedWrite ? "error" : "warning",
              category: "github-actions",
              cwe: "CWE-77",
              file: relPath,
              line: entry.lineNo,
              title: "AI coding agent passes autonomous sandbox-bypass flag in CI",
              message: `Action '${step.uses}' input '${withKeys[wk]}' disables approval/sandbox guards (--dangerously-skip-permissions / --yolo).`,
              remediation: "Remove sandbox-bypass flags and pin an explicit minimal tool allowlist.",
            });
          }
        }
        // Check untrusted PR/issue/comment prompt injection into privileged AI Action prompts
        if (isPrivilegedTrigger || hasElevatedWrite) {
          for (let pk = 0; pk < AI_PROMPT_KEYS.length; pk++) {
            const pEntry = step.withMap[AI_PROMPT_KEYS[pk]];
            if (!pEntry) continue;
            const pLines = pEntry.lines || [{ lineNo: pEntry.lineNo, text: pEntry.val }];
            for (let pl = 0; pl < pLines.length; pl++) {
              const pHit = findUntrustedExpr(pLines[pl].text);
              if (pHit) {
                addFinding({
                  ruleId: "ZC-GHA-014",
                  severity: "error",
                  category: "github-actions",
                  cwe: "CWE-94",
                  file: relPath,
                  line: pLines[pl].lineNo,
                  title: "Untrusted PR/comment input interpolated into AI-reviewer prompt",
                  message: `Untrusted expression '${pHit.full}' is interpolated into AI action input '${AI_PROMPT_KEYS[pk]}' under privileged/write workflow context (indirect prompt injection risk).`,
                  remediation: "Run AI review in a read-only ('permissions: { contents: read }') job with zero write secrets and isolate untrusted PR/comment data via delimited env variables.",
                });
                break;
              }
            }
          }
        }
      }

      if (
        (isPrTarget || isWorkflowRun) &&
        (lowerUses.startsWith("actions/cache@") || lowerUses.startsWith("actions/download-artifact@"))
      ) {
        hasCacheOrDownload = true;
        cacheLine = step.usesLine;
      }
    }

    const joinedRunLines = joinShellContinuations(step.runLines);
    for (let rIdx = 0; rIdx < joinedRunLines.length; rIdx++) {
      const rl = joinedRunLines[rIdx];
      if (hasCacheOrDownload && !hasRunAfterCache) {
        hasRunAfterCache = true;
        runAfterLine = rl.lineNo;
      }
      const txt = rl.text;
      // Fast pre-guards keep 20 MB run lines strictly O(N) with near-zero overhead
      if (txt.indexOf("${{") !== -1) {
        // ZC-GHA-003: CWE-78 script injection (including compound expressions `a || b`, `format(...)`)
        const untrusted = findUntrustedExpr(txt);
        if (untrusted) {
          addFinding({
            ruleId: "ZC-GHA-003",
            severity: "error",
            category: "github-actions",
            cwe: "CWE-78",
            file: relPath,
            line: rl.lineNo,
            title: "Untrusted expression interpolated in run script",
            message: `Expression '${untrusted.full}' is directly interpolated into shell execution (command injection risk).`,
            remediation: "Bind the expression to a step 'env:' variable and reference it double-quoted as \"$VAR\" in shell.",
          });
        }
        // ZC-GHA-005: echoing secret expression
        if (hasSecretEcho(txt)) {
          addFinding({
            ruleId: "ZC-GHA-005",
            severity: "error",
            category: "github-actions",
            cwe: "CWE-532",
            file: relPath,
            line: rl.lineNo,
            title: "Secret expression printed in shell output",
            message: `Run command prints a secret expression (${maskSecretValue("secret")}).`,
            remediation: "Never echo/print secrets; pass secrets only via env variables to trusted commands.",
          });
        }
      }
      // ZC-GHA-002: `gh pr checkout` or `git fetch ... pull/.../head|merge` under pull_request_target or unguarded issue_comment
      if (
        (isPrTarget || (isIssueComment && !stepHasAuthGuard)) &&
        (GH_PR_CHECKOUT_RE.test(txt) || GIT_FETCH_PR_RE.test(txt))
      ) {
        addFinding({
          ruleId: "ZC-GHA-002",
          severity: "error",
          category: "github-actions",
          cwe: "CWE-94",
          file: relPath,
          line: rl.lineNo,
          title: isPrTarget
            ? "pull_request_target checks out untrusted PR head via shell"
            : "issue_comment checks out untrusted PR head via shell without actor gate",
          message:
            "Shell command fetches or checks out untrusted pull request code under a privileged workflow trigger (pwn request).",
          remediation:
            "Never execute checked-out PR code under pull_request_target; for issue_comment, restrict author_association and isolate untrusted code in a read-only job.",
        });
      }
      // ZC-GHA-008: unpinned `docker pull` / `podman pull` inside run: (closes zizmor#738)
      const pulledImg = findUnpinnedDockerPull(txt);
      if (pulledImg) {
        const reg = extractRegistry(pulledImg);
        inventory.images.push({ image: pulledImg, registry: reg, pinned: false, file: relPath, line: rl.lineNo, source: "gha-run" });
        addFinding({
          ruleId: "ZC-GHA-008",
          severity: "warning",
          category: "github-actions",
          cwe: "CWE-829",
          file: relPath,
          line: rl.lineNo,
          title: "Unpinned container image in docker pull",
          message: `Shell step pulls mutable container image '${pulledImg}' without an immutable @sha256 digest.`,
          remediation: "Pin the image reference with '@sha256:<64-hex-digest>' before pulling in CI.",
        });
        if (approvedRegsSet && !approvedRegsSet.has(reg)) {
          addFinding({
            ruleId: "ZC-GHA-008",
            severity: "warning",
            category: "github-actions",
            cwe: "CWE-829",
            file: relPath,
            line: rl.lineNo,
            title: "Container registry outside org allowlist",
            message: `Registry '${reg}' is not in approvedRegistries policy.`,
            remediation: "Mirror the image into an approved registry or update policy.",
          });
        }
      }
      // ZC-GHA-009: deprecated workflow commands
      if (txt.indexOf("::") !== -1 && DEPRECATED_CMD_RE.test(txt)) {
        addFinding({
          ruleId: "ZC-GHA-009",
          severity: "warning",
          category: "github-actions",
          cwe: "CWE-74",
          file: relPath,
          line: rl.lineNo,
          title: "Deprecated workflow command used",
          message: "Deprecated ::set-output/::save-state/::add-path/::set-env command detected.",
          remediation: "Use environment files ($GITHUB_OUTPUT, $GITHUB_STATE, $GITHUB_PATH, $GITHUB_ENV).",
        });
      }
      // ZC-GHA-010: curl/wget piped to shell (incl. multiline continuations, sudo -E, python3, bash <(curl), eval $(curl), irm|iex)
      if (hasPipeToShell(txt)) {
        addFinding({
          ruleId: "ZC-GHA-010",
          severity: "error",
          category: "github-actions",
          cwe: "CWE-494",
          file: relPath,
          line: rl.lineNo,
          title: "Remote script piped directly to shell",
          message: "Remote script output is executed directly via pipe, process substitution, eval, or iex without integrity verification.",
          remediation: "Download to a file, verify SHA-256 checksum or cosign/GPG signature, then execute.",
        });
      }
      // ZC-GHA-014: unsafe AI coding agent CLI bypass flags (`--dangerously-skip-permissions`, `--yolo`, etc.)
      if (UNSAFE_AI_FLAG_RE.test(txt)) {
        addFinding({
          ruleId: "ZC-GHA-014",
          severity: isUntrustedTrigger || hasElevatedWrite ? "error" : "warning",
          category: "github-actions",
          cwe: "CWE-77",
          file: relPath,
          line: rl.lineNo,
          title: "AI coding agent executed with sandbox/permission bypass flag",
          message: "Shell step invokes an AI coding/review agent with '--dangerously-skip-permissions' or '--yolo' in CI.",
          remediation: "Remove autonomous permission-bypass flags, restrict tool allowlists, and isolate AI review jobs with read-only permissions.",
        });
      }
      // ZC-GHA-013: unauthenticated issue_comment triggering AI coding CLI directly
      if (isIssueComment && !stepHasAuthGuard && !unauthCommentFlagged && AI_CLI_RE.test(txt)) {
        unauthCommentFlagged = true;
        addFinding({
          ruleId: "ZC-GHA-013",
          severity: "error",
          category: "github-actions",
          cwe: "CWE-863",
          file: relPath,
          line: rl.lineNo,
          title: "Unauthenticated issue_comment invokes AI coding CLI",
          message: "AI reviewer/coding CLI runs on 'issue_comment' without checking commenter author_association.",
          remediation: "Require OWNER/MEMBER/COLLABORATOR author_association in job 'if:' and run with read-only permissions.",
        });
      }
    }
  }

  if ((isPrTarget || isWorkflowRun) && hasCacheOrDownload && hasRunAfterCache) {
    addFinding({
      ruleId: "ZC-GHA-011",
      severity: "warning",
      category: "github-actions",
      cwe: "CWE-829",
      file: relPath,
      line: cacheLine || runAfterLine,
      title: isWorkflowRun
        ? "Potential artifact/cache poisoning under workflow_run"
        : "Potential cache/artifact poisoning under pull_request_target",
      message: isWorkflowRun
        ? "Privileged 'workflow_run' job downloads untrusted workflow artifact/cache before running shell commands."
        : "Privileged 'pull_request_target' job restores cache/artifact before running shell commands.",
      remediation: "Separate untrusted build jobs from privileged jobs and validate artifact contents/digests before execution.",
    });
  }
}

function scanWorkflowTokens(tokens, relPath, kind, policy, pushFinding, inventory) {
  const isComposite = kind === "gha_action";
  const approvedOwnersSet =
    policy && policy._approvedActionOwnersSet
      ? policy._approvedActionOwnersSet
      : policy && policy.approvedActionOwners && policy.approvedActionOwners.length > 0
      ? new Set(policy.approvedActionOwners)
      : null;
  const approvedRegsSet =
    policy && policy._approvedRegistriesSet
      ? policy._approvedRegistriesSet
      : policy && policy.approvedRegistries && policy.approvedRegistries.length > 0
      ? new Set(policy.approvedRegistries)
      : null;

  const topPerms = { found: false, writeAll: false, contentsWrite: false, anyWrite: false, scopes: {} };
  let hasConcurrency = false;
  let triggers = new Set();
  let pushBranches = [];
  let jobsStart = -1;
  let jobsEnd = -1;

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.isBlank || t.indent !== 0 || t.trimmed.startsWith("-")) continue;
    const kv = parseKeyVal(t.trimmed);
    if (!kv) continue;
    const endIdx = findBlockEnd(tokens, i + 1, 0);
    if (kv.key === "on") {
      const tr = parseTriggers(tokens, i, endIdx, kv.val);
      triggers = tr.triggers;
      pushBranches = tr.pushBranches;
    } else if (kv.key === "permissions") {
      const p = parsePermissionsBlock(tokens, i, endIdx, kv.val);
      topPerms.found = true;
      topPerms.writeAll = p.writeAll;
      topPerms.contentsWrite = p.contentsWrite;
      topPerms.scopes = p.scopes;
      topPerms.anyWrite = hasAnyWriteScope(p);
      if (p.writeAll) {
        pushFinding({
          ruleId: "ZC-GHA-004",
          severity: "error",
          category: "github-actions",
          cwe: "CWE-250",
          file: relPath,
          line: t.lineNo,
          title: "Workflow grants 'permissions: write-all'",
          message: "Top-level GITHUB_TOKEN requests full write access across all scopes.",
          remediation: "Set least-privilege 'permissions: { contents: read }' and elevate per job only when needed.",
        });
      }
    } else if (kv.key === "concurrency") {
      hasConcurrency = true;
    } else if (kv.key === "jobs") {
      jobsStart = i + 1;
      jobsEnd = endIdx;
    } else if (isComposite && kv.key === "runs") {
      for (let r = i + 1; r < endIdx; r++) {
        const rt = tokens[r];
        if (rt.isBlank) continue;
        const rkv = parseKeyVal(rt.trimmed);
        if (rkv && rkv.key === "steps") {
          const stepsEnd = findBlockEnd(tokens, r + 1, rt.indent);
          const steps = parseSteps(tokens, r + 1, stepsEnd, rt.indent, true);
          scanStepsSecurity(steps, {
            relPath,
            addFinding: pushFinding,
            policy,
            inventory,
            isPrTarget: false,
            isIssueComment: false,
            isWorkflowRun: false,
            isUntrustedTrigger: false,
            hasWriteAll: false,
            hasElevatedWrite: false,
            hasJobAuthGuard: false,
            approvedOwnersSet,
            approvedRegsSet,
          });
          break;
        }
      }
    }
    // O(N) jump past entire parsed top-level block!
    if (endIdx > i + 1) i = endIdx - 1;
  }

  const dagJobs = [];
  const isPrTarget = triggers.has("pull_request_target");
  const isIssueComment =
    triggers.has("issue_comment") || triggers.has("discussion_comment") || triggers.has("pull_request_review_comment");
  const isWorkflowRun = triggers.has("workflow_run");
  const isUntrustedTrigger =
    triggers.has("pull_request") ||
    isPrTarget ||
    isIssueComment ||
    isWorkflowRun ||
    triggers.has("fork");

  if (!isComposite && jobsStart !== -1) {
    let jobIndent = null;
    for (let i = jobsStart; i < jobsEnd; i++) {
      const t = tokens[i];
      if (t.isBlank) continue;
      if (jobIndent === null) jobIndent = t.indent;
      if (t.indent !== jobIndent || t.trimmed.startsWith("-")) continue;
      const kv = parseKeyVal(t.trimmed);
      if (!kv) continue;
      const jobId = kv.key;
      const jEnd = Math.min(findBlockEnd(tokens, i + 1, jobIndent), jobsEnd);
      const jobInfo = {
        id: jobId,
        name: jobId,
        ifExpr: "",
        line: t.lineNo,
        needs: [],
        runsOn: [],
        hasPermissions: false,
        writeAll: false,
        contentsWrite: false,
        anyWrite: false,
        usesReusable: null,
        stepCount: 0,
        steps: [],
        file: relPath,
      };
      let fieldIndent = null;
      for (let j = i + 1; j < jEnd; j++) {
        const jt = tokens[j];
        if (jt.isBlank) continue;
        if (fieldIndent === null) fieldIndent = jt.indent;
        if (jt.indent !== fieldIndent || jt.trimmed.startsWith("-")) continue;
        const jkv = parseKeyVal(jt.trimmed);
        if (!jkv) continue;
        const fEnd = Math.min(findBlockEnd(tokens, j + 1, fieldIndent), jEnd);
        if (jkv.key === "name") {
          jobInfo.name = unquoteYaml(jkv.val);
        } else if (jkv.key === "if") {
          jobInfo.ifExpr = unquoteYaml(jkv.val);
        } else if (jkv.key === "needs") {
          jobInfo.needs = parseNeeds(tokens, j, fEnd, jkv.val);
        } else if (jkv.key === "runs-on") {
          jobInfo.runsOn = parseRunsOn(tokens, j, fEnd, jkv.val);
          if (isUntrustedTrigger && jobInfo.runsOn.some((r) => r.toLowerCase().includes("self-hosted"))) {
            pushFinding({
              ruleId: "ZC-GHA-007",
              severity: "error",
              category: "github-actions",
              cwe: "CWE-269",
              file: relPath,
              line: jt.lineNo,
              title: "Self-hosted runner exposed to untrusted trigger",
              message: `Job '${jobId}' uses a self-hosted runner on a pull_request/fork/comment-triggered workflow.`,
              remediation: "Use ephemeral GitHub-hosted runners for untrusted triggers, or isolate ephemeral self-hosted runners.",
            });
          }
        } else if (jkv.key === "permissions") {
          const jp = parsePermissionsBlock(tokens, j, fEnd, jkv.val);
          jobInfo.hasPermissions = true;
          jobInfo.writeAll = jp.writeAll;
          jobInfo.contentsWrite = jp.contentsWrite;
          jobInfo.anyWrite = hasAnyWriteScope(jp);
          if (jp.writeAll) {
            pushFinding({
              ruleId: "ZC-GHA-004",
              severity: "error",
              category: "github-actions",
              cwe: "CWE-250",
              file: relPath,
              line: jt.lineNo,
              title: "Job grants 'permissions: write-all'",
              message: `Job '${jobId}' requests full write access across all GITHUB_TOKEN scopes.`,
              remediation: "Restrict job permissions to the minimal required scopes (e.g. contents: read).",
            });
          }
        } else if (jkv.key === "uses") {
          jobInfo.usesReusable = unquoteYaml(jkv.val);
          scanActionRef(jobInfo.usesReusable, jt.lineNo, relPath, pushFinding, policy, inventory, approvedOwnersSet);
        } else if (jkv.key === "secrets" && unquoteYaml(jkv.val).toLowerCase() === "inherit") {
          pushFinding({
            ruleId: "ZC-GHA-005",
            severity: "error",
            category: "github-actions",
            cwe: "CWE-200",
            file: relPath,
            line: jt.lineNo,
            title: "Reusable workflow uses 'secrets: inherit'",
            message: `Job '${jobId}' forwards every repository/org secret to a reusable workflow.`,
            remediation: "Pass only the exact required secrets explicitly under 'secrets:'.",
          });
        } else if (jkv.key === "container" || jkv.key === "services") {
          const inlineImg = jkv.key === "container" ? unquoteYaml(jkv.val) : "";
          const candidates = [];
          if (inlineImg) candidates.push({ image: inlineImg, lineNo: jt.lineNo });
          for (let c = j + 1; c < fEnd; c++) {
            const ct = tokens[c];
            if (ct.isBlank) continue;
            const ckv = parseKeyVal(ct.trimmed);
            if (ckv && ckv.key === "image" && ckv.val.trim()) {
              candidates.push({ image: unquoteYaml(ckv.val), lineNo: ct.lineNo });
            }
          }
          for (let ci = 0; ci < candidates.length; ci++) {
            const cand = candidates[ci];
            const pinned = isPinnedContainerImage(cand.image);
            const reg = extractRegistry(cand.image);
            inventory.images.push({ image: cand.image, registry: reg, pinned, file: relPath, line: cand.lineNo, source: "gha" });
            if (!pinned) {
              pushFinding({
                ruleId: "ZC-GHA-008",
                severity: "warning",
                category: "github-actions",
                cwe: "CWE-829",
                file: relPath,
                line: cand.lineNo,
                title: "Unpinned CI container image",
                message: `Container image '${cand.image}' in job '${jobId}' lacks an immutable @sha256 digest.`,
                remediation: "Pin the container image with '@sha256:<64-hex-digest>'.",
              });
            }
            if (approvedRegsSet && !approvedRegsSet.has(reg)) {
              pushFinding({
                ruleId: "ZC-GHA-008",
                severity: "warning",
                category: "github-actions",
                cwe: "CWE-829",
                file: relPath,
                line: cand.lineNo,
                title: "Container registry outside org allowlist",
                message: `Registry '${reg}' is not in approvedRegistries policy.`,
                remediation: "Mirror the image into an approved registry or update policy.",
              });
            }
          }
        } else if (jkv.key === "steps") {
          jobInfo.steps = parseSteps(tokens, j + 1, fEnd, fieldIndent, false);
          jobInfo.stepCount = jobInfo.steps.length;
        }
        // O(N) jump past field block!
        if (fEnd > j + 1) j = fEnd - 1;
      }

      if (!topPerms.found && !jobInfo.hasPermissions) {
        pushFinding({
          ruleId: "ZC-GHA-004",
          severity: "warning",
          category: "github-actions",
          cwe: "CWE-250",
          file: relPath,
          line: jobInfo.line,
          title: "Missing explicit GITHUB_TOKEN permissions",
          message: `Job '${jobId}' has neither top-level nor job-level 'permissions:' block.`,
          remediation: "Add top-level 'permissions: { contents: read }' (or 'permissions: {}' for zero scopes).",
        });
      }

      const effectiveWriteAll = jobInfo.hasPermissions ? jobInfo.writeAll : topPerms.writeAll;
      const effectiveAnyWrite = jobInfo.hasPermissions
        ? jobInfo.anyWrite
        : topPerms.found
        ? topPerms.anyWrite
        : true; // Missing permissions block may inherit default write token on older repos
      const hasJobAuthGuard = hasActorAuthGuard(jobInfo.ifExpr);

      // ZC-GHA-013 (Case B): Privileged issue_comment job with write permissions and no job-level actor guard
      // (Skip if the job uses slash-command-dispatch, which is audited per-step in Case A.)
      const usesSlashDispatch = jobInfo.steps.some((st) => st.uses && SLASH_DISPATCH_RE.test(st.uses));
      if (isIssueComment && !hasJobAuthGuard && !usesSlashDispatch && effectiveAnyWrite && (topPerms.found || jobInfo.hasPermissions)) {
        const allStepsGuarded =
          jobInfo.steps.length > 0 && jobInfo.steps.every((st) => hasActorAuthGuard(st.ifExpr));
        if (!allStepsGuarded) {
          pushFinding({
            ruleId: "ZC-GHA-013",
            severity: "error",
            category: "github-actions",
            cwe: "CWE-863",
            file: relPath,
            line: jobInfo.line,
            title: "Unauthenticated issue_comment job runs with write permissions",
            message: `Job '${jobId}' triggers on '${Array.from(triggers).join(",")}' with write GITHUB_TOKEN permissions and no actor authorization guard in 'if:'.`,
            remediation:
              "Add a job-level 'if:' checking github.event.comment.author_association (OWNER/MEMBER/COLLABORATOR) or drop write permissions.",
          });
        }
      }

      scanStepsSecurity(jobInfo.steps, {
        relPath,
        addFinding: pushFinding,
        policy,
        inventory,
        isPrTarget,
        isIssueComment,
        isWorkflowRun,
        isUntrustedTrigger,
        hasWriteAll: effectiveWriteAll,
        hasElevatedWrite: effectiveAnyWrite,
        hasJobAuthGuard,
        approvedOwnersSet,
        approvedRegsSet,
      });

      dagJobs.push({
        id: jobInfo.id,
        name: jobInfo.name,
        file: relPath,
        line: jobInfo.line,
        needs: jobInfo.needs,
        runsOn: jobInfo.runsOn,
        stepCount: jobInfo.stepCount,
        hasPermissions: topPerms.found || jobInfo.hasPermissions,
        writeAll: effectiveWriteAll,
        usesReusable: jobInfo.usesReusable,
      });

      // O(N) jump past entire job block!
      if (jEnd > i + 1) i = jEnd - 1;
    }

    const deployLike = dagJobs.some((j) =>
      /(?:deploy|release|publish)/i.test(j.id + " " + j.name + " " + (j.usesReusable || ""))
    );
    const pushDefaultWrite =
      triggers.has("push") &&
      (pushBranches.length === 0 || pushBranches.some((b) => b === "main" || b === "master")) &&
      (topPerms.contentsWrite || topPerms.writeAll || dagJobs.some((j) => j.contentsWrite || j.writeAll));
    if (!hasConcurrency && (deployLike || pushDefaultWrite)) {
      pushFinding({
        ruleId: "ZC-GHA-012",
        severity: "info",
        category: "github-actions",
        cwe: "CWE-362",
        file: relPath,
        line: 1,
        title: "Missing concurrency guard on deploy/release workflow",
        message: "Workflow appears to deploy/release or push with contents:write without a 'concurrency:' group.",
        remediation: "Add a 'concurrency:' group to prevent overlapping deployments.",
      });
    }
  }
  return { dagJobs, triggers: Array.from(triggers) };
}

function scanWorkflow(content, relPath, kind, policy, pushFinding, inventory) {
  const tokens = tokenizeLines(content);
  return scanWorkflowTokens(tokens, relPath, kind, policy, pushFinding, inventory);
}

module.exports = {
  scanWorkflow,
  scanWorkflowTokens,
  findUntrustedExpr,
  hasUntrustedHeadRef,
  hasUntrustedHeadRepo,
  findUnpinnedDockerPull,
  SHA40_RE,
  DIGEST64_RE,
};
