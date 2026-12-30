"use strict";

/**
 * GitHub Actions static security rules (`ZC-GHA-001` .. `ZC-GHA-012`) + workflow DAG builder.
 * Pure JS, zero deps, zero network egress.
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

const SHA40_RE = /^[0-9a-f]{40}$/i;
const DIGEST64_RE = /@sha256:[0-9a-f]{64}$/i;

const UNTRUSTED_EXPR_RE =
  /\$\{\{\s*(github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label))|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|head_commit\.message|commits\[[^\]]+\]\.message|pages\[[^\]]+\]\.page_name)|github\.head_ref)\s*\}\}/gi;

const HEAD_REF_RE =
  /(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|refs\/pull\/\$\{\{[^}]+\}\}\/(?:head|merge))/i;

const PIPE_SHELL_RE = /\b(?:curl|wget)\b[^\n|]{1,240}\|\s*(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:sh|bash|zsh|ash|dash)\b/i;

const SECRET_ECHO_RE = /\b(?:echo|printf|cat|print|console\.log)\b[^\n]{0,160}\$\{\{\s*secrets\.[A-Za-z0-9_.-]+\s*\}\}/i;

const DEPRECATED_CMD_RE = /::(?:set-output|save-state|add-path|set-env)\s/i;

const EOL_ACTION_RE =
  /^(?:actions\/checkout@v[12](?:\.|$)|actions\/upload-artifact@v[123](?:\.|$)|actions\/download-artifact@v[123](?:\.|$))/i;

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
      flow.forEach((x) => triggers.add(x.toLowerCase()));
    } else if (trimmed.startsWith("{")) {
      const fMap = parseFlowMap(trimmed);
      if (fMap) Object.keys(fMap).forEach((k) => triggers.add(k.toLowerCase()));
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
        if (flow) flow.forEach((b) => pushBranches.push(b));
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
      for (const [k, v] of Object.entries(fMap)) {
        const lv = String(v).toLowerCase();
        perms.scopes[k.toLowerCase()] = lv;
        if (k.toLowerCase() === "contents" && lv === "write") perms.contentsWrite = true;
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
      perms.scopes[kv.key.toLowerCase()] = lv;
      if (kv.key.toLowerCase() === "contents" && lv === "write") perms.contentsWrite = true;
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
        if (flow) out.push(...flow);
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
          name: "",
          uses: null,
          usesLine: t.lineNo,
          runLines: [],
          withMap: {},
          withIndent: -1,
          withLine: -1,
        };
        const afterDash = t.trimmed.slice(1).trim();
        const firstFieldIndent = t.indent + 2;
        // Scan until next step at same indent or endIdx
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
          if (k === "name") {
            step.name = unquoteYaml(kv.val);
          } else if (k === "uses") {
            step.uses = unquoteYaml(kv.val);
            step.usesLine = tokens[lineIdx].lineNo;
          } else if (k === "run") {
            if (isBlockScalarHeader(kv.val)) {
              const blk = readBlockScalar(tokens, lineIdx, fieldIndent);
              step.runLines.push(...blk.body);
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
              for (const [wk, wv] of Object.entries(inlineWith)) {
                step.withMap[wk.toLowerCase()] = {
                  val: unquoteYaml(wv),
                  rawVal: wv,
                  lineNo: tokens[lineIdx].lineNo,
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
                step.withMap[wkv.key.toLowerCase()] = {
                  val: unquoteYaml(wkv.val),
                  rawVal: wkv.val,
                  lineNo: wt.lineNo,
                };
              }
            }
          }
          return lineIdx;
        };

        let bodyIndent = firstFieldIndent;
        if (afterDash) {
          const kv0 = parseKeyVal(afterDash);
          if (kv0) {
            const consumed = processKeyVal(kv0, i, t.indent + 2);
            if (consumed > i) i = consumed;
          }
        }
        let detectedBodyIndent = null;
        for (let k = i + 1; k < j; k++) {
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

function scanActionRef(usesStr, lineNo, relPath, addFinding, policy, inventory) {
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
  const owner = (namePart.split("/")[0] || "").toLowerCase();
  const pinned = SHA40_RE.test(tagPart);
  inventory.actions.push({ ref, owner, pinned, file: relPath, line: lineNo });
  if (!pinned) {
    addFinding({
      ruleId: "ZC-GHA-001",
      severity: policy.requireShaPinning ? "error" : "warning",
      category: "github-actions",
      cwe: "CWE-829",
      file: relPath,
      line: lineNo,
      title: "Unpinned third-party Action ref",
      message: `Action '${ref}' uses mutable ref '${tagPart}' instead of a 40-character commit SHA.`,
      remediation: `Pin '${namePart}@<40-char-commit-sha> # ${tagPart}' (mitigates tj-actions-class tag hijacking).`,
    });
  }
  if (policy.approvedActionOwners && policy.approvedActionOwners.length > 0 && !policy.approvedActionOwners.includes(owner)) {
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
  const { relPath, addFinding, policy, inventory, isPrTarget, hasWriteAll, triggers } = ctx;
  let hasCacheOrDownload = false;
  let cacheLine = 0;
  let hasRunAfterCache = false;
  let runAfterLine = 0;

  for (const step of steps) {
    if (step.uses) {
      scanActionRef(step.uses, step.usesLine, relPath, addFinding, policy, inventory);
      const lowerUses = step.uses.toLowerCase();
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
        const refVal = step.withMap.ref ? step.withMap.ref.val : "";
        if (isPrTarget && refVal && HEAD_REF_RE.test(refVal)) {
          addFinding({
            ruleId: "ZC-GHA-002",
            severity: "error",
            category: "github-actions",
            cwe: "CWE-94",
            file: relPath,
            line: step.withMap.ref.lineNo,
            title: "pull_request_target checks out untrusted PR head",
            message: "Workflow combines privileged 'pull_request_target' trigger with untrusted PR head checkout (pwn request).",
            remediation: "Use 'pull_request' with read-only permissions, or never checkout/execute untrusted head refs under 'pull_request_target'.",
          });
        }
      }
      if (isPrTarget && (lowerUses.startsWith("actions/cache@") || lowerUses.startsWith("actions/download-artifact@"))) {
        hasCacheOrDownload = true;
        cacheLine = step.usesLine;
      }
    }

    for (const rl of step.runLines) {
      if (hasCacheOrDownload && !hasRunAfterCache) {
        hasRunAfterCache = true;
        runAfterLine = rl.lineNo;
      }
      // ZC-GHA-003: CWE-78 script injection
      UNTRUSTED_EXPR_RE.lastIndex = 0;
      const m = UNTRUSTED_EXPR_RE.exec(rl.text);
      if (m) {
        addFinding({
          ruleId: "ZC-GHA-003",
          severity: "error",
          category: "github-actions",
          cwe: "CWE-78",
          file: relPath,
          line: rl.lineNo,
          title: "Untrusted expression interpolated in run script",
          message: `Expression '${m[0]}' is directly interpolated into shell execution (command injection risk).`,
          remediation: "Bind the expression to a step 'env:' variable and reference it double-quoted as \"$VAR\" in shell.",
        });
      }
      // ZC-GHA-005: echoing secret expression
      if (SECRET_ECHO_RE.test(rl.text)) {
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
      // ZC-GHA-009: deprecated workflow commands
      if (DEPRECATED_CMD_RE.test(rl.text)) {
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
      // ZC-GHA-010: curl/wget piped to shell
      if (PIPE_SHELL_RE.test(rl.text)) {
        addFinding({
          ruleId: "ZC-GHA-010",
          severity: "error",
          category: "github-actions",
          cwe: "CWE-494",
          file: relPath,
          line: rl.lineNo,
          title: "Remote script piped directly to shell",
          message: "curl/wget output is piped straight into a shell interpreter without integrity verification.",
          remediation: "Download to a file, verify SHA-256 checksum or signature, then execute.",
        });
      }
    }
  }

  if (isPrTarget && hasCacheOrDownload && hasRunAfterCache) {
    addFinding({
      ruleId: "ZC-GHA-011",
      severity: "warning",
      category: "github-actions",
      cwe: "CWE-829",
      file: relPath,
      line: cacheLine || runAfterLine,
      title: "Potential cache/artifact poisoning under pull_request_target",
      message: "Privileged 'pull_request_target' job restores cache/artifact before running shell commands.",
      remediation: "Separate untrusted build jobs from privileged jobs and validate artifact digests before execution.",
    });
  }
  void triggers;
}

function scanWorkflow(content, relPath, kind, policy, pushFinding, inventory) {
  const tokens = tokenizeLines(content);
  const isComposite = kind === "gha_action";
  const topPerms = { found: false, writeAll: false, contentsWrite: false };
  let hasConcurrency = false;
  let triggers = new Set();
  let pushBranches = [];
  let jobsStart = -1;
  let jobsEnd = -1;
  let jobsIndent = 0;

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
      jobsIndent = t.indent;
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
            hasWriteAll: false,
            triggers,
          });
          break;
        }
      }
    }
  }

  const dagJobs = [];
  const isPrTarget = triggers.has("pull_request_target");
  const isUntrustedTrigger =
    triggers.has("pull_request") ||
    triggers.has("pull_request_target") ||
    triggers.has("issue_comment") ||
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
        line: t.lineNo,
        needs: [],
        runsOn: [],
        hasPermissions: false,
        writeAll: false,
        contentsWrite: false,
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
          scanActionRef(jobInfo.usesReusable, jt.lineNo, relPath, pushFinding, policy, inventory);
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
          for (const cand of candidates) {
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
            if (policy.approvedRegistries && policy.approvedRegistries.length > 0 && !policy.approvedRegistries.includes(reg)) {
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
      scanStepsSecurity(jobInfo.steps, {
        relPath,
        addFinding: pushFinding,
        policy,
        inventory,
        isPrTarget,
        hasWriteAll: effectiveWriteAll,
        triggers,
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
    }

    const deployLike = dagJobs.some((j) => /(?:deploy|release|publish)/i.test(j.id + " " + j.name));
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
  void jobsIndent;
  return { dagJobs, triggers: Array.from(triggers) };
}

module.exports = {
  scanWorkflow,
  SHA40_RE,
  DIGEST64_RE,
};
