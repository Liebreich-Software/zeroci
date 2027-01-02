#!/usr/bin/env node
"use strict";

/**
 * ZeroCI CLI — zero-egress offline GitHub Actions, Dockerfile & Compose security auditor.
 * Default `--fail-on error` exits 1 on error findings and emits SARIF 2.1.0, JSON, MD, or HTML.
 */
const fs = require("fs");
const path = require("path");
const { scanWorkspace, shouldFail, hasNoSupportedFiles, SUPPORTED_TARGETS_LABEL } = require("../vscode/src/core/scanner");
const { loadPolicyFile, normalizePolicy } = require("../vscode/src/core/policy");
const { formatReport } = require("../vscode/src/core/exporters");

const VALID_FORMATS = new Set(["sarif", "json", "md", "markdown", "html"]);
const VALID_FAIL_ON = new Set(["error", "warning", "info", "none"]);

function requireArg(argv, idx, flag) {
  const val = argv[idx];
  if (val === undefined || val === "") {
    throw new Error(`Missing value for ${flag}`);
  }
  return val;
}

function parseArgs(argv) {
  const out = {
    repo: ".",
    format: "sarif",
    out: "",
    failOn: "error",
    policy: "",
    noRequireSha: false,
    help: false,
    version: false,
  };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === "-h" || a === "--help") out.help = true;
    else if (a === "-v" || a === "--version") out.version = true;
    else if (a === "--repo" || a === "-r") out.repo = requireArg(argv, ++i, a);
    else if (a === "--format" || a === "-f") out.format = requireArg(argv, ++i, a).toLowerCase();
    else if (a === "--out" || a === "-o") out.out = requireArg(argv, ++i, a);
    else if (a === "--fail-on") out.failOn = requireArg(argv, ++i, a).toLowerCase();
    else if (a === "--policy") out.policy = requireArg(argv, ++i, a);
    else if (a === "--no-require-sha") out.noRequireSha = true;
    else throw new Error(`Unknown argument: ${a}`);
  }
  if (!out.help && !out.version) {
    if (!VALID_FORMATS.has(out.format)) {
      throw new Error(`Invalid --format '${out.format}' (expected sarif|json|md|html)`);
    }
    if (!VALID_FAIL_ON.has(out.failOn)) {
      throw new Error(`Invalid --fail-on '${out.failOn}' (expected error|warning|info|none)`);
    }
  }
  return out;
}

function main() {
  let args;
  try {
    args = parseArgs(process.argv);
  } catch (e) {
    process.stderr.write(`zeroci-audit: ${e.message}\n`);
    process.exit(2);
  }
  if (args.version) {
    process.stdout.write("1.2.1\n");
    process.exit(0);
  }
  if (args.help) {
    process.stdout.write(
      "Usage: zeroci-audit [--repo .] [--format sarif|json|md|html] [--out file] [--fail-on error|warning|info|none] [--policy path] [--no-require-sha] [--version]\n"
    );
    process.exit(0);
  }

  let policy = normalizePolicy({ requireShaPinning: !args.noRequireSha });
  let policyLoaded = false;
  if (args.policy) {
    const res = loadPolicyFile(path.resolve(args.policy));
    if (!res.loaded) {
      process.stderr.write(`zeroci-audit: failed to load policy (${res.error})\n`);
      process.exit(2);
    }
    policy = res.policy;
    policyLoaded = true;
  }

  const rootDir = path.resolve(args.repo);
  const report = scanWorkspace(rootDir, { policy, policyLoaded });
  const rendered = formatReport(report, args.format);

  if (args.out) {
    const outPath = path.resolve(args.out);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, rendered, "utf8");
  } else {
    process.stdout.write(rendered);
  }

  if (hasNoSupportedFiles(report)) {
    process.stderr.write(
      `ZeroCI: status=no_supported_files score=N/A files=0 errors=0 warnings=0 info=0 (supported: ${SUPPORTED_TARGETS_LABEL})\n`
    );
    process.exit(2);
  }

  process.stderr.write(
    `ZeroCI: score=${report.summary.score}/100 files=${report.summary.filesScanned} errors=${report.summary.errors} warnings=${report.summary.warnings} info=${report.summary.info}\n`
  );

  if (shouldFail(report, args.failOn)) {
    process.exit(1);
  }
  process.exit(0);
}

main();
