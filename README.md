# ZeroCI — Offline GitHub Actions, Dockerfile & Compose Security Studio

[![ZeroCI CI](https://github.com/Liebreich-Software/zeroci/actions/workflows/ci.yml/badge.svg)](https://github.com/Liebreich-Software/zeroci/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Release v1.2.1](https://img.shields.io/badge/release-v1.2.1-16a34a.svg)](https://github.com/Liebreich-Software/zeroci/releases/tag/v1.2.1)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-ZeroCI-238636.svg)](https://github.com/marketplace/actions/zeroci-offline-security-audit)

**100% offline scanning. Zero external binaries (no Rust/Go/Haskell installs). Zero telemetry. Zero egress during audits.**

Audit `.github/workflows/*.yml`, `action.yml`, `Dockerfile*`, and `docker-compose*.yml` with **28 deterministic security rules** (including **2027-01 AI-Reviewer CI Supply-Chain Rules** for `claude-review.yaml`, `codex-action`, and slash-command workflows), **3 one-click VS Code Quick-Fixes**, an interactive **Workflow Job DAG Studio**, **SARIF 2.1.0**, and an **opt-in single sticky PR-Comment Security Scorecard** (`post-pr-comment: "false"` by default for strict zero-egress CI; set `"true"` to post via `api.github.com` using `GITHUB_TOKEN`).

![ZeroCI DAG Overview](assets/screenshot-1-dag-overview.png)

## 15-Second Offline CLI & Remediation Walkthrough

![ZeroCI 15s Offline CLI Walkthrough — 0/100 FAIL to SARIF 2.1.0 to 100/100 PASS](https://liebreichsoftware.com/assets/demos/demo_02_zeroci_offline_scanner.webp)

> **Enterprise Procurement & Security Review:** [1-Page Zero-Egress Security & GDPR AVV (PDF, 97 KB)](https://liebreichsoftware.com/assets/docs/liebreich-zero-egress-security-avv-2027.pdf) · [2-Page CAIQ-Lite v4.0.3 (PDF, 125 KB)](https://liebreichsoftware.com/assets/docs/liebreich-enterprise-caiq-lite-2027.pdf) · [CycloneDX 1.5 SBOM Index (JSON)](https://liebreichsoftware.com/assets/docs/liebreich-sbom-index-2027.json) · [Watch 15s Demo MP4 (174 KB)](https://liebreichsoftware.com/assets/demos/demo_02_zeroci_offline_scanner.mp4) · [SECURITY.md](SECURITY.md).

## GitHub Action (`@v1` -> `v1.2.1` `O(N)` AI-Reviewer & CI Supply-Chain Engine — [Marketplace Listing](https://github.com/marketplace/actions/zeroci-offline-security-audit))

```yaml
name: ZeroCI Security Audit
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
  pull-requests: write # optional: for sticky PR Security Scorecard

jobs:
  zeroci:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with:
          persist-credentials: false
      - uses: Liebreich-Software/zeroci@v1
        with:
          repo: .
          format: sarif
          out: zeroci-report.sarif.json
          fail-on: error
          require-sha: "true"
          post-pr-comment: "false" # default false (strict zero-egress); set "true" to post PR comment via GitHub API
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: zeroci-report.sarif.json
```

## CLI (`zeroci-audit`, zero deps, Node >= 18)

Install via Homebrew or run zero-install via Python (`uvx`):

```bash
# Homebrew (macOS / Linux)
brew install liebreich-software/tap/zeroci
zeroci-audit --repo . --format sarif --out zeroci-report.sarif.json --fail-on error

# Python zero-install (PyPI liebreich 1.3.1, 0 mandatory dependencies)
uvx liebreich zeroci . --format sarif
```

Or run directly from source:

```bash
node cli/zeroci-audit.js --repo . --format sarif --out zeroci-report.sarif.json --fail-on error
```

Valid `--format`: `sarif | json | md | html` · Valid `--fail-on`: `error | warning | info | none` (invalid values exit `2`, findings matching threshold exit `1`).

## Rule Coverage (28 Rules)
- **GitHub Actions & AI-Reviewer CI (`ZC-GHA-001..014`):** unpinned third-party Actions (mutable branches `@main`/`@master` and mutable tags `@v1` vs 40-char commit SHA, allows `./local` and `@sha256:`), `pull_request_target` / unguarded `issue_comment` untrusted PR head/fork checkout (`actions/checkout`, `gh pr checkout`, `git fetch pull/...`), `CWE-78` script & `actions/github-script` injection (incl. compound `${{ a || b }}` PR titles/bodies/comments), missing / `write-all` `permissions:`, `secrets: inherit` / secret echo, `actions/checkout` `persist-credentials`, `self-hosted` runner on untrusted triggers, unpinned container `image:` & inline `docker pull`, deprecated commands / EOL majors, piped & direct remote execution (`curl|sh`, multiline `curl \ | sudo -E bash`, `bash <(curl ...)`, `eval "$(curl ...)"`, `irm|iex`), `pull_request_target`/`workflow_run` cache/artifact poisoning, missing `concurrency:` (incl. reusable deploy/release callers), **`ZC-GHA-013` unauthenticated `issue_comment` / `slash-command-dispatch` privileged execution**, and **`ZC-GHA-014` unsafe AI-reviewer CI execution** (`--dangerously-skip-permissions`, `--yolo`, untrusted PR/comment prompt injection).
- **Dockerfile (`ZC-DKR-001..008`):** unpinned `FROM`, final-stage root `USER` (multi-stage builder root allowed, `:nonroot` distroless allowed), hardcoded `ENV`/`ARG` secrets (100% masked), `curl|sh` / `bash <(curl)` / `irm|iex`, remote `ADD http(s)://`, `chmod 777`, risky `EXPOSE`, broad `COPY . .`.
- **Docker Compose (`ZC-CMP-001..006`):** `privileged: true`, `docker.sock` mount, `network_mode`/`pid`/`ipc: host`, non-loopback DB/admin port bindings (incl. inline flow-lists), plaintext secrets in `environment:` (list, map, flow-list & flow-map, 100% masked), `:latest`/untagged images.

## Screenshots
| Findings & Remediation | Pinning Inventory | Evidence & Policy |
| :---: | :---: | :---: |
| ![Findings](assets/screenshot-2-findings-audit.png) | ![Inventory](assets/screenshot-3-pinning-inventory.png) | ![Evidence](assets/screenshot-4-evidence-policy.png) |

## Scope Transparency & Licensing
ZeroCI is a fast, zero-dependency static security auditor using a deterministic YAML-subset, Dockerfile continuation, and Compose parser. It is **not** a full `actionlint` expression compiler or BuildKit parser.

- **Free Forever (Apache-2.0):** All 28 rules, inline IDE diagnostics, 3 quick-fixes, DAG Studio, IDE SARIF 2.1.0 export, CLI, and GitHub Action `@v1`.
- **Optional Paid IDE Governance Packs (EUR, § 19 UStG, 1-year offline Ed25519 JWT):** Dev Pro (`€19`: IDE MD/HTML reports) · Team (`€49`, ≤15 seats: IDE JSON SHA-256 manifest & owner allow-lists) · Org Unlimited (`€149`: IDE managed policy enforcement & severity overrides).

Product page & offline Ed25519 tiers: [liebreichsoftware.com/apps/zeroci/](https://liebreichsoftware.com/apps/zeroci/#pricing) · [GitHub Marketplace](https://github.com/marketplace/actions/zeroci-offline-security-audit) · [1-Page Security & GDPR AVV Dossier (PDF)](https://liebreichsoftware.com/assets/docs/liebreich-zero-egress-security-avv-2027.pdf).
