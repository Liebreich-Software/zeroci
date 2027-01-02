# ZeroCI — Offline GitHub Actions, Dockerfile & Compose Security Studio

[ZeroCI Product Page & Pricing](https://liebreichsoftware.com/apps/zeroci/) · [GitHub Marketplace Action](https://github.com/marketplace/actions/zeroci-offline-security-audit)

**100% offline. Zero external binaries (no Rust/Go/Haskell installs). Zero GitHub API token required. Zero telemetry. Zero egress.**

Audit your `.github/workflows/*.yml`, `action.yml`, `Dockerfile*`, and `docker-compose*.yml` files instantly inside VS Code, VSCodium, Cursor, Windsurf, or CI pipelines (`zeroci-audit` CLI & GitHub Action).

## 60-Second First Scan

1. Install **ZeroCI** from the VS Code Marketplace or Open VSX (`code --install-extension liebreich-software.liebreich-zeroci`).
2. Open any repository containing `.github/workflows/*.yml`, `Dockerfile`, or `docker-compose.yml`.
3. Press `F1` (`Ctrl/Cmd+Shift+P`) and run **`ZeroCI: Open Security Studio & DAG`** to inspect findings, apply 1-click quick-fixes, or export SARIF 2.1.0.

## Free Forever (No Paywall on Core Security)
- All **28 deterministic security rules** (`ZC-GHA-001..014` incl. 2027 AI-Reviewer CI supply-chain rules, `ZC-DKR-001..008`, `ZC-CMP-001..006`)
- Inline editor diagnostics & hover remediation hints
- **3 One-Click Quick-Fixes**: add `permissions: contents: read`, add `persist-credentials: false`, move untrusted `${{ github.event.* }}` into safe `env:`
- Interactive offline **Security Studio** (Workflow Job DAG, permissions heatmap, Action/Image pinning inventory)
- IDE **SARIF 2.1.0** export + full Apache-2.0 CLI (`zeroci-audit`) & GitHub Action (`@v1`)

## Scope Transparency
ZeroCI is a fast, zero-dependency static security auditor using a deterministic YAML-subset, Dockerfile continuation, and Compose parser. It is **not** a full `actionlint` expression type-checker or BuildKit compiler.

## Optional Paid IDE Governance Packs (EUR, § 19 UStG, 1-year Offline Ed25519 JWT)
- **Dev Pro (€19):** IDE Markdown & HTML executive report exports and baseline snapshots
- **Team (€49, ≤15 seats):** IDE JSON SHA-256 evidence manifest exports & approved action owner lists
- **Org Unlimited (€149):** IDE managed `zeroci_managed_policy.json` enforcement & severity overrides

Zero auto-renewal · Instant offline Ed25519 JWT · Automatic XRechnung 3.0.2 / ZUGFeRD 2.3 e-invoice:
**[Get Dev Pro (€19) / Team (€49) / Org (€149) →](https://liebreichsoftware.com/apps/zeroci/#pricing)**

Run `ZeroCI: Upgrade to Pro / Team / Org (€19–€149)` or `ZeroCI: Activate Offline License JWT` directly from the Command Palette.
