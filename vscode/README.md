# ZeroCI — Offline GitHub Actions, Dockerfile & Compose Security Studio

**100% offline. Zero external binaries (no Rust/Go/Haskell installs). Zero GitHub API token required. Zero telemetry. Zero egress.**

Audit your `.github/workflows/*.yml`, `action.yml`, `Dockerfile*`, and `docker-compose*.yml` files instantly inside VS Code, VSCodium, Cursor, Windsurf, or CI pipelines (`zeroci-audit` CLI & GitHub Action).

## Free Forever (No Paywall on Core Security)
- All **26 deterministic security rules** (`ZC-GHA-001..012`, `ZC-DKR-001..008`, `ZC-CMP-001..006`)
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

Learn more at https://liebreichsoftware.com/
