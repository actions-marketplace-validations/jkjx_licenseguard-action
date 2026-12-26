# LicenseGuard — OSS License & SBOM Check

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-v1.1.0-brightgreen?logo=github)](https://github.com/marketplace/actions/licenseguard-oss-license-sbom-check)

**Deterministic SPDX 2.3 copyleft license blocker (`GPL`, `AGPL`, `SSPL`, `LGPL`, `EUPL`) and CycloneDX 1.5 / SPDX 2.3 SBOM generator for GitHub Actions.**

Built by [Inoetic Pte. Ltd.](https://inoetic.com/trust/) · Runs 100% locally in your runner with **zero third-party runtime dependencies**, **zero network lookups**, and **zero LLM tokens**.

---

## Why Use LicenseGuard Action?

- **Full SPDX 2.3 Boolean Expression Evaluator:** Correctly distinguishes disjunctive `(MIT OR GPL-3.0-only)` (**PASS** via permissive branch) from conjunctive `(MIT AND GPL-3.0-only)` (**FAIL**), normalizes real-world aliases (`Apache 2.0`, `GPL-3.0+`, `Proprietary`), and handles `WITH` exceptions.
- **Transitive Lockfile Scanning:** Catches deep copyleft dependencies buried in `package-lock.json` v2/v3 (`node_modules/.../node_modules/...`) and flags them clearly as `(transitive via package-lock.json)`.
- **Honest Multi-Ecosystem SBOM Extraction:** Extracts complete dependency inventories with canonical PURLs (`pkg:npm`, `pkg:pypi`, `pkg:golang`, `pkg:cargo`) into **CycloneDX 1.5** and **SPDX 2.3** JSON files across `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `go.sum`, and `poetry.lock` — **never emitting bogus `UNKNOWN` license violations** on lockfile formats that do not carry license metadata.
- **Hardened DoS Safety Gate:** Enforces `max-lockfile-bytes` (default 2 MiB) via `fs.stat` before reading and fails loudly on incomplete coverage instead of silently passing skipped lockfiles.
- **Native GitHub Actions UX:** Emits inline `::error::` / `::warning::` file & line annotations, structured step outputs, and a clean Markdown **Job Summary**.

---

## Quickstart

Install directly from the **[GitHub Actions Marketplace](https://github.com/marketplace/actions/licenseguard-oss-license-sbom-check)** or add `.github/workflows/licenseguard.yml` to any repository:

```yaml
name: License & SBOM Check

on:
  pull_request:
  push:
    branches: [main]

jobs:
  licenseguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run LicenseGuard
        id: licenseguard
        uses: jkjx/licenseguard-action@v1
```

### Generate & Upload CycloneDX 1.5 + SPDX 2.3 SBOM Artifacts

```yaml
name: License & SBOM Check

on:
  pull_request:
  push:
    branches: [main]

jobs:
  licenseguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run LicenseGuard & Export SBOMs
        id: licenseguard
        uses: jkjx/licenseguard-action@v1
        with:
          working-directory: "."
          denied-licenses: "GPL-*,AGPL-*,SSPL-1.0,EUPL-*,BUSL-1.1,UNLICENSED"
          warn-licenses: "LGPL-*,MPL-2.0,UNKNOWN"
          deny-packages: |
            python:pymupdf
            rust:some-restricted-crate
            @acme/deprecated-pkg@1.0.0
          sbom-format: "both"
          sbom-output-dir: "licenseguard-sbom"
          fail-on-violation: "true"

      - name: Upload SBOM Artifacts
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: sbom-artifacts
          path: |
            ${{ steps.licenseguard.outputs.sbom-cyclonedx-path }}
            ${{ steps.licenseguard.outputs.sbom-spdx-path }}
          retention-days: 90
```

---

## Lockfile & Manifest Support Matrix

We keep our support matrix 100% transparent — no hidden network scraping and no bogus `UNKNOWN` license spam:

| File | Ecosystem | Embedded SPDX License Resolution | `deny-packages` Blocking | CycloneDX 1.5 / SPDX 2.3 SBOM Inventory | Notes |
| --- | --- | --- | --- | --- | --- |
| **`package-lock.json` (v2 / v3)** | npm | **Yes (direct + transitive)** | **Yes** | **Yes** | Reads npm's embedded `license` fields directly from `packages` with exact line numbers |
| **`package.json`** | npm | Root metadata only | **Yes** | **Yes (direct)** | Deduplicated automatically when a sibling `package-lock.json`, `pnpm-lock.yaml`, or `yarn.lock` is present. Commit `package-lock.json` v2/v3 for transitive SPDX license resolution. |
| **`pnpm-lock.yaml` (v5 / v6 / v9)** | npm | Inventory only* | **Yes** | **Yes (direct + transitive)** | Zero bogus `UNKNOWN` violations (`NOASSERTION` in SPDX SBOM) |
| **`yarn.lock` (v1 Classic & Berry v2–v4)** | npm | Inventory only* | **Yes** | **Yes (direct + transitive)** | Zero bogus `UNKNOWN` violations (`NOASSERTION` in SPDX SBOM) |
| **`Cargo.lock`** | Rust | Inventory only* | **Yes** | **Yes (direct + transitive)** | Zero bogus `UNKNOWN` violations (`NOASSERTION` in SPDX SBOM) |
| **`go.sum`** | Go | Inventory only* | **Yes** | **Yes (direct + transitive)** | Deduplicates `/go.mod` entries; zero bogus `UNKNOWN` violations |
| **`poetry.lock`** | Python | Inventory only* | **Yes** | **Yes (direct + transitive)** | Detects dev groups; zero bogus `UNKNOWN` violations |

\* *Standard `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `go.sum`, and `poetry.lock` files do not embed SPDX license strings. LicenseGuard extracts every resolved package and version cleanly for SBOM generation and blocks any restricted package declared in `deny-packages`, without emitting false `UNKNOWN` license failures.*

---

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `working-directory` | No | `.` | Directory to recursively scan for supported manifests and lockfiles (skips `node_modules`, `.git`, build outputs, and symlinks). |
| `denied-licenses` | No | `GPL-*,AGPL-*,SSPL-1.0,EUPL-*,BUSL-1.1,CPAL-1.0,OSL-3.0,Elastic-2.0,LGPL-*,MPL-2.0,EPL-1.0,EPL-2.0,CDDL-1.0,CDDL-1.1,UNLICENSED` | Comma- or newline-separated SPDX license IDs or prefix wildcards (`*`) to deny. Set to `""` to disable license-based denials. |
| `warn-licenses` | No | `UNKNOWN,CC-BY-SA-4.0` | Comma- or newline-separated SPDX license IDs or prefix wildcards to emit as review warnings. |
| `deny-packages` | No | `""` | Comma- or newline-separated packages to block across all manifests and lockfiles. Supports `pkg`, `@scope/pkg`, `pkg@version`, `@scope/pkg@version`, and `ecosystem:pkg[@version]` (e.g. `rust:crate`, `go:github.com/org/mod@v1.0.0`, `python:pymupdf`). Supports `#` comments. |
| `fail-on-violation` | No | `true` | Exit non-zero (`1`) when any denied license, denied package, or `coverageIncomplete` condition occurs. Set to `false` for non-blocking audit mode. |
| `sbom-format` | No | `cyclonedx` | SBOM format to generate: `cyclonedx`, `spdx`, `both`, or `none`. |
| `sbom-output-dir` | No | `licenseguard-sbom` | Directory where `sbom.cdx.json` and/or `sbom.spdx.json` are written. |
| `max-lockfile-bytes` | No | `2097152` | Maximum lockfile byte size (default 2 MiB) before flagging `coverageIncomplete` and skipping parse. |

## Outputs

| Output | Description |
| --- | --- |
| `status` | Overall check status: `pass` or `fail`. |
| `total-dependencies` | Total number of dependencies scanned across manifests and lockfiles. |
| `denied-count` | Number of denied license or denied package violations detected. |
| `warn-count` | Number of license warnings requiring review. |
| `sbom-cyclonedx-path` | Path to the generated CycloneDX 1.5 JSON file (`sbom.cdx.json`), or empty string if not generated. |
| `sbom-spdx-path` | Path to the generated SPDX 2.3 JSON file (`sbom.spdx.json`), or empty string if not generated. |

---

## Free GitHub Action vs LicenseGuard GitHub App

Need compliance enforcement across an entire GitHub organization without maintaining workflow YAML in every repo?

| Capability | **Free GitHub Action** (`jkjx/licenseguard-action`) | **[LicenseGuard GitHub App](https://licenseguard.inoetic.com)** |
| --- | --- | --- |
| **Setup** | Add workflow YAML per repository | **1-click org-wide GitHub App installation** (zero workflow YAML) |
| **SPDX 2.3 Transitive License Blocker** | Yes (`package-lock.json` v2/v3 + `deny-packages`) | Yes (+ `composer.lock`, direct manifests across 6 ecosystems) |
| **CycloneDX 1.5 & SPDX 2.3 SBOMs** | Local JSON files per workflow run | **Automated Org-Wide SBOM Export API** (`?format=cyclonedx` / `spdx`) |
| **Hardcoded Secret Blocking on PR Diffs** | — | **Yes** (AWS, GitHub, Stripe, OpenAI, Anthropic, PEM keys, DB URIs with strict redaction) |
| **Tamper-Resistant `.licenseguard.yml` Policies** | Action inputs in workflow file | **Always loaded from trusted immutable `base.sha`** |
| **Maintainer PR Comment Waivers** | — | **`/licenseguard allow <pkg> --reason "..." --expires YYYY-MM-DD`** with automatic expiry & audit trail |
| **SOC2 Type II PR Audit Evidence Exports** | — | **RFC-4180 CSV** (formula-safe) & **HMAC-SHA256 Signed JSON Evidence Bundles** |
| **Real-Time Slack Alerts** | — | **Yes** |
| **Security & Trust Documentation** | Open-source MIT, zero runtime deps | [inoetic.com/trust](https://inoetic.com/trust/) (zero source-code retention) |

Learn more at **[licenseguard.inoetic.com](https://licenseguard.inoetic.com)** or review our security practices at **[inoetic.com/trust](https://inoetic.com/trust/)**.

---

## Development

Requires **Node.js >= 20**.

```bash
npm install
npm run typecheck
npm run build
npm test
npm audit
```

## License

[MIT](LICENSE) © 2026 [Inoetic Pte. Ltd.](https://inoetic.com/trust/)
