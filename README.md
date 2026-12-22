# ViteCodeCert

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="ViteCodeCert — Pure-Init Lean 4.37.0 Verification of Vite v8.4.5" src="assets/hero-light.svg" width="900">
</picture>

[![Lean 4.37.0](https://img.shields.io/badge/Lean-4.37.0%20Pure--Init-1A73E8)](lean/lean-toolchain)
[![Palomar 5/5](https://img.shields.io/badge/Palomar-5%2F5%20Kernels-0D9488)](comparator.json)
[![CVEs 12/12](https://img.shields.io/badge/CVE--Reintro-12%2F12%20Caught-16A34A)](artifacts/rc_cve_reintro_receipt.json)
[![Node 26 + esbuild](https://img.shields.io/badge/Node-26.14%20%2B%20esbuild-7C3AED)](harness/test_parity.ts)
[![Zero Axioms](https://img.shields.io/badge/Axioms-0%20(%5B%5D)-0284C7)](lean/VerifyAxioms.lean)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B)](LICENSE)

<!-- fleet:constellation:start -->
Part of the [Jordan D. Endres](https://jordanendres.com) Formal Verification Constellation (`vite-codecert`, first TypeScript real-code `T2` campaign upgrading the Constellation to Penta-Lingual `Rust+Go+C+Python+TypeScript`, adopting `ConstellationCore v1.1.0` `ByteSec` + `Protocol`). See [llms.txt](llms.txt) and [AGENTS.md](AGENTS.md).
<!-- fleet:constellation:end -->

`ViteCodeCert` formally verifies **12 published 2025–2026 pure-TypeScript security advisories (`VT01`–`VT12`)** in pinned **`vitejs/vite` tag `v8.4.5`** (`1fe551f1c791a0495f9a32ad041f88d9a4680203`, MIT) using **Pure-`Init` Lean 4.37.0** (zero Mathlib, literally `0` axioms `[]` across all `65/65` project-owned public theorems — `0 Classical.choice`, `0 Quot.sound`, `0 propext`, `0 sorryAx`) bound directly to live read-only `vitejs/vite v8.4.5` TypeScript source via 100% offline **Node 26.14 + `esbuild`** execution.

## Certified Four-Pillar CVE Cohort (`12 / 12` `PASS_BUG_CAUGHT`)

| ID | Advisory | Pillar & Formal Safety Invariant | Disproof & Witness |
| :---: | :--- | :--- | :--- |
| `VT01` | `CVE-2026-112947` | `?vite-wasm-instance` enforces `server.fs` before reading first 4 magic bytes | [Disproof.lean](lean/ViteCodeCert/BugInjection/Historical/VT01/Disproof.lean) · `WITNESS_VT01_*` |
| `VT02` | `CVE-2026-39364` | `server.fs` checks run after `cleanUrl` query stripping in transform & `ERR_DENIED_ID` | [Disproof.lean](lean/ViteCodeCert/BugInjection/Historical/VT02/Disproof.lean) · `WITNESS_VT02_*` |
| `VT03` | `CVE-2025-31486` | `.svg` asset transform IDs enforce `server.fs.deny`/`allow` pre-load | [Disproof.lean](lean/ViteCodeCert/BugInjection/Historical/VT03/Disproof.lean) · `WITNESS_VT03_*` |
| `VT04` | `CVE-2026-112946` | `safeModulePaths` records canonical resolved module IDs rather than raw URLs | [Disproof.lean](lean/ViteCodeCert/BugInjection/Historical/VT04/Disproof.lean) · `WITNESS_VT04_*` |
| `VT05` | `CVE-2026-53571` | Windows 8.3 short names & NTFS ADS colons are rejected under `server.fs.strict` | [Disproof.lean](lean/ViteCodeCert/BugInjection/Historical/VT05/Disproof.lean) · `WITNESS_VT05_*` |
| `VT06` | `CVE-2025-62522` | Trailing `/` & normalized `\` separators are stripped before `server.fs.deny` | [Disproof.lean](lean/ViteCodeCert/BugInjection/Historical/VT06/Disproof.lean) · `WITNESS_VT06_*` |
| `VT07` | `CVE-2025-58752` | `indexHtmlMiddleware` enforces `server.fs.strict` (dev) & `distRoot` (preview) | [Disproof.lean](lean/ViteCodeCert/BugInjection/Historical/VT07/Disproof.lean) · `WITNESS_VT07_*` |
| `VT08` | `CVE-2025-46565` | Static `sirv` `shouldServe` validates resolved file paths after `/.` normalization | [Disproof.lean](lean/ViteCodeCert/BugInjection/Historical/VT08/Disproof.lean) · `WITNESS_VT08_*` |
| `VT09` | `CVE-2026-39363` | `DevEnvironment` WS transport enforces `server.fs` & disables client `fetchModule` | [Disproof.lean](lean/ViteCodeCert/BugInjection/Historical/VT09/Disproof.lean) · `WITNESS_VT09_*` |
| `VT10` | `CVE-2026-39365` | Optimized-deps `.map` & `node_modules` sourcemap loader reject root & `..` traversal | [Disproof.lean](lean/ViteCodeCert/BugInjection/Historical/VT10/Disproof.lean) · `WITNESS_VT10_*` |
| `VT11` | `CVE-2025-32395` | HTTP `request-target` containing `#` fragment fails closed with HTTP `400` | [Disproof.lean](lean/ViteCodeCert/BugInjection/Historical/VT11/Disproof.lean) · `WITNESS_VT11_*` |
| `VT12` | `CVE-2025-24010` | `Host` allowlist, default CORS origin restriction & HMR WS token block DNS rebinding | [Disproof.lean](lean/ViteCodeCert/BugInjection/Historical/VT12/Disproof.lean) · `WITNESS_VT12_*` |

## Anti-Goodhart Dual TCB & Proof Receipts

- **Project-Owned 4-Strata TCB** (strictly excluding vendored canon): **Tier-1 `103 LOC` (`1.88% <= 5.0%`)** + Tier-2 Models `594 LOC` (`10.87%`) + Disjoint Lean Proofs `1,624 LOC` (`29.71%`) + Safe Host (`1,622` TS + `1,523` Py = `3,145 LOC`, `57.54%`) = **`5,466 LOC`** (`100.00%`; `0`-LOC Lean+Python delta vs. `rc trust-audit boundary`).
- **Full 5-Strata Repo Sum**: `5,466` + `2,036` code LOC (`2,466` raw lines) verbatim `lean/Vendor/ConstellationCoreSingle.lean` (`v1.1.0`, DOI `10.5281/zenodo.25484247`, SHA-256 `b0d56d27...`) = **`7,502 LOC`** (`Tier-1 = 1.37%`).
- **Palomar 5-Kernel Replay**: `5/5` kernels (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`); `65` project-owned public Lean theorems (`67` incl. private; `195` combined incl. vendored canon; `65/65` `VerifyAxioms.lean` & `25/25` Palomar `Challenge.lean` pins literally `[]` zero axioms), `12/12` kernel-failing `lean/neg/neg_*.lean`.
- **Live Parity & Audit**: **`144 / 144`** Lean-emitted golden vectors (`artifacts/golden_vectors.json`, Pearson `r = 1.0`, `121` bundled live Vite `.ts` files), **`12 / 12`** isolated `TempDir` reverse patches (`live_repo_unchanged = true`, all multi-hunk clauses verified), `7/7` hard-negative self-tests, and `0` unpatched in-scope defects (`artifacts/live_audit_report.json`).

## Reproducible Verification

```bash
# Run from the repository root (vite-codecert/)
git clone --depth 1 --branch v8.4.5 https://github.com/vitejs/vite.git third_party/vite
cd lean && lake build && lake env lean -D warningAsError=true -D warn.sorry=true VerifyAxioms.lean && cd ..
cd harness && npm ci --no-audit --no-fund && npx tsc --noEmit && cd ..
uv run --no-project --python 3.14 --with pytest pytest tests/ -v -p no:cacheprovider
```

See [TRUSTED_BASE.md](docs/TRUSTED_BASE.md), [REPORT.md](docs/REPORT.md), and [SECURITY.md](SECURITY.md) for Dual-TCB accounting, modeling boundaries, and disclosure policy.

## Attribution, AI Disclosure & Disclaimer

Authored by **Jordan D. Endres** (`Independent Researcher`, Madison, WI · ORCID [0009-0007-1081-324X](https://orcid.org/0009-0007-1081-324X) · [jordanendres.com](https://jordanendres.com), MIT License) with AI assistance from Antigravity (**Gemini 4 Neon (XHigh)**); all Lean 4.37.0 proofs, Palomar replays, Node 26 + `esbuild` harnesses, and isolated CVE-reintroduction checks were independently machine-verified and human-reviewed.

> **Affiliation Disclaimer:** This work is independent research by Jordan D. Endres and is not affiliated with, endorsed by, sponsored by, or officially connected to Google LLC, Google DeepMind, Alphabet Inc., VoidZero Inc., the Vite project, or Springer Nature / Nature Portfolio. Preprints are self-published independent technical reports; any references to Gemini or Google products denote third-party tools used or evaluated, and all trademarks belong to their respective owners.
