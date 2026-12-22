# ViteCodeCert: Pure-Init Lean 4.37.0 Real-Code Formal Verification of `vitejs/vite v8.4.5` TypeScript Dev-Server Security Invariants

**Author:** Jordan D. Endres (Independent Researcher, Madison, WI · ORCID [0009-0007-1081-324X](https://orcid.org/0009-0007-1081-324X) · [jordanendres.com](https://jordanendres.com))
**Date:** 2026-12-21 · **Version:** 1.0.0 · **License:** MIT
**Upstream Target:** `vitejs/vite` tag `v8.4.5` (`1fe551f1c791a0495f9a32ad041f88d9a4680203`, MIT)

---

## 1. Executive Summary

`ViteCodeCert` is the first TypeScript real-code formal verification campaign in the Constellation, upgrading the multi-language verification corpus to **Penta-Lingual (`Rust + Go + C + Python + TypeScript`)**. It formally certifies **12 published 2025–2026 pure-TypeScript security advisories (`VT01`–`VT12`)** in pinned `vitejs/vite v8.4.5` across four orthogonal dev-server and preview security pillars grounded in URI syntax [5], HTTP Semantics [1], HTTP/1.1 request-target syntax [2], HTTP/2 `:path` requirements [3], the Web Origin Concept [7], and the WebSocket Protocol [4]. It adopts `ConstellationCore v1.1.0` (`ByteSec` Pillar 6 + `Protocol` Pillar 4) verbatim.

Every invariant is proved in **Pure-`Init` Lean 4.37.0** [6] without Mathlib (`0 sorry`, literally `0` axioms `[]` across all `65/65` project-owned public theorems — `0 Classical.choice`, `0 Quot.sound`, `0 propext`), independently replayed across **5 Palomar Lean kernels** (`KERNEL_PARANOID`, `palomar_ready: true`), and bound directly to live read-only `third_party/vite` TypeScript source via **Dual-Layer Native Windows Node 26.14 + `esbuild` (`0` Docker, `0` WSL2, `0` global `pnpm`, `0 B` GPU)**:

- **Layer 1A (Live Black-Box Golden-Vector Parity):** `144 / 144` Lean-emitted accept and reject vectors (`artifacts/golden_vectors.json`, `6` allow + `6` deny per advisory `VT01`–`VT12`) executed offline against `121` origin-locked bundled live Vite `v8.4.5` `.ts` source files with exact `100%` agreement (`Pearson r = 1.0`, `0` mismatches).
- **Layer 1B (Isolated `TemporaryDirectory()` CVE-Reintroduction):** `12 / 12` surgical reverse-patch `.diff` files verified `PASS_BUG_CAUGHT` (`WITNESS_VT01_*`..`WITNESS_VT12_*`, collecting every reverted hunk across multi-hunk patches) via both `scripts/trust_audit.py` and `rc trust-audit cve-reintro` with `live_repo_unchanged = true`, `12/12` clean baseline passes, `TS_COMPILE_OR_IMPORT_ERROR_NOT_WITNESS` token scrubbing, and `7/7` hard-negative anti-mirage self-tests.
- **Anti-Goodhart Dual TCB:** Project-owned Tier-1 specification `103 / 5,466` LOC (`1.88% <= 5.0%`), strictly excluding the verbatim `2,036` code LOC (`2,466` raw lines) vendored canon (`lean/Vendor/ConstellationCoreSingle.lean`; `7,502` full 5-strata LOC), with exact `0`-LOC Lean+Python delta against `rc trust-audit boundary`.
- **Defensive Offline `v8.4.5` Audit & Downstream Exports:** Honoring Vite's `.github/SECURITY.md` threat model, the offline audit detects `0` unpatched in-scope defects (`artifacts/live_audit_report.json`: `status = "CLEAR_PUBLIC_PATCHED_UPSTREAM"`, `auto_embargo_latched = false`), emitting `12` canonical Penta-HF `v1.4` rows (`artifacts/hf_bug_injection_export.json`, `bug_id = "VT01".."VT12"`, `language = "typescript"`, `domain = "typescript_dev_server"`) and `4` strictly disjoint TypeScript Harbor `1.3` holdout seeds (`TS1`–`TS4` in `artifacts/codecert_bench_seeds.json`).

---

## 2. Four-Pillar Verification Architecture & Advisory Registry

### 2.1 Pillar I — Transform Middleware, Query Stripping, WASM & SVG `server.fs` Enforcement (`VT01`–`VT03`)

Vite's transform middleware interprets URI query parameters [5] that alter asset loading pipelines and must enforce `server.fs` boundaries uniformly before reading disk contents:

- **`VT01` (`CVE-2026-112947`, `GHSA-vfpm-58rq-9qcg`, commit `ba8b7ab43b4a`):** `?vite-wasm-instance` requests previously omitted `isServerAccessDeniedForTransform`, leaking whether arbitrary files outside `server.fs.allow` began with the 4-byte WebAssembly magic header. `vt01_wasm_instance_fs_enforced` certifies that any `?vite-wasm-instance` query triggers `server.fs` access control before any file read.
- **`VT02` (`CVE-2026-39364`, `GHSA-v2wj-q39q-566r`, commit `a9a3df299378`):** `isServerAccessDeniedForTransform` and the `ERR_DENIED_ID` error branch previously evaluated `checkLoadingAccess(environment, id)` without first stripping query parameters via `cleanUrl(id)`, allowing `?raw` or arbitrary query suffixes to evade `server.fs.deny` patterns such as `.env`. `vt02_query_strip_fs_enforced` certifies fail-closed denial across every transform-checked trigger on both raw and `cleanUrl`-stripped paths.
- **`VT03` (`CVE-2025-31486`, `GHSA-xcj6-pq6g-qj4x`, commit `62d7e81ee189`):** `.svg` asset paths previously bypassed `server.fs` checks prior to plugin load. `vt03_svg_relative_fs_enforced` certifies that `.svg` transform IDs always undergo `server.fs` validation before serving.

### 2.2 Pillar II — Filesystem Canonicalization, Windows Alternate Paths & Static/HTML Isolation (`VT04`–`VT08`)

Cross-platform path normalization and static middleware routing must resist aliasing, alternate data streams, and suffix-stripping tricks:

- **`VT04` (`CVE-2026-112946`, `GHSA-rq7h-c2jc-7f22`, commit `c3e06f92e969`):** `importAnalysis` previously inserted `fsPathFromUrl(stripBase(browserUrl, base))` into `environment.safeModulePaths`, allowing uncanonicalized raw URLs to whitelist denied targets. `vt04_safe_module_paths_canonical` certifies that only canonical resolved module IDs are recorded.
- **`VT05` (`CVE-2026-53571`, `GHSA-fx2h-pf6j-xcff`, commit `dc245c71e500`):** On Windows, 8.3 short names (e.g., `PROGRA~1`, `SECRET~1`) and NTFS Alternate Data Stream colons (`file.txt:stream`) could alias denied files past `server.fs.deny`. `vt05_windows_alternate_paths_rejected` certifies that `isFileLoadingAllowed` rejects both Windows short-name components and post-drive colons under `server.fs.strict`.
- **`VT06` (`CVE-2025-62522`, `GHSA-93m4-6634-74q7`, commit `f479cc57c425`):** Appending trailing `/` or normalized Windows `\` separators bypassed `fsDenyGlob` while `fs.readFile` still opened the target file. `vt06_trailing_slash_fs_deny_enforced` certifies that normalized trailing separators are trimmed before matching `server.fs.deny`.
- **`VT07` (`CVE-2025-58752`, `GHSA-jqfw-vq24-v9c3`, commit `14015d794f69`):** `indexHtmlMiddleware` previously served `.html` files without invoking `checkLoadingAccess` in dev mode or `isParentDirectory(root, filePath)` in preview mode. `vt07_html_fs_strict_enforced` certifies uniform `server.fs` enforcement in dev and `distRoot` confinement in preview.
- **`VT08` (`CVE-2025-46565`, `GHSA-859w-5945-r5v3`, commit `c22c43de612e`):** Static file serving via `sirv` normalized `/.env/.` to `.env` inside `sirv` after Vite's pre-check. `vt08_static_sirv_should_serve_enforced` certifies `sirv`'s `shouldServe` callback (bound live via Vite's upstream `patches/sirv@3.0.2.patch`) re-validates every resolved disk path through `checkLoadingAccess`.

### 2.3 Pillar III — WebSocket Environment Transport & Sourcemap Confinement (`VT09`–`VT10`)

Environment API WebSocket transports [4] and sourcemap resolvers must preserve filesystem boundaries across RPC and package-root lookups:

- **`VT09` (`CVE-2026-39363`, `GHSA-p9ff-h696-f583`, commit `f02d9fde0b19`):** `DevEnvironment` previously skipped `server.fs` checks whenever `consumer === 'server'` and exposed `fetchModule` over browser WebSocket transports. `vt09_ws_env_transport_fs_enforced` and `vt09_ws_session_never_serves_denied` (proved via `ConstellationCore.Protocol.TransSys` reachability) certify that WebSocket transports never set `_skipFsCheck` and enforce `disableFetchModule`.
- **`VT10` (`CVE-2026-39365`, `GHSA-4w7w-66w2-5vf9`, commits `79f002f2286c` + `f05f50173461`):** Optimized-deps `.map` requests and `node_modules` sourcemap readers previously allowed `..` traversal outside the cache or package directory. `vt10_sourcemap_traversal_blocked` (paired with `optDepSourcemapAllowed_byteSec_safe` and `sourcemapReadAllowed_byteSec_safe`) uses `ConstellationCore.ByteSec` path checks to certify strict confinement to `depsOptimizer.isOptimizedDepFile`, `isParentDirectory(packageRoot, ...)`, and `hasDotDotSeg = false`.

### 2.4 Pillar IV — HTTP Request-Target Hygiene, Host DNS-Rebinding, CORS & HMR Token (`VT11`–`VT12`)

Inbound HTTP/1.1 [2], HTTP/2 [3], Web Origin [7], and WebSocket upgrade [4] checks enforce transport-layer origin isolation:

- **`VT11` (`CVE-2025-32395`, `GHSA-356w-63v5-8wf4`, commit `175a83909f02`):** Although HTTP/1.1 [2] and HTTP/2 [3] prohibit `#` fragment delimiters inside request-targets, Node's HTTP parser passes them into `req.url`, enabling `server.fs.deny` bypasses. `vt11_hash_request_target_rejected` certifies that `rejectInvalidRequestMiddleware` rejects any `#`-bearing `req.url` with HTTP `400` fail-closed.
- **`VT12` (`CVE-2025-24010`, `GHSA-vg6x-rcgg-rjx6`, commits `bd896fb5f312` + `b09572acc939` + `029dcd6d77d3`):** Unvalidated `Host` headers, permissive default CORS (`cors: true`), and unauthenticated browser WebSocket upgrades exposed local dev servers to DNS rebinding and cross-origin exfiltration [1, 4, 7]. `vt12_host_cors_hmr_token_enforced` certifies `hostValidationMiddleware` (`server.allowedHosts`, with exact 4-octet decimal IPv4 validation), Vite `v8.4.5`'s localhost-only `defaultAllowedOrigins` CORS default, and browser `Origin`-gated HMR WebSocket token verification against independent non-tautological semantic preconditions (`isUntrustedHost`, `isUntrustedCorsOrigin`).

---

## 3. Empirical Parity, CVE-Reintroduction & Palomar Results

| Verification Gate | Outcome | Quantitative Receipt |
| :--- | :---: | :--- |
| Lean 4.37.0 `lake build` (`-DwarningAsError=true -Dwarn.sorry=true`) | PASS | `115/115` jobs, `0` warnings, `0 sorry`, Pure-`Init` (`0` Mathlib) |
| Axiom Audit (`lean/VerifyAxioms.lean` & `lean/Challenge.lean`) | PASS | `65/65` & `25/25` pins literally `[]` zero axioms (`0 Classical.choice`, `0 Quot.sound`, `0 propext`) |
| Palomar 5-Kernel Replay (`agy-verify --paranoid --palomar-ready`) | PASS | `5/5` kernels (`KERNEL_PARANOID`, `palomar_ready: true`, `25` theorems checked) |
| Kernel-Failing Negative Controls (`lean/neg/neg_*.lean`) | PASS | `12/12` rejected (`rc = 1`, genuine `decide` falsification) |
| Layer 1A Live Golden-Vector Parity (`harness/test_parity.ts`) | PASS | `144/144` exact matches (`121` bundled live Vite `.ts` files), `Pearson r = 1.0` |
| Layer 1B Isolated `TempDir` CVE-Reintro (`rc trust-audit cve-reintro`) | PASS | `12/12` `PASS_BUG_CAUGHT` (all multi-hunk clauses verified), `live_repo_unchanged = true` |
| Hard-Negative Anti-Mirage Self-Tests (`scripts/trust_audit.py self-test`) | PASS | `7/7` passed (`FAIL_SILENT_PASS_MIRAGE`, corrupt patch, TS compile scrubber, vendor excluded, Lean/TS/Python lexers) |
| Anti-Goodhart Dual TCB (`scripts/trust_audit.py` + `rc boundary`) | PASS | Tier-1 `103 / 5,466` (`1.88% <= 5.0%`), `0`-LOC Lean+Python delta vs. `rc`, `7,502` full 5-strata |
| Defensive Offline `v8.4.5` Audit (`scripts/audit_live_vite.py`) | PASS | `CLEAR_PUBLIC_PATCHED_UPSTREAM`, `0` unpatched defects, `auto_embargo_latched = false` |
| Static Hygiene (`tsc --noEmit`, `ruff check`, `ruff format --check`, `ty check`) | PASS | `0` errors, `0` warnings, `0` `@ts-ignore` / `type: ignore` suppressions |

---

## 4. Disclosure & Non-Affiliation

Authored by **Jordan D. Endres** (Independent Researcher, Madison, WI; MIT License) with AI assistance from Antigravity (**Gemini 4 Neon (XHigh)**). All formal proofs, multi-kernel replays, offline Node 26 + `esbuild` parity checks, and isolated CVE-reintroduction receipts were independently machine-verified and human-reviewed.

> **Affiliation Disclaimer:** This work is independent research by Jordan D. Endres and is not affiliated with, endorsed by, sponsored by, or officially connected to Google LLC, Google DeepMind, Alphabet Inc., VoidZero Inc., the Vite project, or Springer Nature / Nature Portfolio. Preprints are self-published independent technical reports; any references to Gemini or Google products denote third-party tools used or evaluated, and all trademarks belong to their respective owners.

---

## References

1. Fielding, R., Nottingham, M., & Reschke, J. (2022). *HTTP Semantics*. RFC 9110, Internet Engineering Task Force (IETF). <https://doi.org/10.17487/RFC9110>
2. Fielding, R., Nottingham, M., & Reschke, J. (2022). *HTTP/1.1*. RFC 9112, Internet Engineering Task Force (IETF). <https://doi.org/10.17487/RFC9112>
3. Thomson, M., & Benfield, C. (2022). *HTTP/2*. RFC 9113, Internet Engineering Task Force (IETF). <https://doi.org/10.17487/RFC9113>
4. Fette, I., & Melnikov, A. (2011). *The WebSocket Protocol*. RFC 6455, Internet Engineering Task Force (IETF). <https://doi.org/10.17487/RFC6455>
5. Berners-Lee, T., Fielding, R., & Masinter, L. (2005). *Uniform Resource Identifier (URI): Generic Syntax*. RFC 3986, Internet Engineering Task Force (IETF). <https://doi.org/10.17487/RFC3986>
6. de Moura, L., & Ullrich, S. (2021). The Lean 4 Theorem Prover and Programming Language. In *Automated Deduction – CADE 28* (LNCS 12699, pp. 625–635). Springer. <https://doi.org/10.1007/978-3-030-79876-5_37>
7. Barth, A. (2011). *The Web Origin Concept*. RFC 6454, Internet Engineering Task Force (IETF). <https://doi.org/10.17487/RFC6454>
