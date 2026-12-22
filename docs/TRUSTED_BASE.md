# Trusted Computing Base (TCB) & Anti-Goodhart Dual Accounting

**Project:** `ViteCodeCert` (`v1.0.0`, MIT License)
**Target:** `vitejs/vite` tag `v8.4.5` (`1fe551f1c791a0495f9a32ad041f88d9a4680203`, `MIT`)
**Toolchain:** Pure-`Init` Lean `4.37.0` (`0` Mathlib, `0` axioms `[]` across all `65/65` project-owned public theorems) + Native Windows Node `26.14.0` + `esbuild` + CPython `3.14` (`0` Docker, `0` WSL2, `0 B` GPU)

---

## 1. Anti-Goodhart Dual TCB Accounting & `rc trust-audit boundary` Reconciliation

To prevent denominator inflation from a vendored shared proof canon (`lean/Vendor/ConstellationCoreSingle.lean`, `2,466` raw lines / `2,036` non-comment code LOC), `ViteCodeCert` enforces the `Tier-1 <= 5.0%` gate strictly on the **4-Strata Project-Owned Denominator** (excluding `lean/Vendor/`), enforced programmatically by the `anti_goodhart_vendor_excluded` negative unit test inside `scripts/trust_audit.py self-test`, and transparently reports the full **5-Strata Repo Sum** alongside it.

### 1.1 Project-Owned 4-Strata Partition (`5,466 LOC`, Vendor Excluded)

| Stratum | Scope | Code LOC | Share of 4-Strata | Gate |
| :--- | :--- | ---: | ---: | :---: |
| **Stratum 1: Tier-1 Security Spec** | `lean/ViteCodeCert/Spec/SecuritySpec.lean` | `103` | **`1.88%`** | `PASS (<= 5.00%)` |
| **Stratum 2: Tier-2 Executable Models** | `lean/ViteCodeCert/Spec/{FsStaticWin,RequestHost,TransformQuery,WsSourcemap}.lean` | `594` | `10.87%` | Verified Lean |
| **Stratum 3: Disjoint Lean Proofs** | `Proofs/*.lean`, `BugInjection/**/*.lean`, `ViteCodeCert.lean`, `Challenge.lean`, `VerifyAxioms.lean`, `EmitGoldenVectors.lean` | `1,624` | `29.71%` | Verified Lean |
| **Stratum 4: Safe Host TS + Python** | `harness/*.ts` (`1,622` LOC, `0` `@ts-ignore`/`eval`) + `scripts/*.py` & `tests/*.py` (`1,523` LOC, `0` ctypes/cffi, `0` exemptions) | `3,145` | `57.54%` | Safe Host |
| **Project-Owned 4-Strata Total** | `60` project-owned source files (`51` `.lean` + `5` `.ts` + `4` `.py`) | **`5,466`** | **`100.00%`** | **`PASS_TRUST_BOUNDARY`** |

*(Even on the Lean + Python subset alone without TypeScript safe-host code, Tier-1 is `103 / 3,844 = 2.68% <= 5.00%`.)*

### 1.2 Full 5-Strata Repo Sum & Exact `rc trust-audit boundary` Reconciliation (`7,502 LOC`)

| Stratum / Counter | `scripts/trust_audit.py` | `rc trust-audit boundary` | Delta |
| :--- | ---: | ---: | ---: |
| Project-Owned Lean (`Strata 1 + 2 + 3`, `51` files) | `2,321` | — | — |
| **Stratum 5: Vendored Canon** (`lean/Vendor/ConstellationCoreSingle.lean`, `v1.1.0`, DOI `10.5281/zenodo.25484247`) | `2,036` (`2,466` raw lines) | — | — |
| Total Machine-Verified Lean (`52` positive `.lean` files) | `4,357` | `4,357` | **`0`** |
| Total Safe Host Python (`4` `.py` files, audited via stdlib `tokenize`) | `1,523` | `1,523` | **`0`** |
| Total Safe Host TypeScript (`5` `.ts` files in `harness/`) | `1,622` | `0` *(TS not scanned by `rc`)* | **`+1,622`** |
| **Full 5-Strata Total (`61` vs `56` scanned files)** | **`7,502`** | **`5,880`** | **`+1,622` (TS only)** |
| Unverified Boundary LOC (`beta_audit`) | `0` (`0.00%`) | `0` (`0.00%`) | **`0`** |
| Tier-1 Ratio over Full 5-Strata (Informational Only) | `1.37%` | — | — |

The Lean (`4,357` LOC across `52` files) and Python (`1,523` LOC across `4` files) counts reconcile to an exact **`0`-LOC delta** against `rc trust-audit boundary`. The `+1,622`-LOC difference corresponds strictly and exclusively to the `5` Safe Host TypeScript harness files (`harness/*.ts`), which `scripts/trust_audit.py` audits using a string- and template-literal-aware TypeScript lexer enforcing `0` `eval(`, `0` `new Function(`, `0` `execSync(`, and `0` `@ts-ignore`/`@ts-expect-error` directives (cross-checked via `npx tsc --noEmit`). Python unsafe-API checks run via stdlib `tokenize` across all `4` `.py` files with zero file exemptions.

### 1.3 Per-Module Tier-2 Executable Model & Safe Host Breakdown

Populated directly from `artifacts/trust_boundary_report.json["per_file"]`:

| File | Stratum | Code LOC |
| :--- | :--- | ---: |
| `lean/ViteCodeCert/Spec/SecuritySpec.lean` | Stratum 1 (Tier-1 Security Spec) | `103` |
| `lean/ViteCodeCert/Spec/FsStaticWin.lean` | Stratum 2 (Tier-2 Model — Pillar II) | `208` |
| `lean/ViteCodeCert/Spec/RequestHost.lean` | Stratum 2 (Tier-2 Model — Pillar IV) | `190` |
| `lean/ViteCodeCert/Spec/TransformQuery.lean` | Stratum 2 (Tier-2 Model — Pillar I) | `101` |
| `lean/ViteCodeCert/Spec/WsSourcemap.lean` | Stratum 2 (Tier-2 Model — Pillar III) | `95` |
| `lean/Vendor/ConstellationCoreSingle.lean` | Stratum 5 (Vendored Canon `v1.1.0`, `ByteSec` + `Protocol`) | `2,036` |
| `harness/run_witness.ts` | Stratum 4 (Safe Host TS — 12 CVE Witnesses) | `482` |
| `harness/test_parity.ts` | Stratum 4 (Safe Host TS — 144 Golden Vectors) | `467` |
| `harness/vite_mocks.ts` | Stratum 4 (Safe Host TS — In-Memory HTTP/WS Mocks) | `378` |
| `harness/loader.ts` | Stratum 4 (Safe Host TS — Origin-Locked `esbuild` Loader) | `284` |
| `harness/ambient.d.ts` | Stratum 4 (Safe Host TS — Ambient Node Types) | `11` |
| `scripts/trust_audit.py` | Stratum 4 (Safe Host Python — Boundary/Reintro/7-Check Self-Test) | `751` |
| `tests/test_vite.py` | Stratum 4 (Safe Host Python — Archival Gate Suite) | `353` |
| `scripts/audit_live_vite.py` | Stratum 4 (Safe Host Python — Offline Defensive Audit) | `318` |
| `scripts/run_ts_witness.py` | Stratum 4 (Safe Host Python — Witness Runner + Scrubber) | `101` |

---

## 2. Axiom Footprint & Multi-Kernel Replay

- **Zero Axioms (`[]`), Zero Mathlib, Zero `sorryAx`, Zero `native_decide`, Zero `Classical.choice`, Zero `Quot.sound`:** All `65/65` project-owned public theorems pinned exhaustively in `lean/VerifyAxioms.lean` and all `25/25` Palomar theorems pinned in `lean/Challenge.lean` and `comparator.json` (`1` master conjunction + `12` pillar soundness theorems + `12` historical disproofs) depend on literally **`[]` (zero axioms)** — strictly below the `<= {propext}` ceiling. Project-owned Lean contains `65` public theorems (`67` incl. `2` private), plus `102` public (`128` total) vendored `ConstellationCore v1.1.0` theorems (`195` total across `52` positive `.lean` files).
- **Palomar 5-Kernel Replay:** Independently verified across `5/5` kernels (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`) with `KERNEL_PARANOID` and `palomar_ready: true`. `lean4lean` is explicitly skipped due to `.olean` v4.37.0 header incompatibility.
- **Negative Controls:** All `12` lowercase kernel-failing controls under `lean/neg/neg_01_*.lean`..`neg_12_*.lean` fail kernel checking (`rc = 1`) via genuine `by decide` falsification of false-allow claims on the clean `v8.4.5` models.

---

## 3. Modeling Boundaries & Explicit Assumptions

1. **Pure-TypeScript Vite Dev-Server Scope (`packages/vite/src/node/`):** This campaign verifies Vite's own TypeScript dev-server and preview security guards in `v8.4.5` (`transform.ts`, `importAnalysis.ts`, `static.ts`, `indexHtml.ts`, `environment.ts`, `transformRequest.ts`, `sourcemap.ts`, `rejectInvalidRequest.ts`, `hostCheck.ts`, `server/index.ts`, `server/ws.ts`). Third-party dependency-bump advisories (e.g., Rolldown, upstream `sirv`, `launch-editor`) are explicitly excluded from the 12-CVE cohort.
2. **Tier-1 Specification Review Scope:** `lean/ViteCodeCert/Spec/SecuritySpec.lean` (`103` LOC) states all 12 security specifications (`VT01Safe`–`VT12Safe`) using non-tautological semantic preconditions (e.g., explicit 7-trigger disjunction in `VT02Safe`, `hasDotDotSeg` traversal rejection in `VT10Safe`, and independent `isUntrustedHost` / `isUntrustedCorsOrigin` predicates in `VT12Safe`). Because `SecuritySpec.lean` imports helper parsers and byte predicates from Tier-2 (`Spec/{FsStaticWin,TransformQuery,WsSourcemap,RequestHost}.lean`, `594` LOC) and `ConstellationCore.ByteSec`, human review of Tier-1 specification semantics includes those helper predicate definitions.
3. **In-Memory Upstream `sirv@3.0.2.patch` & Cross-Platform Windows Mode:** Vite `v8.4.5` ships `patches/sirv@3.0.2.patch` to wire `opts.shouldServe(abs)` into `sirv@3.0.2`. Because `third_party/vite` remains strictly read-only with `0` `node_modules`, `harness/loader.ts` applies Vite's exact `sirv@3.0.2.patch` in memory when bundling `sirv` (failing closed with `SIRV_PATCH_ANCHOR_MISSING` if any anchor drifts) and supports an explicit `{ forceWindows: true }` `esbuild` `process.platform = "win32"` bundle for Windows-specific `VT05`/`VT06` checks so `144/144` parity and `12/12` CVE-reintro execute identically on both Windows and Linux CI (`0` ambient fallback, `0` writes to `third_party/vite`).
4. **Abstraction Bridge (Lean Tier-2 Models vs. Live Node 26 + `esbuild`):** Lean theorems prove universal properties over raw ASCII `List Nat` and finite-state Tier-2 models (`Spec/*.lean`, adopting `ConstellationCore.ByteSec` and `ConstellationCore.Protocol.TransSys`), including exact 4-octet decimal `0..255` IPv4 validation and Vite `v8.4.5`'s localhost-only `defaultAllowedOrigins` CORS default (`VT12`). Fidelity to live `vitejs/vite v8.4.5` is locked via Layer 1A (`144/144` golden vectors, `Pearson r = 1.0`, `0` mismatches) and Layer 1B (`12/12` isolated `TemporaryDirectory()` reverse patches catching every hunk across multi-hunk cases, `7/7` hard-negative anti-mirage self-tests, and `TS_COMPILE_OR_IMPORT_ERROR_NOT_WITNESS` token scrubbing).
5. **Sub-Cohort Support (`n < 5` Epistemic Null Floor) & Upstream Threat Model:** Pillar cohorts contain `n = 2..5` advisories (`3` in Pillar I, `5` in Pillar II, `2` in Pillar III, `2` in Pillar IV), while the full campaign cohort contains `n = 12` advisories and `144` golden vectors (`12` per CVE); sub-cohort advisory rates with `n < 5` are suppressed from statistical display inference while preserving exact raw counts. Trust remains anchored in Node `26.14.0`, `esbuild`, pinned middleware dependencies in `harness/package-lock.json`, CPython `3.14`, and Lean `4.37.0` / Palomar kernels. Per `vitejs/vite/.github/SECURITY.md`, developer-authored `vite.config.*`, plugins, `node_modules`, explicit `server.proxy` targets, and availability issues are trusted / out of security scope.
