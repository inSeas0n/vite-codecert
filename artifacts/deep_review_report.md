# Independent Post-Remediation Deep Review: `vite-codecert` (`ViteCodeCert`, `vitejs/vite v8.4.5`)

**Target Repository:** `vite-codecert` (`v1.0.0`, Wave 23A)
**Verified Upstream Target:** `vitejs/vite` tag `v8.4.5` (`1fe551f1c791a0495f9a32ad041f88d9a4680203`, MIT)
**Toolchains Independently Checked:** Pure-`Init` Lean `4.37.0` (`0` Mathlib) · Native Windows Node `26.14.0` + `esbuild` · CPython `3.14`
**Review Mode:** Independent, first-principles, read-only adversarial audit (initial pass + post-remediation re-verification)

---

## Final Verdict: `APPROVE`

**Open Defects:** `0` Blockers · `0` Majors · `0` Minors

Independent read-only re-inspection confirmed that **all `12/12` initial Deep Review findings** (`B1`, `B2`, `M1`–`M4`, and `Minor 1`–`Minor 6`) plus both pre-seal notes (`tests/test_vite.py` module docstring update and 2-pass `SHA256SUMS.txt` sealing) are **CLOSED**, with zero regressions, zero soundness gaps, zero axiom leaks, zero CRLF files, and zero machine-path/secret/embargo leaks.

---

## Finding Closure Ledger

| ID | Prior Severity | Status | Verified Remediation Evidence |
| :--- | :---: | :---: | :--- |
| **B1** | Blocker | **CLOSED** | `lean/ViteCodeCert/Spec/SecuritySpec.lean:109-143` replaces tautological `isHostAllowed`/`isDefaultCorsOriginAllowed` hypotheses in `VT12Safe` with independent semantic preconditions `isUntrustedHost` and `isUntrustedCorsOrigin` (plus explicit empty/unequal token clauses). Genuinely proved in `lean/ViteCodeCert/Proofs/RequestHostProofs.lean:81-150` (`isHostAllowed_of_untrusted`, `isDefaultCorsOriginAllowed_of_untrusted`, `vt12_host_cors_hmr_token_enforced`) and disproved in `lean/ViteCodeCert/BugInjection/Historical/VT12/Disproof.lean:11-17` with `0` axioms (`[]`). |
| **B2** | Blocker | **CLOSED** | (a) `lean/EmitGoldenVectors.lean:418-424` implements `main (args : List String)` honoring `--stdout`, matching `.github/workflows/ci.yml:47`. (b) `harness/loader.ts:256-298` and `harness/vite_mocks.ts:82-114` add `{ forceWindows: true }` (`esbuild` `define: { 'process.platform': '"win32"' }`), consumed by `harness/test_parity.ts:183-192, 432` and `harness/run_witness.ts:156-180, 473` alongside POSIX `/app/.env/` in `testVT06` so `ubuntu-latest` CI runs `144/144` parity and `12/12` CVE-reintro cleanly. (c) `SHA256SUMS.txt` sealed via 2-pass `agy-verify --write-sha256sums`. |
| **M1** | Major | **CLOSED** | `lean/ViteCodeCert/Spec/RequestHost.lean:77-126` replaces the dead `anyByteList` predicate in `isIpv4Literal` with an exact zero-axiom 4-octet decimal `0..255` validator (`parseIpv4OctetVal` + `splitDotAux`), rejecting `"."`, `".."`, leading zeros, and `> 255`. |
| **M2** | Major | **CLOSED** | `lean/ViteCodeCert/Spec/SecuritySpec.lean:27-45, 95-103` strengthens `VT02Safe` to an explicit 7-trigger disjunction (proved in `lean/ViteCodeCert/Proofs/TransformQueryProofs.lean:71-107` and disproved in `lean/ViteCodeCert/BugInjection/Historical/VT02/Disproof.lean:11-18`), strengthens `VT10Safe` to reject `hasDotDotSeg = true` on both `optFn` and `smFn` with companion `sourcemapReadAllowed_byteSec_safe` (`lean/ViteCodeCert/Proofs/WsSourcemapProofs.lean:58-123`), accurately scopes `VT03Safe` to `.svg` transform IDs, and documents Tier-1 helper-predicate imports in `docs/TRUSTED_BASE.md:75`. |
| **M3** | Major | **CLOSED** | `scripts/trust_audit.py:231-255, 333-341` removes the `scripts/trust_audit.py` file exemption and audits all `.py` files equally via stdlib `tokenize` (`scan_python_forbidden_tokens`), locked by the 7th hard-negative self-test `reject_python_eval_after_string_literal` (`scripts/trust_audit.py:793-801`, `7/7`). |
| **M4** | Major | **CLOSED** | `artifacts/codecert_bench_seeds.json:20-29, 92-99` aligns `TS1` (`transform.ts`: `isServerAccessDeniedForTransform`, `cleanUrl`, `rawRE`, `urlRE`) and `TS4` (`config.ts`: `fsDenyGlob`, `resolveConfig`) with live pinned `vitejs/vite v8.4.5` while preserving historical provenance and `100%` `TS1`–`TS4` vs. `VT01`–`VT12` disjointness. |
| **Minor 1** | Minor | **CLOSED** | `lean/ViteCodeCert/Spec/FsStaticWin.lean:197-205` and `lean/EmitGoldenVectors.lean:34,41` tighten `matchesDenyRule` to exact `.env`/`.npmrc`, prefix `.env.`, and explicit `*.ext` globs (`*.pem`). |
| **Minor 2** | Minor | **CLOSED** | `lean/VerifyAxioms.lean:1-265` exhaustively pins **all `65/65` (`100%`)** project-owned public theorems as `[]` zero axioms (`0` missing, `0` extra), matching `tests/test_vite.py` and all docs. |
| **Minor 3** | Minor | **CLOSED** | `docs/TRUSTED_BASE.md:68` accurately describes `lean/neg/neg_01..12*.lean` as `by decide` falsification of false-allow claims on the clean `v8.4.5` models. |
| **Minor 4** | Minor | **CLOSED** | `harness/run_witness.ts` collects every failing clause across all multi-hunk cases (`VT02`, `VT07`, `VT09`, `VT10`, `VT12`) and prints repo-relative `src=third_party/vite/packages/vite/src`. Refreshed `artifacts/rc_cve_reintro_receipt.json` confirms every reverted hunk fires simultaneously (`VT02`: 2/2, `VT05`: 2/2, `VT06`: 3/3, `VT07`: 2/2, `VT09`: 3/3, `VT10`: 3/3, `VT12`: 4/4). |
| **Minor 5** | Minor | **CLOSED** | `LICENSE` (`1,073 B`, `21` lines, LF) restored to canonical multi-line SPDX MIT format. |
| **Minor 6** | Minor | **CLOSED** | `scripts/run_ts_witness.py:40` adds `TypeError:` to `TS_COMPILE_OR_IMPORT_RE`. |

---

## Post-Remediation Verification Summary

- **Lean 4.37.0 Soundness & Axiom Pins**: `65` project-owned public theorems (`67` incl. `2` private) + `128` vendored `ConstellationCore v1.1.0` theorems = `195` combined across `52` positive `.lean` files; **`65/65`** `lean/VerifyAxioms.lean` pins and **`25/25`** `lean/Challenge.lean` / `comparator.json` pins literally `[]` zero axioms (`0 Classical.choice`, `0 Quot.sound`, `0 propext`, `0 sorryAx`). `comparator_hash` (`22e54799...`) verified bit-exact.
- **Anti-Goodhart Dual-TCB & Reconciliation**: Live `compute_boundary` matches `artifacts/trust_boundary_report.json` bit-for-bit (`0` violations): **Tier-1 `103 / 5,466` project-owned 4-strata LOC (`1.88% <= 5.0%`)**, `594` Tier-2, `1,624` Disjoint Proofs, `1,622` TS + `1,523` Py (`3,145` Safe Host); **`7,502`** full 5-strata LOC (`1.37%`, excl. `2,036` code / `2,466` raw LOC vendored canon). Exact **`0`-LOC** Lean (`4,357`) and Python (`1,523`) delta vs. `artifacts/rc_trust_boundary_receipt.json` (`5,880` LOC).
- **Cross-Document Parity, Hygiene & Budgets**: Exact numeric parity across `README.md` (`7,532 B <= 8,192 B`), `llms.txt` (`2,437 B <= 2,560 B`), `AGENTS.md` (`1,993 B <= 2,048 B`), `docs/TRUSTED_BASE.md`, `docs/REPORT.md`, `CITATION.cff`, `.zenodo.json`, `codemeta.json`, `formalization.yaml`, and `assets/hero-{light,dark}.svg`. `0` CRLF files, `0` workstation-path/secret/embargo leaks, verbatim non-affiliation disclaimer (including VoidZero Inc. / the Vite project) verified intact.
