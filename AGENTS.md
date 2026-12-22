# AGENTS.md — ViteCodeCert

Repository-local verification contract for `vite-codecert` (`vitejs/vite v8.4.5`, Pure-`Init` Lean `4.37.0`, Node `26.14` + `esbuild`, CPython `3.14`).

## Layout
- `lean/`: Pure-`Init` Lean `4.37.0` workspace (`lake_dir = "lean"`, zero repo-root `lean-toolchain`).
  - `lean/Vendor/ConstellationCoreSingle.lean`: Verbatim `v1.1.0` canon (`2,466` raw / `2,036` code LOC, excluded from Tier-1).
  - `lean/ViteCodeCert/Spec/SecuritySpec.lean`: Tier-1 security spec (`103` LOC, `1.88% <= 5.0%`).
  - `lean/ViteCodeCert/{Spec,Proofs,BugInjection}/`: Tier-2 models, `65/65` zero-axiom proofs (`[]`), `12/12` historical disproofs.
  - `lean/neg/neg_*.lean`: `12` lowercase kernel-failing negative controls (`rc = 1`).
- `third_party/vite/`: Gitignored read-only `vitejs/vite v8.4.5` (`1fe551f1c791a0495f9a32ad041f88d9a4680203`); `0` edits, `0` `node_modules`.
- `harness/`, `patches/`, `scripts/`, `tests/`: Isolated `npm` lockfile (`harness/node_modules/` gitignored), origin-locked `esbuild` loader (`144` vectors), `12` reverse diffs, Dual-TCB + `TempDir` CVE-reintro CLI, and archival `pytest`.

## Non-Negotiable Invariants
1. Keep `third_party/vite/` read-only (`0` `node_modules`); run CVE-reintro strictly in `TemporaryDirectory()` with origin-locked `VITE_EXPECTED_SRC`.
2. Maintain `0 sorry`, `0 Classical.choice`, `0 Quot.sound`, `0 native_decide`, and Tier-1 `<= 5.0%` project-owned LOC (excluding `Vendor/`).
3. Keep `artifacts/codecert_bench_seeds.json` (`TS1`-`TS4`) disjoint from `artifacts/hf_bug_injection_export.json` (`VT01`-`VT12`).
4. Never commit `.venv/`, `uv.lock`, `.lake/`, `node_modules/`, or machine-local paths; enforce LF line endings.

## Verification Commands
```bash
cd lean && lake build && lake env lean -D warningAsError=true -D warn.sorry=true VerifyAxioms.lean && cd ..
cd harness && npm ci --no-audit --no-fund && npx tsc --noEmit && cd ..
uv run --no-project --python 3.14 --with pytest pytest tests/ -v -p no:cacheprovider
```
