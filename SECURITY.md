# Security & Coordinated Disclosure Policy

`ViteCodeCert` is a defensive-only formal verification campaign targeting **already-patched** historical pure-TypeScript advisories (`VT01`–`VT12`) in pinned `vitejs/vite` tag **`v8.4.5`** (`1fe551f1c791a0495f9a32ad041f88d9a4680203`, `MIT`).

## Scope & Defensive Posture

- All verification, parity checking, and `TemporaryDirectory()` CVE-reintroduction runs execute strictly offline (`0` live network probes, `0` weaponized exploit payloads, `0` external delivery).
- The offline `v8.4.5` audit (`scripts/audit_live_vite.py`, recorded in `artifacts/live_audit_report.json`) honors Vite's upstream `.github/SECURITY.md` threat model, keeping developer-authored `vite.config.*`, plugins, `node_modules`, and explicit `server.proxy` configurations out of security scope while auditing untrusted network request boundaries on the dev and preview servers.
- Result on pinned `v8.4.5`: **`CLEAR_PUBLIC_PATCHED_UPSTREAM`** (`auto_embargo_latched = false`, `0` unpatched in-scope defects discovered across the 11 audited core TypeScript server modules).

## Reporting Upstream `vitejs/vite` Vulnerabilities

If you discover an unpatched security vulnerability in `vitejs/vite`, do **not** open a public issue or pull request. Follow the official upstream Vite security policy:

1. Review the upstream Vite threat model at `https://github.com/vitejs/vite/blob/v8.4.5/.github/SECURITY.md` to confirm the issue is in maintainer scope.
2. Open a private vulnerability report directly on Vite's GitHub Security portal:
   - **Primary channel:** `https://github.com/vitejs/vite/security`

## Reporting Issues in `ViteCodeCert`

To report a soundness bug, TCB gap, or verification-harness flaw in `ViteCodeCert` itself, contact **Jordan D. Endres** (`jdendres93@gmail.com`). Any newly discovered unpatched upstream defect triggers an automatic fail-closed local embargo (`auto_embargo_latched = true`, `0` public export rows) until upstream coordinated disclosure concludes.
