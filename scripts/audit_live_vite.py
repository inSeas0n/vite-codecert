#!/usr/bin/env python3
"""Defensive-Only Offline Security Audit of Pinned `vitejs/vite v8.4.5` Core Modules.

Strictly offline (`0` live network probes, `0` weaponized payloads), honoring
`vitejs/vite/.github/SECURITY.md` (separating trusted developer config/plugins/`node_modules`
from untrusted inbound network requests to the dev and preview servers).

Checks:
  1. Verifies pinned commit SHA (`1fe551f1c791a0495f9a32ad041f88d9a4680203`) and LF SHA-256
     digests of all 14 pinned upstream files against `artifacts/upstream_pin.json`.
  2. Performs comment/string-stripped TypeScript static checks across all 11 core dev-server
     `.ts` modules (scanning for dynamic `eval(` / `new Function(` execution and verifying
     all 12 historical pure-TypeScript CVE guards `VT01-VT12` + `sirv@3.0.2.patch` remain intact).
  3. Gates `ghsa_patched_verified` fail-closed on `artifacts/rc_cve_reintro_receipt.json`
     (`verdict == "PASS_ALL_BUGS_CAUGHT"`, `live_repo_unchanged is True`, `12/12` passed).
  4. Fail-closed Auto-Embargo Latch: if ANY unpatched in-scope defect, missing guard, or
     upstream pin mismatch is detected, sets `auto_embargo_latched = True` and
     `status = "AUTO_EMBARGOED_COORDINATED_DISCLOSURE"`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

os.environ.setdefault("CUDA_VISIBLE_DEVICES", "-1")
os.environ.setdefault("HIPPO_TELEMETRY", "0")
os.environ.setdefault("CONNECTOME_DISABLE_LEDGER", "1")
os.environ.setdefault("PYTHONUTF8", "1")
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
os.environ.setdefault("ELAN_NO_UPDATE", "1")

REPO_ROOT = Path(__file__).resolve().parent.parent
UPSTREAM_DIR = REPO_ROOT / "third_party" / "vite"
UPSTREAM_PIN_PATH = REPO_ROOT / "artifacts" / "upstream_pin.json"
REINTRO_RECEIPT_PATH = REPO_ROOT / "artifacts" / "rc_cve_reintro_receipt.json"

CORE_TS_FILES: tuple[str, ...] = (
    "packages/vite/src/node/plugins/importAnalysis.ts",
    "packages/vite/src/node/server/environment.ts",
    "packages/vite/src/node/server/index.ts",
    "packages/vite/src/node/server/middlewares/hostCheck.ts",
    "packages/vite/src/node/server/middlewares/indexHtml.ts",
    "packages/vite/src/node/server/middlewares/rejectInvalidRequest.ts",
    "packages/vite/src/node/server/middlewares/static.ts",
    "packages/vite/src/node/server/middlewares/transform.ts",
    "packages/vite/src/node/server/sourcemap.ts",
    "packages/vite/src/node/server/transformRequest.ts",
    "packages/vite/src/node/server/ws.ts",
)

COMPANION_FILES: tuple[str, ...] = (
    "packages/vite/package.json",
    "patches/sirv@3.0.2.patch",
    ".github/SECURITY.md",
)

ALL_PINNED_FILES: tuple[str, ...] = CORE_TS_FILES + COMPANION_FILES

DANGEROUS_TS_EVAL_RE = re.compile(r"(?:\beval\s*\(|\bnew\s+Function\s*\()")


def _read_lf(path: Path) -> bytes:
    return path.read_bytes().replace(b"\r\n", b"\n")


def _strip_ts_code_only(text: str) -> list[str]:
    """Strip TypeScript comments and mask string/template literals for static code scanning."""
    out: list[str] = []
    in_block = False
    in_template = False
    for raw in text.splitlines():
        buf: list[str] = []
        i = 0
        n = len(raw)
        in_str: str | None = None
        while i < n:
            ch = raw[i]
            nxt = raw[i + 1] if i + 1 < n else ""
            if in_block:
                if ch == "*" and nxt == "/":
                    in_block = False
                    i += 2
                    continue
                i += 1
                continue
            if in_template:
                if ch == "\\" and i + 1 < n:
                    buf.append("  ")
                    i += 2
                    continue
                if ch == "`":
                    in_template = False
                    buf.append("`")
                else:
                    buf.append(" ")
                i += 1
                continue
            if in_str is not None:
                if ch == "\\" and i + 1 < n:
                    buf.append("  ")
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
                    buf.append(ch)
                else:
                    buf.append(" ")
                i += 1
                continue
            if ch == "/" and nxt == "/":
                break
            if ch == "/" and nxt == "*":
                in_block = True
                i += 2
                continue
            if ch in ('"', "'"):
                in_str = ch
                buf.append(ch)
                i += 1
                continue
            if ch == "`":
                in_template = True
                buf.append("`")
                i += 1
                continue
            buf.append(ch)
            i += 1
        out.append("".join(buf))
    return out


def _static_audit_ts_file(rel: str, src: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for line_no, code in enumerate(_strip_ts_code_only(src), start=1):
        m = DANGEROUS_TS_EVAL_RE.search(code)
        if m:
            findings.append(
                {
                    "file": rel,
                    "line": line_no,
                    "kind": "dangerous_dynamic_eval",
                    "detail": f"dynamic JS code execution token: {m.group(0)}",
                }
            )
    return findings


def _verify_vt01_to_vt12_guards(sources: dict[str, str]) -> list[dict[str, Any]]:
    """Verify all 12 patched pure-TypeScript security invariants remain present in v8.4.5."""
    tr = sources["packages/vite/src/node/server/middlewares/transform.ts"]
    ia = sources["packages/vite/src/node/plugins/importAnalysis.ts"]
    st = sources["packages/vite/src/node/server/middlewares/static.ts"]
    ih = sources["packages/vite/src/node/server/middlewares/indexHtml.ts"]
    en = sources["packages/vite/src/node/server/environment.ts"]
    tq = sources["packages/vite/src/node/server/transformRequest.ts"]
    sm = sources["packages/vite/src/node/server/sourcemap.ts"]
    ri = sources["packages/vite/src/node/server/middlewares/rejectInvalidRequest.ts"]
    hc = sources["packages/vite/src/node/server/middlewares/hostCheck.ts"]
    si = sources["packages/vite/src/node/server/index.ts"]
    ws = sources["packages/vite/src/node/server/ws.ts"]
    sirv_patch = sources["patches/sirv@3.0.2.patch"]

    checks: list[tuple[str, str, bool]] = [
        (
            "VT01",
            "CVE-2026-112947",
            ("wasmInstanceRE.test(id)" in tr)
            and ("const wasmInstanceRE = /[?&]vite-wasm-instance(?:&|$)/" in tr),
        ),
        (
            "VT02",
            "CVE-2026-39364",
            ("checkLoadingAccess(environment, cleanUrl(id)) !== 'allowed'" in tr)
            and ("let servingAccessResult = checkLoadingAccess(environment, cleanUrl(id))" in tr),
        ),
        (
            "VT03",
            "CVE-2025-31486",
            ("svgRE.test(id)" in tr) and ("const svgRE = /\\.svg\\b/" in tr),
        ),
        (
            "VT04",
            "CVE-2026-112946",
            ("environment.safeModulePaths.addId(id)" in ia),
        ),
        (
            "VT05",
            "CVE-2026-53571",
            ("looksLikeWindowsShortNamePath(filePath)" in st)
            and (
                "const hasColon = (hasDriveLetter ? filePath.slice(2) : filePath).includes(':')"
                in st
            ),
        ),
        (
            "VT06",
            "CVE-2025-62522",
            ("const filePathWithoutTrailingSlash = filePath.endsWith('/')" in st)
            and (
                "if (environmentConfig.fsDenyGlob(filePathWithoutTrailingSlash)) return false" in st
            ),
        ),
        (
            "VT07",
            "CVE-2025-58752",
            ("checkLoadingAccess(" in ih)
            and ("respondWithAccessDenied(filePath, server, res)" in ih)
            and ("if (!isParentDirectory(root, filePath))" in ih),
        ),
        (
            "VT08",
            "CVE-2025-46565",
            ("shouldServe: disableFsServeCheck" in st)
            and ("const servingAccessResult = checkLoadingAccess(environment, filePath)" in st)
            and ("opts.shouldServe" in sirv_patch),
        ),
        (
            "VT09",
            "CVE-2026-39363",
            ("!(isWebSocketServer in context.transport)" in en)
            and ("if (context.disableFetchModule)" in en)
            and ("if (options.skipFsCheck || isFileLoadingAllowed(config, slash(file)))" in tq),
        ),
        (
            "VT10",
            "CVE-2026-39365",
            ("if (!depsOptimizer.isOptimizedDepFile(sourcemapPath))" in tr)
            and ("if (!isParentDirectory(packageRoot, resolvedSourcePathNormalized))" in sm)
            and ("!isParentDirectory(packageRoot, normalizePath(resolvedPath))" in sm),
        ),
        (
            "VT11",
            "CVE-2025-32395",
            ("if (req.url?.includes('#'))" in ri)
            and ("res.writeHead(400)" in ri)
            and ("rejectInvalidRequestMiddleware()" in si),
        ),
        (
            "VT12",
            "CVE-2025-24010",
            ("originalHostValidationMiddleware({" in hc)
            and ("cors: { origin: defaultAllowedOrigins }" in si)
            and ("!isHostAllowed(req.headers.host, allowedHosts)" in ws)
            and ("return hasValidToken(config, parsedUrl)" in ws),
        ),
    ]
    return [{"id": cid, "advisory_id": cve, "guard_present": ok} for cid, cve, ok in checks]


def run_audit() -> dict[str, Any]:
    pin = json.loads(UPSTREAM_PIN_PATH.read_text(encoding="utf-8"))
    head_proc = subprocess.run(
        ["git", "-C", str(UPSTREAM_DIR), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    )
    actual_head = head_proc.stdout.strip()
    head_ok = actual_head == pin["commit_sha"]

    sources: dict[str, str] = {}
    pin_mismatches: list[str] = []
    findings: list[dict[str, Any]] = []

    for rel in ALL_PINNED_FILES:
        p = UPSTREAM_DIR / rel
        if not p.is_file():
            pin_mismatches.append(rel)
            continue
        raw = _read_lf(p)
        sha = hashlib.sha256(raw).hexdigest()
        if sha != pin["file_sha256"].get(rel):
            pin_mismatches.append(rel)
        text = raw.decode("utf-8")
        sources[rel] = text
        if rel in CORE_TS_FILES:
            findings.extend(_static_audit_ts_file(rel, text))

    guard_results = _verify_vt01_to_vt12_guards(sources) if not pin_mismatches else []
    missing_guards = [g for g in guard_results if not g["guard_present"]]
    for mg in missing_guards:
        findings.append(
            {
                "file": "packages/vite/src/node/*",
                "line": 0,
                "kind": "missing_security_guard",
                "detail": f"{mg['id']} ({mg['advisory_id']}) guard missing in v8.4.5",
            }
        )

    reintro_verified = False
    if REINTRO_RECEIPT_PATH.is_file():
        rr = json.loads(REINTRO_RECEIPT_PATH.read_text(encoding="utf-8"))
        reintro_verified = (
            rr.get("verdict") == "PASS_ALL_BUGS_CAUGHT"
            and rr.get("live_repo_unchanged") is True
            and int(rr.get("passed_cases", 0)) == int(rr.get("total_cases", -1))
            and int(rr.get("total_cases", 0)) == 12
        )

    security_md_present = (UPSTREAM_DIR / ".github" / "SECURITY.md").is_file()
    unpatched_count = len(findings)
    auto_embargo_latched = (
        unpatched_count > 0 or not head_ok or len(pin_mismatches) > 0 or not security_md_present
    )
    status = (
        "AUTO_EMBARGOED_COORDINATED_DISCLOSURE"
        if auto_embargo_latched
        else "CLEAR_PUBLIC_PATCHED_UPSTREAM"
    )

    return {
        "schema": "vite_codecert_live_audit/v1",
        "ok": (not auto_embargo_latched) and reintro_verified,
        "status": status,
        "auto_embargo_latched": auto_embargo_latched,
        "unpatched_live_vulns": unpatched_count,
        "unpatched_defects_found": unpatched_count,
        "upstream_repo": pin["upstream_repo"],
        "upstream_tag": pin["tag"],
        "upstream_commit": actual_head,
        "upstream_head_matches_pin": head_ok,
        "pin_mismatches": pin_mismatches,
        "security_policy_honored": security_md_present,
        "audited_core_files": list(CORE_TS_FILES),
        "companion_pinned_files": list(COMPANION_FILES),
        "excluded_per_security_policy": [
            ".github/SECURITY.md Trusted: vite.config.*, CLI flags, plugins, and transitive dependencies",
            ".github/SECURITY.md Trusted: project source files, assets, and node_modules",
            ".github/SECURITY.md Trusted: developer-configured outbound server.proxy targets",
            ".github/SECURITY.md Out-of-Scope: dev/preview server availability issues and file-existence disclosure",
            "Third-party dependency-bump advisories (Rolldown, upstream sirv, launch-editor)",
        ],
        "offline_only": True,
        "live_network_probes": 0,
        "ghsa_patched_verified": reintro_verified and len(missing_guards) == 0,
        "historical_guards_checked": len(guard_results),
        "historical_guards_present": sum(1 for g in guard_results if g["guard_present"]),
        "guard_results": guard_results,
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Defensive offline audit of pinned Vite v8.4.5")
    parser.add_argument("--write", type=str, default="", help="Optional path to write JSON report")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args()

    report = run_audit()
    payload = json.dumps(report, indent=2 if args.pretty else None) + "\n"
    if args.write:
        out_path = Path(args.write)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8", newline="\n")
    sys.stdout.write(payload)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
