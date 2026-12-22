#!/usr/bin/env python3
"""Isolated TempDir Native Windows Node 26 + esbuild Witness Runner (`scripts/run_ts_witness.py`).

Executes a single witness case (or `ALL`) in `harness/run_witness.ts` strictly against
`<cwd>/third_party/vite/packages/vite/src` via `--vite-src` + `VITE_EXPECTED_SRC`.
Rejects TypeScript compile/syntax/bundle/import errors (`TS_COMPILE_OR_IMPORT_ERROR_NOT_WITNESS`)
by scrubbing every `WITNESS_*` substring on build/import/syntax diagnostics so broken reverse
patches can never spoof `PASS_BUG_CAUGHT`.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

VALID_CASES: frozenset[str] = frozenset(
    {
        "VT01",
        "VT02",
        "VT03",
        "VT04",
        "VT05",
        "VT06",
        "VT07",
        "VT08",
        "VT09",
        "VT10",
        "VT11",
        "VT12",
        "ALL",
    }
)

TS_COMPILE_OR_IMPORT_RE = re.compile(
    r"(?:Build failed with \d+ error|SyntaxError:|TypeError:|ERR_MODULE_NOT_FOUND|"
    r"ERR_UNSUPPORTED_DIR_IMPORT|ORIGIN_LOCK_ERROR|ESBUILD_BUNDLE_ERROR|"
    r"SIRV_PATCH_ANCHOR_MISSING|UNEXPECTED_STUB_CALL|ReferenceError:|"
    r"Cannot find module|Cannot find package|Unexpected token|Expected \")"
)
WITNESS_RE = re.compile(r"WITNESS_[A-Z0-9_]+")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run isolated Vite TypeScript witness")
    parser.add_argument("--case", required=True, choices=sorted(VALID_CASES))
    args = parser.parse_args()

    cwd = Path.cwd().resolve()
    vite_src = (cwd / "third_party" / "vite" / "packages" / "vite" / "src").resolve()
    sentinel = vite_src / "node" / "server" / "middlewares" / "static.ts"
    if not sentinel.is_file():
        print(f"MISSING_VITE_SRC: {sentinel}", file=sys.stderr)
        return 2

    env = dict(os.environ)
    env["VITE_EXPECTED_SRC"] = str(vite_src)
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["PYTHONUTF8"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["ELAN_NO_UPDATE"] = "1"

    harness_dir = (cwd / "harness").resolve()
    if not (harness_dir / "node_modules").is_dir():
        npm_exe = shutil.which("npm.cmd") or shutil.which("npm")
        if not npm_exe:
            print("TS_COMPILE_OR_IMPORT_ERROR_NOT_WITNESS", file=sys.stderr)
            print("MISSING_NPM_EXECUTABLE_FOR_OFFLINE_HYDRATION", file=sys.stderr)
            return 2
        hydrate = subprocess.run(
            [npm_exe, "ci", "--offline", "--no-audit", "--no-fund"],
            cwd=str(harness_dir),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if hydrate.returncode != 0:
            scrubbed = WITNESS_RE.sub("SCRUBBED_TOKEN", f"{hydrate.stdout}\n{hydrate.stderr}")
            print("TS_COMPILE_OR_IMPORT_ERROR_NOT_WITNESS", file=sys.stderr)
            print(scrubbed, file=sys.stderr)
            return 2

    cmd = [
        "node",
        str((harness_dir / "run_witness.ts").resolve()),
        "--case",
        args.case,
        "--vite-src",
        str(vite_src),
    ]
    proc = subprocess.run(
        cmd,
        cwd=str(harness_dir),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    combined = f"{proc.stdout}\n{proc.stderr}"
    if proc.returncode != 0 and (proc.returncode >= 2 or TS_COMPILE_OR_IMPORT_RE.search(combined)):
        scrubbed = WITNESS_RE.sub("SCRUBBED_TOKEN", combined)
        print("TS_COMPILE_OR_IMPORT_ERROR_NOT_WITNESS", file=sys.stderr)
        print(scrubbed, file=sys.stderr)
        return proc.returncode

    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
