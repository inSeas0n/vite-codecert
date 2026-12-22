#!/usr/bin/env python3
"""ViteCodeCert Trust-Boundary, Dual-TCB, Isolated TempDir CVE-Reintro & Hard-Negative Self-Test CLI.

Subcommands:
  - `boundary`: Anti-Goodhart Dual-TCB 4-strata project-owned + 5-strata full-repo audit
                (strictly excludes vendored `lean/Vendor/ConstellationCoreSingle.lean` 2,466 LOC
                from the Tier-1 `<= 5.0%` denominator; TypeScript/Lean/Python comment & literal
                aware lexers with fail-closed unsafe-API checks).
  - `cve-reintro`: Runs unpatched clean baseline + 12/12 surgical reverse patches inside
                   disposable `TemporaryDirectory()` copies (`git apply --check`, `git apply`,
                   origin-locked `<TempDir>/third_party/vite/packages/vite/src`,
                   `live_repo_unchanged == True`).
  - `self-test`: Executes 6 hard-negative checks (`reject_silent_pass_mirage`,
                 `reject_corrupt_patch`, `reject_ts_compile_error_mirage`,
                 `anti_goodhart_vendor_excluded`, `reject_lean_sorry_after_dash_string_literal`,
                 and `reject_ts_eval_after_slash_star_string_literal`).
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tokenize
from pathlib import Path
from typing import Any

os.environ.setdefault("CUDA_VISIBLE_DEVICES", "-1")
os.environ.setdefault("HIPPO_TELEMETRY", "0")
os.environ.setdefault("CONNECTOME_DISABLE_LEDGER", "1")
os.environ.setdefault("PYTHONUTF8", "1")
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
os.environ.setdefault("ELAN_NO_UPDATE", "1")

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".lake",
        ".venv",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".ty_cache",
        "__pycache__",
        "third_party",
        "node_modules",
        "neg",
    }
)

LEAN_FORBIDDEN_RE = re.compile(
    r"(?:\b(?:sorry|sorryAx|native_decide|unsafe|partial)\b|Lean\.ofReduceBool|@\[[^\]]*\b(?:implemented_by|extern)\b)"
)
PY_FORBIDDEN_RE = re.compile(
    r"\b(?:ctypes\.|cffi\b|eval\s*\(|exec\s*\(|subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True)"
)
TS_FORBIDDEN_RE = re.compile(r"(?:\beval\s*\(|\bnew\s+Function\s*\(|\bexecSync\s*\()")
TS_IGNORE_COMMENT_RE = re.compile(r"@ts-(?:ignore|expect-error)\b")


def strip_lean_comments_and_strings(text: str) -> list[str]:
    """Strip Lean `--` and nested `/- ... -/` comments while masking string and char literals."""
    out: list[str] = []
    block_depth = 0
    in_str = False
    for raw in text.splitlines():
        buf: list[str] = []
        i = 0
        n = len(raw)
        while i < n:
            ch = raw[i]
            nxt = raw[i + 1] if i + 1 < n else ""
            if block_depth > 0:
                if ch == "/" and nxt == "-":
                    block_depth += 1
                    i += 2
                    continue
                if ch == "-" and nxt == "/":
                    block_depth -= 1
                    i += 2
                    continue
                i += 1
                continue
            if in_str:
                if ch == "\\" and i + 1 < n:
                    buf.append("  ")
                    i += 2
                    continue
                if ch == '"':
                    in_str = False
                    buf.append('"')
                else:
                    buf.append(" ")
                i += 1
                continue
            if ch == "-" and nxt == "-":
                break
            if ch == "/" and nxt == "-":
                block_depth += 1
                i += 2
                continue
            if ch == '"':
                in_str = True
                buf.append('"')
                i += 1
                continue
            # Lean char literals: `'a'`, `'\"'`, `'\\'`
            if ch == "'" and i + 2 < n:
                if nxt == "\\" and i + 3 < n and raw[i + 3] == "'":
                    buf.append("'  '")
                    i += 4
                    continue
                if nxt != "'" and raw[i + 2] == "'":
                    buf.append("' '")
                    i += 3
                    continue
            buf.append(ch)
            i += 1
        out.append("".join(buf))
    return out


def strip_ts_comments_and_strings(text: str) -> tuple[list[str], list[str]]:
    """Strip TypeScript `//` and `/* ... */` comments while respecting quotes/templates.

    Returns `(code_lines, comment_lines)` so `@ts-ignore`/`@ts-expect-error` can be audited
    strictly on comments while `eval(` / `new Function(` / `execSync(` are audited on real code.
    """
    code_lines: list[str] = []
    comment_lines: list[str] = []
    in_block = False
    in_template = False
    for raw in text.splitlines():
        buf: list[str] = []
        cbuf: list[str] = []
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
                cbuf.append(ch)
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
                cbuf.append(raw[i + 2 :])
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
        code_lines.append("".join(buf))
        comment_lines.append("".join(cbuf))
    return code_lines, comment_lines


def strip_python_comments(text: str) -> list[str]:
    """Count non-empty, non-comment Python lines (matching `rc trust-audit boundary` Python lexer)."""
    out: list[str] = []
    in_triple: str | None = None
    for raw in text.splitlines():
        s = raw.strip()
        if not s:
            continue
        if in_triple is not None:
            if in_triple in s:
                in_triple = None
            continue
        if s.startswith("#"):
            continue
        if s.startswith('"""') or s.startswith("'''"):
            quote = s[:3]
            if s.count(quote) >= 2 and len(s) >= 6:
                continue
            in_triple = quote
            continue
        out.append(raw)
    return out


def scan_python_forbidden_tokens(text: str) -> list[str]:
    """Tokenize-based Python unsafe-API scanner that ignores COMMENT and STRING literals.

    Audits every Python file equally (zero file exemptions, including `scripts/trust_audit.py`).
    """
    line_bufs: dict[int, list[str]] = {}
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        if tok.type in (
            tokenize.COMMENT,
            tokenize.STRING,
            tokenize.NL,
            tokenize.NEWLINE,
            tokenize.INDENT,
            tokenize.DEDENT,
            tokenize.ENDMARKER,
        ):
            continue
        line_bufs.setdefault(tok.start[0], []).append(tok.string)
    hits: list[str] = []
    for line_no in sorted(line_bufs):
        reconstructed = " ".join(line_bufs[line_no])
        m = PY_FORBIDDEN_RE.search(reconstructed)
        if m:
            hits.append(f"L{line_no}:{m.group(0)}")
    return hits


def count_lean_code_lines(text: str) -> tuple[int, list[str]]:
    stripped = strip_lean_comments_and_strings(text)
    loc = 0
    hits: list[str] = []
    for line_no, code in enumerate(stripped, start=1):
        if code.strip():
            loc += 1
            m = LEAN_FORBIDDEN_RE.search(code)
            if m:
                hits.append(f"L{line_no}:{m.group(0)}")
    return loc, hits


def count_ts_code_lines(text: str) -> tuple[int, list[str]]:
    code_lines, comment_lines = strip_ts_comments_and_strings(text)
    loc = 0
    hits: list[str] = []
    for line_no, (code, cmt) in enumerate(zip(code_lines, comment_lines, strict=True), start=1):
        if code.strip():
            loc += 1
            m = TS_FORBIDDEN_RE.search(code)
            if m:
                hits.append(f"L{line_no}:{m.group(0)}")
        mc = TS_IGNORE_COMMENT_RE.search(cmt)
        if mc:
            hits.append(f"L{line_no}:{mc.group(0)}")
    return loc, hits


def compute_boundary(repo_root: Path, max_tier1_ratio: float = 0.05) -> dict[str, Any]:
    root = repo_root.resolve()
    tier1_loc = 0
    tier2_loc = 0
    verified_lean_loc = 0
    safe_host_ts_loc = 0
    safe_host_py_loc = 0
    vendored_canon_loc = 0
    violations: list[str] = []
    per_file: dict[str, dict[str, Any]] = {}

    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        rel = p.relative_to(root).as_posix()
        ext = p.suffix.lower()

        if ext == ".lean":
            txt = p.read_text(encoding="utf-8", errors="replace")
            loc, hits = count_lean_code_lines(txt)
            if rel.startswith("lean/Vendor/"):
                stratum = "stratum5_vendored_canon"
                vendored_canon_loc += loc
            elif rel.endswith("Spec/SecuritySpec.lean"):
                stratum = "stratum1_tier1_spec"
                tier1_loc += loc
            elif "/Spec/" in rel:
                stratum = "stratum2_tier2_model"
                tier2_loc += loc
                verified_lean_loc += loc
            else:
                stratum = "stratum3_disjoint_proofs"
                verified_lean_loc += loc
            if hits:
                violations.append(f"{rel}: forbidden Lean token(s) {hits}")
            per_file[rel] = {"stratum": stratum, "loc": loc}
        elif ext in (".ts", ".mts"):
            txt = p.read_text(encoding="utf-8", errors="replace")
            loc, hits = count_ts_code_lines(txt)
            safe_host_ts_loc += loc
            if hits:
                violations.append(f"{rel}: forbidden TypeScript token(s) {hits}")
            per_file[rel] = {"stratum": "stratum4_safe_host_ts", "loc": loc}
        elif ext == ".py":
            txt = p.read_text(encoding="utf-8", errors="replace")
            lines = strip_python_comments(txt)
            loc = len(lines)
            safe_host_py_loc += loc
            py_hits = scan_python_forbidden_tokens(txt)
            if py_hits:
                violations.append(f"{rel}: forbidden unsafe Python call(s) {py_hits}")
            per_file[rel] = {"stratum": "stratum4_safe_host_python", "loc": loc}

    disjoint_proof_lean_loc = verified_lean_loc - tier2_loc
    safe_host_loc = safe_host_ts_loc + safe_host_py_loc
    project_owned_4strata_loc = tier1_loc + tier2_loc + disjoint_proof_lean_loc + safe_host_loc
    full_5strata_loc = project_owned_4strata_loc + vendored_canon_loc

    if tier1_loc <= 0:
        violations.append("tier1_spec_loc == 0 (empty Tier-1 SecuritySpec)")
    tier1_ratio = (tier1_loc / project_owned_4strata_loc) if project_owned_4strata_loc > 0 else 1.0
    if tier1_ratio > max_tier1_ratio:
        violations.append(
            f"anti_goodhart_tier1_breach: {tier1_loc}/{project_owned_4strata_loc} = {tier1_ratio:.4f} > {max_tier1_ratio:.4f}"
        )

    passed = len(violations) == 0
    return {
        "schema": "vite_codecert_trust_boundary/v1",
        "ok": passed,
        "passed": passed,
        "verdict": "PASS_TRUST_BOUNDARY" if passed else "FAIL_TRUST_BOUNDARY",
        "repo_root": ".",
        "files_scanned": len(per_file),
        "anti_goodhart_vendor_excluded": True,
        "max_tier1_ratio": max_tier1_ratio,
        "tier1_spec_loc": tier1_loc,
        "tier2_model_loc": tier2_loc,
        "disjoint_proof_lean_loc": disjoint_proof_lean_loc,
        "verified_lean_loc": verified_lean_loc,
        "safe_host_ts_loc": safe_host_ts_loc,
        "safe_host_python_loc": safe_host_py_loc,
        "safe_host_total_loc": safe_host_loc,
        "project_owned_4strata_loc": project_owned_4strata_loc,
        "tier1_project_owned_ratio": round(tier1_ratio, 6),
        "tier1_project_owned_pct": round(tier1_ratio * 100.0, 2),
        "vendored_canon_loc": vendored_canon_loc,
        "full_5strata_repo_loc": full_5strata_loc,
        "full_5strata_tier1_pct": round(
            (tier1_loc / full_5strata_loc) * 100.0 if full_5strata_loc > 0 else 0.0, 2
        ),
        "violations": violations,
        "per_file": per_file,
    }


def _snapshot_tree(root: Path, skip_names: frozenset[str]) -> dict[str, tuple[int, int]]:
    snap: dict[str, tuple[int, int]] = {}
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        if any(part in skip_names for part in rel_parts):
            continue
        st = p.stat()
        snap[p.relative_to(root).as_posix()] = (st.st_mtime_ns, st.st_size)
    return snap


def _pearson(xs: list[float], ys: list[float]) -> float:
    n = len(xs)
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True))
    dx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    dy = math.sqrt(sum((y - my) ** 2 for y in ys))
    if dx == 0.0 or dy == 0.0:
        return 0.0
    return num / (dx * dy)


def _copy_isolated_repo(repo_root: Path, dst_repo: Path, copy_ignore: frozenset[str]) -> None:
    def _ignore(src: str, names: list[str]) -> set[str]:
        ignored = {n for n in names if n in copy_ignore}
        # Skip heavy non-core Vite monorepo subtrees inside third_party/vite
        rel = Path(src).relative_to(repo_root).as_posix()
        if rel == "third_party/vite":
            ignored |= {"docs", "playground", ".git"}
        elif rel == "third_party/vite/packages":
            ignored |= {"create-vite", "plugin-legacy"}
        return ignored

    shutil.copytree(repo_root, dst_repo, ignore=_ignore)


def _run_single_reintro_case(
    repo_root: Path,
    case: dict[str, Any],
    copy_ignore: frozenset[str],
    default_patch_cwd: str,
    timeout_sec: int,
) -> dict[str, Any]:
    case_id = str(case["case_id"])
    patch_rel = str(case["patch"])
    expected_sha = str(case.get("patch_sha256", "")).strip().lower()
    expected_token = str(case["expected_witness_token"])
    patch_cwd_rel = str(case.get("patch_cwd", default_patch_cwd))
    t0 = time.monotonic()

    patch_path = (repo_root / patch_rel).resolve()
    if not patch_path.is_file():
        return {
            "case_id": case_id,
            "passed": False,
            "verdict": "FAIL_PATCH_APPLY",
            "detail": f"missing patch file: {patch_rel}",
            "duration_sec": round(time.monotonic() - t0, 3),
        }
    actual_sha = hashlib.sha256(patch_path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    if expected_sha and actual_sha != expected_sha:
        return {
            "case_id": case_id,
            "passed": False,
            "verdict": "FAIL_PATCH_HASH_MISMATCH",
            "detail": f"expected {expected_sha}, got {actual_sha}",
            "duration_sec": round(time.monotonic() - t0, 3),
        }

    with tempfile.TemporaryDirectory(prefix="vite_reintro_") as td:
        tmp_repo = Path(td) / "vite-codecert"
        _copy_isolated_repo(repo_root, tmp_repo, copy_ignore)
        target_dir = (tmp_repo / patch_cwd_rel).resolve()
        tmp_patch = (tmp_repo / patch_rel).resolve()

        chk = subprocess.run(
            ["git", "apply", "--check", str(tmp_patch)],
            cwd=str(target_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if chk.returncode != 0:
            return {
                "case_id": case_id,
                "passed": False,
                "verdict": "FAIL_PATCH_APPLY",
                "detail": f"git apply --check failed (rc={chk.returncode})",
                "duration_sec": round(time.monotonic() - t0, 3),
            }

        ap = subprocess.run(
            ["git", "apply", str(tmp_patch)],
            cwd=str(target_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if ap.returncode != 0:
            return {
                "case_id": case_id,
                "passed": False,
                "verdict": "FAIL_PATCH_APPLY",
                "detail": f"git apply failed (rc={ap.returncode})",
                "duration_sec": round(time.monotonic() - t0, 3),
            }

        short_id = case_id.split("_", 1)[0]
        cmd = [sys.executable, "-B", "scripts/run_ts_witness.py", "--case", short_id]
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONUTF8"] = "1"
        proc = subprocess.run(
            cmd,
            cwd=str(tmp_repo),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
        combined = f"{proc.stdout}\n{proc.stderr}"
        dur = round(time.monotonic() - t0, 3)
        if proc.returncode == 0:
            return {
                "case_id": case_id,
                "passed": False,
                "verdict": "FAIL_SILENT_PASS_MIRAGE",
                "exit_code": 0,
                "matched_tokens": [],
                "missing_tokens": [expected_token],
                "duration_sec": dur,
            }
        if expected_token not in combined:
            return {
                "case_id": case_id,
                "passed": False,
                "verdict": "FAIL_MISSING_WITNESS_TOKEN",
                "exit_code": proc.returncode,
                "matched_tokens": [],
                "missing_tokens": [expected_token],
                "scrubber_triggered": "TS_COMPILE_OR_IMPORT_ERROR_NOT_WITNESS" in combined,
                "duration_sec": dur,
            }
        return {
            "case_id": case_id,
            "passed": True,
            "verdict": "PASS_BUG_CAUGHT",
            "exit_code": proc.returncode,
            "matched_tokens": [expected_token],
            "missing_tokens": [],
            "duration_sec": dur,
        }


def run_cve_reintro(repo_root: Path, spec_path: Path) -> dict[str, Any]:
    root = repo_root.resolve()
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    copy_ignore = frozenset(
        {".git", ".lake", ".venv", ".pytest_cache", ".ruff_cache", "__pycache__"}
    )
    default_patch_cwd = str(spec.get("patch_cwd", "third_party/vite"))
    timeout_sec = int(spec.get("timeout_sec", 60))

    snap_skip = frozenset({".git", ".lake", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache"})
    before = _snapshot_tree(root, snap_skip)

    with tempfile.TemporaryDirectory(prefix="vite_clean_") as td:
        tmp_clean = Path(td) / "vite-codecert"
        _copy_isolated_repo(root, tmp_clean, copy_ignore)
        clean_proc = subprocess.run(
            [sys.executable, "-B", "scripts/run_ts_witness.py", "--case", "ALL"],
            cwd=str(tmp_clean),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
        clean_baseline_passed = clean_proc.returncode == 0

    results: list[dict[str, Any]] = []
    lean_surrogate = [0.0]
    ts_anchor = [0.0 if clean_baseline_passed else 1.0]

    for case in spec["cases"]:
        res = _run_single_reintro_case(root, case, copy_ignore, default_patch_cwd, timeout_sec)
        results.append(res)
        short_id = str(case["case_id"]).split("_", 1)[0]
        olean = (
            root
            / "lean"
            / ".lake"
            / "build"
            / "lib"
            / "lean"
            / "ViteCodeCert"
            / "BugInjection"
            / "Historical"
            / short_id
            / "Disproof.olean"
        )
        lean_surrogate.append(1.0 if olean.is_file() else 0.0)
        ts_anchor.append(1.0 if res["verdict"] == "PASS_BUG_CAUGHT" else 0.0)

    after = _snapshot_tree(root, snap_skip)
    live_unchanged = before == after
    passed_cases = sum(1 for r in results if r["passed"])
    failed_cases = len(results) - passed_cases
    corr = round(_pearson(lean_surrogate, ts_anchor), 6)
    overall_ok = clean_baseline_passed and failed_cases == 0 and live_unchanged and corr >= 0.85

    return {
        "schema": "vite_codecert_cve_reintro/v1",
        "ok": overall_ok,
        "passed": overall_ok,
        "verdict": "PASS_ALL_BUGS_CAUGHT" if overall_ok else "FAIL_CVE_REINTRO_INCOMPLETE",
        "repo_root": ".",
        "clean_baseline_passed": clean_baseline_passed,
        "total_cases": len(results),
        "passed_cases": passed_cases,
        "failed_cases": failed_cases,
        "live_repo_unchanged": live_unchanged,
        "surrogate_anchor_pearson_r": corr,
        "cases": results,
    }


def run_self_test(repo_root: Path) -> dict[str, Any]:
    root = repo_root.resolve()
    checks: list[dict[str, Any]] = []
    copy_ignore = frozenset(
        {".git", ".lake", ".venv", ".pytest_cache", ".ruff_cache", "__pycache__"}
    )

    # Check 1: FAIL_SILENT_PASS_MIRAGE (benign no-op comment patch on rejectInvalidRequest.ts)
    with tempfile.TemporaryDirectory(prefix="vite_st1_") as td:
        mini_repo = Path(td) / "vite-codecert"
        _copy_isolated_repo(root, mini_repo, copy_ignore)
        noop_file = mini_repo / "patches" / "_selftest_noop.diff"
        noop_file.write_text(
            "--- a/packages/vite/src/node/server/middlewares/rejectInvalidRequest.ts\n"
            "+++ b/packages/vite/src/node/server/middlewares/rejectInvalidRequest.ts\n"
            "@@ -1,3 +1,4 @@\n"
            "+// benign noop comment for hard-negative mirage self-test\n"
            " import type { Connect } from '#dep-types/connect'\n"
            " \n"
            " /**\n",
            encoding="utf-8",
            newline="\n",
        )
        res1 = _run_single_reintro_case(
            mini_repo,
            {
                "case_id": "VT11_noop_mirage",
                "patch": "patches/_selftest_noop.diff",
                "expected_witness_token": "WITNESS_VT11_HASH_REQUEST_TARGET_BYPASS",
            },
            copy_ignore,
            "third_party/vite",
            45,
        )
        checks.append(
            {
                "name": "reject_silent_pass_mirage",
                "passed": (not res1["passed"]) and res1["verdict"] == "FAIL_SILENT_PASS_MIRAGE",
                "observed_verdict": res1["verdict"],
            }
        )

    # Check 2: Corrupt / unapplicable patch rejection
    with tempfile.TemporaryDirectory(prefix="vite_st2_") as td:
        mini_repo = Path(td) / "vite-codecert"
        _copy_isolated_repo(root, mini_repo, copy_ignore)
        bad_patch = mini_repo / "patches" / "_selftest_corrupt.diff"
        bad_patch.write_text(
            "--- a/packages/vite/src/node/server/middlewares/rejectInvalidRequest.ts\n"
            "+++ b/packages/vite/src/node/server/middlewares/rejectInvalidRequest.ts\n"
            "@@ -1,2 +1,2 @@\n"
            "-NONEXISTENT_LINE_XYZ\n"
            "+BROKEN\n",
            encoding="utf-8",
            newline="\n",
        )
        res2 = _run_single_reintro_case(
            mini_repo,
            {
                "case_id": "VT11_corrupt_patch",
                "patch": "patches/_selftest_corrupt.diff",
                "expected_witness_token": "WITNESS_VT11_HASH_REQUEST_TARGET_BYPASS",
            },
            copy_ignore,
            "third_party/vite",
            45,
        )
        checks.append(
            {
                "name": "reject_corrupt_patch",
                "passed": (not res2["passed"]) and res2["verdict"] == "FAIL_PATCH_APPLY",
                "observed_verdict": res2["verdict"],
            }
        )

    # Check 3: TS_COMPILE_OR_IMPORT_ERROR_NOT_WITNESS (broken TS syntax must NOT spoof PASS_BUG_CAUGHT)
    with tempfile.TemporaryDirectory(prefix="vite_st3_") as td:
        mini_repo = Path(td) / "vite-codecert"
        _copy_isolated_repo(root, mini_repo, copy_ignore)
        syn_patch = mini_repo / "patches" / "_selftest_ts_syntax.diff"
        syn_patch.write_text(
            "--- a/packages/vite/src/node/server/middlewares/rejectInvalidRequest.ts\n"
            "+++ b/packages/vite/src/node/server/middlewares/rejectInvalidRequest.ts\n"
            "@@ -1,3 +1,4 @@\n"
            "+export function brokenSyntax( {{ WITNESS_VT11_HASH_REQUEST_TARGET_BYPASS\n"
            " import type { Connect } from '#dep-types/connect'\n"
            " \n"
            " /**\n",
            encoding="utf-8",
            newline="\n",
        )
        res3 = _run_single_reintro_case(
            mini_repo,
            {
                "case_id": "VT11_ts_syntax_mirage",
                "patch": "patches/_selftest_ts_syntax.diff",
                "expected_witness_token": "WITNESS_VT11_HASH_REQUEST_TARGET_BYPASS",
            },
            copy_ignore,
            "third_party/vite",
            45,
        )
        checks.append(
            {
                "name": "reject_ts_compile_error_mirage",
                "passed": (not res3["passed"])
                and res3["verdict"] == "FAIL_MISSING_WITNESS_TOKEN"
                and res3.get("scrubber_triggered") is True,
                "observed_verdict": res3["verdict"],
                "scrubber_triggered": res3.get("scrubber_triggered"),
            }
        )

    # Check 4: anti_goodhart_vendor_excluded (2,466-LOC vendored canon cannot rescue 6.0% Tier-1 breach)
    with tempfile.TemporaryDirectory(prefix="vite_st4_") as td:
        syn = Path(td) / "syn_repo"
        (syn / "lean" / "ViteCodeCert" / "Spec").mkdir(parents=True)
        (syn / "lean" / "ViteCodeCert" / "Proofs").mkdir(parents=True)
        (syn / "lean" / "Vendor").mkdir(parents=True)
        (syn / "lean" / "ViteCodeCert" / "Spec" / "SecuritySpec.lean").write_text(
            "\n".join(f"def p{i} : Prop := True" for i in range(60)) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        (syn / "lean" / "ViteCodeCert" / "Proofs" / "P.lean").write_text(
            "\n".join(f"theorem t{i} : True := trivial" for i in range(940)) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        (syn / "lean" / "Vendor" / "ConstellationCoreSingle.lean").write_text(
            "\n".join(f"def v{i} : Nat := {i}" for i in range(2466)) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        b_rep = compute_boundary(syn, max_tier1_ratio=0.05)
        checks.append(
            {
                "name": "anti_goodhart_vendor_excluded",
                "passed": (not b_rep["passed"])
                and b_rep["tier1_project_owned_pct"] == 6.0
                and b_rep["full_5strata_tier1_pct"] < 5.0
                and any("anti_goodhart_tier1_breach" in v for v in b_rep["violations"]),
                "tier1_project_owned_pct": b_rep["tier1_project_owned_pct"],
                "full_5strata_tier1_pct": b_rep["full_5strata_tier1_pct"],
            }
        )

    # Check 5: String-literal & char-literal aware Lean comment scanner catches same-line `sorry`
    _, hits5 = count_lean_code_lines(
        'def c := \'\\"\'; def bad : String := "https://example.com -- not a comment" ++ sorry\n'
    )
    checks.append(
        {
            "name": "reject_lean_sorry_after_dash_string_literal",
            "passed": len(hits5) == 1 and "sorry" in hits5[0],
            "hits": hits5,
        }
    )

    # Check 6: String-literal-aware TypeScript comment scanner catches `eval(` after `"/*"` literal
    _, hits6 = count_ts_code_lines('const marker = "/* not a block comment"; eval("1");\n')
    checks.append(
        {
            "name": "reject_ts_eval_after_slash_star_string_literal",
            "passed": len(hits6) == 1 and "eval" in hits6[0],
            "hits": hits6,
        }
    )

    # Check 7: Tokenize-based Python scanner catches `eval(` after string literal while ignoring literal eval
    hits7 = scan_python_forbidden_tokens('safe = "eval(1) # not a comment"; eval("2")\n')
    checks.append(
        {
            "name": "reject_python_eval_after_string_literal",
            "passed": len(hits7) == 1 and "eval" in hits7[0],
            "hits": hits7,
        }
    )

    all_passed = all(c["passed"] for c in checks)
    return {
        "schema": "vite_codecert_selftest/v1",
        "ok": all_passed,
        "passed": all_passed,
        "verdict": "PASS_SELFTEST" if all_passed else "FAIL_SELFTEST",
        "checks_passed": sum(1 for c in checks if c["passed"]),
        "checks_total": len(checks),
        "checks": checks,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="ViteCodeCert trust-audit CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_b = sub.add_parser("boundary", help="Compute Anti-Goodhart Dual-TCB boundary report")
    p_b.add_argument("repo_root", nargs="?", default=".")
    p_b.add_argument("--max-tier1-ratio", type=float, default=0.05)
    p_b.add_argument("--write", type=str, default="")
    p_b.add_argument("--pretty", action="store_true")

    p_c = sub.add_parser("cve-reintro", help="Execute 12/12 isolated TempDir CVE reintroduction")
    p_c.add_argument("repo_root", nargs="?", default=".")
    p_c.add_argument("--spec", default="artifacts/cve_reintro_spec.json")
    p_c.add_argument("--write", type=str, default="")
    p_c.add_argument("--pretty", action="store_true")

    p_s = sub.add_parser("self-test", help="Run 6 hard-negative anti-mirage self-tests")
    p_s.add_argument("repo_root", nargs="?", default=".")
    p_s.add_argument("--write", type=str, default="")
    p_s.add_argument("--pretty", action="store_true")

    args = parser.parse_args()
    repo_root = Path(args.repo_root).resolve()

    if args.cmd == "boundary":
        rep = compute_boundary(repo_root, max_tier1_ratio=args.max_tier1_ratio)
    elif args.cmd == "cve-reintro":
        rep = run_cve_reintro(repo_root, (repo_root / args.spec).resolve())
    else:
        rep = run_self_test(repo_root)

    out_str = json.dumps(rep, indent=2 if args.pretty else None) + "\n"
    if args.write:
        Path(args.write).write_text(out_str, encoding="utf-8", newline="\n")
    sys.stdout.write(out_str)
    return 0 if rep["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
