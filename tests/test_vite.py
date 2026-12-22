#!/usr/bin/env python3
"""End-to-End Archival Verification Suite for ViteCodeCert (`tests/test_vite.py`).

Locks:
  1. Upstream `vitejs/vite v8.4.5` pin (40-hex commit SHA + 14 LF file digests) and verbatim
     `ConstellationCoreSingle.lean v1.1.0` (`2,466` raw lines, `121,482 B`, `ByteSec` + `Protocol`).
  2. Pure-`Init` Lean `4.37.0` axiom pins (`25/25` in `Challenge.lean` and `65/65` in
     `VerifyAxioms.lean` literally `[]` zero axioms; `0 Classical.choice`, `0 Quot.sound`,
     `0 sorryAx`) and `12/12` lowercase `lean/neg/neg_*.lean` controls.
  3. Live Layer 1A `144/144` Node `26` + `esbuild` golden-vector parity (`pearson_r == 1.0`,
     origin-locked `third_party/vite/packages/vite/src`, `0` mismatches) + cross-doc locks.
  4. Layer 1B clean baseline (`12/12`), surgical patch hashes + `git apply --check`,
     `rc_cve_reintro_receipt.json`, and `7/7` hard-negative `scripts/trust_audit.py self-test`.
  5. Anti-Goodhart Dual-TCB boundary (`<= 5.0%` project-owned 4-strata excluding `Vendor/`),
     defensive offline `v8.4.5` audit (`CLEAR_PUBLIC_PATCHED_UPSTREAM`, `0` unpatched defects),
     Penta-HF `v1.4` 12-row export parity, `4` disjoint Harbor `1.3` TS seeds (`TS1`-`TS4`),
     and zero machine-path/secret/embargo leaks + UX byte budgets.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

from scripts.audit_live_vite import run_audit
from scripts.trust_audit import compute_boundary, run_self_test, strip_lean_comments_and_strings

REPO_ROOT = Path(__file__).resolve().parent.parent
UPSTREAM_DIR = REPO_ROOT / "third_party" / "vite"
HARNESS_DIR = REPO_ROOT / "harness"

SKIP_SCAN_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".lake",
        ".venv",
        "third_party",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".ty_cache",
    }
)

ALLOWED_PUBLIC_CODECERT_SLUGS: frozenset[str] = frozenset({"vite-codecert"})

# Built from split literals so this test file never self-matches leak regexes.
MACHINE_PATH_RE = re.compile(
    r"(?:[A-Za-z]:[/\\](?:"
    + "Use"
    + "rs|"
    + "Antigra"
    + "vity)|"
    + "AppDa"
    + r"ta[/\\]Local[/\\]Temp|/ho"
    + r"me/[A-Za-z0-9_.-]+|\b"
    + "jde"
    + r"nd\b)",
    re.IGNORECASE,
)
CODECERT_SLUG_RE = re.compile(r"\b[a-z0-9_-]+-codecert\b")
SECRET_RE = re.compile(
    r"(?:hf_[A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|"
    r"AKIA[0-9A-Z]{16}|BEGIN [A-Z ]*PRIVATE KEY)"
)


def _read_lf(path: Path) -> bytes:
    return path.read_bytes().replace(b"\r\n", b"\n")


def _tracked_text_files() -> list[Path]:
    files: list[Path] = []
    for p in sorted(REPO_ROOT.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(REPO_ROOT).parts
        if any(part in SKIP_SCAN_DIRS for part in rel_parts):
            continue
        if p.suffix.lower() in (
            ".py",
            ".ts",
            ".mts",
            ".lean",
            ".json",
            ".md",
            ".toml",
            ".yaml",
            ".yml",
            ".cff",
            ".diff",
            ".txt",
            ".svg",
        ):
            files.append(p)
    return files


def test_upstream_pin_and_constellation_core_pin() -> None:
    pin = json.loads((REPO_ROOT / "artifacts" / "upstream_pin.json").read_text(encoding="utf-8"))
    assert pin["tag"] == "v8.4.5"
    assert pin["version"] == "8.4.5"
    assert pin["commit_sha"] == "1fe551f1c791a0495f9a32ad041f88d9a4680203"
    assert pin["license"] == "MIT"
    assert pin["pinned_files_count"] == 14
    assert len(pin["file_sha256"]) == 14

    head = subprocess.run(
        ["git", "-C", str(UPSTREAM_DIR), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert head == pin["commit_sha"]

    # Upstream checkout must remain strictly free of node_modules
    assert not (UPSTREAM_DIR / "node_modules").exists()
    assert not (UPSTREAM_DIR / "packages" / "vite" / "node_modules").exists()

    for rel, expected_sha in pin["file_sha256"].items():
        actual_sha = hashlib.sha256(_read_lf(UPSTREAM_DIR / rel)).hexdigest()
        assert actual_sha == expected_sha, f"LF SHA-256 mismatch for {rel}"

    cc_pin = json.loads(
        (REPO_ROOT / "artifacts" / "constellation_core_pin.json").read_text(encoding="utf-8")
    )
    cc_path = REPO_ROOT / cc_pin["vendor_path"]
    raw_cc = cc_path.read_bytes()
    assert len(raw_cc) == 121482
    assert len(raw_cc.splitlines()) == 2466
    assert hashlib.sha256(raw_cc).hexdigest() == cc_pin["sha256"]
    assert cc_pin["sha256"] == "b0d56d27bb430b7f0c67a993888b2a38a86057e965a201764f13cbce04540623"
    assert cc_pin["zenodo_doi"] == "10.5281/zenodo.25484247"
    assert cc_pin["excluded_from_tier1_denominator"] is True


def test_lean_axiom_pins_and_negative_controls() -> None:
    expected_pins = {
        "lean/Challenge.lean": 25,
        "lean/VerifyAxioms.lean": 65,
    }
    for rel, expected_count in expected_pins.items():
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        info_lines = [ln.strip() for ln in text.splitlines() if ln.strip().startswith("/-- info:")]
        assert len(info_lines) == expected_count, (
            f"Expected {expected_count} #guard_msgs pins in {rel}, got {len(info_lines)}"
        )
        for ln in info_lines:
            assert "Classical.choice" not in ln
            assert "Quot.sound" not in ln
            assert "sorryAx" not in ln
            assert "Lean.ofReduceBool" not in ln
            assert "does not depend on any axioms" in ln, f"Unexpected axiom line in {rel}: {ln}"

    neg_dir = REPO_ROOT / "lean" / "neg"
    names = sorted(p.name for p in neg_dir.glob("*.lean"))
    assert len(names) == 12
    assert all(name.startswith("neg_") for name in names)
    assert [name for name in names if name.startswith("Neg")] == []


def test_live_144_golden_vectors_node26_parity_and_cross_doc_lock() -> None:
    gv_path = REPO_ROOT / "artifacts" / "golden_vectors.json"
    raw = gv_path.read_bytes()
    assert b"\r\n" not in raw
    gv = json.loads(raw.decode("utf-8"))
    total = int(gv["total_vectors"])
    assert total == 144 and len(gv["vectors"]) == 144

    env = dict(os.environ)
    env["VITE_EXPECTED_SRC"] = str((UPSTREAM_DIR / "packages" / "vite" / "src").resolve())
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    proc = subprocess.run(
        ["node", str((HARNESS_DIR / "test_parity.ts").resolve())],
        cwd=str(HARNESS_DIR),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 0, f"Node 26 parity failed:\n{proc.stdout}\n{proc.stderr}"
    live_parity = json.loads(proc.stdout)
    assert live_parity["passed"] is True
    assert live_parity["checked_vectors"] == total
    assert live_parity["matched_vectors"] == total
    assert live_parity["mismatches_count"] == 0
    assert live_parity["pearson_r"] == 1.0
    assert live_parity["bundled_vite_ts_files"] >= 100

    for doc_rel in ("README.md", "llms.txt", "docs/REPORT.md", "formalization.yaml"):
        doc_path = REPO_ROOT / doc_rel
        assert doc_path.is_file(), f"Missing locked documentation file: {doc_rel}"
        assert str(total) in doc_path.read_text(encoding="utf-8"), (
            f"{doc_rel} missing locked total_vectors={total}"
        )


def test_cve_reintro_spec_receipt_clean_witness_and_selftest() -> None:
    spec = json.loads(
        (REPO_ROOT / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8")
    )
    receipt = json.loads(
        (REPO_ROOT / "artifacts" / "rc_cve_reintro_receipt.json").read_text(encoding="utf-8")
    )
    assert receipt["verdict"] == "PASS_ALL_BUGS_CAUGHT"
    assert receipt["live_repo_unchanged"] is True
    assert receipt["passed_cases"] == 12 and receipt["total_cases"] == 12

    spec_ids = [c["case_id"] for c in spec["cases"]]
    rec_ids = [c["case_id"] for c in receipt["cases"]]
    assert spec_ids == rec_ids and len(spec_ids) == 12

    for case in spec["cases"]:
        p = REPO_ROOT / case["patch"]
        assert p.is_file()
        sha = hashlib.sha256(_read_lf(p)).hexdigest()
        assert sha == case["patch_sha256"]
        chk = subprocess.run(
            ["git", "-C", str(UPSTREAM_DIR), "apply", "--check", str(p)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert chk.returncode == 0, f"git apply --check failed for {case['patch']}: {chk.stderr}"

    env = dict(os.environ)
    vite_src = str((UPSTREAM_DIR / "packages" / "vite" / "src").resolve())
    env["VITE_EXPECTED_SRC"] = vite_src
    clean = subprocess.run(
        [
            "node",
            str((HARNESS_DIR / "run_witness.ts").resolve()),
            "--case",
            "ALL",
            "--vite-src",
            vite_src,
        ],
        cwd=str(HARNESS_DIR),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert clean.returncode == 0, f"Clean witness baseline failed:\n{clean.stdout}\n{clean.stderr}"

    st = run_self_test(REPO_ROOT)
    assert st["passed"] is True and st["checks_passed"] == 7


def test_dual_tcb_boundary_and_live_audit() -> None:
    b = compute_boundary(REPO_ROOT, max_tier1_ratio=0.05)
    assert b["passed"] is True, f"Trust boundary violations: {b['violations']}"
    assert b["anti_goodhart_vendor_excluded"] is True
    assert b["tier1_spec_loc"] > 0
    assert b["tier1_project_owned_ratio"] <= 0.05
    assert (
        b["tier1_spec_loc"]
        + b["tier2_model_loc"]
        + b["disjoint_proof_lean_loc"]
        + b["safe_host_total_loc"]
        == b["project_owned_4strata_loc"]
    )
    assert b["project_owned_4strata_loc"] + b["vendored_canon_loc"] == b["full_5strata_repo_loc"]

    recorded_b = json.loads(
        (REPO_ROOT / "artifacts" / "trust_boundary_report.json").read_text(encoding="utf-8")
    )
    for k in (
        "tier1_spec_loc",
        "tier2_model_loc",
        "disjoint_proof_lean_loc",
        "safe_host_ts_loc",
        "safe_host_python_loc",
        "project_owned_4strata_loc",
        "vendored_canon_loc",
        "full_5strata_repo_loc",
    ):
        assert recorded_b[k] == b[k], f"Stale trust_boundary_report.json counter {k}"

    live_audit = run_audit()
    assert live_audit["ok"] is True
    assert live_audit["status"] == "CLEAR_PUBLIC_PATCHED_UPSTREAM"
    assert live_audit["auto_embargo_latched"] is False
    assert live_audit["unpatched_live_vulns"] == 0
    assert live_audit["ghsa_patched_verified"] is True
    assert live_audit["historical_guards_present"] == 12

    saved_audit = json.loads(
        (REPO_ROOT / "artifacts" / "live_audit_report.json").read_text(encoding="utf-8")
    )
    assert saved_audit == live_audit


def test_v14_hf_export_and_isolated_harbor_seeds() -> None:
    hf = json.loads(
        (REPO_ROOT / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8")
    )
    seeds = json.loads(
        (REPO_ROOT / "artifacts" / "codecert_bench_seeds.json").read_text(encoding="utf-8")
    )
    assert hf["schema"] == "real_code_bugs_export/v1.4"
    assert hf["auto_embargo_latched"] is False
    assert hf["row_count"] == 12 and len(hf["rows"]) == 12

    required_cols = {
        "bug_id",
        "case_id",
        "repo",
        "language",
        "domain",
        "category",
        "advisory_id",
        "ghsa_id",
        "upstream_repo",
        "upstream_commit",
        "companion_commit",
        "target_files",
        "patch",
        "patch_sha256",
        "patch_diff",
        "lean_disproof_theorem",
        "lean_file",
        "github_permalink",
        "witness_token",
        "cve_reintro_status",
        "version_doi",
        "license",
        "embargo_status",
    }
    export_advisories: set[str] = set()
    export_ghsas: set[str] = set()
    export_commits: set[str] = set()
    export_ids: set[str] = set()
    first_keys: set[str] | None = None
    for row in hf["rows"]:
        row_keys = set(row.keys())
        assert required_cols.issubset(row_keys)
        if first_keys is None:
            first_keys = row_keys
        else:
            assert row_keys == first_keys, "Non-homogeneous keys across HF export rows"
        assert row["bug_id"] == row["case_id"]
        assert row["repo"] == "vite-codecert"
        assert row["language"] == "typescript"
        assert row["domain"] == "typescript_dev_server"
        assert row["category"] == "historical_cve"
        assert row["cve_reintro_status"] == "PASS_BUG_CAUGHT"
        assert row["license"] == "MIT"
        assert row["embargo_status"] == "clear_public_patched_upstream"
        assert isinstance(row["target_files"], str) and row["target_files"].strip()
        export_advisories.add(row["advisory_id"])
        export_ghsas.add(row["ghsa_id"])
        export_commits.add(row["upstream_commit"])
        if row["companion_commit"] is not None:
            for csha in row["companion_commit"].split(","):
                export_commits.add(csha.strip())
        export_ids.add(row["bug_id"])

        patch_bytes = _read_lf(REPO_ROOT / row["patch"])
        assert hashlib.sha256(patch_bytes).hexdigest() == row["patch_sha256"]
        assert patch_bytes.decode("utf-8") == row["patch_diff"]

        lean_path = REPO_ROOT / row["lean_file"]
        assert lean_path.is_file()
        code_lines = strip_lean_comments_and_strings(lean_path.read_text(encoding="utf-8"))
        assert not any(re.search(r"\b(?:sorry|sorryAx)\b", ln) for ln in code_lines)

    assert seeds["harbor_schema_version"] == "1.3"
    assert seeds["disjoint_from_hf_export"] is True
    assert seeds["seed_count"] == 4 and len(seeds["seeds"]) == 4
    seed_advisories = {s["advisory_id"] for s in seeds["seeds"]}
    seed_ghsas = {s["ghsa_id"] for s in seeds["seeds"]}
    seed_commits = {s["upstream_commit"] for s in seeds["seeds"]}
    seed_ids = {s["seed_id"] for s in seeds["seeds"]}
    assert seed_advisories == {
        "CVE-2025-30208",
        "CVE-2025-31125",
        "CVE-2024-45812",
        "CVE-2024-31207",
    }
    assert export_advisories.isdisjoint(seed_advisories)
    assert export_ghsas.isdisjoint(seed_ghsas)
    assert export_commits.isdisjoint(seed_commits)
    assert export_ids.isdisjoint(seed_ids)


def test_zero_path_leaks_allowlist_and_ux_budgets() -> None:
    for p in _tracked_text_files():
        text = p.read_text(encoding="utf-8", errors="replace")
        rel = p.relative_to(REPO_ROOT).as_posix()
        assert not MACHINE_PATH_RE.search(text), f"Machine path leak in {rel}"
        assert not SECRET_RE.search(text), f"Secret token leak in {rel}"
        for slug in CODECERT_SLUG_RE.findall(text):
            assert slug in ALLOWED_PUBLIC_CODECERT_SLUGS, (
                f"Disallowed codecert slug {slug!r} in {rel}"
            )

    readme = REPO_ROOT / "README.md"
    llms = REPO_ROOT / "llms.txt"
    agents = REPO_ROOT / "AGENTS.md"
    security = REPO_ROOT / "SECURITY.md"
    assert readme.is_file() and llms.is_file() and agents.is_file() and security.is_file()
    assert len(readme.read_bytes()) <= 8192
    rtxt = readme.read_text(encoding="utf-8")
    assert "Jordan D. Endres" in rtxt
    assert "0009-0007-1081-324X" in rtxt
    assert "Google DeepMind" in rtxt and "VoidZero Inc." in rtxt and "Springer Nature" in rtxt
    assert len(llms.read_bytes()) <= 2560
    assert len(agents.read_bytes()) <= 2048
