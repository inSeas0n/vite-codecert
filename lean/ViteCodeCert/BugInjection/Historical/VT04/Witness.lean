/-
  ViteCodeCert.BugInjection.Historical.VT04.Witness — CVE-2026-112946 (GHSA-rq7h-c2jc-7f22)
  Commit c3e06f92e969952466b4e2f5801e85e1e00cd905: `safeModulePaths` stored raw URLs rather than canonical IDs.
-/
import ViteCodeCert.Spec.SecuritySpec

namespace ViteCodeCert.BugInjection.Historical.VT04

open ViteCodeCert.Spec.FsStaticWin

/-- Canonical resolved file inside project root: `"/app/etc/secret.js"`. -/
def witnessResolvedId : Bytes := [47, 97, 112, 112, 47, 101, 116, 99, 47, 115, 101, 99, 114, 101, 116, 46, 106, 115]

/-- Unrelated raw browser URL matching a system path: `"/etc/secret.js"`. -/
def witnessRawUrl : Bytes := [47, 101, 116, 99, 47, 115, 101, 99, 114, 101, 116, 46, 106, 115]

/-- Pre-`c3e06f92` buggy `importAnalysis` recording `rawUrl` directly into `safeModulePaths`. -/
def recordSafeModuleIdBuggyVT04 (existing : List Bytes) (_resolvedId : Option Bytes) (rawUrl : Bytes) :
    List Bytes :=
  rawUrl :: existing

end ViteCodeCert.BugInjection.Historical.VT04
