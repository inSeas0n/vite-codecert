/-
  ViteCodeCert.BugInjection.Historical.VT11.Witness — CVE-2025-32395 (GHSA-356w-63v5-8wf4)
  Commit 175a83909f02d3b554452a7bd02b9f340cdfef70: HTTP `request-target` containing `#` bypassed `server.fs.deny`.
-/
import ViteCodeCert.Spec.SecuritySpec

namespace ViteCodeCert.BugInjection.Historical.VT11

open ViteCodeCert.Spec.FsStaticWin

/-- Malformed HTTP `request-target` carrying `#`: `"/.env#?raw"`. -/
def witnessUrl : Bytes := [47, 46, 101, 110, 118, 35, 63, 114, 97, 119]

/-- Pre-`175a8390` buggy request middleware without `#` fragment rejection. -/
def acceptRequestTargetBuggyVT11 (_url : Bytes) : Bool := true

end ViteCodeCert.BugInjection.Historical.VT11
