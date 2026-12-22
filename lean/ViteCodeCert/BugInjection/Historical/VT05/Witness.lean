/-
  ViteCodeCert.BugInjection.Historical.VT05.Witness — CVE-2026-53571 (GHSA-fx2h-pf6j-xcff)
  Commit dc245c71e5007ea4d891a025e2d69ac96c736546: Windows 8.3 short names & NTFS ADS colons bypassed `server.fs.deny`.
-/
import ViteCodeCert.Spec.SecuritySpec

namespace ViteCodeCert.BugInjection.Historical.VT05

open ViteCodeCert.Spec.FsStaticWin

def witnessCfg : FsConfig :=
  { strict := .strictTrue,
    denyBasenames := [[46, 101, 110, 118]],
    denyDirs := [[47, 46, 103, 105, 116, 47]],
    allowDirs := [[67, 58, 47, 97, 112, 112]],
    safeModulePaths := [] }

/-- Windows 8.3 short-name alias: `"C:/app/SECRET~1.ENV"` -/
def witnessShortName : Bytes := [67, 58, 47, 97, 112, 112, 47, 83, 69, 67, 82, 69, 84, 126, 49, 46, 69, 78, 86]

/-- Windows NTFS Alternate Data Stream path: `"C:/app/.env::$DATA"` -/
def witnessNtfsAds : Bytes := [67, 58, 47, 97, 112, 112, 47, 46, 101, 110, 118, 58, 58, 36, 68, 65, 84, 65]

/-- Pre-`dc245c71` buggy `isFileLoadingAllowed` omitting short-name and ADS colon checks. -/
def isFileLoadingAllowedBuggyVT05 (cfg : FsConfig) (_isWin : Bool) (filePath : Bytes) : Bool :=
  match cfg.strict with
  | .disabled => true
  | .strictTrue | .extended =>
    let trimmed := stripTrailingSlash filePath
    if matchesFsDeny cfg trimmed then false
    else if inSafeModulePaths cfg filePath then true
    else if inAllowDirs cfg filePath then true
    else false

end ViteCodeCert.BugInjection.Historical.VT05
