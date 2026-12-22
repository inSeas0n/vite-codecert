/-
  ViteCodeCert.BugInjection.Historical.VT06.Witness — CVE-2025-62522 (GHSA-93m4-6634-74q7)
  Commit f479cc57c425ed41ceb434fecebd63931b1ed4ed: trailing `/` or Windows `\` bypassed `server.fs.deny`.
-/
import ViteCodeCert.Spec.SecuritySpec

namespace ViteCodeCert.BugInjection.Historical.VT06

open ViteCodeCert.Spec.FsStaticWin

def witnessCfg : FsConfig :=
  { strict := .strictTrue,
    denyBasenames := [[46, 101, 110, 118]],
    denyDirs := [[47, 46, 103, 105, 116, 47]],
    allowDirs := [[67, 58, 47, 97, 112, 112]],
    safeModulePaths := [] }

/-- Windows path with trailing backslash: `"C:\app\.env\"` (normalized via `slashBytes` to `"C:/app/.env/"`). -/
def witnessPath : Bytes := [67, 58, 92, 97, 112, 112, 92, 46, 101, 110, 118, 92]

/-- Pre-`f479cc57` buggy `isFileLoadingAllowed` matching `fsDeny` without stripping trailing `/`. -/
def isFileLoadingAllowedBuggyVT06 (cfg : FsConfig) (isWin : Bool) (filePath : Bytes) : Bool :=
  match cfg.strict with
  | .disabled => true
  | .strictTrue | .extended =>
    if isWin && looksLikeWindowsShortNamePath filePath then false
    else if hasAlternateColon isWin filePath then false
    else if matchesFsDeny cfg filePath then false
    else if inSafeModulePaths cfg filePath then true
    else if inAllowDirs cfg filePath then true
    else false

end ViteCodeCert.BugInjection.Historical.VT06
