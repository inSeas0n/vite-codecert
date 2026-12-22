/-
  ViteCodeCert.BugInjection.Historical.VT08.Witness — CVE-2025-46565 (GHSA-859w-5945-r5v3)
  Commit c22c43de612eebb6c182dd67850c24e4fab8cacb: `/.` under project root bypassed pre-`sirv` `fs.deny` checks.
-/
import ViteCodeCert.Spec.SecuritySpec

namespace ViteCodeCert.BugInjection.Historical.VT08

open ViteCodeCert.Spec.FsStaticWin

def witnessCfg : FsConfig :=
  { strict := .strictTrue,
    denyBasenames := [[46, 101, 110, 118]],
    denyDirs := [[47, 46, 103, 105, 116, 47]],
    allowDirs := [[47, 97, 112, 112]],
    safeModulePaths := [] }

/-- Resolved path passed into `sirv`'s `shouldServe` after collapsing `"/.env/."`: `"/app/.env"`. -/
def witnessResolvedPath : Bytes := [47, 97, 112, 112, 47, 46, 101, 110, 118]

/-- Pre-`c22c43de` buggy `sirv` serving without inside-`sirv` `shouldServe` validation. -/
def sirvShouldServeCheckBuggyVT08 (_cfg : FsConfig) (_isWin : Bool)
    (_resolvedFilePath : Bytes) (_fileReadable : Bool) : StaticServeOutcome :=
  .serveStatic

end ViteCodeCert.BugInjection.Historical.VT08
