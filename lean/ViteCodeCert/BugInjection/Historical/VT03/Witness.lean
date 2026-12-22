/-
  ViteCodeCert.BugInjection.Historical.VT03.Witness — CVE-2025-31486 (GHSA-xcj6-pq6g-qj4x)
  Commit 62d7e81ee189d65899bb65f3263ddbd85247b647: `.svg` and relative transform paths bypassed `server.fs`.
-/
import ViteCodeCert.Spec.SecuritySpec

namespace ViteCodeCert.BugInjection.Historical.VT03

open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.TransformQuery

def witnessCfg : FsConfig :=
  { strict := .strictTrue,
    denyBasenames := [[46, 101, 110, 118]],
    denyDirs := [[47, 46, 103, 105, 116, 47]],
    allowDirs := [[47, 97, 112, 112]],
    safeModulePaths := [] }

/-- `"/outside/secret.svg"` (resolved from relative traversal outside `server.fs.allow`). -/
def witnessId : Bytes := [47, 111, 117, 116, 115, 105, 100, 101, 47, 115, 101, 99, 114, 101, 116, 46, 115, 118, 103]

/-- Pre-`62d7e81e` buggy `requiresTransformFsCheck` omitting `svgRE`. -/
def requiresTransformFsCheckBuggyVT03 (cfg : FsConfig) (id : Bytes) : Bool :=
  match cfg.strict with
  | .extended => true
  | .disabled | .strictTrue =>
    hasRawQuery id || hasUrlQuery id || hasInlineQuery id ||
    hasWasmDirectExt id || hasWasmInstanceQuery id

def isServerAccessDeniedForTransformBuggyVT03 (cfg : FsConfig) (isWin : Bool)
    (id : Bytes) (cleanReadable fullReadable : Bool) : Bool :=
  if requiresTransformFsCheckBuggyVT03 cfg id then
    decide (checkLoadingAccess cfg isWin (cleanUrlBytes id) cleanReadable ≠ .allowed) ||
    decide (checkLoadingAccess cfg isWin id fullReadable ≠ .allowed)
  else
    false

end ViteCodeCert.BugInjection.Historical.VT03
