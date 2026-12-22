/-
  ViteCodeCert.BugInjection.Historical.VT02.Witness — CVE-2026-39364 (GHSA-v2wj-q39q-566r)
  Commit a9a3df299378d9cbc5f069e3536a369f8188c8ff: `server.fs` checked raw `id` without `cleanUrl(id)`.
-/
import ViteCodeCert.Spec.SecuritySpec

namespace ViteCodeCert.BugInjection.Historical.VT02

open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.TransformQuery

def witnessCfg : FsConfig :=
  { strict := .strictTrue,
    denyBasenames := [[46, 101, 110, 118]],
    denyDirs := [[47, 46, 103, 105, 116, 47]],
    allowDirs := [[47, 97, 112, 112]],
    safeModulePaths := [] }

/-- `"/app/.env?raw"` -/
def witnessId : Bytes := [47, 97, 112, 112, 47, 46, 101, 110, 118, 63, 114, 97, 119]

/-- Pre-`a9a3df29` buggy `isServerAccessDeniedForTransform` checking only unstripped `id`. -/
def isServerAccessDeniedForTransformBuggyVT02 (cfg : FsConfig) (isWin : Bool)
    (id : Bytes) (_cleanReadable fullReadable : Bool) : Bool :=
  if requiresTransformFsCheck cfg id then
    decide (checkLoadingAccess cfg isWin id fullReadable ≠ .allowed)
  else
    false

/-- Pre-`a9a3df29` buggy `ERR_DENIED_ID` catch handler checking only unstripped `id`. -/
def handleErrDeniedIdBuggyVT02 (cfg : FsConfig) (isWin : Bool)
    (id : Bytes) (_cleanReadable fullReadable : Bool) : TransformErrOutcome :=
  match checkLoadingAccess cfg isWin id fullReadable with
  | .denied => .denied403
  | .fallback => .fallbackNext
  | .allowed => .unexpectedError

end ViteCodeCert.BugInjection.Historical.VT02
