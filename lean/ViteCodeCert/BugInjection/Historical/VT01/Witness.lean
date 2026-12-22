/-
  ViteCodeCert.BugInjection.Historical.VT01.Witness — CVE-2026-112947 (GHSA-vfpm-58rq-9qcg)
  Commit ba8b7ab43b4afa5d0292ab4b6e3a7b5033cc9c73: `?vite-wasm-instance` bypassed `server.fs`.
-/
import ViteCodeCert.Spec.SecuritySpec

namespace ViteCodeCert.BugInjection.Historical.VT01

open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.TransformQuery

def witnessCfg : FsConfig :=
  { strict := .strictTrue,
    denyBasenames := [[46, 101, 110, 118]],
    denyDirs := [[47, 46, 103, 105, 116, 47]],
    allowDirs := [[47, 97, 112, 112]],
    safeModulePaths := [] }

/-- `"/outside/secret.txt?vite-wasm-instance"` -/
def witnessId : Bytes := [47, 111, 117, 116, 115, 105, 100, 101, 47, 115, 101, 99, 114, 101, 116, 46, 116, 120, 116, 63, 118, 105, 116, 101, 45, 119, 97, 115, 109, 45, 105, 110, 115, 116, 97, 110, 99, 101]

/-- Pre-`ba8b7ab4` buggy `requiresTransformFsCheck` omitting `wasmInstanceRE`. -/
def requiresTransformFsCheckBuggyVT01 (cfg : FsConfig) (id : Bytes) : Bool :=
  match cfg.strict with
  | .extended => true
  | .disabled | .strictTrue =>
    hasRawQuery id || hasUrlQuery id || hasInlineQuery id ||
    hasSvgExt id || hasWasmDirectExt id

/-- Pre-`ba8b7ab4` buggy `isServerAccessDeniedForTransform`. -/
def isServerAccessDeniedForTransformBuggyVT01 (cfg : FsConfig) (isWin : Bool)
    (id : Bytes) (cleanReadable fullReadable : Bool) : Bool :=
  if requiresTransformFsCheckBuggyVT01 cfg id then
    decide (checkLoadingAccess cfg isWin (cleanUrlBytes id) cleanReadable ≠ .allowed) ||
    decide (checkLoadingAccess cfg isWin id fullReadable ≠ .allowed)
  else
    false

end ViteCodeCert.BugInjection.Historical.VT01
