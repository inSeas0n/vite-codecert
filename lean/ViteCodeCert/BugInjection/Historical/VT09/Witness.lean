/-
  ViteCodeCert.BugInjection.Historical.VT09.Witness — CVE-2026-39363 (GHSA-p9ff-h696-f583)
  Commit f02d9fde0b195afe3ea2944414186962fbbe41e0: WebSocket env transport bypassed `server.fs` checks.
-/
import ViteCodeCert.Spec.SecuritySpec

namespace ViteCodeCert.BugInjection.Historical.VT09

open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.WsSourcemap

def witnessCfg : FsConfig :=
  { strict := .strictTrue,
    denyBasenames := [[46, 101, 110, 118]],
    denyDirs := [[47, 46, 103, 105, 116, 47]],
    allowDirs := [[47, 97, 112, 112]],
    safeModulePaths := [] }

/-- Outside-allow file requested over WebSocket `fetchModule`: `"/outside/secret.js"`. -/
def witnessId : Bytes := [47, 111, 117, 116, 115, 105, 100, 101, 47, 115, 101, 99, 114, 101, 116, 46, 106, 115]

/-- Pre-`f02d9fde` buggy transport model skipping `server.fs` checks for `consumer == .server`
    and permitting client `fetchModule` RPCs. -/
def computeSkipFsCheckBuggyVT09 (_t : EnvTransport) : Bool := true

def allowFetchModuleInvokeBuggyVT09 (_disableFetchModule : Bool) : Bool := true

def envTransformFsPermittedBuggyVT09 (cfg : FsConfig) (isWin : Bool)
    (consumer : EnvConsumer) (_transport : EnvTransport)
    (id : Bytes) (_cr _fr : Bool) : Bool :=
  match consumer with
  | .server => true
  | .client => isFileLoadingAllowed cfg isWin (slashBytes (cleanUrlBytes id))

end ViteCodeCert.BugInjection.Historical.VT09
