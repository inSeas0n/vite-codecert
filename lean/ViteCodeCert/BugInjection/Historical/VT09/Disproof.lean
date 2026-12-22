/-
  ViteCodeCert.BugInjection.Historical.VT09.Disproof — Pre-patch model violates Tier-1 VT09Safe.
-/
import ViteCodeCert.BugInjection.Historical.VT09.NonVacuity

namespace ViteCodeCert.BugInjection.Historical.VT09

open ViteCodeCert.Spec.WsSourcemap
open ViteCodeCert.Spec.SecuritySpec

theorem vt09_buggy_ws_env_bypasses_fs_check :
    ¬ VT09Safe computeSkipFsCheckBuggyVT09 allowFetchModuleInvokeBuggyVT09 envTransformFsPermittedBuggyVT09 := by
  intro hsafe
  have h1 := hsafe.2.2 witnessCfg false .server witnessId true true (by decide)
  exact Bool.noConfusion h1

end ViteCodeCert.BugInjection.Historical.VT09
