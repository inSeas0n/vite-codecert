/-
  ViteCodeCert.BugInjection.Historical.VT09.NonVacuity — Clean v8.4.5 blocks WS env file read & client fetchModule.
-/
import ViteCodeCert.BugInjection.Historical.VT09.Witness

namespace ViteCodeCert.BugInjection.Historical.VT09

open ViteCodeCert.Spec.WsSourcemap

theorem vt09_clean_blocks_ws_env_and_client_fetch :
    computeSkipFsCheck .wsServer = false ∧
    allowFetchModuleInvoke true = false ∧
    envTransformFsPermitted witnessCfg false .server .wsServer witnessId true true = false := by
  exact ⟨rfl, rfl, by decide⟩

end ViteCodeCert.BugInjection.Historical.VT09
