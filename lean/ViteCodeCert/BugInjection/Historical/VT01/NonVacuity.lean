/-
  ViteCodeCert.BugInjection.Historical.VT01.NonVacuity — Clean v8.4.5 rejects VT01 witness.
-/
import ViteCodeCert.BugInjection.Historical.VT01.Witness

namespace ViteCodeCert.BugInjection.Historical.VT01

open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.TransformQuery

theorem vt01_witness_has_wasm_instance :
    hasWasmInstanceQuery witnessId = true := by decide

theorem vt01_witness_not_allowed :
    checkLoadingAccess witnessCfg false (cleanUrlBytes witnessId) true ≠ .allowed := by decide

theorem vt01_clean_denies_witness :
    isServerAccessDeniedForTransform witnessCfg false witnessId true false = true := by decide

end ViteCodeCert.BugInjection.Historical.VT01
