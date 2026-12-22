/-
  ViteCodeCert.BugInjection.Historical.VT01.Disproof — Pre-patch model violates Tier-1 VT01Safe.
-/
import ViteCodeCert.BugInjection.Historical.VT01.NonVacuity

namespace ViteCodeCert.BugInjection.Historical.VT01

open ViteCodeCert.Spec.SecuritySpec

theorem vt01_buggy_omits_wasm_instance_fs_check :
    ¬ VT01Safe isServerAccessDeniedForTransformBuggyVT01 := by
  intro hsafe
  have h1 := hsafe witnessCfg false witnessId true false
    vt01_witness_has_wasm_instance vt01_witness_not_allowed
  have h2 : isServerAccessDeniedForTransformBuggyVT01 witnessCfg false witnessId true false = false := by
    decide
  rw [h2] at h1
  exact Bool.noConfusion h1

end ViteCodeCert.BugInjection.Historical.VT01
