/-
  ViteCodeCert.BugInjection.Historical.VT03.Disproof — Pre-patch model violates Tier-1 VT03Safe.
-/
import ViteCodeCert.BugInjection.Historical.VT03.NonVacuity

namespace ViteCodeCert.BugInjection.Historical.VT03

open ViteCodeCert.Spec.SecuritySpec

theorem vt03_buggy_omits_svg_fs_check :
    ¬ VT03Safe isServerAccessDeniedForTransformBuggyVT03 := by
  intro hsafe
  have h1 := hsafe witnessCfg false witnessId true true vt03_witness_is_svg vt03_witness_not_allowed
  have h2 : isServerAccessDeniedForTransformBuggyVT03 witnessCfg false witnessId true true = false := by
    decide
  rw [h2] at h1
  exact Bool.noConfusion h1

end ViteCodeCert.BugInjection.Historical.VT03
