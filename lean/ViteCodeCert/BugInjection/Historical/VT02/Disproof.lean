/-
  ViteCodeCert.BugInjection.Historical.VT02.Disproof — Pre-patch model violates Tier-1 VT02Safe.
-/
import ViteCodeCert.BugInjection.Historical.VT02.NonVacuity

namespace ViteCodeCert.BugInjection.Historical.VT02

open ViteCodeCert.Spec.SecuritySpec
open ViteCodeCert.Spec.TransformQuery

theorem vt02_buggy_skips_cleanurl_query_strip :
    ¬ VT02Safe isServerAccessDeniedForTransformBuggyVT02 handleErrDeniedIdBuggyVT02 := by
  intro hsafe
  have h1 := hsafe.1 witnessCfg false witnessId true false (Or.inr (Or.inl (by decide))) (by decide)
  have h2 : isServerAccessDeniedForTransformBuggyVT02 witnessCfg false witnessId true false = false := by
    decide
  rw [h2] at h1
  exact Bool.noConfusion h1

theorem vt02_buggy_err_handler_also_violates :
    handleErrDeniedIdBuggyVT02 witnessCfg false witnessId true false ≠ .denied403 := by decide

end ViteCodeCert.BugInjection.Historical.VT02
