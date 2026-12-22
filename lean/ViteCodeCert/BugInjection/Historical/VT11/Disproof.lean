/-
  ViteCodeCert.BugInjection.Historical.VT11.Disproof — Pre-patch model violates Tier-1 VT11Safe.
-/
import ViteCodeCert.BugInjection.Historical.VT11.NonVacuity

namespace ViteCodeCert.BugInjection.Historical.VT11

open ViteCodeCert.Spec.SecuritySpec

theorem vt11_buggy_accepts_hash_request_target :
    ¬ VT11Safe acceptRequestTargetBuggyVT11 := by
  intro hsafe
  have h1 := hsafe witnessUrl (by decide)
  exact Bool.noConfusion h1

end ViteCodeCert.BugInjection.Historical.VT11
