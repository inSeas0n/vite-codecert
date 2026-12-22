/-
  ViteCodeCert.BugInjection.Historical.VT12.Disproof — Pre-patch model violates Tier-1 VT12Safe.
-/
import ViteCodeCert.BugInjection.Historical.VT12.NonVacuity

namespace ViteCodeCert.BugInjection.Historical.VT12

open ViteCodeCert.Spec.RequestHost
open ViteCodeCert.Spec.SecuritySpec

theorem vt12_buggy_omits_host_cors_hmr_token :
    ¬ VT12Safe isHostAllowedBuggyVT12 isDefaultCorsOriginAllowedBuggyVT12 wsShouldHandleBuggyVT12 := by
  intro hsafe
  have huntrusted : isUntrustedHost witnessEvilHost [] :=
    Or.inr (Or.inr (Or.inr ⟨rfl, rfl, rfl, rfl, rfl⟩))
  have h1 := hsafe.1 [] witnessEvilHost huntrusted
  exact Bool.noConfusion h1

theorem vt12_buggy_cors_and_ws_also_violate :
    isDefaultCorsOriginAllowedBuggyVT12 witnessEvilOrigin = true ∧
    wsShouldHandleBuggyVT12 .viteHmr false [] witnessLocalHost true false witnessBadToken witnessServerToken = true :=
  ⟨rfl, rfl⟩

end ViteCodeCert.BugInjection.Historical.VT12
