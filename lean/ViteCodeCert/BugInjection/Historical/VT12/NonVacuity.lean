/-
  ViteCodeCert.BugInjection.Historical.VT12.NonVacuity — Clean v8.4.5 blocks evil Host, evil Origin, and bad WS token.
-/
import ViteCodeCert.BugInjection.Historical.VT12.Witness

namespace ViteCodeCert.BugInjection.Historical.VT12

open ViteCodeCert.Spec.RequestHost

theorem vt12_clean_blocks_all_three_clauses :
    isHostAllowed witnessEvilHost [] = false ∧
    isDefaultCorsOriginAllowed witnessEvilOrigin = false ∧
    wsShouldHandle .viteHmr false [] witnessLocalHost true false witnessBadToken witnessServerToken = false := by
  exact ⟨by decide, by decide, by decide⟩

end ViteCodeCert.BugInjection.Historical.VT12
