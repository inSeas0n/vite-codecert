/-
  ViteCodeCert.BugInjection.Historical.VT06.Disproof — Pre-patch model violates Tier-1 VT06Safe.
-/
import ViteCodeCert.BugInjection.Historical.VT06.NonVacuity

namespace ViteCodeCert.BugInjection.Historical.VT06

open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.SecuritySpec

theorem vt06_buggy_skips_trailing_slash_trim :
    ¬ VT06Safe isFileLoadingAllowedBuggyVT06 := by
  intro hsafe
  have h1 := hsafe witnessCfg true witnessPath (by decide) (by decide)
  have h2 : isFileLoadingAllowedBuggyVT06 witnessCfg true (slashBytes witnessPath) = true := by
    decide
  rw [h2] at h1
  exact Bool.noConfusion h1

end ViteCodeCert.BugInjection.Historical.VT06
