/-
  ViteCodeCert.BugInjection.Historical.VT08.Disproof — Pre-patch model violates Tier-1 VT08Safe.
-/
import ViteCodeCert.BugInjection.Historical.VT08.NonVacuity

namespace ViteCodeCert.BugInjection.Historical.VT08

open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.SecuritySpec

theorem vt08_buggy_skips_sirv_should_serve_check :
    ¬ VT08Safe sirvShouldServeCheckBuggyVT08 := by
  intro hsafe
  have h1 := hsafe witnessCfg false witnessResolvedPath (by decide)
  exact StaticServeOutcome.noConfusion h1

end ViteCodeCert.BugInjection.Historical.VT08
