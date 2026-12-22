/-
  ViteCodeCert.BugInjection.Historical.VT04.Disproof — Pre-patch model violates Tier-1 VT04Safe.
-/
import ViteCodeCert.BugInjection.Historical.VT04.NonVacuity

namespace ViteCodeCert.BugInjection.Historical.VT04

open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.SecuritySpec

theorem vt04_buggy_stores_raw_url_in_safe_module_paths :
    ¬ VT04Safe recordSafeModuleIdBuggyVT04 := by
  intro hsafe
  have h1 := hsafe [] witnessResolvedId witnessRawUrl (by decide) (by decide) (by decide)
  have h2 :
      anyByteList (fun p => bytesEq p witnessRawUrl)
        (recordSafeModuleIdBuggyVT04 [] (some witnessResolvedId) witnessRawUrl) = true := by
    decide
  rw [h2] at h1
  exact Bool.noConfusion h1

end ViteCodeCert.BugInjection.Historical.VT04
