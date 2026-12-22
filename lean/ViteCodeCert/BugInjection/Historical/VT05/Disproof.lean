/-
  ViteCodeCert.BugInjection.Historical.VT05.Disproof — Pre-patch model violates Tier-1 VT05Safe.
-/
import ViteCodeCert.BugInjection.Historical.VT05.NonVacuity

namespace ViteCodeCert.BugInjection.Historical.VT05

open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.SecuritySpec

theorem vt05_buggy_allows_windows_alternate_paths :
    ¬ VT05Safe isFileLoadingAllowedBuggyVT05 := by
  intro hsafe
  have h1 := hsafe witnessCfg witnessShortName (by decide) (Or.inl (by decide))
  have h2 : isFileLoadingAllowedBuggyVT05 witnessCfg true witnessShortName = true := by decide
  rw [h2] at h1
  exact Bool.noConfusion h1

theorem vt05_buggy_also_allows_ntfs_ads :
    isFileLoadingAllowedBuggyVT05 witnessCfg true witnessNtfsAds = true := by decide

end ViteCodeCert.BugInjection.Historical.VT05
