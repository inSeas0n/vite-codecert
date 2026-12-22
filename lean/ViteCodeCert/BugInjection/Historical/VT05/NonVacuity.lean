/-
  ViteCodeCert.BugInjection.Historical.VT05.NonVacuity — Clean v8.4.5 rejects both short-name and ADS witnesses.
-/
import ViteCodeCert.BugInjection.Historical.VT05.Witness

namespace ViteCodeCert.BugInjection.Historical.VT05

open ViteCodeCert.Spec.FsStaticWin

theorem vt05_clean_rejects_both_windows_alternates :
    isFileLoadingAllowed witnessCfg true witnessShortName = false ∧
    isFileLoadingAllowed witnessCfg true witnessNtfsAds = false := by
  exact ⟨by decide, by decide⟩

end ViteCodeCert.BugInjection.Historical.VT05
