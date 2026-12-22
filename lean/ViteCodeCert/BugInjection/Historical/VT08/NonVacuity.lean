/-
  ViteCodeCert.BugInjection.Historical.VT08.NonVacuity — Clean v8.4.5 rejects denied file inside `sirv`.
-/
import ViteCodeCert.BugInjection.Historical.VT08.Witness

namespace ViteCodeCert.BugInjection.Historical.VT08

open ViteCodeCert.Spec.FsStaticWin

theorem vt08_clean_denies_inside_sirv :
    sirvShouldServeCheck witnessCfg false witnessResolvedPath true = .denied403 := by decide

end ViteCodeCert.BugInjection.Historical.VT08
