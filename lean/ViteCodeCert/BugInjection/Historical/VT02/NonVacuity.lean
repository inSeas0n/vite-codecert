/-
  ViteCodeCert.BugInjection.Historical.VT02.NonVacuity — Clean v8.4.5 rejects VT02 witness in both hunks.
-/
import ViteCodeCert.BugInjection.Historical.VT02.Witness

namespace ViteCodeCert.BugInjection.Historical.VT02

open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.TransformQuery

theorem vt02_witness_requires_check :
    requiresTransformFsCheck witnessCfg witnessId = true := by decide

theorem vt02_witness_clean_denied :
    checkLoadingAccess witnessCfg false (cleanUrlBytes witnessId) true = .denied := by decide

theorem vt02_clean_denies_both_hunks :
    isServerAccessDeniedForTransform witnessCfg false witnessId true false = true ∧
    handleErrDeniedId witnessCfg false witnessId true false = .denied403 := by
  exact ⟨by decide, by decide⟩

end ViteCodeCert.BugInjection.Historical.VT02
