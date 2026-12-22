/-
  ViteCodeCert.BugInjection.Historical.VT03.NonVacuity — Clean v8.4.5 rejects VT03 `.svg` witness.
-/
import ViteCodeCert.BugInjection.Historical.VT03.Witness

namespace ViteCodeCert.BugInjection.Historical.VT03

open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.TransformQuery

theorem vt03_witness_is_svg : hasSvgExt witnessId = true := by decide

theorem vt03_witness_not_allowed :
    checkLoadingAccess witnessCfg false (cleanUrlBytes witnessId) true ≠ .allowed := by decide

theorem vt03_clean_denies_witness :
    isServerAccessDeniedForTransform witnessCfg false witnessId true true = true := by decide

end ViteCodeCert.BugInjection.Historical.VT03
