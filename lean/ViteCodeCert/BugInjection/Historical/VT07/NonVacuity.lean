/-
  ViteCodeCert.BugInjection.Historical.VT07.NonVacuity — Clean v8.4.5 blocks both dev & preview HTML escapes.
-/
import ViteCodeCert.BugInjection.Historical.VT07.Witness

namespace ViteCodeCert.BugInjection.Historical.VT07

open ViteCodeCert.Spec.FsStaticWin

theorem vt07_clean_blocks_dev_and_preview_html :
    indexHtmlAccessCheck witnessCfg false true witnessDistRoot witnessDevFile true = .denied403 ∧
    indexHtmlAccessCheck witnessCfg false false witnessDistRoot witnessPreviewFile true = .fallbackNext := by
  exact ⟨by decide, by decide⟩

end ViteCodeCert.BugInjection.Historical.VT07
