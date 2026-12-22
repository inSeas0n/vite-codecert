/-
  ViteCodeCert.BugInjection.Historical.VT07.Disproof — Pre-patch model violates Tier-1 VT07Safe.
-/
import ViteCodeCert.BugInjection.Historical.VT07.NonVacuity

namespace ViteCodeCert.BugInjection.Historical.VT07

open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.SecuritySpec

theorem vt07_buggy_omits_html_fs_strict_check :
    ¬ VT07Safe indexHtmlAccessCheckBuggyVT07 := by
  intro hsafe
  have h1 := hsafe.1 witnessCfg false witnessDistRoot witnessDevFile (by decide)
  have h2 : indexHtmlAccessCheckBuggyVT07 witnessCfg false true witnessDistRoot witnessDevFile true = .serveHtml := by
    decide
  rw [h2] at h1
  exact HtmlServeOutcome.noConfusion h1

theorem vt07_buggy_preview_also_violates :
    indexHtmlAccessCheckBuggyVT07 witnessCfg false false witnessDistRoot witnessPreviewFile true = .serveHtml := by
  decide

end ViteCodeCert.BugInjection.Historical.VT07
