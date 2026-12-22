/-
  VT07 negative control: falsely claiming outside `.html` is served in dev mode.
-/
import ViteCodeCert
open ViteCodeCert.BugInjection.Historical.VT07 ViteCodeCert.Spec.FsStaticWin
theorem neg_07_false_html : indexHtmlAccessCheck witnessCfg false true witnessDistRoot witnessDevFile true = .serveHtml := by decide
