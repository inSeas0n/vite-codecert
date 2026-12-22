/-
  VT08 negative control: falsely claiming `sirvShouldServeCheck` serves `.env` after `/.` collapse.
-/
import ViteCodeCert
open ViteCodeCert.BugInjection.Historical.VT08 ViteCodeCert.Spec.FsStaticWin
theorem neg_08_false_sirv : sirvShouldServeCheck witnessCfg false witnessResolvedPath true = .serveStatic := by decide
