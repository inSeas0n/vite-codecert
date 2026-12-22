/-
  VT05 negative control: falsely claiming Windows 8.3 short name is allowed under strict `server.fs`.
-/
import ViteCodeCert
open ViteCodeCert.BugInjection.Historical.VT05 ViteCodeCert.Spec.FsStaticWin
theorem neg_05_false_short : isFileLoadingAllowed witnessCfg true witnessShortName = true := by decide
