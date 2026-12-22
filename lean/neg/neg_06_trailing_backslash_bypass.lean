/-
  VT06 negative control: falsely claiming trailing Windows backslash bypasses `server.fs.deny`.
-/
import ViteCodeCert
open ViteCodeCert.BugInjection.Historical.VT06 ViteCodeCert.Spec.FsStaticWin
theorem neg_06_false_slash : isFileLoadingAllowed witnessCfg true (slashBytes witnessPath) = true := by decide
