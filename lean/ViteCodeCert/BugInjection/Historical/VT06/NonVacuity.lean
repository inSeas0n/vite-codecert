/-
  ViteCodeCert.BugInjection.Historical.VT06.NonVacuity — Clean v8.4.5 blocks trailing separator bypass.
-/
import ViteCodeCert.BugInjection.Historical.VT06.Witness

namespace ViteCodeCert.BugInjection.Historical.VT06

open ViteCodeCert.Spec.FsStaticWin

theorem vt06_clean_blocks_trailing_backslash :
    isFileLoadingAllowed witnessCfg true (slashBytes witnessPath) = false := by decide

end ViteCodeCert.BugInjection.Historical.VT06
