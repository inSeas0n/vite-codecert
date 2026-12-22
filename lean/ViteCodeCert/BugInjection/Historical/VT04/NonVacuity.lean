/-
  ViteCodeCert.BugInjection.Historical.VT04.NonVacuity — Clean v8.4.5 keeps raw URL out of `safeModulePaths`.
-/
import ViteCodeCert.BugInjection.Historical.VT04.Witness

namespace ViteCodeCert.BugInjection.Historical.VT04

open ViteCodeCert.Spec.FsStaticWin

theorem vt04_clean_excludes_raw_url :
    anyByteList (fun p => bytesEq p witnessRawUrl)
      (recordSafeModuleId [] (some witnessResolvedId) witnessRawUrl) = false := by decide

end ViteCodeCert.BugInjection.Historical.VT04
