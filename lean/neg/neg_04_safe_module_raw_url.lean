/-
  VT04 negative control: falsely claiming `recordSafeModuleId` adds raw URL `/etc/secret.js`.
-/
import ViteCodeCert
open ViteCodeCert.BugInjection.Historical.VT04 ViteCodeCert.Spec.FsStaticWin
theorem neg_04_false_raw : anyByteList (fun p => bytesEq p witnessRawUrl) (recordSafeModuleId [] (some witnessResolvedId) witnessRawUrl) = true := by decide
