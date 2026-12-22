/-
  VT10 negative control: falsely claiming escaped sourcemap path outside package root is permitted.
-/
import ViteCodeCert
open ViteCodeCert.BugInjection.Historical.VT10 ViteCodeCert.Spec.WsSourcemap
theorem neg_10_false_map : sourcemapReadAllowed witnessPkgFile witnessEscapedSource = true := by decide
