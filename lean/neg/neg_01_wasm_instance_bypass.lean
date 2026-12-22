/-
  VT01 negative control: falsely claiming `?vite-wasm-instance` on denied file is allowed.
-/
import ViteCodeCert
open ViteCodeCert.BugInjection.Historical.VT01 ViteCodeCert.Spec.TransformQuery
theorem neg_01_false_allow : isServerAccessDeniedForTransform witnessCfg false witnessId true false = false := by decide
