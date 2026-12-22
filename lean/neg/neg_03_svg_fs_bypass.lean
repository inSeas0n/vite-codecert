/-
  VT03 negative control: falsely claiming outside `.svg` bypasses `isServerAccessDeniedForTransform`.
-/
import ViteCodeCert
open ViteCodeCert.BugInjection.Historical.VT03 ViteCodeCert.Spec.TransformQuery
theorem neg_03_false_allow : isServerAccessDeniedForTransform witnessCfg false witnessId true true = false := by decide
