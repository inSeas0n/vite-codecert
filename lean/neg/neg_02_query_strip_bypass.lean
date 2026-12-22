/-
  VT02 negative control: falsely claiming `.env?raw` bypasses `isServerAccessDeniedForTransform`.
-/
import ViteCodeCert
open ViteCodeCert.BugInjection.Historical.VT02 ViteCodeCert.Spec.TransformQuery
theorem neg_02_false_allow : isServerAccessDeniedForTransform witnessCfg false witnessId true false = false := by decide
