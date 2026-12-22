/-
  VT11 negative control: falsely claiming `request-target` with `#` is accepted.
-/
import ViteCodeCert
open ViteCodeCert.BugInjection.Historical.VT11 ViteCodeCert.Spec.RequestHost
theorem neg_11_false_hash : acceptRequestTarget witnessUrl = true := by decide
