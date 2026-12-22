/-
  VT12 negative control: falsely claiming bad WS token with Origin header is accepted.
-/
import ViteCodeCert
open ViteCodeCert.BugInjection.Historical.VT12 ViteCodeCert.Spec.RequestHost
theorem neg_12_false_ws_tok : wsShouldHandle .viteHmr false [] witnessLocalHost true false witnessBadToken witnessServerToken = true := by decide
