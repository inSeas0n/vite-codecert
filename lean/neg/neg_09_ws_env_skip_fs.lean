/-
  VT09 negative control: falsely claiming WebSocketServer transport skips `server.fs`.
-/
import ViteCodeCert
open ViteCodeCert.BugInjection.Historical.VT09 ViteCodeCert.Spec.WsSourcemap
theorem neg_09_false_ws : envTransformFsPermitted witnessCfg false .server .wsServer witnessId true true = true := by decide
