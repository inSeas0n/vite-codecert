/-
  ViteCodeCert.BugInjection.Historical.VT10.NonVacuity — Clean v8.4.5 blocks both opt-dep & node_modules traversal.
-/
import ViteCodeCert.BugInjection.Historical.VT10.Witness

namespace ViteCodeCert.BugInjection.Historical.VT10

open ViteCodeCert.Spec.WsSourcemap

theorem vt10_clean_blocks_both_traversals :
    optDepSourcemapAllowed witnessCacheDir witnessEscapedMap = false ∧
    sourcemapReadAllowed witnessPkgFile witnessEscapedSource = false := by
  exact ⟨by decide, by decide⟩

end ViteCodeCert.BugInjection.Historical.VT10
