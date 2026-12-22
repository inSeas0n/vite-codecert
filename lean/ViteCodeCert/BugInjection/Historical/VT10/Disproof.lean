/-
  ViteCodeCert.BugInjection.Historical.VT10.Disproof — Pre-patch model violates Tier-1 VT10Safe.
-/
import ViteCodeCert.BugInjection.Historical.VT10.NonVacuity

namespace ViteCodeCert.BugInjection.Historical.VT10

open ViteCodeCert.Spec.WsSourcemap
open ViteCodeCert.Spec.SecuritySpec

theorem vt10_buggy_allows_sourcemap_traversal :
    ¬ VT10Safe optDepSourcemapAllowedBuggyVT10 sourcemapReadAllowedBuggyVT10 := by
  intro hsafe
  have h1 := hsafe.1 witnessCacheDir witnessEscapedMap (Or.inl (by decide))
  exact Bool.noConfusion h1

theorem vt10_buggy_pkg_sourcemap_also_violates :
    sourcemapReadAllowedBuggyVT10 witnessPkgFile witnessEscapedSource = true := rfl

end ViteCodeCert.BugInjection.Historical.VT10
