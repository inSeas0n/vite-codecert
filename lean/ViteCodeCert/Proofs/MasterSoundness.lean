/-
  ViteCodeCert.Proofs.MasterSoundness — Unified 12-CVE Security Conjunction (VT01–VT12)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, zero sorry).
  Axiom ceiling: strictly <= {propext}.
-/
import ViteCodeCert.Proofs.TransformQueryProofs
import ViteCodeCert.Proofs.FsStaticWinProofs
import ViteCodeCert.Proofs.WsSourcemapProofs
import ViteCodeCert.Proofs.RequestHostProofs

namespace ViteCodeCert.Proofs.MasterSoundness

open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.TransformQuery
open ViteCodeCert.Spec.WsSourcemap
open ViteCodeCert.Spec.RequestHost
open ViteCodeCert.Spec.SecuritySpec
open ViteCodeCert.Proofs.TransformQueryProofs
open ViteCodeCert.Proofs.FsStaticWinProofs
open ViteCodeCert.Proofs.WsSourcemapProofs
open ViteCodeCert.Proofs.RequestHostProofs

/-- Master security conjunction certifying all 12 pure-TypeScript `vitejs/vite v8.4.5`
    dev-server security invariants (`VT01–VT12`) across all 4 orthogonal pillars. -/
theorem all_vite_security_invariants_sound :
    VT01Safe isServerAccessDeniedForTransform ∧
    VT02Safe isServerAccessDeniedForTransform handleErrDeniedId ∧
    VT03Safe isServerAccessDeniedForTransform ∧
    VT04Safe recordSafeModuleId ∧
    VT05Safe isFileLoadingAllowed ∧
    VT06Safe isFileLoadingAllowed ∧
    VT07Safe indexHtmlAccessCheck ∧
    VT08Safe sirvShouldServeCheck ∧
    VT09Safe computeSkipFsCheck allowFetchModuleInvoke envTransformFsPermitted ∧
    VT10Safe optDepSourcemapAllowed sourcemapReadAllowed ∧
    VT11Safe acceptRequestTarget ∧
    VT12Safe isHostAllowed isDefaultCorsOriginAllowed wsShouldHandle :=
  ⟨vt01_wasm_instance_fs_enforced,
   vt02_query_strip_fs_enforced,
   vt03_svg_relative_fs_enforced,
   vt04_safe_module_paths_canonical,
   vt05_windows_alternate_paths_rejected,
   vt06_trailing_slash_fs_deny_enforced,
   vt07_html_fs_strict_enforced,
   vt08_static_sirv_should_serve_enforced,
   vt09_ws_env_transport_fs_enforced,
   vt10_sourcemap_traversal_blocked,
   vt11_hash_request_target_rejected,
   vt12_host_cors_hmr_token_enforced⟩

end ViteCodeCert.Proofs.MasterSoundness
