/-
  Challenge — Palomar 5-Kernel Multi-Verifier Challenge File (25 Pinned Zero-Axiom Theorems)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, zero sorry).
  Mirrors `comparator.json["theorems"]` 1:1 (1 MasterSoundness + 12 Pillar Soundness +
  12 Historical BugInjection Disproofs) with `#guard_msgs (whitespace := lax)` axiom pins.
-/
import ViteCodeCert

open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.TransformQuery
open ViteCodeCert.Spec.WsSourcemap
open ViteCodeCert.Spec.RequestHost
open ViteCodeCert.Spec.SecuritySpec
open ViteCodeCert.Proofs.TransformQueryProofs
open ViteCodeCert.Proofs.FsStaticWinProofs
open ViteCodeCert.Proofs.WsSourcemapProofs
open ViteCodeCert.Proofs.RequestHostProofs
open ViteCodeCert.Proofs.MasterSoundness

/-! ### 1. Headline Theorem Restatements (Anonymous `example`s) -/

example :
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
  all_vite_security_invariants_sound

example : VT01Safe isServerAccessDeniedForTransform := vt01_wasm_instance_fs_enforced
example : VT02Safe isServerAccessDeniedForTransform handleErrDeniedId := vt02_query_strip_fs_enforced
example : VT03Safe isServerAccessDeniedForTransform := vt03_svg_relative_fs_enforced
example : VT04Safe recordSafeModuleId := vt04_safe_module_paths_canonical
example : VT05Safe isFileLoadingAllowed := vt05_windows_alternate_paths_rejected
example : VT06Safe isFileLoadingAllowed := vt06_trailing_slash_fs_deny_enforced
example : VT07Safe indexHtmlAccessCheck := vt07_html_fs_strict_enforced
example : VT08Safe sirvShouldServeCheck := vt08_static_sirv_should_serve_enforced
example : VT09Safe computeSkipFsCheck allowFetchModuleInvoke envTransformFsPermitted := vt09_ws_env_transport_fs_enforced
example : VT10Safe optDepSourcemapAllowed sourcemapReadAllowed := vt10_sourcemap_traversal_blocked
example : VT11Safe acceptRequestTarget := vt11_hash_request_target_rejected
example : VT12Safe isHostAllowed isDefaultCorsOriginAllowed wsShouldHandle := vt12_host_cors_hmr_token_enforced

example : ¬ VT01Safe ViteCodeCert.BugInjection.Historical.VT01.isServerAccessDeniedForTransformBuggyVT01 :=
  ViteCodeCert.BugInjection.Historical.VT01.vt01_buggy_omits_wasm_instance_fs_check
example : ¬ VT02Safe ViteCodeCert.BugInjection.Historical.VT02.isServerAccessDeniedForTransformBuggyVT02 ViteCodeCert.BugInjection.Historical.VT02.handleErrDeniedIdBuggyVT02 :=
  ViteCodeCert.BugInjection.Historical.VT02.vt02_buggy_skips_cleanurl_query_strip
example : ¬ VT03Safe ViteCodeCert.BugInjection.Historical.VT03.isServerAccessDeniedForTransformBuggyVT03 :=
  ViteCodeCert.BugInjection.Historical.VT03.vt03_buggy_omits_svg_fs_check
example : ¬ VT04Safe ViteCodeCert.BugInjection.Historical.VT04.recordSafeModuleIdBuggyVT04 :=
  ViteCodeCert.BugInjection.Historical.VT04.vt04_buggy_stores_raw_url_in_safe_module_paths
example : ¬ VT05Safe ViteCodeCert.BugInjection.Historical.VT05.isFileLoadingAllowedBuggyVT05 :=
  ViteCodeCert.BugInjection.Historical.VT05.vt05_buggy_allows_windows_alternate_paths
example : ¬ VT06Safe ViteCodeCert.BugInjection.Historical.VT06.isFileLoadingAllowedBuggyVT06 :=
  ViteCodeCert.BugInjection.Historical.VT06.vt06_buggy_skips_trailing_slash_trim
example : ¬ VT07Safe ViteCodeCert.BugInjection.Historical.VT07.indexHtmlAccessCheckBuggyVT07 :=
  ViteCodeCert.BugInjection.Historical.VT07.vt07_buggy_omits_html_fs_strict_check
example : ¬ VT08Safe ViteCodeCert.BugInjection.Historical.VT08.sirvShouldServeCheckBuggyVT08 :=
  ViteCodeCert.BugInjection.Historical.VT08.vt08_buggy_skips_sirv_should_serve_check
example : ¬ VT09Safe ViteCodeCert.BugInjection.Historical.VT09.computeSkipFsCheckBuggyVT09 ViteCodeCert.BugInjection.Historical.VT09.allowFetchModuleInvokeBuggyVT09 ViteCodeCert.BugInjection.Historical.VT09.envTransformFsPermittedBuggyVT09 :=
  ViteCodeCert.BugInjection.Historical.VT09.vt09_buggy_ws_env_bypasses_fs_check
example : ¬ VT10Safe ViteCodeCert.BugInjection.Historical.VT10.optDepSourcemapAllowedBuggyVT10 ViteCodeCert.BugInjection.Historical.VT10.sourcemapReadAllowedBuggyVT10 :=
  ViteCodeCert.BugInjection.Historical.VT10.vt10_buggy_allows_sourcemap_traversal
example : ¬ VT11Safe ViteCodeCert.BugInjection.Historical.VT11.acceptRequestTargetBuggyVT11 :=
  ViteCodeCert.BugInjection.Historical.VT11.vt11_buggy_accepts_hash_request_target
example : ¬ VT12Safe ViteCodeCert.BugInjection.Historical.VT12.isHostAllowedBuggyVT12 ViteCodeCert.BugInjection.Historical.VT12.isDefaultCorsOriginAllowedBuggyVT12 ViteCodeCert.BugInjection.Historical.VT12.wsShouldHandleBuggyVT12 :=
  ViteCodeCert.BugInjection.Historical.VT12.vt12_buggy_omits_host_cors_hmr_token

/-! ### 2. Machine-Checked Zero-Axiom Pins (`25/25` literally `[]`, `<= {propext}`) -/

/-- info: 'ViteCodeCert.Proofs.MasterSoundness.all_vite_security_invariants_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.MasterSoundness.all_vite_security_invariants_sound

/-- info: 'ViteCodeCert.Proofs.TransformQueryProofs.vt01_wasm_instance_fs_enforced' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.TransformQueryProofs.vt01_wasm_instance_fs_enforced

/-- info: 'ViteCodeCert.Proofs.TransformQueryProofs.vt02_query_strip_fs_enforced' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.TransformQueryProofs.vt02_query_strip_fs_enforced

/-- info: 'ViteCodeCert.Proofs.TransformQueryProofs.vt03_svg_relative_fs_enforced' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.TransformQueryProofs.vt03_svg_relative_fs_enforced

/-- info: 'ViteCodeCert.Proofs.FsStaticWinProofs.vt04_safe_module_paths_canonical' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.FsStaticWinProofs.vt04_safe_module_paths_canonical

/-- info: 'ViteCodeCert.Proofs.FsStaticWinProofs.vt05_windows_alternate_paths_rejected' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.FsStaticWinProofs.vt05_windows_alternate_paths_rejected

/-- info: 'ViteCodeCert.Proofs.FsStaticWinProofs.vt06_trailing_slash_fs_deny_enforced' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.FsStaticWinProofs.vt06_trailing_slash_fs_deny_enforced

/-- info: 'ViteCodeCert.Proofs.FsStaticWinProofs.vt07_html_fs_strict_enforced' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.FsStaticWinProofs.vt07_html_fs_strict_enforced

/-- info: 'ViteCodeCert.Proofs.FsStaticWinProofs.vt08_static_sirv_should_serve_enforced' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.FsStaticWinProofs.vt08_static_sirv_should_serve_enforced

/-- info: 'ViteCodeCert.Proofs.WsSourcemapProofs.vt09_ws_env_transport_fs_enforced' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.WsSourcemapProofs.vt09_ws_env_transport_fs_enforced

/-- info: 'ViteCodeCert.Proofs.WsSourcemapProofs.vt10_sourcemap_traversal_blocked' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.WsSourcemapProofs.vt10_sourcemap_traversal_blocked

/-- info: 'ViteCodeCert.Proofs.RequestHostProofs.vt11_hash_request_target_rejected' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.RequestHostProofs.vt11_hash_request_target_rejected

/-- info: 'ViteCodeCert.Proofs.RequestHostProofs.vt12_host_cors_hmr_token_enforced' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.RequestHostProofs.vt12_host_cors_hmr_token_enforced

/-- info: 'ViteCodeCert.BugInjection.Historical.VT01.vt01_buggy_omits_wasm_instance_fs_check' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT01.vt01_buggy_omits_wasm_instance_fs_check

/-- info: 'ViteCodeCert.BugInjection.Historical.VT02.vt02_buggy_skips_cleanurl_query_strip' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT02.vt02_buggy_skips_cleanurl_query_strip

/-- info: 'ViteCodeCert.BugInjection.Historical.VT03.vt03_buggy_omits_svg_fs_check' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT03.vt03_buggy_omits_svg_fs_check

/-- info: 'ViteCodeCert.BugInjection.Historical.VT04.vt04_buggy_stores_raw_url_in_safe_module_paths' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT04.vt04_buggy_stores_raw_url_in_safe_module_paths

/-- info: 'ViteCodeCert.BugInjection.Historical.VT05.vt05_buggy_allows_windows_alternate_paths' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT05.vt05_buggy_allows_windows_alternate_paths

/-- info: 'ViteCodeCert.BugInjection.Historical.VT06.vt06_buggy_skips_trailing_slash_trim' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT06.vt06_buggy_skips_trailing_slash_trim

/-- info: 'ViteCodeCert.BugInjection.Historical.VT07.vt07_buggy_omits_html_fs_strict_check' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT07.vt07_buggy_omits_html_fs_strict_check

/-- info: 'ViteCodeCert.BugInjection.Historical.VT08.vt08_buggy_skips_sirv_should_serve_check' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT08.vt08_buggy_skips_sirv_should_serve_check

/-- info: 'ViteCodeCert.BugInjection.Historical.VT09.vt09_buggy_ws_env_bypasses_fs_check' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT09.vt09_buggy_ws_env_bypasses_fs_check

/-- info: 'ViteCodeCert.BugInjection.Historical.VT10.vt10_buggy_allows_sourcemap_traversal' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT10.vt10_buggy_allows_sourcemap_traversal

/-- info: 'ViteCodeCert.BugInjection.Historical.VT11.vt11_buggy_accepts_hash_request_target' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT11.vt11_buggy_accepts_hash_request_target

/-- info: 'ViteCodeCert.BugInjection.Historical.VT12.vt12_buggy_omits_host_cors_hmr_token' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT12.vt12_buggy_omits_host_cors_hmr_token
