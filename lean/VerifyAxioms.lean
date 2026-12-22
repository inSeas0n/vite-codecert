/-
  VerifyAxioms — Exhaustive Machine-Checked Zero-Axiom Audit Across All 65 Public Project Theorems
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, zero sorryAx).
-/
import ViteCodeCert

/-- info: 'ViteCodeCert.BugInjection.Historical.VT01.vt01_buggy_omits_wasm_instance_fs_check' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT01.vt01_buggy_omits_wasm_instance_fs_check

/-- info: 'ViteCodeCert.BugInjection.Historical.VT01.vt01_witness_has_wasm_instance' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT01.vt01_witness_has_wasm_instance

/-- info: 'ViteCodeCert.BugInjection.Historical.VT01.vt01_witness_not_allowed' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT01.vt01_witness_not_allowed

/-- info: 'ViteCodeCert.BugInjection.Historical.VT01.vt01_clean_denies_witness' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT01.vt01_clean_denies_witness

/-- info: 'ViteCodeCert.BugInjection.Historical.VT02.vt02_buggy_skips_cleanurl_query_strip' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT02.vt02_buggy_skips_cleanurl_query_strip

/-- info: 'ViteCodeCert.BugInjection.Historical.VT02.vt02_buggy_err_handler_also_violates' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT02.vt02_buggy_err_handler_also_violates

/-- info: 'ViteCodeCert.BugInjection.Historical.VT02.vt02_witness_requires_check' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT02.vt02_witness_requires_check

/-- info: 'ViteCodeCert.BugInjection.Historical.VT02.vt02_witness_clean_denied' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT02.vt02_witness_clean_denied

/-- info: 'ViteCodeCert.BugInjection.Historical.VT02.vt02_clean_denies_both_hunks' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT02.vt02_clean_denies_both_hunks

/-- info: 'ViteCodeCert.BugInjection.Historical.VT03.vt03_buggy_omits_svg_fs_check' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT03.vt03_buggy_omits_svg_fs_check

/-- info: 'ViteCodeCert.BugInjection.Historical.VT03.vt03_witness_is_svg' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT03.vt03_witness_is_svg

/-- info: 'ViteCodeCert.BugInjection.Historical.VT03.vt03_witness_not_allowed' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT03.vt03_witness_not_allowed

/-- info: 'ViteCodeCert.BugInjection.Historical.VT03.vt03_clean_denies_witness' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT03.vt03_clean_denies_witness

/-- info: 'ViteCodeCert.BugInjection.Historical.VT04.vt04_buggy_stores_raw_url_in_safe_module_paths' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT04.vt04_buggy_stores_raw_url_in_safe_module_paths

/-- info: 'ViteCodeCert.BugInjection.Historical.VT04.vt04_clean_excludes_raw_url' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT04.vt04_clean_excludes_raw_url

/-- info: 'ViteCodeCert.BugInjection.Historical.VT05.vt05_buggy_allows_windows_alternate_paths' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT05.vt05_buggy_allows_windows_alternate_paths

/-- info: 'ViteCodeCert.BugInjection.Historical.VT05.vt05_buggy_also_allows_ntfs_ads' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT05.vt05_buggy_also_allows_ntfs_ads

/-- info: 'ViteCodeCert.BugInjection.Historical.VT05.vt05_clean_rejects_both_windows_alternates' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT05.vt05_clean_rejects_both_windows_alternates

/-- info: 'ViteCodeCert.BugInjection.Historical.VT06.vt06_buggy_skips_trailing_slash_trim' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT06.vt06_buggy_skips_trailing_slash_trim

/-- info: 'ViteCodeCert.BugInjection.Historical.VT06.vt06_clean_blocks_trailing_backslash' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT06.vt06_clean_blocks_trailing_backslash

/-- info: 'ViteCodeCert.BugInjection.Historical.VT07.vt07_buggy_omits_html_fs_strict_check' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT07.vt07_buggy_omits_html_fs_strict_check

/-- info: 'ViteCodeCert.BugInjection.Historical.VT07.vt07_buggy_preview_also_violates' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT07.vt07_buggy_preview_also_violates

/-- info: 'ViteCodeCert.BugInjection.Historical.VT07.vt07_clean_blocks_dev_and_preview_html' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT07.vt07_clean_blocks_dev_and_preview_html

/-- info: 'ViteCodeCert.BugInjection.Historical.VT08.vt08_buggy_skips_sirv_should_serve_check' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT08.vt08_buggy_skips_sirv_should_serve_check

/-- info: 'ViteCodeCert.BugInjection.Historical.VT08.vt08_clean_denies_inside_sirv' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT08.vt08_clean_denies_inside_sirv

/-- info: 'ViteCodeCert.BugInjection.Historical.VT09.vt09_buggy_ws_env_bypasses_fs_check' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT09.vt09_buggy_ws_env_bypasses_fs_check

/-- info: 'ViteCodeCert.BugInjection.Historical.VT09.vt09_clean_blocks_ws_env_and_client_fetch' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT09.vt09_clean_blocks_ws_env_and_client_fetch

/-- info: 'ViteCodeCert.BugInjection.Historical.VT10.vt10_buggy_allows_sourcemap_traversal' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT10.vt10_buggy_allows_sourcemap_traversal

/-- info: 'ViteCodeCert.BugInjection.Historical.VT10.vt10_buggy_pkg_sourcemap_also_violates' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT10.vt10_buggy_pkg_sourcemap_also_violates

/-- info: 'ViteCodeCert.BugInjection.Historical.VT10.vt10_clean_blocks_both_traversals' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT10.vt10_clean_blocks_both_traversals

/-- info: 'ViteCodeCert.BugInjection.Historical.VT11.vt11_buggy_accepts_hash_request_target' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT11.vt11_buggy_accepts_hash_request_target

/-- info: 'ViteCodeCert.BugInjection.Historical.VT11.vt11_clean_rejects_hash_url' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT11.vt11_clean_rejects_hash_url

/-- info: 'ViteCodeCert.BugInjection.Historical.VT12.vt12_buggy_omits_host_cors_hmr_token' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT12.vt12_buggy_omits_host_cors_hmr_token

/-- info: 'ViteCodeCert.BugInjection.Historical.VT12.vt12_buggy_cors_and_ws_also_violate' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT12.vt12_buggy_cors_and_ws_also_violate

/-- info: 'ViteCodeCert.BugInjection.Historical.VT12.vt12_clean_blocks_all_three_clauses' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.BugInjection.Historical.VT12.vt12_clean_blocks_all_three_clauses

/-- info: 'ViteCodeCert.Proofs.FsStaticWinProofs.bytesEq_symm' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.FsStaticWinProofs.bytesEq_symm

/-- info: 'ViteCodeCert.Proofs.FsStaticWinProofs.slashBytes_noBackslash' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.FsStaticWinProofs.slashBytes_noBackslash

/-- info: 'ViteCodeCert.Proofs.FsStaticWinProofs.safeStaticJoin_confined' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.FsStaticWinProofs.safeStaticJoin_confined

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

/-- info: 'ViteCodeCert.Proofs.MasterSoundness.all_vite_security_invariants_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.MasterSoundness.all_vite_security_invariants_sound

/-- info: 'ViteCodeCert.Proofs.RequestHostProofs.vt11_hash_request_target_rejected' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.RequestHostProofs.vt11_hash_request_target_rejected

/-- info: 'ViteCodeCert.Proofs.RequestHostProofs.acceptSanitizedHttpRequest_rejects_crlf' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.RequestHostProofs.acceptSanitizedHttpRequest_rejects_crlf

/-- info: 'ViteCodeCert.Proofs.RequestHostProofs.isHostAllowed_rejects_crlf' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.RequestHostProofs.isHostAllowed_rejects_crlf

/-- info: 'ViteCodeCert.Proofs.RequestHostProofs.isDefaultCorsOriginAllowed_rejects_bad_scheme' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.RequestHostProofs.isDefaultCorsOriginAllowed_rejects_bad_scheme

/-- info: 'ViteCodeCert.Proofs.RequestHostProofs.hasValidWsToken_rejects_empty' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.RequestHostProofs.hasValidWsToken_rejects_empty

/-- info: 'ViteCodeCert.Proofs.RequestHostProofs.wsShouldHandle_rejects_empty_token' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.RequestHostProofs.wsShouldHandle_rejects_empty_token

/-- info: 'ViteCodeCert.Proofs.RequestHostProofs.wsShouldHandle_rejects_mismatched_token' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.RequestHostProofs.wsShouldHandle_rejects_mismatched_token

/-- info: 'ViteCodeCert.Proofs.RequestHostProofs.isHostAllowed_of_untrusted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.RequestHostProofs.isHostAllowed_of_untrusted

/-- info: 'ViteCodeCert.Proofs.RequestHostProofs.isDefaultCorsOriginAllowed_of_untrusted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.RequestHostProofs.isDefaultCorsOriginAllowed_of_untrusted

/-- info: 'ViteCodeCert.Proofs.RequestHostProofs.vt12_host_cors_hmr_token_enforced' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.RequestHostProofs.vt12_host_cors_hmr_token_enforced

/-- info: 'ViteCodeCert.Proofs.TransformQueryProofs.requiresTransformFsCheck_of_wasmInstance' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.TransformQueryProofs.requiresTransformFsCheck_of_wasmInstance

/-- info: 'ViteCodeCert.Proofs.TransformQueryProofs.requiresTransformFsCheck_of_svg' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.TransformQueryProofs.requiresTransformFsCheck_of_svg

/-- info: 'ViteCodeCert.Proofs.TransformQueryProofs.vt01_wasm_instance_fs_enforced' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.TransformQueryProofs.vt01_wasm_instance_fs_enforced

/-- info: 'ViteCodeCert.Proofs.TransformQueryProofs.vt02_query_strip_fs_enforced' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.TransformQueryProofs.vt02_query_strip_fs_enforced

/-- info: 'ViteCodeCert.Proofs.TransformQueryProofs.vt03_svg_relative_fs_enforced' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.TransformQueryProofs.vt03_svg_relative_fs_enforced

/-- info: 'ViteCodeCert.Proofs.TransformQueryProofs.transformLoadPermitted_blocks_denied' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.TransformQueryProofs.transformLoadPermitted_blocks_denied

/-- info: 'ViteCodeCert.Proofs.WsSourcemapProofs.vt09_ws_env_transport_fs_enforced' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.WsSourcemapProofs.vt09_ws_env_transport_fs_enforced

/-- info: 'ViteCodeCert.Proofs.WsSourcemapProofs.vt09_ws_session_never_serves_denied' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.WsSourcemapProofs.vt09_ws_session_never_serves_denied

/-- info: 'ViteCodeCert.Proofs.WsSourcemapProofs.vt10_sourcemap_traversal_blocked' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.WsSourcemapProofs.vt10_sourcemap_traversal_blocked

/-- info: 'ViteCodeCert.Proofs.WsSourcemapProofs.optDepSourcemapAllowed_byteSec_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.WsSourcemapProofs.optDepSourcemapAllowed_byteSec_safe

/-- info: 'ViteCodeCert.Proofs.WsSourcemapProofs.sourcemapReadAllowed_byteSec_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms ViteCodeCert.Proofs.WsSourcemapProofs.sourcemapReadAllowed_byteSec_safe
