/-
  ViteCodeCert.Proofs.WsSourcemapProofs — Disjoint Proofs for Pillar III (VT09, VT10)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, zero sorry).
  Consumes `ConstellationCore.Protocol.inv_holds_all_reachable` and `ConstellationCore.ByteSec`
  from vendored `ConstellationCore v1.1.0`.
  Axiom ceiling: strictly <= {propext}.
-/
import ViteCodeCert.Spec.SecuritySpec

namespace ViteCodeCert.Proofs.WsSourcemapProofs

open ConstellationCore.ByteSec
open ConstellationCore.Protocol
open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.WsSourcemap
open ViteCodeCert.Spec.SecuritySpec

/-- VT09 (`CVE-2026-39363`): WebSocket environment transport never sets `_skipFsCheck`,
    disables `fetchModule` on client env, and blocks any denied/outside-allow file. -/
theorem vt09_ws_env_transport_fs_enforced :
    VT09Safe computeSkipFsCheck allowFetchModuleInvoke envTransformFsPermitted := by
  refine ⟨rfl, rfl, ?_⟩
  intro cfg isWin consumer id cr fr hnotAllowed
  unfold envTransformFsPermitted computeSkipFsCheck
  show (ViteCodeCert.Spec.TransformQuery.transformLoadPermitted cfg isWin false id cr fr &&
        isFileLoadingAllowed cfg isWin (slashBytes (cleanUrlBytes id))) = false
  rw [hnotAllowed]
  cases ViteCodeCert.Spec.TransformQuery.transformLoadPermitted cfg isWin false id cr fr <;> rfl

/-- Multi-step operational reachability safety via `ConstellationCore.Protocol.inv_holds_all_reachable`:
    no WebSocket-backed `DevEnvironment` session can ever reach a state with `servedDeniedFile = true`. -/
theorem vt09_ws_session_never_serves_denied (cfg : FsConfig) (isWin : Bool)
    (consumer : EnvConsumer) :
    ∀ s, Reachable (envSessionSys cfg isWin consumer) s →
      s.transport = .wsServer ∧ s.servedDeniedFile = false := by
  apply inv_holds_all_reachable (envSessionSys cfg isWin consumer)
    (fun s => s.transport = .wsServer ∧ s.servedDeniedFile = false)
  constructor
  · intro s hinit
    exact ⟨hinit.1, hinit.2.2.2⟩
  · intro s s' hinv hstep
    match hstep with
    | ⟨id, cr, fr, ht, _, _, _, hsd⟩ =>
      refine ⟨Eq.trans ht hinv.1, ?_⟩
      rw [hsd, hinv.1, hinv.2]
      cases hallow : isFileLoadingAllowed cfg isWin (slashBytes (cleanUrlBytes id)) with
      | true =>
        show (false || (envTransformFsPermitted cfg isWin s.consumer .wsServer id cr fr && !true)) = false
        cases envTransformFsPermitted cfg isWin s.consumer .wsServer id cr fr <;> rfl
      | false =>
        have hperm : envTransformFsPermitted cfg isWin s.consumer .wsServer id cr fr = false :=
          vt09_ws_env_transport_fs_enforced.2.2 cfg isWin s.consumer id cr fr hallow
        rw [hperm]
        rfl

/-- VT10 (`CVE-2026-39365`): Optimized-dep `.map` handler and `node_modules` sourcemap loader
    both reject path traversal outside cache / package root AND any `..` traversal segment. -/
theorem vt10_sourcemap_traversal_blocked :
    VT10Safe optDepSourcemapAllowed sourcemapReadAllowed := by
  constructor
  · intro cacheDir mapPath hbad
    unfold optDepSourcemapAllowed
    cases hbad with
    | inl houtside =>
      rw [houtside]
      cases pathNormalizedSafe mapPath <;> rfl
    | inr hdotdot =>
      cases hsafe : pathNormalizedSafe mapPath with
      | false => rfl
      | true =>
        have hno := pathNormalizedSafe_no_dotdot mapPath hsafe
        rw [hdotdot] at hno
        exact False.elim (Bool.noConfusion hno)
  · intro file pkgRoot target hpkg hbad
    unfold sourcemapReadAllowed
    rw [hpkg]
    show (pathNormalizedSafe (slashBytes target) && isParentDirectoryBytes pkgRoot (slashBytes target)) = false
    cases hbad with
    | inl houtside =>
      rw [houtside]
      cases pathNormalizedSafe (slashBytes target) <;> rfl
    | inr hdotdot =>
      cases hsafe : pathNormalizedSafe (slashBytes target) with
      | false => rfl
      | true =>
        have hno := pathNormalizedSafe_no_dotdot (slashBytes target) hsafe
        rw [hdotdot] at hno
        exact False.elim (Bool.noConfusion hno)

/-- `optDepSourcemapAllowed` enforces `ByteSec.hasDotDotSeg = false`, no NUL, and no backslash. -/
theorem optDepSourcemapAllowed_byteSec_safe (cacheDir mapPath : Bytes)
    (h : optDepSourcemapAllowed cacheDir mapPath = true) :
    hasDotDotSeg mapPath = false ∧
    (∀ b, b ∈ mapPath → b ≠ 0) ∧
    (∀ b, b ∈ mapPath → b ≠ 92) := by
  unfold optDepSourcemapAllowed at h
  cases hsafe : pathNormalizedSafe mapPath with
  | false =>
    rw [hsafe] at h
    exact False.elim (Bool.noConfusion h)
  | true =>
    exact ⟨pathNormalizedSafe_no_dotdot mapPath hsafe,
           pathNormalizedSafe_no_null mapPath hsafe,
           pathNormalizedSafe_no_backslash mapPath hsafe⟩

/-- `sourcemapReadAllowed` enforces `ByteSec.hasDotDotSeg = false`, no NUL, and no backslash
    for any `node_modules` package file. -/
theorem sourcemapReadAllowed_byteSec_safe (file pkgRoot target : Bytes)
    (hpkg : getNodeModulesPackageRoot file = some pkgRoot)
    (h : sourcemapReadAllowed file target = true) :
    hasDotDotSeg (slashBytes target) = false ∧
    (∀ b, b ∈ slashBytes target → b ≠ 0) ∧
    (∀ b, b ∈ slashBytes target → b ≠ 92) := by
  unfold sourcemapReadAllowed at h
  rw [hpkg] at h
  cases hsafe : pathNormalizedSafe (slashBytes target) with
  | false =>
    rw [hsafe] at h
    exact False.elim (Bool.noConfusion h)
  | true =>
    exact ⟨pathNormalizedSafe_no_dotdot (slashBytes target) hsafe,
           pathNormalizedSafe_no_null (slashBytes target) hsafe,
           pathNormalizedSafe_no_backslash (slashBytes target) hsafe⟩

end ViteCodeCert.Proofs.WsSourcemapProofs
