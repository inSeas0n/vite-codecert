/-
  ViteCodeCert.Proofs.FsStaticWinProofs — Disjoint Proofs for Pillar II (VT04, VT05, VT06, VT07, VT08)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, zero sorry).
  Consumes `ConstellationCore.ByteSec.confinedUnderRoot_sound` from vendored `ConstellationCore v1.1.0`.
  Axiom ceiling: strictly <= {propext}.
-/
import ViteCodeCert.Spec.SecuritySpec

namespace ViteCodeCert.Proofs.FsStaticWinProofs

open ConstellationCore.ByteSec
open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.SecuritySpec

/-- `bytesEq` is symmetric (`0` axioms). -/
theorem bytesEq_symm (a b : Bytes) : bytesEq a b = bytesEq b a := by
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => rfl
    | cons _ _ => rfl
  | cons x xs ih =>
    cases b with
    | nil => rfl
    | cons y ys =>
      show (decide (x = y) && bytesEq xs ys) = (decide (y = x) && bytesEq ys xs)
      rw [ih ys]
      cases hxy : decide (x = y) with
      | true =>
        have heq : x = y := of_decide_eq_true hxy
        rw [heq, decide_eq_true rfl]
      | false =>
        have hne : x ≠ y := of_decide_eq_false hxy
        have hne' : y ≠ x := fun h => hne h.symm
        rw [decide_eq_false hne']

/-- `slashBytes` eliminates every Windows backslash (`92`), bridging into `ConstellationCore.ByteSec`. -/
theorem slashBytes_noBackslash (p : Bytes) : noBackslash (slashBytes p) = true := by
  induction p with
  | nil => rfl
  | cons b bs ih =>
    unfold slashBytes noBackslash
    cases hb : decide (b = 92) with
    | true =>
      show (decide (47 ≠ 92) && noBackslash (slashBytes bs)) = true
      rw [ih]
      rfl
    | false =>
      have hne : b ≠ 92 := of_decide_eq_false hb
      show (decide (b ≠ 92) && noBackslash (slashBytes bs)) = true
      rw [decide_eq_true hne, ih]
      rfl

/-- Direct bridge to `ConstellationCore.ByteSec.confinedUnderRoot_sound`:
    any accepted `safeStaticJoin root rel` is safe, rooted under `root`, null/backslash-free, and `..`-free. -/
theorem safeStaticJoin_confined (root rel joined : Bytes)
    (h : safeStaticJoin root rel = some joined) :
    pathNormalizedSafe joined = true ∧
    isPrefixOf root joined = true ∧
    (∀ b, b ∈ joined → b ≠ 0 ∧ b ≠ 92) ∧
    hasDotDotSeg joined = false := by
  unfold safeStaticJoin at h
  cases hc : confinedUnderRoot root rel with
  | false =>
    rw [hc] at h
    have hnone : (none : Option Bytes) = some joined := h
    cases hnone
  | true =>
    rw [hc] at h
    have hEq : joinPath root rel = joined :=
      Option.some.inj (by exact h : some (joinPath root rel) = some joined)
    rw [← hEq]
    exact confinedUnderRoot_sound root rel hc

/-- VT04 (`CVE-2026-112946`): Recording canonical `resolvedId` never adds an unrelated raw URL
    into `safeModulePaths`. -/
theorem vt04_safe_module_paths_canonical :
    VT04Safe recordSafeModuleId := by
  intro existing id rawUrl hneId hneClean hnotIn
  unfold recordSafeModuleId
  have h1 : bytesEq id rawUrl = false := by
    rw [bytesEq_symm id rawUrl]
    exact hneId
  have h2 : bytesEq (cleanUrlBytes id) rawUrl = false := by
    rw [bytesEq_symm (cleanUrlBytes id) rawUrl]
    exact hneClean
  show (bytesEq id rawUrl || (bytesEq (cleanUrlBytes id) rawUrl || anyByteList (fun p => bytesEq p rawUrl) existing)) = false
  rw [h1, h2, hnotIn]
  rfl

/-- VT05 (`CVE-2026-53571`): Strict `server.fs` on Windows rejects both 8.3 short names (`~1`)
    and NTFS Alternate Data Stream colons (`:`). -/
theorem vt05_windows_alternate_paths_rejected :
    VT05Safe isFileLoadingAllowed := by
  intro cfg p hstrict halt
  unfold isFileLoadingAllowed
  cases hs : cfg.strict with
  | disabled => exact False.elim (hstrict hs)
  | strictTrue =>
    cases halt with
    | inl hshort =>
      rw [hshort]
      rfl
    | inr hcolon =>
      cases hsh : looksLikeWindowsShortNamePath p with
      | true => rfl
      | false =>
        rw [hcolon]
        rfl
  | extended =>
    cases halt with
    | inl hshort =>
      rw [hshort]
      rfl
    | inr hcolon =>
      cases hsh : looksLikeWindowsShortNamePath p with
      | true => rfl
      | false =>
        rw [hcolon]
        rfl

/-- VT06 (`CVE-2025-62522`): Trailing `/` and normalized Windows `\` never bypass `server.fs.deny`. -/
theorem vt06_trailing_slash_fs_deny_enforced :
    VT06Safe isFileLoadingAllowed := by
  intro cfg isWin p hstrict hdeny
  unfold isFileLoadingAllowed
  cases hs : cfg.strict with
  | disabled => exact False.elim (hstrict hs)
  | strictTrue =>
    cases hsh : (isWin && looksLikeWindowsShortNamePath (slashBytes p)) with
    | true => rfl
    | false =>
      cases hcol : hasAlternateColon isWin (slashBytes p) with
      | true => rfl
      | false =>
        show (if matchesFsDeny cfg (stripTrailingSlash (slashBytes p)) then false
              else if inSafeModulePaths cfg (slashBytes p) then true
              else if inAllowDirs cfg (slashBytes p) then true
              else false) = false
        rw [hdeny]
        rfl
  | extended =>
    cases hsh : (isWin && looksLikeWindowsShortNamePath (slashBytes p)) with
    | true => rfl
    | false =>
      cases hcol : hasAlternateColon isWin (slashBytes p) with
      | true => rfl
      | false =>
        show (if matchesFsDeny cfg (stripTrailingSlash (slashBytes p)) then false
              else if inSafeModulePaths cfg (slashBytes p) then true
              else if inAllowDirs cfg (slashBytes p) then true
              else false) = false
        rw [hdeny]
        rfl

/-- VT07 (`CVE-2025-58752`): `.html` middleware enforces `server.fs.strict` in dev (`403`)
    and `distRoot` confinement in preview (`fallbackNext`). -/
theorem vt07_html_fs_strict_enforced :
    VT07Safe indexHtmlAccessCheck := by
  constructor
  · intro cfg isWin dist file hdenied
    unfold indexHtmlAccessCheck
    show (match checkLoadingAccess cfg isWin file true with
          | .denied => HtmlServeOutcome.denied403
          | .fallback => HtmlServeOutcome.fallbackNext
          | .allowed => HtmlServeOutcome.serveHtml) = HtmlServeOutcome.denied403
    rw [hdenied]
  · intro cfg isWin dist file rd houtside
    unfold indexHtmlAccessCheck
    rw [houtside]
    rfl

/-- VT08 (`CVE-2025-46565`): Static `sirv` `shouldServe` blocks denied resolved paths (`403`). -/
theorem vt08_static_sirv_should_serve_enforced :
    VT08Safe sirvShouldServeCheck := by
  intro cfg isWin resolvedPath hdenied
  unfold sirvShouldServeCheck
  rw [hdenied]

end ViteCodeCert.Proofs.FsStaticWinProofs
