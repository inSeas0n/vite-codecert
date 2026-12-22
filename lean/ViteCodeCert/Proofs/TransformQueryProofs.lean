/-
  ViteCodeCert.Proofs.TransformQueryProofs — Disjoint Proofs for Pillar I (VT01, VT02, VT03)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, zero sorry).
  Axiom ceiling: strictly <= {propext}.
-/
import ViteCodeCert.Spec.SecuritySpec

namespace ViteCodeCert.Proofs.TransformQueryProofs

open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.TransformQuery
open ViteCodeCert.Spec.SecuritySpec

private theorem bool_or_true_right (a b : Bool) (hb : b = true) : (a || b) = true := by
  cases a with
  | true => rfl
  | false => exact hb

private theorem bool_or_true_left (a b : Bool) (ha : a = true) : (a || b) = true := by
  rw [ha]
  rfl

/-- `hasWasmInstanceQuery` implies `requiresTransformFsCheck` for every `FsStrictMode`. -/
theorem requiresTransformFsCheck_of_wasmInstance (cfg : FsConfig) (id : Bytes)
    (hw : hasWasmInstanceQuery id = true) :
    requiresTransformFsCheck cfg id = true := by
  unfold requiresTransformFsCheck
  cases cfg.strict with
  | extended => rfl
  | disabled => exact bool_or_true_right _ _ hw
  | strictTrue => exact bool_or_true_right _ _ hw

/-- `hasSvgExt` implies `requiresTransformFsCheck` for every `FsStrictMode`. -/
theorem requiresTransformFsCheck_of_svg (cfg : FsConfig) (id : Bytes)
    (hs : hasSvgExt id = true) :
    requiresTransformFsCheck cfg id = true := by
  unfold requiresTransformFsCheck
  cases cfg.strict with
  | extended => rfl
  | disabled =>
    have h1 : (hasRawQuery id || hasUrlQuery id || hasInlineQuery id || hasSvgExt id) = true :=
      bool_or_true_right _ _ hs
    have h2 :
        (hasRawQuery id || hasUrlQuery id || hasInlineQuery id || hasSvgExt id || hasWasmDirectExt id) = true :=
      bool_or_true_left _ _ h1
    exact bool_or_true_left _ _ h2
  | strictTrue =>
    have h1 : (hasRawQuery id || hasUrlQuery id || hasInlineQuery id || hasSvgExt id) = true :=
      bool_or_true_right _ _ hs
    have h2 :
        (hasRawQuery id || hasUrlQuery id || hasInlineQuery id || hasSvgExt id || hasWasmDirectExt id) = true :=
      bool_or_true_left _ _ h1
    exact bool_or_true_left _ _ h2

/-- VT01 (`CVE-2026-112947`): `?vite-wasm-instance` denies access before reading magic bytes
    whenever `cleanUrl(id)` is not allowed under `server.fs`. -/
theorem vt01_wasm_instance_fs_enforced :
    VT01Safe isServerAccessDeniedForTransform := by
  intro cfg isWin id cr fr hw hnotAllowed
  unfold isServerAccessDeniedForTransform
  have hreq : requiresTransformFsCheck cfg id = true :=
    requiresTransformFsCheck_of_wasmInstance cfg id hw
  rw [hreq]
  have hdec : decide (checkLoadingAccess cfg isWin (cleanUrlBytes id) cr ≠ .allowed) = true :=
    decide_eq_true hnotAllowed
  exact bool_or_true_left _ _ hdec

/-- VT02 (`CVE-2026-39364`): Query-stripped `cleanUrl(id)` is checked in BOTH
    `isServerAccessDeniedForTransform` and `transformMiddleware`'s `ERR_DENIED_ID` handler
    across every transform-checked trigger. -/
theorem vt02_query_strip_fs_enforced :
    VT02Safe isServerAccessDeniedForTransform handleErrDeniedId := by
  constructor
  · intro cfg isWin id cr fr htrig hnotAllowed
    have hreq : requiresTransformFsCheck cfg id = true := by
      unfold requiresTransformFsCheck
      rcases htrig with hext | hraw | hurl | hinl | hsvg | hwasm | hwinst
      · rw [hext]
      · cases cfg.strict with
        | extended => rfl
        | disabled | strictTrue =>
          exact bool_or_true_left _ _ (bool_or_true_left _ _ (bool_or_true_left _ _ (bool_or_true_left _ _ (bool_or_true_left _ _ hraw))))
      · cases cfg.strict with
        | extended => rfl
        | disabled | strictTrue =>
          have h1 := bool_or_true_right (hasRawQuery id) (hasUrlQuery id) hurl
          exact bool_or_true_left _ _ (bool_or_true_left _ _ (bool_or_true_left _ _ (bool_or_true_left _ _ h1)))
      · cases cfg.strict with
        | extended => rfl
        | disabled | strictTrue =>
          have h1 := bool_or_true_right (hasRawQuery id || hasUrlQuery id) (hasInlineQuery id) hinl
          exact bool_or_true_left _ _ (bool_or_true_left _ _ (bool_or_true_left _ _ h1))
      · exact requiresTransformFsCheck_of_svg cfg id hsvg
      · cases cfg.strict with
        | extended => rfl
        | disabled | strictTrue =>
          have h1 := bool_or_true_right (hasRawQuery id || hasUrlQuery id || hasInlineQuery id || hasSvgExt id) (hasWasmDirectExt id) hwasm
          exact bool_or_true_left _ _ h1
      · exact requiresTransformFsCheck_of_wasmInstance cfg id hwinst
    unfold isServerAccessDeniedForTransform
    rw [hreq]
    have hdec : decide (checkLoadingAccess cfg isWin (cleanUrlBytes id) cr ≠ .allowed) = true :=
      decide_eq_true hnotAllowed
    exact bool_or_true_left _ _ hdec
  · intro cfg isWin id cr fr hdenied
    unfold handleErrDeniedId
    rw [hdenied]

/-- VT03 (`CVE-2025-31486`): `.svg` asset transform IDs enforce `server.fs`. -/
theorem vt03_svg_relative_fs_enforced :
    VT03Safe isServerAccessDeniedForTransform := by
  intro cfg isWin id cr fr hs hnotAllowed
  unfold isServerAccessDeniedForTransform
  have hreq : requiresTransformFsCheck cfg id = true :=
    requiresTransformFsCheck_of_svg cfg id hs
  rw [hreq]
  have hdec : decide (checkLoadingAccess cfg isWin (cleanUrlBytes id) cr ≠ .allowed) = true :=
    decide_eq_true hnotAllowed
  exact bool_or_true_left _ _ hdec

/-- Pre-load transform guard blocks non-virtual denied IDs when `skipFsCheck = false`. -/
theorem transformLoadPermitted_blocks_denied (cfg : FsConfig) (isWin : Bool)
    (id : Bytes) (cr fr : Bool)
    (hnonVirt : match id with | 0 :: _ => false | [] => true | _ :: _ => true)
    (hdenied : isServerAccessDeniedForTransform cfg isWin id cr fr = true) :
    transformLoadPermitted cfg isWin false id cr fr = false := by
  unfold transformLoadPermitted
  cases id with
  | nil =>
    rw [hdenied]
    rfl
  | cons b bs =>
    cases b with
    | zero => exact False.elim (Bool.noConfusion hnonVirt)
    | succ k =>
      rw [hdenied]
      rfl

end ViteCodeCert.Proofs.TransformQueryProofs
