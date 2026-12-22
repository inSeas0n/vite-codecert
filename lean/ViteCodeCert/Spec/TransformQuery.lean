/-
  ViteCodeCert.Spec.TransformQuery — Tier-2 Executable Model (Pillar I: VT01, VT02, VT03)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, zero sorry).

  Mirrors live `vitejs/vite v8.4.5`:
    - `packages/vite/src/node/server/middlewares/transform.ts` (`isServerAccessDeniedForTransform`,
      `transformMiddleware` `ERR_DENIED_ID` catch handler)
    - `packages/vite/src/node/server/transformRequest.ts` (`loadAndTransform` pre-load guard)
    - `packages/vite/src/node/plugins/asset.ts` (`fileToDevUrl` `cleanedId.endsWith('.svg')`)
    - `packages/vite/src/node/plugins/wasm.ts` (`wasmInstanceRE`, `wasmInitRE`)
-/
import ViteCodeCert.Spec.FsStaticWin

namespace ViteCodeCert.Spec.TransformQuery

open ConstellationCore.ByteSec
open ViteCodeCert.Spec.FsStaticWin

/-- ASCII word character `[A-Za-z0-9_]` for regex `\b` boundary matching. -/
def isWordChar (b : Nat) : Bool :=
  isAsciiAlpha b || isAsciiDigit b || decide (b = 95)

/-- Match `[?&]<token>\b` inside `bs` (exact Pure-Init model of `rawRE`, `urlRE`, `inlineRE`). -/
def hasQueryWordAux (tok : Bytes) : Bytes → Bool
  | [] => false
  | b :: bs =>
    let hitHere :=
      if decide (b = 63) || decide (b = 38) then
        if isPrefixOf tok bs then
          match bs.drop tok.length with
          | [] => true
          | nxt :: _ => !isWordChar nxt
        else
          false
      else
        false
    hitHere || hasQueryWordAux tok bs

/-- Match `[?&]<token>(?:&|$)` inside `bs` (`wasmInstanceRE` in `transform.ts:67`). -/
def hasQueryExactParamAux (tok : Bytes) : Bytes → Bool
  | [] => false
  | b :: bs =>
    let hitHere :=
      if decide (b = 63) || decide (b = 38) then
        if isPrefixOf tok bs then
          match bs.drop tok.length with
          | [] => true
          | nxt :: _ => decide (nxt = 38)
        else
          false
      else
        false
    hitHere || hasQueryExactParamAux tok bs

/-- Match `\.svg\b` anywhere in `bs` (`svgRE` in `transform.ts:65`). -/
def svgTok : Bytes := [46, 115, 118, 103] -- ".svg"
def rawTok : Bytes := [114, 97, 119] -- "raw"
def urlTok : Bytes := [117, 114, 108] -- "url"
def inlineTok : Bytes := [105, 110, 108, 105, 110, 101] -- "inline"
def wasmExtTok : Bytes := [46, 119, 97, 115, 109] -- ".wasm"
def wasmInstanceTok : Bytes :=
  [118, 105, 116, 101, 45, 119, 97, 115, 109, 45, 105, 110, 115, 116, 97, 110, 99, 101] -- "vite-wasm-instance"

def hasSvgExt : Bytes → Bool
  | [] => false
  | b :: bs =>
    let hitHere :=
      if isPrefixOf svgTok (b :: bs) then
        match (b :: bs).drop 4 with
        | [] => true
        | nxt :: _ => !isWordChar nxt
      else
        false
    hitHere || hasSvgExt bs

def hasRawQuery (id : Bytes) : Bool := hasQueryWordAux rawTok id
def hasUrlQuery (id : Bytes) : Bool := hasQueryWordAux urlTok id
def hasInlineQuery (id : Bytes) : Bool := hasQueryWordAux inlineTok id
def hasWasmInstanceQuery (id : Bytes) : Bool := hasQueryExactParamAux wasmInstanceTok id

/-- `wasmRE = /(?<![?#].*)\.wasm$/`: ends with `.wasm` and has no `?` or `#` before it. -/
def hasWasmDirectExt (id : Bytes) : Bool :=
  !containsByte 63 id && !containsByte 35 id && endsWithBytes id wasmExtTok

/-- Predicate capturing whether `id` triggers the pre-load `server.fs` check in `transform.ts:74-82`. -/
def requiresTransformFsCheck (cfg : FsConfig) (id : Bytes) : Bool :=
  match cfg.strict with
  | .extended => true
  | .disabled | .strictTrue =>
    hasRawQuery id || hasUrlQuery id || hasInlineQuery id ||
    hasSvgExt id || hasWasmDirectExt id || hasWasmInstanceQuery id

/-- `isServerAccessDeniedForTransform(environment, id)` (`transform.ts:69-89`, `VT01`+`VT02`+`VT03`).
    Checks BOTH `cleanUrlBytes id` AND full `id` when `requiresTransformFsCheck cfg id`. -/
def isServerAccessDeniedForTransform (cfg : FsConfig) (isWin : Bool)
    (id : Bytes) (cleanReadable fullReadable : Bool) : Bool :=
  if requiresTransformFsCheck cfg id then
    decide (checkLoadingAccess cfg isWin (cleanUrlBytes id) cleanReadable ≠ .allowed) ||
    decide (checkLoadingAccess cfg isWin id fullReadable ≠ .allowed)
  else
    false

/-- Outcome of `transformMiddleware` `ERR_DENIED_ID` catch block (`transform.ts:340-356`). -/
inductive TransformErrOutcome where
  | denied403
  | fallbackNext
  | unexpectedError
  deriving DecidableEq, Repr

/-- `transformMiddleware` `ERR_DENIED_ID` catch handler (`transform.ts:340-356`, `VT02` hunk 2). -/
def handleErrDeniedId (cfg : FsConfig) (isWin : Bool)
    (id : Bytes) (cleanReadable fullReadable : Bool) : TransformErrOutcome :=
  let first := checkLoadingAccess cfg isWin (cleanUrlBytes id) cleanReadable
  let res :=
    match first with
    | .allowed => checkLoadingAccess cfg isWin id fullReadable
    | .denied => .denied
    | .fallback => .fallback
  match res with
  | .denied => .denied403
  | .fallback => .fallbackNext
  | .allowed => .unexpectedError

/-- `loadAndTransform` pre-load guard (`transformRequest.ts:251-260`, `VT01`+`VT02`+`VT03`).
    Returns `false` (throws `ERR_DENIED_ID`) when `!skipFsCheck`, non-virtual (`id[0] ≠ 0`),
    and `isServerAccessDeniedForTransform` returns `true`. -/
def transformLoadPermitted (cfg : FsConfig) (isWin skipFsCheck : Bool)
    (id : Bytes) (cleanReadable fullReadable : Bool) : Bool :=
  let isVirtual :=
    match id with
    | 0 :: _ => true
    | [] => false
    | _ :: _ => false
  if !skipFsCheck && !isVirtual &&
     isServerAccessDeniedForTransform cfg isWin id cleanReadable fullReadable then
    false
  else
    true

end ViteCodeCert.Spec.TransformQuery
