/-
  ViteCodeCert.Spec.WsSourcemap — Tier-2 Executable Model (Pillar III: VT09, VT10)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, zero sorry).
  Consumes `ConstellationCore.ByteSec` and `ConstellationCore.Protocol` from vendored
  `ConstellationCore v1.1.0`.

  Mirrors live `vitejs/vite v8.4.5`:
    - `packages/vite/src/node/config.ts` (`defaultCreateClientDevEnvironment`: `disableFetchModule: true`)
    - `packages/vite/src/node/server/environment.ts` (`DevEnvironment._skipFsCheck`, `fetchModule`, `transformRequest`)
    - `packages/vite/src/node/server/transformRequest.ts` (`loadAndTransform`: `!options.skipFsCheck`)
    - `packages/vite/src/node/server/middlewares/transform.ts` (`depsOptimizer.isOptimizedDepFile(sourcemapPath)`)
    - `packages/vite/src/node/server/sourcemap.ts` (`getNodeModulesPackageRoot`, `injectSourcesContent`,
      `createConvertSourceMapReadMap`)
-/
import ViteCodeCert.Spec.TransformQuery

namespace ViteCodeCert.Spec.WsSourcemap

open ConstellationCore.ByteSec
open ConstellationCore.Protocol
open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.TransformQuery

/-- Environment consumer role (`config.ts`: `'client' | 'server'`). -/
inductive EnvConsumer where
  | client
  | server
  deriving DecidableEq, Repr

/-- Transport attached to a `DevEnvironment` (`environment.ts:45, 150-154`). -/
inductive EnvTransport where
  | noneTransport
  | wsServer
  | hotChannel (skipFsCheck : Bool)
  deriving DecidableEq, Repr

/-- `DevEnvironment._skipFsCheck` (`environment.ts:150-154`):
    NEVER `true` for a `WebSocketServer` transport (network-exposed). -/
def computeSkipFsCheck : EnvTransport → Bool
  | .noneTransport => false
  | .wsServer => false
  | .hotChannel skip => skip

/-- `DevEnvironment` `hot.setInvokeHandler.fetchModule` (`environment.ts:163-168`):
    Throws `'fetchModule is disabled in this environment'` whenever `disableFetchModule = true`
    (enforced on the default `client` environment in `config.ts:270`). -/
def allowFetchModuleInvoke (disableFetchModule : Bool) : Bool :=
  !disableFetchModule

/-- `DevEnvironment.transformRequest` / `loadAndTransform` fallback-fs guard (`environment.ts:320-322`
    + `transformRequest.ts:251-260, 278`, `VT09`):
    Enforces `server.fs` based strictly on `computeSkipFsCheck transport`, NOT `consumer == .server`. -/
def envTransformFsPermitted (cfg : FsConfig) (isWin : Bool)
    (_consumer : EnvConsumer) (transport : EnvTransport)
    (id : Bytes) (cleanReadable fullReadable : Bool) : Bool :=
  let skip := computeSkipFsCheck transport
  if skip then
    true
  else
    transformLoadPermitted cfg isWin false id cleanReadable fullReadable &&
    isFileLoadingAllowed cfg isWin (slashBytes (cleanUrlBytes id))

/-- Operational transition-system state for a `DevEnvironment` serving WebSocket/RPC module
    requests (`ConstellationCore.Protocol.TransSys`, non-question-begging). -/
structure EnvSessionState where
  transport : EnvTransport
  consumer : EnvConsumer
  disableFetchModule : Bool
  servedCount : Nat
  servedDeniedFile : Bool
  deriving DecidableEq, Repr

/-- Operational step relation for a `v8.4.5` WebSocket-backed `DevEnvironment`:
    each step invokes `envTransformFsPermitted` (the actual code guard) and records
    `servedDeniedFile := true` ONLY if the guard permits a file outside `server.fs`. -/
def envSessionSys (cfg : FsConfig) (isWin : Bool) (consumer : EnvConsumer) :
    TransSys EnvSessionState where
  init s :=
    s.transport = .wsServer ∧
    s.consumer = consumer ∧
    s.servedCount = 0 ∧
    s.servedDeniedFile = false
  step s s' :=
    ∃ (id : Bytes) (cr fr : Bool),
      s'.transport = s.transport ∧
      s'.consumer = s.consumer ∧
      s'.disableFetchModule = s.disableFetchModule ∧
      s'.servedCount = s.servedCount + 1 ∧
      s'.servedDeniedFile =
        (s.servedDeniedFile ||
          (envTransformFsPermitted cfg isWin s.consumer s.transport id cr fr &&
           !isFileLoadingAllowed cfg isWin (slashBytes (cleanUrlBytes id))))

/-- `VT10` (Part A): Optimized-deps `.map` handler (`transform.ts:174-186`).
    Ensures `sourcemapPath` is strictly confined under `optDepsCacheDir` (matching
    `depsOptimizer.isOptimizedDepFile(sourcemapPath)`) and normalized-safe via `ByteSec`. -/
def optDepSourcemapAllowed (optDepsCacheDir sourcemapPath : Bytes) : Bool :=
  pathNormalizedSafe sourcemapPath && isParentDirectoryBytes optDepsCacheDir sourcemapPath

/-- ASCII token `"/node_modules/"` (`sourcemap.ts:30`). -/
def nodeModulesSeg : Bytes :=
  [47, 110, 111, 100, 101, 95, 109, 111, 100, 117, 108, 101, 115, 47]

/-- Find the index of the LAST occurrence of `nodeModulesSeg` in `bs`. -/
def lastIndexOfNodeModulesAux (idx : Nat) (best : Option Nat) : Bytes → Option Nat
  | [] => best
  | b :: bs =>
    let best' := if isPrefixOf nodeModulesSeg (b :: bs) then some idx else best
    lastIndexOfNodeModulesAux (idx + 1) best' bs

def lastIndexOfNodeModules (bs : Bytes) : Option Nat :=
  lastIndexOfNodeModulesAux 0 none bs

/-- Take bytes up to (excluding) the first `/` (`47`). -/
def takeUntilSlash : Bytes → Bytes
  | [] => []
  | b :: bs => if decide (b = 47) then [] else b :: takeUntilSlash bs

/-- Extract package name (`@scope/pkg` or `pkg`) from remainder after `/node_modules/`
    (`sourcemap.ts:37-44`). -/
def extractPackageName (rest : Bytes) : Bytes :=
  let first := takeUntilSlash rest
  match rest with
  | 64 :: _ =>
    let afterFirst := rest.drop (first.length + 1)
    if decide (first.length < rest.length) then
      first ++ (47 :: takeUntilSlash afterFirst)
    else
      first
  | [] => []
  | _ :: _ => first

/-- `getNodeModulesPackageRoot(filePath)` (`sourcemap.ts:26-46`).
    Returns `some "<prefix>/node_modules/<pkg>"` (or `@scope/pkg`) when inside `node_modules`,
    and `none` otherwise. -/
def getNodeModulesPackageRoot (filePath : Bytes) : Option Bytes :=
  let normalized := slashBytes filePath
  match lastIndexOfNodeModules normalized with
  | none => none
  | some nmIdx =>
    let pkgStart := nmIdx + nodeModulesSeg.length
    let rest := normalized.drop pkgStart
    let pkgName := extractPackageName rest
    some (normalized.take pkgStart ++ pkgName)

/-- `VT10` (Part B): `injectSourcesContent` & `createConvertSourceMapReadMap` confinement
    (`sourcemap.ts:104-117, 247-260`).
    When `filePath` is inside `node_modules`, rejects any `resolvedTarget` outside `pkgRoot`. -/
def sourcemapReadAllowed (filePath resolvedTarget : Bytes) : Bool :=
  match getNodeModulesPackageRoot filePath with
  | none => true
  | some pkgRoot =>
    pathNormalizedSafe (slashBytes resolvedTarget) &&
    isParentDirectoryBytes pkgRoot (slashBytes resolvedTarget)

end ViteCodeCert.Spec.WsSourcemap
