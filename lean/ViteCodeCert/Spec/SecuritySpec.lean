/-
  ViteCodeCert.Spec.SecuritySpec — Tier-1 Abstract Security Specifications (VT01–VT12)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, zero sorry).
  Anti-Goodhart Dual TCB: Tier-1 strictly <= 5.0% of 4-strata project-owned LOC
  (excluding vendored `lean/Vendor/ConstellationCoreSingle.lean`).
-/
import ViteCodeCert.Spec.WsSourcemap
import ViteCodeCert.Spec.RequestHost

namespace ViteCodeCert.Spec.SecuritySpec

open ConstellationCore.ByteSec
open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.TransformQuery
open ViteCodeCert.Spec.WsSourcemap
open ViteCodeCert.Spec.RequestHost

/-- VT01 (`CVE-2026-112947`): `?vite-wasm-instance` enforces `server.fs` before magic-byte read. -/
def VT01Safe (denyFn : FsConfig → Bool → Bytes → Bool → Bool → Bool) : Prop :=
  ∀ cfg isWin id cr fr,
    hasWasmInstanceQuery id = true →
    checkLoadingAccess cfg isWin (cleanUrlBytes id) cr ≠ .allowed →
    denyFn cfg isWin id cr fr = true

/-- VT02 (`CVE-2026-39364`): `server.fs` checks run after stripping query in both transform & ERR_DENIED_ID
    across every transform-checked query/extension/strict trigger. -/
def VT02Safe
    (denyFn : FsConfig → Bool → Bytes → Bool → Bool → Bool)
    (errFn : FsConfig → Bool → Bytes → Bool → Bool → TransformErrOutcome) : Prop :=
  (∀ cfg isWin id cr fr,
    (cfg.strict = .extended ∨
     hasRawQuery id = true ∨ hasUrlQuery id = true ∨ hasInlineQuery id = true ∨
     hasSvgExt id = true ∨ hasWasmDirectExt id = true ∨ hasWasmInstanceQuery id = true) →
    checkLoadingAccess cfg isWin (cleanUrlBytes id) cr ≠ .allowed →
    denyFn cfg isWin id cr fr = true) ∧
  (∀ cfg isWin id cr fr,
    checkLoadingAccess cfg isWin (cleanUrlBytes id) cr = .denied →
    errFn cfg isWin id cr fr = .denied403)

/-- VT03 (`CVE-2025-31486`): `.svg` asset transform IDs enforce `server.fs` pre-load. -/
def VT03Safe (denyFn : FsConfig → Bool → Bytes → Bool → Bool → Bool) : Prop :=
  ∀ cfg isWin id cr fr,
    hasSvgExt id = true →
    checkLoadingAccess cfg isWin (cleanUrlBytes id) cr ≠ .allowed →
    denyFn cfg isWin id cr fr = true

/-- VT04 (`CVE-2026-112946`): `safeModulePaths` records canonical resolved IDs, never unrelated raw URLs. -/
def VT04Safe (recFn : List Bytes → Option Bytes → Bytes → List Bytes) : Prop :=
  ∀ existing id rawUrl,
    bytesEq rawUrl id = false →
    bytesEq rawUrl (cleanUrlBytes id) = false →
    anyByteList (fun p => bytesEq p rawUrl) existing = false →
    anyByteList (fun p => bytesEq p rawUrl) (recFn existing (some id) rawUrl) = false

/-- VT05 (`CVE-2026-53571`): Windows 8.3 short names & NTFS ADS colons are rejected under strict `server.fs`. -/
def VT05Safe (allowFn : FsConfig → Bool → Bytes → Bool) : Prop :=
  ∀ cfg p, cfg.strict ≠ .disabled →
    (looksLikeWindowsShortNamePath p = true ∨ hasAlternateColon true p = true) →
    allowFn cfg true p = false

/-- VT06 (`CVE-2025-62522`): Trailing `/` and Windows `\` separators never bypass `server.fs.deny`. -/
def VT06Safe (allowFn : FsConfig → Bool → Bytes → Bool) : Prop :=
  ∀ cfg isWin p, cfg.strict ≠ .disabled →
    matchesFsDeny cfg (stripTrailingSlash (slashBytes p)) = true →
    allowFn cfg isWin (slashBytes p) = false

/-- VT07 (`CVE-2025-58752`): `.html` requests enforce `server.fs.strict` in dev and `distRoot` in preview. -/
def VT07Safe (htmlFn : FsConfig → Bool → Bool → Bytes → Bytes → Bool → HtmlServeOutcome) : Prop :=
  (∀ cfg isWin dist file,
    checkLoadingAccess cfg isWin file true = .denied →
    htmlFn cfg isWin true dist file true = .denied403) ∧
  (∀ cfg isWin dist file rd,
    isParentDirectoryBytes dist file = false →
    htmlFn cfg isWin false dist file rd = .fallbackNext)

/-- VT08 (`CVE-2025-46565`): Static `sirv` serving validates resolved file paths inside `shouldServe`. -/
def VT08Safe (sirvFn : FsConfig → Bool → Bytes → Bool → StaticServeOutcome) : Prop :=
  ∀ cfg isWin resolvedPath,
    checkLoadingAccess cfg isWin resolvedPath true = .denied →
    sirvFn cfg isWin resolvedPath true = .denied403

/-- VT09 (`CVE-2026-39363`): WebSocket env transport enforces `server.fs` and disables client `fetchModule`. -/
def VT09Safe
    (skipFn : EnvTransport → Bool)
    (fetchFn : Bool → Bool)
    (xformFn : FsConfig → Bool → EnvConsumer → EnvTransport → Bytes → Bool → Bool → Bool) : Prop :=
  skipFn .wsServer = false ∧
  fetchFn true = false ∧
  (∀ cfg isWin consumer id cr fr,
    isFileLoadingAllowed cfg isWin (slashBytes (cleanUrlBytes id)) = false →
    xformFn cfg isWin consumer .wsServer id cr fr = false)

/-- VT10 (`CVE-2026-39365`): Optimized-dep `.map` and `node_modules` sourcemaps block path traversal
    (both out-of-root prefixes and unnormalized `..` segments). -/
def VT10Safe (optFn smFn : Bytes → Bytes → Bool) : Prop :=
  (∀ cacheDir mapPath,
    (isParentDirectoryBytes cacheDir mapPath = false ∨ hasDotDotSeg mapPath = true) →
    optFn cacheDir mapPath = false) ∧
  (∀ file pkgRoot target,
    getNodeModulesPackageRoot file = some pkgRoot →
    (isParentDirectoryBytes pkgRoot (slashBytes target) = false ∨
     hasDotDotSeg (slashBytes target) = true) →
    smFn file target = false)

/-- VT11 (`CVE-2025-32395`): HTTP `request-target` containing `#` (`35`) is rejected fail-closed. -/
def VT11Safe (reqFn : Bytes → Bool) : Prop :=
  ∀ url, containsByte 35 url = true → reqFn url = false

/-- Independent semantic precondition: `rawHost` is empty, CRLF/CTL-smuggled, or a non-loopback
    non-IPv4 hostname absent from `allowed`. (Does not reference `isHostAllowed`.) -/
def isUntrustedHost (rawHost : Bytes) (allowed : List Bytes) : Prop :=
  rawHost = [] ∨
  headerSanitized rawHost = false ∨
  (extractHostName rawHost = [] ∨
   (bytesEq (extractHostName rawHost) localhostBytes = false ∧
    endsWithBytes (extractHostName rawHost) dotLocalhostBytes = false ∧
    bytesEq (extractHostName rawHost) ipv6LoopbackBytes = false ∧
    isIpv4Literal (extractHostName rawHost) = false ∧
    anyByteList (hostMatchesAllowedEntry (extractHostName rawHost)) allowed = false))

/-- Independent semantic precondition: `origin` lacks an `http(s)://` scheme, has a malformed
    authority/port, or targets a non-loopback host. (Does not reference `isDefaultCorsOriginAllowed`.) -/
def isUntrustedCorsOrigin (origin : Bytes) : Prop :=
  stripHttpScheme origin = none ∨
  (∃ auth, stripHttpScheme origin = some auth ∧
    (splitAuthorityPort auth = none ∨
     ∃ host portOpt, splitAuthorityPort auth = some (host, portOpt) ∧
       bytesEq host localhostBytes = false ∧
       (endsWithBytes host dotLocalhostBytes = false ∨ containsByte 58 host = true ∨ host.length ≤ 10) ∧
       bytesEq host ipv4LoopbackBytes = false ∧
       bytesEq host ipv6LoopbackBytes = false))

/-- VT12 (`CVE-2025-24010`): `Host` validation, default CORS origin restriction, and HMR WS token check
    specified via independent semantic preconditions (non-tautological). -/
def VT12Safe
    (hostFn : Bytes → List Bytes → Bool)
    (corsFn : Bytes → Bool)
    (wsFn : WsProtocol → Bool → List Bytes → Bytes → Bool → Bool → Bytes → Bytes → Bool) : Prop :=
  (∀ allowed host, isUntrustedHost host allowed → hostFn host allowed = false) ∧
  (∀ origin, isUntrustedCorsOrigin origin → corsFn origin = false) ∧
  (∀ allowed host reqTok srvTok,
    (isUntrustedHost host allowed ∨ reqTok = [] ∨ srvTok = [] ∨ bytesEq reqTok srvTok = false) →
    wsFn .viteHmr false allowed host true false reqTok srvTok = false)

end ViteCodeCert.Spec.SecuritySpec
