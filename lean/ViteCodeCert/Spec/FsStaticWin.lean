/-
  ViteCodeCert.Spec.FsStaticWin — Tier-2 Executable Model (Pillar II: VT04, VT05, VT06, VT07, VT08)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, zero sorry).
  Consumes `ConstellationCore.ByteSec` from vendored `ConstellationCore v1.1.0`.

  Mirrors live `vitejs/vite v8.4.5`:
    - `packages/vite/src/node/server/middlewares/static.ts` (`looksLikeWindowsShortNamePath`,
      `isFileLoadingAllowed`, `checkLoadingAccess`, `sirvOptions.shouldServe`)
    - `packages/vite/src/node/server/middlewares/indexHtml.ts` (`indexHtmlMiddleware`)
    - `packages/vite/src/node/plugins/importAnalysis.ts` (`safeModulePaths.addId`)
    - `packages/vite/src/node/server/safeModulePaths.ts` (`SafeModulePaths.addId`)
-/
import Vendor.ConstellationCoreSingle

namespace ViteCodeCert.Spec.FsStaticWin

open ConstellationCore.ByteSec

/-- Raw ASCII byte list (`0 ≤ b ≤ 255`) representing URLs, filesystem paths, and tokens. -/
abbrev Bytes := List Nat

/-- Decidable list-of-Nat equality with zero `Quot.sound` / `Classical.choice`. -/
def bytesEq : Bytes → Bytes → Bool
  | [], [] => true
  | a :: as, b :: bs => decide (a = b) && bytesEq as bs
  | [], _ :: _ => false
  | _ :: _, [] => false

/-- Check whether byte `needle` occurs anywhere in `bs`. -/
def containsByte (needle : Nat) : Bytes → Bool
  | [] => false
  | b :: bs => decide (b = needle) || containsByte needle bs

/-- Check whether `sub` is a contiguous sublist of `haystack`. -/
def containsSublist (sub : Bytes) : Bytes → Bool
  | [] => isPrefixOf sub []
  | b :: bs => isPrefixOf sub (b :: bs) || containsSublist sub bs

/-- Check whether `bs` ends with `sfx` (via reversed prefix check). -/
def endsWithBytes (bs sfx : Bytes) : Bool :=
  isPrefixOf sfx.reverse bs.reverse

/-- Strip query (`?` = 63) and hash (`#` = 35) suffixes (`shared/utils.ts:cleanUrl`). -/
def cleanUrlBytes : Bytes → Bytes
  | [] => []
  | b :: bs =>
    if decide (b = 63) || decide (b = 35) then []
    else b :: cleanUrlBytes bs

/-- Replace Windows backslashes (`\` = 92) with POSIX `/` (`47`) (`shared/utils.ts:slash`). -/
def slashBytes : Bytes → Bytes
  | [] => []
  | b :: bs => (if decide (b = 92) then 47 else b) :: slashBytes bs

/-- Drop one trailing `/` (`47`) if present (`static.ts:348-350`). -/
def stripTrailingSlash (bs : Bytes) : Bytes :=
  match bs.reverse with
  | 47 :: revRest => revRest.reverse
  | [] => []
  | b :: revRest => (b :: revRest).reverse

/-- Drop all trailing `/` (`47`) separators for normalized directory checks. -/
def stripAllTrailingSlashesRev : Bytes → Bytes
  | [] => []
  | b :: rest =>
    if decide (b = 47) then stripAllTrailingSlashesRev rest
    else b :: rest

def stripAllTrailingSlashes (bs : Bytes) : Bytes :=
  (stripAllTrailingSlashesRev bs.reverse).reverse

/-- Ensure trailing `/` (`47`) for strict parent-directory prefix checks (`withTrailingSlash`). -/
def withTrailingSlashBytes (bs : Bytes) : Bytes :=
  match bs.reverse with
  | 47 :: _ => bs
  | [] => [47]
  | _ :: _ => bs ++ [47]

/-- `isParentDirectory(dir, file)` (`utils.ts:isParentDirectory` over normalized POSIX bytes). -/
def isParentDirectoryBytes (dir file : Bytes) : Bool :=
  isPrefixOf (withTrailingSlashBytes dir) file

/-- `isFileInTargetPath(targetPath, filePath)` (`static.ts:289-297`). -/
def isFileInTargetPathBytes (targetPath filePath : Bytes) : Bool :=
  bytesEq targetPath filePath || isParentDirectoryBytes targetPath filePath

/-- ASCII letter check (`A-Z` = 65..90, `a-z` = 97..122). -/
def isAsciiAlpha (b : Nat) : Bool :=
  decide ((65 ≤ b ∧ b ≤ 90) ∨ (97 ≤ b ∧ b ≤ 122))

/-- ASCII digit check (`0-9` = 48..57). -/
def isAsciiDigit (b : Nat) : Bool :=
  decide (48 ≤ b ∧ b ≤ 57)

/-- Windows drive prefix `^[A-Za-z]:` (`static.ts:299`). -/
def hasWindowsDrivePrefix : Bytes → Bool
  | d :: 58 :: _ => isAsciiAlpha d
  | [] => false
  | [_] => false
  | _ :: _ :: _ => false

/-- Check whether `filePath` contains an alternate colon (`:` = 58) after optional Windows drive letter
    (`static.ts:339-344`, blocking NTFS Alternate Data Streams `::$DATA`, `:zone`, etc.). -/
def hasAlternateColon (isWin : Bool) (filePath : Bytes) : Bool :=
  let rest :=
    if isWin && hasWindowsDrivePrefix filePath then
      match filePath with
      | _ :: _ :: tl => tl
      | [] => []
      | [_] => []
    else
      filePath
  containsByte 58 rest

/-- Split bytes on `/` (`47`) into path segments (structural recursion, zero choice). -/
def splitSlashAux (cur : Bytes) : Bytes → List Bytes
  | [] => [cur.reverse]
  | b :: bs =>
    if decide (b = 47) then
      cur.reverse :: splitSlashAux [] bs
    else
      splitSlashAux (b :: cur) bs

def splitSlash (bs : Bytes) : List Bytes :=
  splitSlashAux [] bs

/-- Check whether a segment matches Vite `v8.4.5`'s `windowsShortNameSegmentRE`:
    `^[^~.]{1,6}~\d+(?:\.[^~.]{0,3})?$` (`static.ts:305`). -/
def isNotTildeOrDot (b : Nat) : Bool :=
  decide (b ≠ 126 ∧ b ≠ 46)

def checkExtPart : Nat → Bytes → Bool
  | _, [] => true
  | 0, _ :: _ => false
  | n + 1, b :: bs => isNotTildeOrDot b && checkExtPart n bs

def checkDigitsPart (seenDigit : Bool) : Bytes → Bool
  | [] => seenDigit
  | b :: bs =>
    if isAsciiDigit b then
      checkDigitsPart true bs
    else if decide (b = 46) then
      seenDigit && checkExtPart 3 bs
    else
      false

def checkShortNamePrefix (prefixLen : Nat) : Bytes → Bool
  | [] => false
  | b :: bs =>
    if decide (b = 126) then
      decide (1 ≤ prefixLen ∧ prefixLen ≤ 6) && checkDigitsPart false bs
    else if isNotTildeOrDot b then
      if decide (prefixLen < 6) then
        checkShortNamePrefix (prefixLen + 1) bs
      else
        false
    else
      false

def isWindowsShortNameSegment (seg : Bytes) : Bool :=
  checkShortNamePrefix 0 seg

def anyByteList (p : Bytes → Bool) : List Bytes → Bool
  | [] => false
  | x :: xs => p x || anyByteList p xs

/-- `looksLikeWindowsShortNamePath(filePath)` (`static.ts:310-317`). -/
def looksLikeWindowsShortNamePath (filePath : Bytes) : Bool :=
  containsByte 126 filePath && anyByteList isWindowsShortNameSegment (splitSlash filePath)

/-- `server.fs.strict` mode (`server/index.ts:255`). -/
inductive FsStrictMode where
  | disabled
  | strictTrue
  | extended
  deriving DecidableEq, Repr

/-- Exact finite model of Vite's `server.fs` + `safeModulePaths` configuration. -/
structure FsConfig where
  strict : FsStrictMode
  denyBasenames : List Bytes
  denyDirs : List Bytes
  allowDirs : List Bytes
  safeModulePaths : List Bytes
  deriving DecidableEq, Repr

/-- Extract final path segment (basename) after last `/`. -/
def basenameBytesAux (cur : Bytes) : Bytes → Bytes
  | [] => cur.reverse
  | b :: bs =>
    if decide (b = 47) then basenameBytesAux [] bs
    else basenameBytesAux (b :: cur) bs

def basenameBytes (bs : Bytes) : Bytes :=
  basenameBytesAux [] bs

/-- Check whether `filePath` matches a Vite `server.fs.deny` rule:
    exact basename match (e.g., `.env`, `.npmrc`), basename prefix `.env.`,
    extension wildcard `*.pem`/`*.crt`, or denied directory segment (e.g., `/.git/`). -/
def matchesDenyRule (filePath : Bytes) (rule : Bytes) : Bool :=
  let base := basenameBytes filePath
  bytesEq base rule ||
  (isPrefixOf rule base && endsWithBytes rule [46]) ||
  (isPrefixOf [42, 46] rule && endsWithBytes base (rule.drop 1))

def matchesFsDeny (cfg : FsConfig) (filePath : Bytes) : Bool :=
  anyByteList (matchesDenyRule filePath) cfg.denyBasenames ||
  anyByteList (fun d => containsSublist d filePath) cfg.denyDirs

def inSafeModulePaths (cfg : FsConfig) (filePath : Bytes) : Bool :=
  anyByteList (fun p => bytesEq p filePath) cfg.safeModulePaths

def inAllowDirs (cfg : FsConfig) (filePath : Bytes) : Bool :=
  anyByteList (fun dir => isFileInTargetPathBytes dir filePath) cfg.allowDirs

/-- `isFileLoadingAllowed(environmentConfig, filePath)` (`static.ts:322-358`, `VT05` + `VT06`). -/
def isFileLoadingAllowed (cfg : FsConfig) (isWin : Bool) (filePath : Bytes) : Bool :=
  match cfg.strict with
  | .disabled => true
  | .strictTrue | .extended =>
    if isWin && looksLikeWindowsShortNamePath filePath then
      false
    else if hasAlternateColon isWin filePath then
      false
    else
      let filePathWithoutTrailingSlash := stripTrailingSlash filePath
      if matchesFsDeny cfg filePathWithoutTrailingSlash then
        false
      else if inSafeModulePaths cfg filePath then
        true
      else if inAllowDirs cfg filePath then
        true
      else
        false

/-- Loading access tri-state (`static.ts:360-373`). -/
inductive LoadingAccess where
  | allowed
  | denied
  | fallback
  deriving DecidableEq, Repr

/-- `checkLoadingAccess(environment, rawPath)` (`static.ts:360-373`). -/
def checkLoadingAccess (cfg : FsConfig) (isWin : Bool) (rawPath : Bytes) (fileReadable : Bool) :
    LoadingAccess :=
  if isFileLoadingAllowed cfg isWin (slashBytes rawPath) then
    .allowed
  else if fileReadable then
    .denied
  else
    .fallback

/-- `VT04`: `SafeModulePaths.addId` (`safeModulePaths.ts:3-10` & `importAnalysis.ts:604-606`).
    Records canonical resolved module `id` (and `cleanUrl id`), NEVER raw browser URL `rawUrl`. -/
def recordSafeModuleId (existing : List Bytes) (resolvedId : Option Bytes) (_rawUrl : Bytes) :
    List Bytes :=
  match resolvedId with
  | none => existing
  | some id => id :: cleanUrlBytes id :: existing

/-- `VT07`: Outcome of `indexHtmlMiddleware` (`indexHtml.ts:536-554`). -/
inductive HtmlServeOutcome where
  | serveHtml
  | denied403
  | fallbackNext
  deriving DecidableEq, Repr

/-- `indexHtmlMiddleware` access check for both dev (`isDev = true`) and preview (`isDev = false`). -/
def indexHtmlAccessCheck (cfg : FsConfig) (isWin isDev : Bool)
    (distRoot filePath : Bytes) (fileReadable : Bool) : HtmlServeOutcome :=
  if isDev then
    match checkLoadingAccess cfg isWin filePath fileReadable with
    | .denied => .denied403
    | .fallback => .fallbackNext
    | .allowed => if fileReadable then .serveHtml else .fallbackNext
  else
    if !isParentDirectoryBytes distRoot filePath then
      .fallbackNext
    else if fileReadable then
      .serveHtml
    else
      .fallbackNext

/-- `VT08`: Outcome of `serveStaticMiddleware` / `sirvOptions.shouldServe` (`static.ts:62-77`). -/
inductive StaticServeOutcome where
  | serveStatic
  | denied403
  | fallbackNext
  deriving DecidableEq, Repr

/-- Inside-`sirv` `shouldServe(resolvedFilePath)` callback (`static.ts:64-77`), executed on the
    path resolved by `sirv` AFTER collapsing trailing `/.` segments. -/
def sirvShouldServeCheck (cfg : FsConfig) (isWin : Bool)
    (resolvedFilePath : Bytes) (fileReadable : Bool) : StaticServeOutcome :=
  match checkLoadingAccess cfg isWin resolvedFilePath fileReadable with
  | .denied => .denied403
  | .fallback => .fallbackNext
  | .allowed => .serveStatic

/-- Connection to `ConstellationCore.ByteSec`: confined root/rel path joins are guaranteed
    backslash-free, null-free, `..`-free, and rooted under `root`. -/
def safeStaticJoin (root rel : Bytes) : Option Bytes :=
  if confinedUnderRoot root rel then some (joinPath root rel) else none

end ViteCodeCert.Spec.FsStaticWin
