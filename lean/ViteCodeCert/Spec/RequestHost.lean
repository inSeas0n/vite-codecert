/-
  ViteCodeCert.Spec.RequestHost — Tier-2 Executable Model (Pillar IV: VT11, VT12)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, zero sorry).
  Consumes `ConstellationCore.ByteSec` from vendored `ConstellationCore v1.1.0`.

  Mirrors live `vitejs/vite v8.4.5`:
    - `packages/vite/src/node/server/middlewares/rejectInvalidRequest.ts` (`VT11`)
    - `packages/vite/src/node/server/middlewares/hostCheck.ts` (`hostValidationMiddleware`, `VT12`)
    - `packages/vite/src/node/constants.ts` (`defaultAllowedOrigins`, `VT12`)
    - `packages/vite/src/node/server/ws.ts` (`hasValidToken`, `shouldHandle`, `VT12`)
-/
import ViteCodeCert.Spec.FsStaticWin

namespace ViteCodeCert.Spec.RequestHost

open ConstellationCore.ByteSec
open ViteCodeCert.Spec.FsStaticWin

/-- Lowercase an ASCII byte (`A-Z` -> `a-z`). -/
def toLowerAscii (b : Nat) : Nat :=
  if decide (65 ≤ b ∧ b ≤ 90) then b + 32 else b

def toLowerBytes : Bytes → Bytes
  | [] => []
  | b :: bs => toLowerAscii b :: toLowerBytes bs

/-- `VT11`: `rejectInvalidRequestMiddleware` (`rejectInvalidRequest.ts:14-20`).
    Returns `false` (HTTP `400 Bad Request`) whenever `#` (`35`) appears in `req.url`. -/
def acceptRequestTarget (reqUrl : Bytes) : Bool :=
  !containsByte 35 reqUrl

/-- Combined HTTP request-line + header sanitization check composing `VT11` with
    `ConstellationCore.ByteSec.headerSanitized` (rejecting `#` fragments AND CRLF/CTL smuggling). -/
def acceptSanitizedHttpRequest (reqUrl hostHeader : Bytes) : Bool :=
  acceptRequestTarget reqUrl && headerSanitized hostHeader

/-- Strip optional `:port` suffix from a `Host` header (handling `[::1]:5173` IPv6 brackets). -/
def stripPortFromHostAux : Bytes → Bytes
  | [] => []
  | b :: bs =>
    if decide (b = 58) then []
    else b :: stripPortFromHostAux bs

def extractIpv6BracketAux : Bytes → Option Bytes
  | [] => none
  | b :: bs =>
    if decide (b = 93) then some []
    else
      match extractIpv6BracketAux bs with
      | none => none
      | some rest => some (b :: rest)

def extractHostName (rawHost : Bytes) : Bytes :=
  let lower := toLowerBytes rawHost
  match lower with
  | [] => []
  | b :: rest =>
    if decide (b = 91) then
      match extractIpv6BracketAux rest with
      | some inner => 91 :: (inner ++ [93])
      | none => lower
    else
      stripPortFromHostAux (b :: rest)

def localhostBytes : Bytes :=
  [108, 111, 99, 97, 108, 104, 111, 115, 116] -- "localhost"

def dotLocalhostBytes : Bytes :=
  [46, 108, 111, 99, 97, 108, 104, 111, 115, 116] -- ".localhost"

def ipv4LoopbackBytes : Bytes :=
  [49, 50, 55, 46, 48, 46, 48, 46, 49] -- "127.0.0.1"

def ipv6LoopbackBytes : Bytes :=
  [91, 58, 58, 49, 93] -- "[::1]"

/-- Parse a canonical decimal IPv4 octet (`0..255`, rejecting empty and leading zeros like `01`). -/
def parseIpv4OctetVal : Bytes → Option Nat
  | [] => none
  | d1 :: r1 =>
    match r1 with
    | [] =>
      if isAsciiDigit d1 then some (d1 - 48) else none
    | d2 :: r2 =>
      match r2 with
      | [] =>
        if decide (49 ≤ d1 ∧ d1 ≤ 57) && isAsciiDigit d2 then
          some ((d1 - 48) * 10 + (d2 - 48))
        else none
      | d3 :: r3 =>
        match r3 with
        | [] =>
          if decide (49 ≤ d1 ∧ d1 ≤ 57) && isAsciiDigit d2 && isAsciiDigit d3 then
            let v := (d1 - 48) * 100 + (d2 - 48) * 10 + (d3 - 48)
            if decide (v ≤ 255) then some v else none
          else none
        | _ :: _ => none

/-- Split ASCII bytes on `.` (`46`). -/
def splitDotAux (cur : Bytes) : Bytes → List Bytes
  | [] => [cur.reverse]
  | b :: bs =>
    if decide (b = 46) then cur.reverse :: splitDotAux [] bs
    else splitDotAux (b :: cur) bs

/-- Exact RFC 3986 / `net.isIP(h) === 4` dotted-quad IPv4 literal validator. -/
def isIpv4Literal (host : Bytes) : Bool :=
  match splitDotAux [] host with
  | [] => false
  | o1 :: r1 =>
    match r1 with
    | [] => false
    | o2 :: r2 =>
      match r2 with
      | [] => false
      | o3 :: r3 =>
        match r3 with
        | [] => false
        | o4 :: r4 =>
          match r4 with
          | [] =>
            (parseIpv4OctetVal o1).isSome &&
            (parseIpv4OctetVal o2).isSome &&
            (parseIpv4OctetVal o3).isSome &&
            (parseIpv4OctetVal o4).isSome
          | _ :: _ => false

/-- Check whether `host` matches an entry in `server.allowedHosts`
    (exact match, or `.example.com` wildcard suffix matching `example.com` and `*.example.com`). -/
def hostMatchesAllowedEntry (host entry : Bytes) : Bool :=
  let lowEntry := toLowerBytes entry
  match lowEntry with
  | [] => false
  | b :: tail =>
    if decide (b = 46) then
      bytesEq host tail || endsWithBytes host (46 :: tail)
    else
      bytesEq host (b :: tail)

/-- `VT12` (Part A): `isHostAllowed(hostHeader, allowedHosts)` (`hostCheck.ts` / `host-validation-middleware`). -/
def isHostAllowed (rawHost : Bytes) (allowedHosts : List Bytes) : Bool :=
  match rawHost with
  | [] => false
  | _ :: _ =>
    if !headerSanitized rawHost then
      false
    else
      let host := extractHostName rawHost
      match host with
      | [] => false
      | _ :: _ =>
        bytesEq host localhostBytes ||
        endsWithBytes host dotLocalhostBytes ||
        bytesEq host ipv6LoopbackBytes ||
        isIpv4Literal host ||
        anyByteList (hostMatchesAllowedEntry host) allowedHosts

/-- Check all bytes are ASCII digits (for optional `:port` in origin). -/
def allDigitsTail : Bytes → Bool
  | [] => true
  | b :: bs => isAsciiDigit b && allDigitsTail bs

def allDigits : Bytes → Bool
  | [] => false
  | b :: bs => isAsciiDigit b && allDigitsTail bs

/-- Strip `http://` or `https://` scheme prefix; returns `none` if scheme is invalid. -/
def httpPrefix : Bytes := [104, 116, 116, 112, 58, 47, 47] -- "http://"
def httpsPrefix : Bytes := [104, 116, 116, 112, 115, 58, 47, 47] -- "https://"

def stripHttpScheme (origin : Bytes) : Option Bytes :=
  if isPrefixOf httpsPrefix origin then
    some (origin.drop 8)
  else if isPrefixOf httpPrefix origin then
    some (origin.drop 7)
  else
    none

/-- Split `authority` into `(hostPart, optionalPortDigits)` ensuring no `/` path and valid port. -/
def parseOptionalPort : Bytes → Option (Option Bytes)
  | [] => some none
  | b :: portBs =>
    if decide (b = 58) then
      if allDigits portBs then some (some portBs) else none
    else
      none

def splitAuthorityPort : Bytes → Option (Bytes × Option Bytes)
  | [] => none
  | b :: rest =>
    if decide (b = 91) then
      match extractIpv6BracketAux rest with
      | none => none
      | some inner =>
        match parseOptionalPort (rest.drop (inner.length + 1)) with
        | none => none
        | some portOpt => some (91 :: (inner ++ [93]), portOpt)
    else if containsByte 47 (b :: rest) then
      none
    else
      let hostPart := stripPortFromHostAux (b :: rest)
      match parseOptionalPort ((b :: rest).drop hostPart.length) with
      | none => none
      | some portOpt => some (hostPart, portOpt)

/-- `VT12` (Part B): `defaultAllowedOrigins` regex (`constants.ts:defaultAllowedOrigins`):
    `^https?://(?:(?:[^:]+\.)?localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$` -/
def isDefaultCorsOriginAllowed (origin : Bytes) : Bool :=
  match stripHttpScheme origin with
  | none => false
  | some auth =>
    match splitAuthorityPort auth with
    | none => false
    | some (host, _) =>
      bytesEq host localhostBytes ||
      (endsWithBytes host dotLocalhostBytes && !containsByte 58 host && decide (host.length > 10)) ||
      bytesEq host ipv4LoopbackBytes ||
      bytesEq host ipv6LoopbackBytes

/-- WebSocket subprotocol (`ws.ts:34, 174`). -/
inductive WsProtocol where
  | viteHmr
  | vitePing
  | other
  deriving DecidableEq, Repr

/-- Constant-time token check model (`ws.ts:104-116`): token must be non-empty and byte-equal. -/
def hasValidWsToken (reqToken serverToken : Bytes) : Bool :=
  match reqToken, serverToken with
  | [], _ => false
  | _, [] => false
  | a :: as, b :: bs => bytesEq (a :: as) (b :: bs)

/-- `VT12` (Part C): `ws.ts:169-199` `shouldHandle(req)` for HMR WebSocket upgrades.
    - `vite-ping` is accepted only for immediate close (1000) without emitting `connection`.
    - Otherwise, rejects disallowed `Host` unless `allowAllHosts = true`.
    - For browser connections (`hasOrigin = true`, `!skipTokenCheck`), requires `hasValidWsToken`. -/
def wsShouldHandle (proto : WsProtocol) (allowAllHosts : Bool) (allowedHosts : List Bytes)
    (rawHost : Bytes) (hasOrigin skipTokenCheck : Bool)
    (reqToken serverToken : Bytes) : Bool :=
  match proto with
  | .vitePing => true
  | .viteHmr | .other =>
    if !allowAllHosts && !isHostAllowed rawHost allowedHosts then
      false
    else if skipTokenCheck then
      true
    else if hasOrigin then
      hasValidWsToken reqToken serverToken
    else
      true

end ViteCodeCert.Spec.RequestHost
