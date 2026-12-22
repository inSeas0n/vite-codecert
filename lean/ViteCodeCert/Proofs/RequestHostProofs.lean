/-
  ViteCodeCert.Proofs.RequestHostProofs — Disjoint Proofs for Pillar IV (VT11, VT12)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, zero sorry).
  Consumes `ConstellationCore.ByteSec.headerSanitized_rejects_smuggling` from vendored
  `ConstellationCore v1.1.0`.
  Axiom ceiling: strictly <= {propext}.
-/
import ViteCodeCert.Spec.SecuritySpec

namespace ViteCodeCert.Proofs.RequestHostProofs

open ConstellationCore.ByteSec
open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.RequestHost
open ViteCodeCert.Spec.SecuritySpec

/-- VT11 (`CVE-2025-32395`): Any HTTP `request-target` containing `#` (`35`) is rejected (`false`). -/
theorem vt11_hash_request_target_rejected :
    VT11Safe acceptRequestTarget := by
  intro url hhash
  unfold acceptRequestTarget
  rw [hhash]
  rfl

/-- Composed HTTP request + header guard rejects CRLF header smuggling via `ConstellationCore.ByteSec`. -/
theorem acceptSanitizedHttpRequest_rejects_crlf (reqUrl pfx sfx : Bytes) :
    acceptSanitizedHttpRequest reqUrl (pfx ++ (13 :: 10 :: sfx)) = false := by
  unfold acceptSanitizedHttpRequest
  rw [headerSanitized_rejects_smuggling pfx sfx]
  cases acceptRequestTarget reqUrl <;> rfl

/-- `isHostAllowed` rejects any CRLF-smuggled `Host` header via `ConstellationCore.ByteSec`. -/
theorem isHostAllowed_rejects_crlf (pfx sfx : Bytes) (allowed : List Bytes) :
    isHostAllowed (pfx ++ (13 :: 10 :: sfx)) allowed = false := by
  unfold isHostAllowed
  cases hne : pfx ++ (13 :: 10 :: sfx) with
  | nil => rfl
  | cons b bs =>
    have hsm : headerSanitized (b :: bs) = false := by
      rw [← hne]
      exact headerSanitized_rejects_smuggling pfx sfx
    rw [hsm]
    rfl

/-- `isDefaultCorsOriginAllowed` rejects any origin whose scheme is not `http://` or `https://`. -/
theorem isDefaultCorsOriginAllowed_rejects_bad_scheme (origin : Bytes)
    (hnone : stripHttpScheme origin = none) :
    isDefaultCorsOriginAllowed origin = false := by
  unfold isDefaultCorsOriginAllowed
  rw [hnone]

/-- `hasValidWsToken` rejects empty tokens regardless of `serverToken`. -/
theorem hasValidWsToken_rejects_empty (srvTok : Bytes) :
    hasValidWsToken [] srvTok = false := rfl

/-- `wsShouldHandle` rejects browser HMR upgrades with missing token (`reqTok = []`). -/
theorem wsShouldHandle_rejects_empty_token (allowed : List Bytes) (host srvTok : Bytes) :
    wsShouldHandle .viteHmr false allowed host true false [] srvTok = false := by
  unfold wsShouldHandle
  cases isHostAllowed host allowed with
  | false => rfl
  | true => rfl

/-- `wsShouldHandle` rejects browser HMR upgrades with mismatched token (`bytesEq reqTok srvTok = false`). -/
theorem wsShouldHandle_rejects_mismatched_token (allowed : List Bytes) (host reqTok srvTok : Bytes)
    (hmis : bytesEq reqTok srvTok = false) :
    wsShouldHandle .viteHmr false allowed host true false reqTok srvTok = false := by
  unfold wsShouldHandle
  cases isHostAllowed host allowed with
  | false => rfl
  | true =>
    show hasValidWsToken reqTok srvTok = false
    cases reqTok with
    | nil => rfl
    | cons a as =>
      cases srvTok with
      | nil => rfl
      | cons b bs => exact hmis

/-- Any untrusted host per `isUntrustedHost` is rejected by `isHostAllowed`. -/
theorem isHostAllowed_of_untrusted (allowed : List Bytes) (host : Bytes)
    (huntrusted : isUntrustedHost host allowed) :
    isHostAllowed host allowed = false := by
  unfold isHostAllowed
  cases host with
  | nil => rfl
  | cons b bs =>
    rcases huntrusted with hempty | hsmug | hdom
    · cases hempty
    · rw [hsmug]; rfl
    · cases hsan : headerSanitized (b :: bs) with
      | false => rfl
      | true =>
        dsimp only
        cases hex : extractHostName (b :: bs) with
        | nil => rfl
        | cons c cs =>
          dsimp only
          rcases hdom with hnil | ⟨hloc, hdot, hip6, hip4, hall⟩
          · rw [hex] at hnil
            cases hnil
          · rw [hex] at hloc hdot hip6 hip4 hall
            rw [hloc, hdot, hip6, hip4, hall]
            rfl

/-- Any untrusted origin per `isUntrustedCorsOrigin` is rejected by `isDefaultCorsOriginAllowed`. -/
theorem isDefaultCorsOriginAllowed_of_untrusted (origin : Bytes)
    (huntrusted : isUntrustedCorsOrigin origin) :
    isDefaultCorsOriginAllowed origin = false := by
  unfold isDefaultCorsOriginAllowed
  rcases huntrusted with hnone | ⟨auth, hscheme, hauth⟩
  · rw [hnone]
  · rw [hscheme]
    dsimp only
    rcases hauth with hbadAuth | ⟨host, portOpt, hsplit, hloc, hdot, hip4, hip6⟩
    · rw [hbadAuth]
    · rw [hsplit]
      dsimp only
      rw [hloc, hip4, hip6]
      rcases hdot with hndot | hcol | hlen
      · rw [hndot]; rfl
      · rw [hcol]
        cases endsWithBytes host dotLocalhostBytes <;> rfl
      · have hgt : decide (host.length > 10) = false :=
          decide_eq_false (Nat.not_lt.mpr hlen)
        rw [hgt]
        cases endsWithBytes host dotLocalhostBytes <;>
        cases containsByte 58 host <;> rfl

/-- VT12 (`CVE-2025-24010`): `Host` validation, default CORS origin restriction, and HMR
    WebSocket token + host checks jointly satisfy the non-tautological `VT12Safe` specification. -/
theorem vt12_host_cors_hmr_token_enforced :
    VT12Safe isHostAllowed isDefaultCorsOriginAllowed wsShouldHandle := by
  refine ⟨?_, ?_, ?_⟩
  · exact isHostAllowed_of_untrusted
  · exact isDefaultCorsOriginAllowed_of_untrusted
  · intro allowed host reqTok srvTok hbad
    rcases hbad with hhost | hreqEmpty | hsrvEmpty | hmis
    · unfold wsShouldHandle
      rw [isHostAllowed_of_untrusted allowed host hhost]
      rfl
    · rw [hreqEmpty]
      exact wsShouldHandle_rejects_empty_token allowed host srvTok
    · unfold wsShouldHandle
      rw [hsrvEmpty]
      cases isHostAllowed host allowed with
      | false => rfl
      | true =>
        cases reqTok <;> rfl
    · exact wsShouldHandle_rejects_mismatched_token allowed host reqTok srvTok hmis

end ViteCodeCert.Proofs.RequestHostProofs
