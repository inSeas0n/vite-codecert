/-
  ViteCodeCert.BugInjection.Historical.VT12.Witness — CVE-2025-24010 (GHSA-vg6x-rcgg-rjx6)
  Commits bd896fb5f312fc0ff1730166d1d142fc0d34ba6d + b09572acc939351f4e4c50ddf793017a92c678b1
  + 029dcd6d77d3e3ef10bc38e9a0829784d9760fdb: missing `Host` check, permissive CORS, and unauthenticated HMR WS.
-/
import ViteCodeCert.Spec.SecuritySpec

namespace ViteCodeCert.BugInjection.Historical.VT12

open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.RequestHost

def witnessEvilHost : Bytes := [101, 118, 105, 108, 46, 97, 116, 116, 97, 99, 107, 101, 114, 46, 116, 101, 115, 116]
def witnessLocalHost : Bytes := [108, 111, 99, 97, 108, 104, 111, 115, 116, 58, 53, 49, 55, 51]
def witnessEvilOrigin : Bytes := [104, 116, 116, 112, 115, 58, 47, 47, 101, 118, 105, 108, 46, 97, 116, 116, 97, 99, 107, 101, 114, 46, 116, 101, 115, 116]
def witnessBadToken : Bytes := [119, 114, 111, 110, 103, 116, 111, 107, 101, 110, 48, 48]
def witnessServerToken : Bytes := [118, 97, 108, 105, 100, 116, 111, 107, 101, 110, 49, 50]

/-- Pre-`bd896fb5` / `b09572ac` / `029dcd6d` buggy host, CORS, and HMR WS handlers. -/
def isHostAllowedBuggyVT12 (_host : Bytes) (_allowed : List Bytes) : Bool := true
def isDefaultCorsOriginAllowedBuggyVT12 (_origin : Bytes) : Bool := true
def wsShouldHandleBuggyVT12 (_proto : WsProtocol) (_allowAll : Bool) (_allowed : List Bytes)
    (_host : Bytes) (_hasOrigin _skipTok : Bool) (_reqTok _srvTok : Bytes) : Bool := true

end ViteCodeCert.BugInjection.Historical.VT12
