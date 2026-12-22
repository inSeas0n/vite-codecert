/-
  ViteCodeCert.BugInjection.Historical.VT10.Witness — CVE-2026-39365 (GHSA-4w7w-66w2-5vf9)
  Commits 79f002f2286c03c88c7b74c511c7f9fc6dc46694 + f05f50173461789e0f1323fe06b51f18ca41c132:
  Optimized-deps `.map` handler and `node_modules` sourcemap loader allowed traversal outside cache/package root.
-/
import ViteCodeCert.Spec.SecuritySpec

namespace ViteCodeCert.BugInjection.Historical.VT10

open ViteCodeCert.Spec.FsStaticWin

def witnessCacheDir : Bytes := [47, 97, 112, 112, 47, 110, 111, 100, 101, 95, 109, 111, 100, 117, 108, 101, 115, 47, 46, 118, 105, 116, 101, 47, 100, 101, 112, 115]
def witnessEscapedMap : Bytes := [47, 97, 112, 112, 47, 115, 101, 99, 114, 101, 116, 46, 106, 115, 111, 110, 46, 109, 97, 112]
def witnessPkgFile : Bytes := [47, 97, 112, 112, 47, 110, 111, 100, 101, 95, 109, 111, 100, 117, 108, 101, 115, 47, 101, 118, 105, 108, 45, 112, 107, 103, 47, 100, 105, 115, 116, 47, 105, 110, 100, 101, 120, 46, 106, 115]
def witnessEscapedSource : Bytes := [47, 97, 112, 112, 47, 46, 101, 110, 118]

/-- Pre-`79f002f2` buggy optimized-dep `.map` handler omitting `isOptimizedDepFile`. -/
def optDepSourcemapAllowedBuggyVT10 (_cacheDir _mapPath : Bytes) : Bool := true

/-- Pre-`f05f5017` buggy sourcemap loader omitting `getNodeModulesPackageRoot` confinement. -/
def sourcemapReadAllowedBuggyVT10 (_file _target : Bytes) : Bool := true

end ViteCodeCert.BugInjection.Historical.VT10
