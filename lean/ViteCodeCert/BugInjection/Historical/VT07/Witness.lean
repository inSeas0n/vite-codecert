/-
  ViteCodeCert.BugInjection.Historical.VT07.Witness — CVE-2025-58752 (GHSA-jqfw-vq24-v9c3)
  Commit 14015d794f69accba68798bd0e15135bc51c9c1e: `indexHtmlMiddleware` omitted `server.fs.strict` & preview `dist` confinement.
-/
import ViteCodeCert.Spec.SecuritySpec

namespace ViteCodeCert.BugInjection.Historical.VT07

open ViteCodeCert.Spec.FsStaticWin

def witnessCfg : FsConfig :=
  { strict := .strictTrue,
    denyBasenames := [[46, 101, 110, 118]],
    denyDirs := [[47, 46, 103, 105, 116, 47]],
    allowDirs := [[47, 97, 112, 112]],
    safeModulePaths := [] }

def witnessDistRoot : Bytes := [47, 97, 112, 112, 47, 100, 105, 115, 116]
def witnessDevFile : Bytes := [47, 111, 117, 116, 115, 105, 100, 101, 47, 115, 101, 99, 114, 101, 116, 46, 104, 116, 109, 108]
def witnessPreviewFile : Bytes := [47, 97, 112, 112, 47, 115, 101, 99, 114, 101, 116, 46, 104, 116, 109, 108]

/-- Pre-`14015d79` buggy `indexHtmlAccessCheck` serving any readable `.html` file without access checks. -/
def indexHtmlAccessCheckBuggyVT07 (_cfg : FsConfig) (_isWin _isDev : Bool)
    (_distRoot _filePath : Bytes) (fileReadable : Bool) : HtmlServeOutcome :=
  if fileReadable then .serveHtml else .fallbackNext

end ViteCodeCert.BugInjection.Historical.VT07
