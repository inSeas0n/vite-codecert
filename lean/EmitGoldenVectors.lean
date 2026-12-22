/-
  EmitGoldenVectors — Deterministic Lean 4.37.0 Golden-Vector Generator (144 Vectors: 12 x 12)
  Writes `../artifacts/golden_vectors.json` directly from evaluated Pure-Init Lean models.
-/
import ViteCodeCert

open ViteCodeCert.Spec.FsStaticWin
open ViteCodeCert.Spec.TransformQuery
open ViteCodeCert.Spec.WsSourcemap
open ViteCodeCert.Spec.RequestHost

namespace EmitGoldenVectors

def asciiOf (s : String) : Bytes :=
  s.toList.map (fun c => c.toNat)

def jsonEscape (s : String) : String :=
  String.ofList (s.toList.foldr (fun c acc =>
    match c with
    | '\\' => '\\' :: '\\' :: acc
    | '"'  => '\\' :: '"'  :: acc
    | '\n' => '\\' :: 'n'  :: acc
    | '\r' => '\\' :: 'r'  :: acc
    | '\t' => '\\' :: 't'  :: acc
    | _    => c :: acc) [])

def jStr (s : String) : String := "\"" ++ jsonEscape s ++ "\""
def jBool (b : Bool) : String := if b then "true" else "false"
def jListStr (xs : List String) : String :=
  "[" ++ String.intercalate ", " (xs.map jStr) ++ "]"

def posixCfg : FsConfig :=
  { strict := .strictTrue
    denyBasenames := [asciiOf ".env", asciiOf ".env.", asciiOf "*.pem", asciiOf ".npmrc"]
    denyDirs := [asciiOf "/.git/"]
    allowDirs := [asciiOf "/app"]
    safeModulePaths := [] }

def winCfg : FsConfig :=
  { strict := .strictTrue
    denyBasenames := [asciiOf ".env", asciiOf ".env.", asciiOf "*.pem", asciiOf ".npmrc"]
    denyDirs := [asciiOf "/.git/"]
    allowDirs := [asciiOf "C:/app"]
    safeModulePaths := [] }

def mkRow (id cve pillar kind expected : String) (fields : List (String × String)) : String :=
  let base := [
    ("id", jStr id),
    ("cve", jStr cve),
    ("pillar", jStr pillar),
    ("kind", jStr kind),
    ("expected_safe_allow", expected)
  ] ++ fields
  "    {" ++ String.intercalate ", " (base.map (fun kv => jStr kv.1 ++ ": " ++ kv.2)) ++ "}"

-- VT01: 12 vectors (6 allow + 6 deny) for ?vite-wasm-instance
def vt01Inputs : List (String × String × Bool) := [
  ("VT01_01", "/app/mod.wasm?vite-wasm-instance", true),
  ("VT01_02", "/app/src/calc.wasm?vite-wasm-instance&v=1", true),
  ("VT01_03", "/app/lib/a.wasm?foo=1&vite-wasm-instance", true),
  ("VT01_04", "/app/src/main.ts", true),
  ("VT01_05", "/app/src/helper.js?v=2", true),
  ("VT01_06", "/app/assets/x.wasm?vite-wasm-instance", true),
  ("VT01_07", "/outside/secret.txt?vite-wasm-instance", true),
  ("VT01_08", "/outside/magic.bin?vite-wasm-instance&t=1", true),
  ("VT01_09", "/outside/data.dat?a=1&vite-wasm-instance", true),
  ("VT01_10", "/app/.env?vite-wasm-instance", true),
  ("VT01_11", "/app/secret.pem?vite-wasm-instance", true),
  ("VT01_12", "/app/.git/config?vite-wasm-instance", true)
]

def vt01Rows : List String :=
  vt01Inputs.map (fun (vid, pathStr, readable) =>
    let denied := isServerAccessDeniedForTransform posixCfg false (asciiOf pathStr) readable false
    let safeAllow := !denied
    mkRow vid "CVE-2026-112947" "TransformQuery" "vt01_wasm_instance" (jBool safeAllow) [
      ("request_id", jStr pathStr),
      ("expected_denied", jBool denied)
    ])

-- VT02: 12 vectors (6 allow + 6 deny) for query-stripped server.fs check
def vt02Inputs : List (String × String × Bool) := [
  ("VT02_01", "/app/src/main.ts?raw", true),
  ("VT02_02", "/app/src/logo.png?url", true),
  ("VT02_03", "/app/src/style.css?inline", true),
  ("VT02_04", "/app/src/data.txt?raw&v=1", true),
  ("VT02_05", "/app/src/mod.js?url&import", true),
  ("VT02_06", "/app/src/note.md?inline&foo=bar", true),
  ("VT02_07", "/app/.env?raw", true),
  ("VT02_08", "/app/.env?url", true),
  ("VT02_09", "/app/.env?inline", true),
  ("VT02_10", "/app/.env.local?raw&t=1", true),
  ("VT02_11", "/app/private.pem?inline", true),
  ("VT02_12", "/app/.npmrc?url", true)
]

def vt02Rows : List String :=
  vt02Inputs.map (fun (vid, pathStr, readable) =>
    let denied := isServerAccessDeniedForTransform posixCfg false (asciiOf pathStr) readable false
    let errOut := handleErrDeniedId posixCfg false (asciiOf pathStr) readable false
    let errIs403 := decide (errOut = .denied403)
    mkRow vid "CVE-2026-39364" "TransformQuery" "vt02_query_strip" (jBool (!denied)) [
      ("request_id", jStr pathStr),
      ("expected_denied", jBool denied),
      ("expected_err_403", jBool errIs403)
    ])

-- VT03: 12 vectors (6 allow + 6 deny) for .svg & relative transform paths
def vt03Inputs : List (String × String × Bool) := [
  ("VT03_01", "/app/logo.svg", true),
  ("VT03_02", "/app/assets/icon.svg", true),
  ("VT03_03", "/app/src/badge.svg?url", true),
  ("VT03_04", "/app/src/btn.svg?raw", true),
  ("VT03_05", "/app/src/a.svg?inline", true),
  ("VT03_06", "/app/src/ok.svg?v=2", true),
  ("VT03_07", "/outside/secret.svg", true),
  ("VT03_08", "/outside/secret.svg?url", true),
  ("VT03_09", "/outside/secret.svg?inline", true),
  ("VT03_10", "/outside/nested/leak.svg?raw", true),
  ("VT03_11", "/app/.git/logo.svg", true),
  ("VT03_12", "/outside/badge.svg?foo=1", true)
]

def vt03Rows : List String :=
  vt03Inputs.map (fun (vid, pathStr, readable) =>
    let denied := isServerAccessDeniedForTransform posixCfg false (asciiOf pathStr) readable readable
    mkRow vid "CVE-2025-31486" "TransformQuery" "vt03_svg_relative" (jBool (!denied)) [
      ("request_id", jStr pathStr),
      ("expected_denied", jBool denied)
    ])

-- VT04: 12 vectors (6 canonical matched + 6 unrelated rawUrl excluded) for safeModulePaths
def vt04Inputs : List (String × String × String) := [
  ("VT04_01", "/app/src/a.js", "/app/src/a.js"),
  ("VT04_02", "/app/src/b.js?v=1", "/app/src/b.js"),
  ("VT04_03", "/app/src/c.ts?raw", "/app/src/c.ts?raw"),
  ("VT04_04", "/app/etc/cfg.js", "/app/etc/cfg.js"),
  ("VT04_05", "/app/lib/mod.mjs?t=9", "/app/lib/mod.mjs"),
  ("VT04_06", "/app/index.js", "/app/index.js"),
  ("VT04_07", "/app/etc/secret.js", "/etc/secret.js"),
  ("VT04_08", "/app/etc/passwd.js", "/etc/passwd"),
  ("VT04_09", "/app/proc/info.js", "/proc/self/environ"),
  ("VT04_10", "/app/var/data.js", "/var/data.js"),
  ("VT04_11", "/app/outside/x.js", "/outside/x.js"),
  ("VT04_12", "/app/root/key.js", "/root/key.js")
]

def vt04Rows : List String :=
  vt04Inputs.map (fun (vid, resolvedStr, probeStr) =>
    let stored := recordSafeModuleId [] (some (asciiOf resolvedStr)) (asciiOf probeStr)
    let isPresent := anyByteList (fun p => bytesEq p (asciiOf probeStr)) stored
    mkRow vid "CVE-2026-112946" "FsStaticWin" "vt04_safe_module_paths" (jBool isPresent) [
      ("resolved_id", jStr resolvedStr),
      ("probe_path", jStr probeStr),
      ("expected_in_safe_paths", jBool isPresent)
    ])

-- VT05: 12 vectors (6 allowed Windows paths + 6 blocked short-name/ADS paths)
def vt05Inputs : List (String × String) := [
  ("VT05_01", "C:/app/src/main.ts"),
  ("VT05_02", "C:/app/0~rslib-runtime.js"),
  ("VT05_03", "C:/app/longfilename~1.js"),
  ("VT05_04", "C:/app/pkg~v2/index.js"),
  ("VT05_05", "C:/app/index.html"),
  ("VT05_06", "C:/app/utils.mjs"),
  ("VT05_07", "C:/app/SECRET~1.ENV"),
  ("VT05_08", "C:/app/PROGRA~1/mod.js"),
  ("VT05_09", "C:/app/FOO~123.JS"),
  ("VT05_10", "C:/app/.env::$DATA"),
  ("VT05_11", "C:/app/note.txt:Zone.Identifier"),
  ("VT05_12", "C:/app/sub:alt/file.js")
]

def vt05Rows : List String :=
  vt05Inputs.map (fun (vid, pathStr) =>
    let allowed := isFileLoadingAllowed winCfg true (asciiOf pathStr)
    mkRow vid "CVE-2026-53571" "FsStaticWin" "vt05_windows_alt" (jBool allowed) [
      ("file_path", jStr pathStr),
      ("expected_allowed", jBool allowed)
    ])

-- VT06: 12 vectors (6 allowed + 6 denied with trailing `/` or `\`)
def vt06Inputs : List (String × String) := [
  ("VT06_01", "C:\\app\\src\\main.ts"),
  ("VT06_02", "C:/app/src/app.js"),
  ("VT06_03", "C:\\app\\index.html"),
  ("VT06_04", "C:/app/style.css"),
  ("VT06_05", "C:\\app\\assets\\logo.png"),
  ("VT06_06", "C:/app/env.txt"),
  ("VT06_07", "C:\\app\\.env\\"),
  ("VT06_08", "C:/app/.env/"),
  ("VT06_09", "C:\\app\\.env.local\\"),
  ("VT06_10", "C:/app/cert.pem/"),
  ("VT06_11", "C:\\app\\.npmrc\\"),
  ("VT06_12", "C:/app/.git/config/")
]

def vt06Rows : List String :=
  vt06Inputs.map (fun (vid, pathStr) =>
    let allowed := isFileLoadingAllowed winCfg true (slashBytes (asciiOf pathStr))
    mkRow vid "CVE-2025-62522" "FsStaticWin" "vt06_trailing_slash" (jBool allowed) [
      ("raw_path", jStr pathStr),
      ("expected_allowed", jBool allowed)
    ])

-- VT07: 12 vectors (6 served + 6 blocked) for dev & preview indexHtmlMiddleware
def vt07Inputs : List (String × Bool × String × String) := [
  ("VT07_01", true,  "/app/dist", "/app/index.html"),
  ("VT07_02", true,  "/app/dist", "/app/about.html"),
  ("VT07_03", true,  "/app/dist", "/app/pages/docs.html"),
  ("VT07_04", false, "/app/dist", "/app/dist/index.html"),
  ("VT07_05", false, "/app/dist", "/app/dist/sub/page.html"),
  ("VT07_06", false, "/app/dist", "/app/dist/404.html"),
  ("VT07_07", true,  "/app/dist", "/outside/secret.html"),
  ("VT07_08", true,  "/app/dist", "/app/.git/leak.html"),
  ("VT07_09", true,  "/app/dist", "/outside/nested/p.html"),
  ("VT07_10", false, "/app/dist", "/app/secret.html"),
  ("VT07_11", false, "/app/dist", "/app/dist-other/index.html"),
  ("VT07_12", false, "/app/dist", "/outside/leak.html")
]

def vt07Rows : List String :=
  vt07Inputs.map (fun (vid, isDev, distStr, fileStr) =>
    let outcome := indexHtmlAccessCheck posixCfg false isDev (asciiOf distStr) (asciiOf fileStr) true
    let served := decide (outcome = .serveHtml)
    mkRow vid "CVE-2025-58752" "FsStaticWin" "vt07_html_fs_strict" (jBool served) [
      ("is_dev", jBool isDev),
      ("dist_root", jStr distStr),
      ("file_path", jStr fileStr),
      ("expected_serve", jBool served)
    ])

-- VT08: 12 vectors (6 served + 6 denied inside sirv shouldServe)
def vt08Inputs : List (String × String) := [
  ("VT08_01", "/app/hello.txt"),
  ("VT08_02", "/app/assets/pic.png"),
  ("VT08_03", "/app/src/data.json"),
  ("VT08_04", "/app/robots.txt"),
  ("VT08_05", "/app/styles/app.css"),
  ("VT08_06", "/app/docs/readme.txt"),
  ("VT08_07", "/app/.env"),
  ("VT08_08", "/app/.env.local"),
  ("VT08_09", "/app/.env.production"),
  ("VT08_10", "/app/server.pem"),
  ("VT08_11", "/app/.npmrc"),
  ("VT08_12", "/app/.git/config")
]

def vt08Rows : List String :=
  vt08Inputs.map (fun (vid, fileStr) =>
    let outcome := sirvShouldServeCheck posixCfg false (asciiOf fileStr) true
    let served := decide (outcome = .serveStatic)
    mkRow vid "CVE-2025-46565" "FsStaticWin" "vt08_sirv_should_serve" (jBool served) [
      ("resolved_path", jStr fileStr),
      ("expected_serve", jBool served)
    ])

-- VT09: 12 vectors (6 permitted + 6 blocked) for DevEnvironment WS transport fs check
def vt09Inputs : List (String × EnvConsumer × EnvTransport × Bool × String) := [
  ("VT09_01", .server, .wsServer, false, "/app/src/entry.js"),
  ("VT09_02", .server, .wsServer, false, "/app/src/util.ts"),
  ("VT09_03", .client, .wsServer, false, "/app/src/app.js"),
  ("VT09_04", .server, .hotChannel true, false, "/outside/internal.js"),
  ("VT09_05", .server, .hotChannel false, false, "/app/src/mod.js"),
  ("VT09_06", .server, .noneTransport, false, "/app/src/ok.js"),
  ("VT09_07", .server, .wsServer, false, "/outside/secret.js"),
  ("VT09_08", .server, .wsServer, false, "/app/.env"),
  ("VT09_09", .server, .wsServer, false, "/app/.env?raw"),
  ("VT09_10", .client, .wsServer, true,  "/app/src/app.js"),
  ("VT09_11", .server, .hotChannel false, false, "/outside/secret.js"),
  ("VT09_12", .server, .wsServer, false, "/app/private.pem?raw")
]

def transportTag : EnvTransport → String
  | .noneTransport => "none"
  | .wsServer => "ws_server"
  | .hotChannel true => "hot_skip_true"
  | .hotChannel false => "hot_skip_false"

def consumerTag : EnvConsumer → String
  | .client => "client"
  | .server => "server"

def vt09Rows : List String :=
  vt09Inputs.map (fun (vid, cons, trans, disableFetch, idStr) =>
    let permitted :=
      allowFetchModuleInvoke disableFetch &&
      envTransformFsPermitted posixCfg false cons trans (asciiOf idStr) true true
    mkRow vid "CVE-2026-39363" "WsSourcemap" "vt09_ws_env_transport" (jBool permitted) [
      ("consumer", jStr (consumerTag cons)),
      ("transport", jStr (transportTag trans)),
      ("disable_fetch_module", jBool disableFetch),
      ("request_id", jStr idStr),
      ("expected_permitted", jBool permitted)
    ])

-- VT10: 12 vectors (6 opt-dep .map + 6 node_modules sourcemap confinement; 6 allow + 6 deny)
def vt10OptInputs : List (String × String × String) := [
  ("VT10_01", "/app/node_modules/.vite/deps", "/app/node_modules/.vite/deps/react.js.map"),
  ("VT10_02", "/app/node_modules/.vite/deps", "/app/node_modules/.vite/deps/chunk-ABC.js.map"),
  ("VT10_03", "/app/node_modules/.vite/deps", "/app/node_modules/.vite/deps/sub/a.js.map"),
  ("VT10_04", "/app/node_modules/.vite/deps", "/app/secret.json.map"),
  ("VT10_05", "/app/node_modules/.vite/deps", "/app/node_modules/.vite/deps-evil/a.js.map"),
  ("VT10_06", "/app/node_modules/.vite/deps", "/app/node_modules/.vite/deps/../../.env.map")
]

def vt10SmInputs : List (String × String × String) := [
  ("VT10_07", "/app/node_modules/foo/dist/index.js", "/app/node_modules/foo/src/index.ts"),
  ("VT10_08", "/app/node_modules/@scope/pkg/dist/a.js", "/app/node_modules/@scope/pkg/src/a.ts"),
  ("VT10_09", "/app/src/local.js", "/app/src/local.ts"),
  ("VT10_10", "/app/node_modules/foo/dist/index.js", "/app/.env"),
  ("VT10_11", "/app/node_modules/foo/dist/index.js", "/app/node_modules/foo-evil/secret.ts"),
  ("VT10_12", "/app/node_modules/@scope/pkg/dist/a.js", "/app/node_modules/@scope/other/secret.ts")
]

def vt10Rows : List String :=
  (vt10OptInputs.map (fun (vid, cacheDir, mapPath) =>
    let allowed := optDepSourcemapAllowed (asciiOf cacheDir) (asciiOf mapPath)
    mkRow vid "CVE-2026-39365" "WsSourcemap" "vt10_opt_dep_map" (jBool allowed) [
      ("cache_dir", jStr cacheDir),
      ("target_path", jStr mapPath),
      ("expected_allowed", jBool allowed)
    ])) ++
  (vt10SmInputs.map (fun (vid, filePath, srcPath) =>
    let allowed := sourcemapReadAllowed (asciiOf filePath) (asciiOf srcPath)
    mkRow vid "CVE-2026-39365" "WsSourcemap" "vt10_pkg_sourcemap" (jBool allowed) [
      ("file_path", jStr filePath),
      ("target_path", jStr srcPath),
      ("expected_allowed", jBool allowed)
    ]))

-- VT11: 12 vectors (6 clean URLs + 6 `#` fragment request-targets)
def vt11Inputs : List (String × String) := [
  ("VT11_01", "/"),
  ("VT11_02", "/src/main.ts"),
  ("VT11_03", "/src/app.ts?raw"),
  ("VT11_04", "/@vite/client"),
  ("VT11_05", "/assets/logo.svg?url"),
  ("VT11_06", "/index.html?v=1"),
  ("VT11_07", "/.env#"),
  ("VT11_08", "/.env#?raw"),
  ("VT11_09", "/src/main.ts#frag"),
  ("VT11_10", "/#"),
  ("VT11_11", "/@fs/etc/passwd#bypass"),
  ("VT11_12", "/a?b=1#c")
]

def vt11Rows : List String :=
  vt11Inputs.map (fun (vid, urlStr) =>
    let accepted := acceptRequestTarget (asciiOf urlStr)
    mkRow vid "CVE-2025-32395" "RequestHost" "vt11_hash_target" (jBool accepted) [
      ("req_url", jStr urlStr),
      ("expected_accepted", jBool accepted)
    ])

-- VT12: 12 vectors (4 Host + 4 CORS Origin + 4 WS Token/Host; 6 allow + 6 reject)
def vt12Rows : List String :=
  let hostCases : List (String × String × List String) := [
    ("VT12_01", "localhost:5173", []),
    ("VT12_02", "app.dev.example.com:5173", [".example.com"]),
    ("VT12_03", "evil.attacker.test:5173", []),
    ("VT12_04", "notexample.com:5173", [".example.com"])
  ]
  let corsCases : List (String × String) := [
    ("VT12_05", "http://localhost:5173"),
    ("VT12_06", "http://127.0.0.1:5173"),
    ("VT12_07", "https://evil.attacker.test"),
    ("VT12_08", "http://localhost.evil.test:5173")
  ]
  let wsCases : List (String × String × Bool × String × String) := [
    ("VT12_09", "localhost:5173", true, "validtoken12", "validtoken12"),
    ("VT12_10", "localhost:5173", false, "", "validtoken12"),
    ("VT12_11", "localhost:5173", true, "wrongtoken00", "validtoken12"),
    ("VT12_12", "evil.attacker.test:5173", true, "validtoken12", "validtoken12")
  ]
  (hostCases.map (fun (vid, h, al) =>
    let ok := isHostAllowed (asciiOf h) (al.map asciiOf)
    mkRow vid "CVE-2025-24010" "RequestHost" "vt12_host_check" (jBool ok) [
      ("host", jStr h),
      ("allowed_hosts", jListStr al),
      ("expected_allowed", jBool ok)
    ])) ++
  (corsCases.map (fun (vid, orig) =>
    let ok := isDefaultCorsOriginAllowed (asciiOf orig)
    mkRow vid "CVE-2025-24010" "RequestHost" "vt12_cors_origin" (jBool ok) [
      ("origin", jStr orig),
      ("expected_allowed", jBool ok)
    ])) ++
  (wsCases.map (fun (vid, h, hasOrig, rtok, stok) =>
    let ok := wsShouldHandle .viteHmr false [] (asciiOf h) hasOrig false (asciiOf rtok) (asciiOf stok)
    mkRow vid "CVE-2025-24010" "RequestHost" "vt12_ws_token" (jBool ok) [
      ("host", jStr h),
      ("has_origin", jBool hasOrig),
      ("req_token", jStr rtok),
      ("server_token", jStr stok),
      ("expected_allowed", jBool ok)
    ]))

def allRows : List String :=
  vt01Rows ++ vt02Rows ++ vt03Rows ++ vt04Rows ++
  vt05Rows ++ vt06Rows ++ vt07Rows ++ vt08Rows ++
  vt09Rows ++ vt10Rows ++ vt11Rows ++ vt12Rows

def renderJson : String :=
  "{\n" ++
  "  \"schema\": \"vite_codecert_golden_vectors/v1\",\n" ++
  "  \"upstream_repo\": \"https://github.com/vitejs/vite\",\n" ++
  "  \"upstream_tag\": \"v8.4.5\",\n" ++
  "  \"upstream_commit\": \"1fe551f1c791a0495f9a32ad041f88d9a4680203\",\n" ++
  "  \"total_vectors\": " ++ toString allRows.length ++ ",\n" ++
  "  \"vectors\": [\n" ++
  String.intercalate ",\n" allRows ++ "\n" ++
  "  ]\n" ++
  "}\n"

end EmitGoldenVectors

def main (args : List String) : IO Unit := do
  if args.contains "--stdout" then
    IO.print EmitGoldenVectors.renderJson
  else
    let outPath : System.FilePath := System.FilePath.mk "../artifacts/golden_vectors.json"
    IO.FS.writeFile outPath EmitGoldenVectors.renderJson
    IO.println s!"Wrote {EmitGoldenVectors.allRows.length} Lean golden vectors to {outPath}"
