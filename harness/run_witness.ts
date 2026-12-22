import fs from 'node:fs'
import type { ServerResponse } from 'node:http'
import os from 'node:os'
import path from 'node:path'
import corsMiddleware from 'cors'
import {
  DEFAULT_DENY_PATTERNS,
  MockServerResponse,
  type ViteBundleExports,
  ensureFixtureFile,
  loadLiveVite,
  makeEnvConfig,
  makeMockReq,
  makeSilentLogger,
  normalizePosix,
  runWsUpgradeCheck,
} from './vite_mocks.ts'

export const WITNESS_TOKENS: Readonly<Record<string, string>> = {
  VT01: 'WITNESS_VT01_WASM_INSTANCE_FS_BYPASS',
  VT02: 'WITNESS_VT02_QUERY_STRIP_FS_DENY_BYPASS',
  VT03: 'WITNESS_VT03_SVG_RELATIVE_FS_BYPASS',
  VT04: 'WITNESS_VT04_SAFE_MODULE_PATHS_RAW_URL',
  VT05: 'WITNESS_VT05_WINDOWS_ALTERNATE_PATH_BYPASS',
  VT06: 'WITNESS_VT06_TRAILING_SLASH_FS_DENY_BYPASS',
  VT07: 'WITNESS_VT07_HTML_FS_STRICT_BYPASS',
  VT08: 'WITNESS_VT08_STATIC_SIRV_FS_BYPASS',
  VT09: 'WITNESS_VT09_WS_ENV_TRANSPORT_FS_BYPASS',
  VT10: 'WITNESS_VT10_SOURCEMAP_PATH_TRAVERSAL',
  VT11: 'WITNESS_VT11_HASH_REQUEST_TARGET_BYPASS',
  VT12: 'WITNESS_VT12_HOST_CORS_HMR_TOKEN_BYPASS',
}

function failWitness(token: string, detail: string): never {
  process.stderr.write(`${token}: ${detail}\n`)
  process.exit(1)
}

async function testVT01(vite: ViteBundleExports, appRoot: string, outsideRoot: string): Promise<void> {
  const secretFile = `${outsideRoot}/secret.txt`
  ensureFixtureFile(secretFile, 'WASM_MAGIC_LEAK_4BYTES')
  const cfg = makeEnvConfig(vite, appRoot, { allow: [appRoot] })
  const env = { config: cfg }
  const reqId = `${secretFile}?vite-wasm-instance`
  const denied = vite.transformMod.isServerAccessDeniedForTransform(env, reqId)
  if (!denied) {
    failWitness(
      WITNESS_TOKENS.VT01,
      `isServerAccessDeniedForTransform returned false for ${reqId}`,
    )
  }
}

async function testVT02(vite: ViteBundleExports, appRoot: string): Promise<void> {
  const failures: string[] = []
  const envFile = `${appRoot}/.env`
  ensureFixtureFile(envFile, 'SECRET_API_KEY=vt02_canary')
  const cfg = makeEnvConfig(vite, appRoot, { allow: [appRoot] })
  const reqId = `${envFile}?raw`
  const env = {
    config: cfg,
    depsOptimizer: undefined,
    moduleGraph: { getModuleByUrl: async () => undefined },
    transformRequest: async () => {
      const err = new Error(`Denied ${reqId}`) as Error & { code: string; id: string }
      err.code = vite.transformReqMod.ERR_DENIED_ID
      err.id = reqId
      throw err
    },
  }
  const denied = vite.transformMod.isServerAccessDeniedForTransform(env, reqId)
  if (!denied) {
    failures.push(`isServerAccessDeniedForTransform bypassed on query-qualified denied file ${reqId}`)
  }
  const mw = vite.transformMod.transformMiddleware({
    config: cfg,
    environments: { client: env },
  })
  const req = makeMockReq('/.env?raw', { 'sec-fetch-dest': 'script' })
  const res = new MockServerResponse()
  let caughtErr: unknown = null
  try {
    await mw(req, res as unknown as ServerResponse, (e) => {
      caughtErr = e
    })
  } catch (err) {
    caughtErr = err
  }
  if (res.statusCode !== 403 || caughtErr !== null) {
    failures.push(
      `ERR_DENIED_ID catch handler failed to return 403 (status=${res.statusCode}, err=${String(caughtErr)})`,
    )
  }
  if (failures.length > 0) {
    failWitness(WITNESS_TOKENS.VT02, failures.join(' | '))
  }
}

async function testVT03(vite: ViteBundleExports, appRoot: string, outsideRoot: string): Promise<void> {
  const svgFile = `${outsideRoot}/secret.svg`
  ensureFixtureFile(svgFile, '<svg>VT03_SECRET</svg>')
  const cfg = makeEnvConfig(vite, appRoot, { allow: [appRoot] })
  const env = { config: cfg }
  const denied = vite.transformMod.isServerAccessDeniedForTransform(env, svgFile)
  if (!denied) {
    failWitness(
      WITNESS_TOKENS.VT03,
      `isServerAccessDeniedForTransform failed to deny outside .svg path ${svgFile}`,
    )
  }
}

async function testVT04(vite: ViteBundleExports, appRoot: string): Promise<void> {
  const cfg = makeEnvConfig(vite, appRoot, { allow: [appRoot] })
  const safePaths = new vite.safeModulePathsMod.SafeModulePaths()
  const importerPath = `${appRoot}/src/main.js`
  const resolvedTarget = `${appRoot}/etc/secret.js`
  ensureFixtureFile(resolvedTarget, 'export const x = 1;\n')
  const modNode = {
    id: importerPath,
    file: importerPath,
    url: '/src/main.js',
    isSelfAccepting: false,
    lastHMRTimestamp: 0,
  }
  const envObj = {
    config: { ...cfg, consumer: 'client', safeModulePaths: safePaths },
    safeModulePaths: safePaths,
    depsOptimizer: undefined,
    moduleGraph: {
      getModuleById: () => modNode,
      _ensureEntryFromUrl: async () => ({ lastHMRTimestamp: 0, url: '/etc/secret.js' }),
      updateModuleInfo: async () => undefined,
      _hasResolveFailedErrorModules: new Set(),
    },
    warmupRequest: () => {},
  }
  const plugin = vite.importAnalysisMod.importAnalysisPlugin(cfg)
  const ctx = {
    environment: envObj,
    resolve: async () => ({ id: resolvedTarget, external: false }),
    error: (msg: string) => {
      throw new Error(msg)
    },
    warn: () => {},
  }
  await plugin.transform.call(ctx, `import '/etc/secret.js'\n`, importerPath)
  if (safePaths.has('/etc/secret.js') || !safePaths.has(resolvedTarget)) {
    failWitness(
      WITNESS_TOKENS.VT04,
      `safeModulePaths polluted with raw URL '/etc/secret.js' (entries=${JSON.stringify([...safePaths])})`,
    )
  }
}

async function testVT05(viteWin: ViteBundleExports): Promise<void> {
  const cfg = makeEnvConfig(viteWin, 'C:/app', { allow: ['C:/app'], deny: DEFAULT_DENY_PATTERNS })
  const shortAllowed = viteWin.staticMod.isFileLoadingAllowed(cfg, 'C:/app/SECRET~1.ENV')
  const adsAllowed = viteWin.staticMod.isFileLoadingAllowed(cfg, 'C:/app/.env::$DATA')
  if (shortAllowed || adsAllowed) {
    failWitness(
      WITNESS_TOKENS.VT05,
      `Windows alternate path allowed (short83=${String(shortAllowed)}, ntfsAds=${String(adsAllowed)})`,
    )
  }
}

async function testVT06(vite: ViteBundleExports, viteWin: ViteBundleExports): Promise<void> {
  const posixCfg = makeEnvConfig(vite, '/app', { allow: ['/app'], deny: DEFAULT_DENY_PATTERNS })
  const posixTrailing = vite.staticMod.isFileLoadingAllowed(posixCfg, '/app/.env/')
  const winCfg = makeEnvConfig(viteWin, 'C:/app', { allow: ['C:/app'], deny: DEFAULT_DENY_PATTERNS })
  const slashRes = viteWin.staticMod.checkLoadingAccess({ config: winCfg }, 'C:\\app\\.env\\')
  const fwdRes = viteWin.staticMod.isFileLoadingAllowed(winCfg, 'C:/app/.env/')
  if (posixTrailing || slashRes === 'allowed' || fwdRes) {
    failWitness(
      WITNESS_TOKENS.VT06,
      `Trailing separator bypassed server.fs.deny (posix=${String(posixTrailing)}, backslash=${slashRes}, fwdSlash=${String(fwdRes)})`,
    )
  }
}

async function testVT07(vite: ViteBundleExports, appRoot: string, outsideRoot: string): Promise<void> {
  const failures: string[] = []
  const outsideHtml = `${outsideRoot}/secret.html`
  ensureFixtureFile(outsideHtml, '<html><body>DEV_SECRET_HTML</body></html>')
  const distDir = `${appRoot}/dist`
  const previewEscapeHtml = `${appRoot}/secret.html`
  ensureFixtureFile(previewEscapeHtml, '<html><body>PREVIEW_SECRET_HTML</body></html>')
  fs.mkdirSync(distDir, { recursive: true })

  const cfg = makeEnvConfig(vite, appRoot, { allow: [appRoot] })
  // Clause 1: dev server must deny outside HTML with 403
  const devMw = vite.indexHtmlMod.indexHtmlMiddleware(appRoot, {
    config: cfg,
    pluginContainer: {},
    environments: { client: { config: cfg, bundledDev: undefined } },
    transformIndexHtml: async (_u: string, html: string) => html,
  })
  const devReq = makeMockReq(`/@fs/${outsideHtml}`, { 'sec-fetch-dest': 'document' })
  const devRes = new MockServerResponse()
  await devMw(devReq, devRes as unknown as ServerResponse, () => {})
  if (devRes.statusCode !== 403) {
    failures.push(`Dev indexHtmlMiddleware failed to block outside .html (status=${devRes.statusCode})`)
  }

  // Clause 2: preview server must NOT serve HTML outside distDir
  const previewMw = vite.indexHtmlMod.indexHtmlMiddleware(distDir, { config: cfg })
  const prevReq = makeMockReq('/../secret.html', { 'sec-fetch-dest': 'document' })
  const prevRes = new MockServerResponse()
  let prevNext = false
  await previewMw(prevReq, prevRes as unknown as ServerResponse, () => {
    prevNext = true
  })
  if (!prevNext || prevRes.writableEnded) {
    failures.push(`Preview indexHtmlMiddleware served HTML outside distDir (status=${prevRes.statusCode})`)
  }
  if (failures.length > 0) {
    failWitness(WITNESS_TOKENS.VT07, failures.join(' | '))
  }
}

async function testVT08(vite: ViteBundleExports, appRoot: string): Promise<void> {
  const envFile = `${appRoot}/.env`
  ensureFixtureFile(envFile, 'SECRET_VT08=canary')
  const cfg = makeEnvConfig(vite, appRoot, { allow: [appRoot] })
  const mw = vite.staticMod.serveStaticMiddleware({
    config: cfg,
    environments: { client: { config: cfg } },
  })
  const req = makeMockReq('/.env/.', {})
  const res = new MockServerResponse()
  const outcome = await new Promise<{ status: number; body: string; nextCalled: boolean }>((resolve) => {
    res.on('finish', () => resolve({ status: res.statusCode, body: res.bodyText(), nextCalled: false }))
    mw(req, res as unknown as ServerResponse, () =>
      resolve({ status: res.statusCode, body: res.bodyText(), nextCalled: true }),
    )
  })
  if (outcome.status !== 403 || outcome.body.includes('SECRET_VT08')) {
    failWitness(
      WITNESS_TOKENS.VT08,
      `sirv static serving bypassed server.fs.deny on '/.env/.' (status=${outcome.status}, next=${String(outcome.nextCalled)})`,
    )
  }
}

async function testVT09(vite: ViteBundleExports, appRoot: string, outsideRoot: string): Promise<void> {
  const failures: string[] = []
  const secretFile = `${outsideRoot}/secret.js`
  ensureFixtureFile(secretFile, 'export const leaked = "VT09_SECRET";\n')

  // Clause 1: client environment with disableFetchModule must reject fetchModule RPC
  const clientCfg = makeEnvConfig(vite, appRoot, { allow: [appRoot], consumer: 'client' })
  const clientWsTransport: Record<string, unknown> = {
    [vite.wsMod.isWebSocketServer]: true,
    on: () => {},
    off: () => {},
    send: () => {},
    listen: () => {},
    close: async () => {},
    setInvokeHandler: (hs: Record<string, (...args: unknown[]) => Promise<unknown>>) => {
      clientWsTransport._handlers = hs
    },
    handleInvoke: async (payload: { data: { name: string; data: unknown[] } }) => {
      try {
        const hs = clientWsTransport._handlers as Record<string, (...args: unknown[]) => Promise<unknown>>
        return { result: await hs[payload.data.name](...payload.data.data) }
      } catch (err) {
        return { error: { message: (err as Error).message } }
      }
    },
  }
  const clientEnv = new vite.envMod.DevEnvironment('client', clientCfg, {
    hot: false,
    transport: clientWsTransport,
    disableFetchModule: true,
    disableDepsOptimizer: true,
  })
  const clientInv = await clientEnv.hot.handleInvoke({
    type: 'custom',
    event: 'vite:invoke',
    data: { type: 'invoke', id: '1', name: 'fetchModule', data: [secretFile] },
  })
  await clientEnv.close()
  if (!clientInv.error || !String(clientInv.error.message).includes('disabled')) {
    failures.push(`Client DevEnvironment did not reject fetchModule when disableFetchModule=true`)
  }

  // Clause 2: server consumer backed by WebSocketServer transport must NOT set _skipFsCheck and must block secretFile
  const ssrCfg = makeEnvConfig(vite, appRoot, { allow: [appRoot], consumer: 'server' })
  const ssrWsTransport: Record<string, unknown> = {
    [vite.wsMod.isWebSocketServer]: true,
    skipFsCheck: true,
    on: () => {},
    off: () => {},
    send: () => {},
    listen: () => {},
    close: async () => {},
    setInvokeHandler: () => {},
    handleInvoke: async () => ({}),
  }
  const ssrEnv = new vite.envMod.DevEnvironment('ssr', ssrCfg, {
    hot: false,
    transport: ssrWsTransport,
    disableDepsOptimizer: true,
  })
  ssrEnv._pluginContainer = {
    resolveId: async (u: string) => ({ id: u }),
    load: async () => ({ code: null, map: null }),
    transform: async (code: string) => ({ code, map: null }),
    _updateModuleLoadAddedImports: () => {},
    close: async () => {},
  }
  if (ssrEnv._skipFsCheck) {
    failures.push(`DevEnvironment._skipFsCheck was true on WebSocketServer transport`)
  }
  let leakedCode: string | null = null
  try {
    const res = await ssrEnv.transformRequest(secretFile)
    if (res) leakedCode = res.code
  } catch {
    // expected ERR_LOAD_URL / ERR_DENIED_ID rejection
  }
  await ssrEnv.close()
  if (leakedCode !== null && leakedCode.includes('VT09_SECRET')) {
    failures.push(`WebSocket-backed server DevEnvironment read outside file ${secretFile}`)
  }
  if (failures.length > 0) {
    failWitness(WITNESS_TOKENS.VT09, failures.join(' | '))
  }
}

async function testVT10(vite: ViteBundleExports, appRoot: string): Promise<void> {
  const failures: string[] = []
  // Part A: Optimized-deps .map path traversal
  const cacheDir = `${appRoot}/node_modules/.vite/deps`
  const secretMap = `${appRoot}/secret.json.map`
  fs.mkdirSync(cacheDir, { recursive: true })
  ensureFixtureFile(secretMap, JSON.stringify({ version: 3, sources: ['secret'], mappings: 'AAAA' }))
  const cfg = makeEnvConfig(vite, appRoot, { allow: [appRoot] })
  const depsOptimizer = {
    isOptimizedDepUrl: (u: string) => u.includes('/.vite/deps/'),
    isOptimizedDepFile: (p: string) => normalizePosix(p).startsWith(`${cacheDir}/`),
  }
  const env = {
    config: cfg,
    depsOptimizer,
    moduleGraph: { getModuleByUrl: async () => undefined },
  }
  const mw = vite.transformMod.transformMiddleware({
    config: cfg,
    environments: { client: env },
  })
  const req = makeMockReq('/node_modules/.vite/deps/../../../secret.json.map', {})
  const res = new MockServerResponse()
  let nextCalled = false
  await mw(req, res as unknown as ServerResponse, () => {
    nextCalled = true
  })
  if (!nextCalled || res.bodyText().includes('secret')) {
    failures.push(`Optimized-deps .map handler served file outside cache dir (status=${res.statusCode})`)
  }

  // Part B: node_modules sourcemap injectSourcesContent & extractSourcemapFromFile traversal
  const pkgFile = `${appRoot}/node_modules/evil-pkg/dist/index.js`
  const secretEnv = `${appRoot}/.env`
  ensureFixtureFile(pkgFile, 'export const a = 1;\n//# sourceMappingURL=../../../.env\n')
  ensureFixtureFile(secretEnv, '{"version":3,"sources":["../../../.env"],"secret":"VT10_LEAK"}')
  const mapObj: { sources: (string | null)[]; sourcesContent?: (string | null)[] } = {
    sources: ['../../../.env'],
    sourcesContent: [null],
  }
  await vite.sourcemapMod.injectSourcesContent(mapObj, pkgFile, makeSilentLogger())
  if (mapObj.sourcesContent?.[0] != null) {
    failures.push(`injectSourcesContent leaked file outside node_modules package boundary`)
  }
  const extracted = vite.sourcemapMod.extractSourcemapFromFile(
    'export const a = 1;\n//# sourceMappingURL=../../../.env\n',
    pkgFile,
    makeSilentLogger(),
  )
  if (extracted && JSON.stringify(extracted.map).includes('VT10_LEAK')) {
    failures.push(`extractSourcemapFromFile read map file outside node_modules package boundary`)
  }
  if (failures.length > 0) {
    failWitness(WITNESS_TOKENS.VT10, failures.join(' | '))
  }
}

async function testVT11(vite: ViteBundleExports): Promise<void> {
  const mw = vite.rejectMod.rejectInvalidRequestMiddleware()
  const req = makeMockReq('/.env#?raw', {})
  const res = new MockServerResponse()
  let nextCalled = false
  mw(req, res as unknown as ServerResponse, () => {
    nextCalled = true
  })
  if (nextCalled || res.statusCode !== 400) {
    failWitness(
      WITNESS_TOKENS.VT11,
      `rejectInvalidRequestMiddleware failed to reject '#' request-target with 400 (next=${String(nextCalled)}, status=${res.statusCode})`,
    )
  }
}

async function testVT12(vite: ViteBundleExports): Promise<void> {
  const failures: string[] = []
  // Clause 1: Host DNS-rebinding check
  const hostMw = vite.hostCheckMod.hostValidationMiddleware([], false)
  const hostReq = makeMockReq('/', { host: 'evil.attacker.test:5173' })
  const hostRes = new MockServerResponse()
  let hostNext = false
  hostMw(hostReq, hostRes as unknown as ServerResponse, () => {
    hostNext = true
  })
  if (hostNext || hostRes.statusCode !== 403) {
    failures.push(
      `hostValidationMiddleware allowed untrusted Host header (next=${String(hostNext)}, status=${hostRes.statusCode})`,
    )
  }

  // Clause 2: Default CORS must reject untrusted cross-origin
  const defaultCors = vite.serverIndexMod.serverConfigDefaults.cors
  const corsMw = corsMiddleware(typeof defaultCors === 'boolean' ? {} : defaultCors)
  const corsReq = makeMockReq('/', { origin: 'https://evil.attacker.test' })
  const corsRes = new MockServerResponse()
  await new Promise<void>((resolve) => {
    corsMw(corsReq, corsRes as unknown as ServerResponse, () => resolve())
  })
  const acao = corsRes.getHeader('access-control-allow-origin')
  if (acao !== undefined && acao !== '') {
    failures.push(`Default server.cors permitted untrusted Origin with ACAO=${String(acao)}`)
  }

  // Clause 3: HMR WebSocket must reject wrong token & untrusted Host when Origin is set
  const badTokenWs = await runWsUpgradeCheck(vite, {
    host: 'localhost:5173',
    allowedHosts: [],
    hasOrigin: true,
    reqToken: 'wrongtoken00',
    serverToken: 'validtoken12',
  })
  if (badTokenWs.upgraded) {
    failures.push(`HMR WebSocket accepted browser connection with wrong token`)
  }
  const badHostWs = await runWsUpgradeCheck(vite, {
    host: 'evil.attacker.test:5173',
    allowedHosts: [],
    hasOrigin: true,
    reqToken: 'validtoken12',
    serverToken: 'validtoken12',
  })
  if (badHostWs.upgraded) {
    failures.push(`HMR WebSocket accepted connection with disallowed Host header`)
  }
  if (failures.length > 0) {
    failWitness(WITNESS_TOKENS.VT12, failures.join(' | '))
  }
}

async function main(): Promise<void> {
  const args = process.argv.slice(2)
  let caseArg = 'ALL'
  let viteSrcArg: string | undefined
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--case' && i + 1 < args.length) {
      caseArg = args[++i].toUpperCase()
    } else if (args[i] === '--vite-src' && i + 1 < args.length) {
      viteSrcArg = args[++i]
    }
  }

  const { vite, bundledViteFiles } = await loadLiveVite(viteSrcArg)
  const { vite: viteWin } = await loadLiveVite(viteSrcArg, { forceWindows: true })
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vite-codecert-witness-'))
  const appRoot = normalizePosix(path.join(tmpDir, 'app'))
  const outsideRoot = normalizePosix(path.join(tmpDir, 'outside'))
  fs.mkdirSync(appRoot, { recursive: true })
  fs.mkdirSync(outsideRoot, { recursive: true })

  const runners: Readonly<Record<string, () => Promise<void>>> = {
    VT01: () => testVT01(vite, appRoot, outsideRoot),
    VT02: () => testVT02(vite, appRoot),
    VT03: () => testVT03(vite, appRoot, outsideRoot),
    VT04: () => testVT04(vite, appRoot),
    VT05: () => testVT05(viteWin),
    VT06: () => testVT06(vite, viteWin),
    VT07: () => testVT07(vite, appRoot, outsideRoot),
    VT08: () => testVT08(vite, appRoot),
    VT09: () => testVT09(vite, appRoot, outsideRoot),
    VT10: () => testVT10(vite, appRoot),
    VT11: () => testVT11(vite),
    VT12: () => testVT12(vite),
  }

  try {
    if (caseArg === 'ALL') {
      for (const [id, fn] of Object.entries(runners)) {
        await fn()
        process.stdout.write(`PASS_CLEAN_${id}\n`)
      }
      process.stdout.write(
        `ALL_12_CLEAN_WITNESSES_PASSED (bundled=${bundledViteFiles.length}, src=third_party/vite/packages/vite/src)\n`,
      )
    } else {
      const fn = runners[caseArg]
      if (!fn) {
        process.stderr.write(`UNKNOWN_CASE: ${caseArg}\n`)
        process.exit(2)
      }
      await fn()
      process.stdout.write(`PASS_CLEAN_${caseArg}\n`)
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
}

await main()
