import fs from 'node:fs'
import type { ServerResponse } from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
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

interface GoldenVector {
  id: string
  cve: string
  pillar: string
  kind: string
  expected_safe_allow: boolean
  request_id?: string
  expected_denied?: boolean
  expected_err_403?: boolean
  resolved_id?: string
  probe_path?: string
  expected_in_safe_paths?: boolean
  file_path?: string
  raw_path?: string
  expected_allowed?: boolean
  is_dev?: boolean
  dist_root?: string
  expected_serve?: boolean
  resolved_path?: string
  consumer?: 'client' | 'server'
  transport?: 'none' | 'ws_server' | 'hot_skip_true' | 'hot_skip_false'
  disable_fetch_module?: boolean
  expected_permitted?: boolean
  cache_dir?: string
  target_path?: string
  req_url?: string
  expected_accepted?: boolean
  host?: string
  allowed_hosts?: string[]
  origin?: string
  has_origin?: boolean
  req_token?: string
  server_token?: string
}

interface GoldenFile {
  schema: string
  total_vectors: number
  vectors: GoldenVector[]
}

function pearson(xs: number[], ys: number[]): number {
  const n = xs.length
  if (n === 0) return 0
  const mx = xs.reduce((a, b) => a + b, 0) / n
  const my = ys.reduce((a, b) => a + b, 0) / n
  let num = 0
  let dx = 0
  let dy = 0
  for (let i = 0; i < n; i++) {
    const ax = xs[i] - mx
    const ay = ys[i] - my
    num += ax * ay
    dx += ax * ax
    dy += ay * ay
  }
  if (dx === 0 || dy === 0) return 0
  return num / (Math.sqrt(dx) * Math.sqrt(dy))
}

function mapSymbolicPath(symPath: string, appRootPosix: string, outsideRootPosix: string): string {
  if (symPath.startsWith('/app')) {
    return appRootPosix + symPath.slice('/app'.length)
  }
  if (symPath.startsWith('/outside')) {
    return outsideRootPosix + symPath.slice('/outside'.length)
  }
  return symPath
}

function stripQuery(p: string): string {
  const qi = p.indexOf('?')
  return qi >= 0 ? p.slice(0, qi) : p
}

async function runOneVector(
  vite: ViteBundleExports,
  viteWin: ViteBundleExports,
  vec: GoldenVector,
  appRootPosix: string,
  outsideRootPosix: string,
): Promise<boolean> {
  switch (vec.kind) {
    case 'vt01_wasm_instance':
    case 'vt03_svg_relative': {
      const mapped = mapSymbolicPath(vec.request_id!, appRootPosix, outsideRootPosix)
      ensureFixtureFile(stripQuery(mapped), 'SECRET_CONTENT')
      const cfg = makeEnvConfig(vite, appRootPosix, { allow: [appRootPosix] })
      const env = { config: cfg }
      const denied = vite.transformMod.isServerAccessDeniedForTransform(env, mapped)
      return !denied
    }

    case 'vt02_query_strip': {
      const mapped = mapSymbolicPath(vec.request_id!, appRootPosix, outsideRootPosix)
      ensureFixtureFile(stripQuery(mapped), 'SECRET_ENV=1')
      const cfg = makeEnvConfig(vite, appRootPosix, { allow: [appRootPosix] })
      const env = {
        config: cfg,
        depsOptimizer: undefined,
        moduleGraph: { getModuleByUrl: async () => undefined },
        transformRequest: async () => {
          const err = new Error(`Denied ${mapped}`) as Error & { code: string; id: string }
          err.code = vite.transformReqMod.ERR_DENIED_ID
          err.id = mapped
          throw err
        },
      }
      const denied = vite.transformMod.isServerAccessDeniedForTransform(env, mapped)
      if (denied && vec.expected_err_403) {
        const mw = vite.transformMod.transformMiddleware({
          config: cfg,
          environments: { client: env },
        })
        const relUrl = '/' + path.posix.relative(appRootPosix, mapped)
        const req = makeMockReq(relUrl, { 'sec-fetch-dest': 'script' })
        const res = new MockServerResponse()
        await mw(req, res as unknown as ServerResponse, () => {})
        if (res.statusCode !== 403) {
          throw new Error(`VT02 ERR_DENIED_ID expected 403, got ${res.statusCode} for ${vec.id}`)
        }
      }
      return !denied
    }

    case 'vt04_safe_module_paths': {
      const mappedResolved = mapSymbolicPath(vec.resolved_id!, appRootPosix, outsideRootPosix)
      const mappedProbe = mapSymbolicPath(vec.probe_path!, appRootPosix, outsideRootPosix)
      const cfg = makeEnvConfig(vite, appRootPosix, { allow: [appRootPosix] })
      const safePaths = new vite.safeModulePathsMod.SafeModulePaths()
      const importerPath = `${appRootPosix}/src/entry.js`
      const modNode = {
        id: importerPath,
        file: importerPath,
        url: '/src/entry.js',
        isSelfAccepting: false,
        lastHMRTimestamp: 0,
      }
      const envObj = {
        config: { ...cfg, consumer: 'client', safeModulePaths: safePaths },
        safeModulePaths: safePaths,
        depsOptimizer: undefined,
        moduleGraph: {
          getModuleById: () => modNode,
          _ensureEntryFromUrl: async () => ({ lastHMRTimestamp: 0, url: vec.probe_path! }),
          updateModuleInfo: async () => undefined,
          _hasResolveFailedErrorModules: new Set(),
        },
        warmupRequest: () => {},
      }
      const plugin = vite.importAnalysisMod.importAnalysisPlugin(cfg)
      const ctx = {
        environment: envObj,
        resolve: async () => ({ id: mappedResolved, external: false }),
        error: (msg: string) => {
          throw new Error(msg)
        },
        warn: () => {},
      }
      await plugin.transform.call(ctx, `import ${JSON.stringify(vec.probe_path!)}\n`, importerPath)
      return safePaths.has(mappedProbe)
    }

    case 'vt05_windows_alt': {
      const cfg = makeEnvConfig(viteWin, 'C:/app', { allow: ['C:/app'], deny: DEFAULT_DENY_PATTERNS })
      return viteWin.staticMod.isFileLoadingAllowed(cfg, vec.file_path!)
    }

    case 'vt06_trailing_slash': {
      const cfg = makeEnvConfig(viteWin, 'C:/app', { allow: ['C:/app'], deny: DEFAULT_DENY_PATTERNS })
      const access = viteWin.staticMod.checkLoadingAccess({ config: cfg }, vec.raw_path!)
      return access === 'allowed'
    }

    case 'vt07_html_fs_strict': {
      const distPosix = mapSymbolicPath(vec.dist_root!, appRootPosix, outsideRootPosix)
      const filePosix = mapSymbolicPath(vec.file_path!, appRootPosix, outsideRootPosix)
      ensureFixtureFile(filePosix, '<html><body>SECRET_HTML</body></html>')
      const cfg = makeEnvConfig(vite, appRootPosix, { allow: [appRootPosix] })
      const isDev = vec.is_dev === true
      const rootDir = isDev ? appRootPosix : distPosix
      const serverObj: Record<string, unknown> = isDev
        ? {
            config: cfg,
            pluginContainer: {},
            environments: { client: { config: cfg, bundledDev: undefined } },
            transformIndexHtml: async (_u: string, html: string) => html,
          }
        : {
            config: cfg,
          }
      const mw = vite.indexHtmlMod.indexHtmlMiddleware(rootDir, serverObj)
      let reqUrl: string
      if (isDev && !filePosix.startsWith(appRootPosix + '/')) {
        reqUrl = `/@fs/${filePosix}`
      } else {
        const rel = path.posix.relative(rootDir, filePosix)
        reqUrl = rel.startsWith('/') ? rel : `/${rel}`
      }
      const req = makeMockReq(reqUrl, { 'sec-fetch-dest': 'document' })
      const res = new MockServerResponse()
      let nextCalled = false
      await mw(req, res as unknown as ServerResponse, () => {
        nextCalled = true
      })
      return !nextCalled && res.writableEnded && res.statusCode === 200
    }

    case 'vt08_sirv_should_serve': {
      const filePosix = mapSymbolicPath(vec.resolved_path!, appRootPosix, outsideRootPosix)
      ensureFixtureFile(filePosix, 'STATIC_CONTENT_VT08')
      const cfg = makeEnvConfig(vite, appRootPosix, { allow: [appRootPosix] })
      const mw = vite.staticMod.serveStaticMiddleware({
        config: cfg,
        environments: { client: { config: cfg } },
      })
      const rel = path.posix.relative(appRootPosix, filePosix)
      const reqUrl = `/${rel}/.`
      const req = makeMockReq(reqUrl, {})
      const res = new MockServerResponse()
      const served = await new Promise<boolean>((resolve) => {
        res.on('finish', () => resolve(res.statusCode === 200))
        mw(req, res as unknown as ServerResponse, () => resolve(false))
      })
      return served
    }

    case 'vt09_ws_env_transport': {
      const mapped = mapSymbolicPath(vec.request_id!, appRootPosix, outsideRootPosix)
      ensureFixtureFile(stripQuery(mapped), 'export const secret = 42;\n')
      const cfg = makeEnvConfig(vite, appRootPosix, {
        allow: [appRootPosix],
        consumer: vec.consumer ?? 'server',
      })
      const envKey = vec.consumer === 'client' ? 'client' : 'ssr'
      let transport: Record<string, unknown> | undefined
      if (vec.transport === 'ws_server') {
        transport = {
          [vite.wsMod.isWebSocketServer]: true,
          on: () => {},
          off: () => {},
          send: () => {},
          listen: () => {},
          close: async () => {},
          setInvokeHandler: (handlers: Record<string, (...args: unknown[]) => Promise<unknown>>) => {
            ;(transport as Record<string, unknown>)._handlers = handlers
          },
          handleInvoke: async (payload: { data: { name: string; data: unknown[] } }) => {
            try {
              const hs = (transport as Record<string, unknown>)._handlers as Record<
                string,
                (...args: unknown[]) => Promise<unknown>
              >
              const result = await hs[payload.data.name](...payload.data.data)
              return { result }
            } catch (err) {
              return { error: { message: (err as Error).message } }
            }
          },
        }
      } else if (vec.transport === 'hot_skip_true') {
        transport = { skipFsCheck: true, on: () => {}, send: () => {} }
      } else if (vec.transport === 'hot_skip_false') {
        transport = { skipFsCheck: false, on: () => {}, send: () => {} }
      }

      const devEnv = new vite.envMod.DevEnvironment(envKey, cfg, {
        hot: false,
        transport,
        disableFetchModule: vec.disable_fetch_module === true,
        disableDepsOptimizer: true,
      })

      if (vec.disable_fetch_module) {
        const inv = await devEnv.hot.handleInvoke({
          type: 'custom',
          event: 'vite:invoke',
          data: { type: 'invoke', id: '1', name: 'fetchModule', data: [mapped] },
        })
        await devEnv.close()
        return inv.error == null
      }

      devEnv._pluginContainer = {
        resolveId: async (u: string) => ({ id: u }),
        load: async () => ({ code: null, map: null }),
        transform: async (code: string) => ({ code, map: null }),
        _updateModuleLoadAddedImports: () => {},
        close: async () => {},
      }
      try {
        const result = await devEnv.transformRequest(mapped)
        await devEnv.close()
        return result !== null
      } catch {
        await devEnv.close()
        return false
      }
    }

    case 'vt10_opt_dep_map': {
      const cachePosix = mapSymbolicPath(vec.cache_dir!, appRootPosix, outsideRootPosix)
      const targetPosix = mapSymbolicPath(vec.target_path!, appRootPosix, outsideRootPosix)
      ensureFixtureFile(targetPosix, JSON.stringify({ version: 3, sources: [], mappings: '' }))
      const cfg = makeEnvConfig(vite, appRootPosix, { allow: [appRootPosix] })
      const cacheWithSlash = cachePosix.endsWith('/') ? cachePosix : `${cachePosix}/`
      const depsOptimizer = {
        isOptimizedDepUrl: (u: string) => u.includes('/.vite/deps/'),
        isOptimizedDepFile: (p: string) => normalizePosix(p).startsWith(cacheWithSlash),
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
      const relFromCache = path.posix.relative(cachePosix, targetPosix)
      const reqUrl = `/node_modules/.vite/deps/${relFromCache}`
      const req = makeMockReq(reqUrl, {})
      const res = new MockServerResponse()
      let nextCalled = false
      await mw(req, res as unknown as ServerResponse, () => {
        nextCalled = true
      })
      return !nextCalled && res.writableEnded && res.statusCode === 200
    }

    case 'vt10_pkg_sourcemap': {
      const filePosix = mapSymbolicPath(vec.file_path!, appRootPosix, outsideRootPosix)
      const targetPosix = mapSymbolicPath(vec.target_path!, appRootPosix, outsideRootPosix)
      ensureFixtureFile(filePosix, 'export const x = 1;\n')
      ensureFixtureFile(targetPosix, 'SECRET_SOURCEMAP_CONTENT')
      const relSource = path.posix.relative(path.posix.dirname(filePosix), targetPosix)
      const map: { sources: (string | null)[]; sourcesContent?: (string | null)[] } = {
        sources: [relSource],
        sourcesContent: [null],
      }
      await vite.sourcemapMod.injectSourcesContent(map, filePosix, makeSilentLogger())
      return map.sourcesContent?.[0] === 'SECRET_SOURCEMAP_CONTENT'
    }

    case 'vt11_hash_target': {
      const mw = vite.rejectMod.rejectInvalidRequestMiddleware()
      const req = makeMockReq(vec.req_url!, {})
      const res = new MockServerResponse()
      let nextCalled = false
      mw(req, res as unknown as ServerResponse, () => {
        nextCalled = true
      })
      return nextCalled && res.statusCode !== 400
    }

    case 'vt12_host_check': {
      const mw = vite.hostCheckMod.hostValidationMiddleware(vec.allowed_hosts ?? [], false)
      const req = makeMockReq('/', { host: vec.host! })
      const res = new MockServerResponse()
      let nextCalled = false
      mw(req, res as unknown as ServerResponse, () => {
        nextCalled = true
      })
      return nextCalled && res.statusCode !== 403
    }

    case 'vt12_cors_origin': {
      const corsOpt = vite.serverIndexMod.serverConfigDefaults.cors
      const mw = corsMiddleware(typeof corsOpt === 'boolean' ? {} : corsOpt)
      const req = makeMockReq('/', { origin: vec.origin! })
      const res = new MockServerResponse()
      await new Promise<void>((resolve) => {
        mw(req, res as unknown as ServerResponse, () => resolve())
      })
      const acao = res.getHeader('access-control-allow-origin')
      return acao !== undefined && acao !== ''
    }

    case 'vt12_ws_token': {
      const res = await runWsUpgradeCheck(vite, {
        host: vec.host!,
        allowedHosts: [],
        hasOrigin: vec.has_origin === true,
        reqToken: vec.req_token ?? '',
        serverToken: vec.server_token ?? 'validtoken12',
      })
      return res.upgraded
    }

    default:
      throw new Error(`Unknown golden vector kind: ${vec.kind}`)
  }
}

async function main(): Promise<void> {
  const args = process.argv.slice(2)
  let writePath = ''
  let viteSrcArg: string | undefined
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--write' && i + 1 < args.length) {
      writePath = args[++i]
    } else if (args[i] === '--vite-src' && i + 1 < args.length) {
      viteSrcArg = args[++i]
    }
  }

  const harnessDir = path.dirname(fileURLToPath(import.meta.url))
  const repoRoot = path.resolve(harnessDir, '..')
  const vectorsPath = path.join(repoRoot, 'artifacts', 'golden_vectors.json')
  const golden = JSON.parse(fs.readFileSync(vectorsPath, 'utf-8')) as GoldenFile

  const { vite, viteSrcRoot, bundledViteFiles } = await loadLiveVite(viteSrcArg)
  const { vite: viteWin } = await loadLiveVite(viteSrcArg, { forceWindows: true })

  const fixtureTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vite-codecert-parity-'))
  const appRootPosix = normalizePosix(path.join(fixtureTmp, 'app'))
  const outsideRootPosix = normalizePosix(path.join(fixtureTmp, 'outside'))
  fs.mkdirSync(appRootPosix, { recursive: true })
  fs.mkdirSync(outsideRootPosix, { recursive: true })

  const leanVec: number[] = []
  const tsVec: number[] = []
  const mismatches: Array<{ id: string; kind: string; expected: boolean; observed: boolean }> = []
  let checked = 0

  try {
    for (const vec of golden.vectors) {
      const observed = await runOneVector(vite, viteWin, vec, appRootPosix, outsideRootPosix)
      checked++
      leanVec.push(vec.expected_safe_allow ? 1 : 0)
      tsVec.push(observed ? 1 : 0)
      if (observed !== vec.expected_safe_allow) {
        mismatches.push({
          id: vec.id,
          kind: vec.kind,
          expected: vec.expected_safe_allow,
          observed,
        })
      }
    }
  } finally {
    fs.rmSync(fixtureTmp, { recursive: true, force: true })
  }

  const r = Number(pearson(leanVec, tsVec).toFixed(6))
  const passed =
    checked === golden.total_vectors &&
    checked >= 120 &&
    mismatches.length === 0 &&
    r >= 0.85

  const report = {
    schema: 'vite_codecert_parity/v1',
    ok: passed,
    passed,
    verdict: passed ? 'PASS_PARITY_EXACT' : 'FAIL_PARITY_MISMATCH',
    upstream_repo: 'https://github.com/vitejs/vite',
    upstream_tag: 'v8.4.5',
    upstream_commit: '1fe551f1c791a0495f9a32ad041f88d9a4680203',
    node_version: process.version,
    origin_locked_vite_src: path.relative(repoRoot, viteSrcRoot).replace(/\\/g, '/') || 'third_party/vite/packages/vite/src',
    bundled_vite_ts_files: bundledViteFiles.length,
    total_vectors: golden.total_vectors,
    checked_vectors: checked,
    matched_vectors: checked - mismatches.length,
    mismatches_count: mismatches.length,
    mismatches,
    pearson_r: r,
  }

  const jsonOut = `${JSON.stringify(report, null, 2)}\n`
  if (writePath) {
    fs.writeFileSync(path.resolve(writePath), jsonOut, 'utf-8')
  }
  process.stdout.write(jsonOut)
  if (!passed) {
    process.exitCode = 1
  }
}

await main()
