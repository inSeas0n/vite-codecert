import { EventEmitter } from 'node:events'
import fs from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import path from 'node:path'
import picomatch from 'picomatch'
import { loadViteModulesBundle } from './loader.ts'

export interface ViteBundleExports {
  staticMod: {
    isFileLoadingAllowed: (envCfg: Record<string, unknown>, filePath: string) => boolean
    checkLoadingAccess: (env: Record<string, unknown>, p: string) => 'allowed' | 'denied' | 'fallback'
    looksLikeWindowsShortNamePath: (filePath: string) => boolean
    serveStaticMiddleware: (server: Record<string, unknown>) => (req: IncomingMessage, res: ServerResponse, next: (err?: unknown) => void) => void
  }
  transformMod: {
    isServerAccessDeniedForTransform: (env: Record<string, unknown>, id: string) => boolean
    transformMiddleware: (server: Record<string, unknown>) => (req: IncomingMessage, res: ServerResponse, next: (err?: unknown) => void) => Promise<unknown>
  }
  transformReqMod: {
    ERR_DENIED_ID: string
    transformRequest: (env: Record<string, unknown>, url: string, options: { skipFsCheck: boolean }) => Promise<{ code: string } | null>
  }
  rejectMod: {
    rejectInvalidRequestMiddleware: () => (req: IncomingMessage, res: ServerResponse, next: (err?: unknown) => void) => void
  }
  hostCheckMod: {
    hostValidationMiddleware: (allowedHosts: string[], isPreview: boolean) => (req: IncomingMessage, res: ServerResponse, next: (err?: unknown) => void) => void
    getAdditionalAllowedHosts: (serverOpts: Record<string, unknown>, previewOpts: Record<string, unknown>) => string[]
  }
  indexHtmlMod: {
    indexHtmlMiddleware: (root: string, server: Record<string, unknown>) => (req: IncomingMessage, res: ServerResponse, next: (err?: unknown) => void) => Promise<unknown>
  }
  sourcemapMod: {
    getNodeModulesPackageRoot: (filePath: string) => string | undefined
    injectSourcesContent: (map: { sources: (string | null)[]; sourcesContent?: (string | null)[]; sourceRoot?: string }, file: string, logger: Record<string, unknown>) => Promise<void>
    extractSourcemapFromFile: (code: string, filePath: string, logger: Record<string, unknown>) => { code: string; map: Record<string, unknown> } | undefined
  }
  wsMod: {
    createWebSocketServer: (server: unknown, config: Record<string, unknown>) => {
      on: (event: string, fn: (...args: unknown[]) => void) => void
      close: () => Promise<void>
      clients: Set<unknown>
    }
    isWebSocketServer: symbol
    HMR_HEADER: string
  }
  envMod: {
    DevEnvironment: new (name: string, config: Record<string, unknown>, context: Record<string, unknown>) => {
      name: string
      config: Record<string, unknown>
      safeModulePaths: Set<string> & { addId: (id: string) => void }
      _skipFsCheck: boolean
      _closing: boolean
      _pendingRequests: Map<string, unknown>
      _pluginContainer: Record<string, unknown> | undefined
      moduleGraph: Record<string, unknown>
      hot: {
        handleInvoke: (payload: { type: 'custom'; event: string; data: { type: 'invoke'; id: string; name: string; data: unknown[] } }) => Promise<{ result?: unknown; error?: { message?: string } }>
      }
      transformRequest: (url: string) => Promise<{ code: string } | null>
      close: () => Promise<void>
    }
  }
  importAnalysisMod: {
    importAnalysisPlugin: (config: Record<string, unknown>) => {
      transform: (this: Record<string, unknown>, source: string, importer: string) => Promise<unknown>
    }
  }
  safeModulePathsMod: {
    SafeModulePaths: new () => Set<string> & { addId: (id: string) => void }
  }
  constantsMod: {
    defaultAllowedOrigins: RegExp
  }
  serverIndexMod: {
    serverConfigDefaults: {
      cors: boolean | { origin?: RegExp | string | boolean }
    }
  }
}

export async function loadLiveVite(
  viteSrc?: string,
  options?: { forceWindows?: boolean },
): Promise<{
  vite: ViteBundleExports
  viteSrcRoot: string
  bundledViteFiles: string[]
}> {
  const res = await loadViteModulesBundle<ViteBundleExports>(
    {
      staticMod: 'node/server/middlewares/static.ts',
      transformMod: 'node/server/middlewares/transform.ts',
      transformReqMod: 'node/server/transformRequest.ts',
      rejectMod: 'node/server/middlewares/rejectInvalidRequest.ts',
      hostCheckMod: 'node/server/middlewares/hostCheck.ts',
      indexHtmlMod: 'node/server/middlewares/indexHtml.ts',
      sourcemapMod: 'node/server/sourcemap.ts',
      wsMod: 'node/server/ws.ts',
      envMod: 'node/server/environment.ts',
      importAnalysisMod: 'node/plugins/importAnalysis.ts',
      safeModulePathsMod: 'node/server/safeModulePaths.ts',
      constantsMod: 'node/constants.ts',
      serverIndexMod: 'node/server/index.ts',
    },
    viteSrc,
    options,
  )
  return {
    vite: res.mod,
    viteSrcRoot: res.viteSrcRoot,
    bundledViteFiles: res.bundledViteFiles,
  }
}

export function normalizePosix(p: string): string {
  return p.replace(/\\/g, '/')
}

export function makeSilentLogger(): Record<string, (...args: unknown[]) => void> {
  return {
    info: () => {},
    warn: () => {},
    warnOnce: () => {},
    error: () => {},
    clearScreen: () => {},
    hasErrorLogged: () => false,
  }
}

export function makeFsDenyGlob(patterns: string[]): (p: string) => boolean {
  const expanded = patterns.map((pat) => (pat.includes('/') ? pat : `**/${pat}`))
  return picomatch(expanded, { matchBase: false, nocase: true, dot: true })
}

export const DEFAULT_DENY_PATTERNS: string[] = [
  '.env',
  '.env.*',
  '*.{crt,pem,key,p12,pfx,cer,der}',
  '.npmrc',
  '.yarnrc.yml',
  '**/.git/**',
]

export function makeEnvConfig(
  vite: ViteBundleExports,
  rootPosix: string,
  opts?: {
    strict?: boolean | 'extended'
    allow?: string[]
    deny?: string[]
    consumer?: 'client' | 'server'
    allowedHosts?: string[] | true
    webSocketToken?: string
    skipWebSocketTokenCheck?: boolean
  },
): Record<string, unknown> {
  const safePaths = new vite.safeModulePathsMod.SafeModulePaths()
  const deny = opts?.deny ?? DEFAULT_DENY_PATTERNS
  const allow = opts?.allow ?? [rootPosix]
  const fsDenyGlob = makeFsDenyGlob(deny)
  const logger = makeSilentLogger()
  const baseCfg: Record<string, unknown> = {
    root: rootPosix,
    base: '/',
    decodedBase: '/',
    publicDir: '',
    command: 'serve',
    consumer: opts?.consumer ?? 'client',
    isBundled: false,
    env: {},
    define: {},
    packageCache: new Map(),
    plugins: [],
    logger,
    legacy: {
      skipWebSocketTokenCheck: opts?.skipWebSocketTokenCheck ?? false,
      inconsistentCjsInterop: false,
    },
    experimental: {
      hmrPartialAccept: false,
      bundledDev: false,
    },
    assetsInclude: () => false,
    resolve: {
      alias: [],
      builtins: [],
    },
    optimizeDeps: {
      noDiscovery: true,
    },
    dev: {
      recoverable: false,
      preTransformRequests: false,
      moduleRunnerTransform: false,
    },
    json: {
      stringify: false,
      namedExports: true,
    },
    webSocketToken: opts?.webSocketToken ?? 'validtoken12',
    server: {
      port: 5173,
      headers: {},
      hmr: true,
      ws: true,
      allowedHosts: opts?.allowedHosts ?? [],
      preTransformRequests: false,
      sourcemapIgnoreList: () => false,
      fs: {
        strict: opts?.strict ?? true,
        allow,
        deny,
      },
    },
    preview: {
      headers: {},
    },
    fsDenyGlob,
    safeModulePaths: safePaths,
  }
  baseCfg.environments = {
    client: { ...baseCfg, consumer: 'client', safeModulePaths: safePaths },
    ssr: { ...baseCfg, consumer: 'server', safeModulePaths: new vite.safeModulePathsMod.SafeModulePaths() },
  }
  return baseCfg
}

export class MockServerResponse extends EventEmitter {
  statusCode = 200
  statusMessage = 'OK'
  writableEnded = false
  headersSent = false
  headers: Record<string, string | string[] | number> = {}
  bodyChunks: Buffer[] = []

  setHeader(name: string, value: string | string[] | number): this {
    this.headers[name.toLowerCase()] = value
    return this
  }

  getHeader(name: string): string | string[] | number | undefined {
    return this.headers[name.toLowerCase()]
  }

  appendHeader(name: string, value: string): this {
    this.headers[name.toLowerCase()] = value
    return this
  }

  writeHead(code: number, headers?: Record<string, string | string[] | number>): this {
    this.statusCode = code
    if (headers) {
      for (const [k, v] of Object.entries(headers)) {
        this.setHeader(k, v)
      }
    }
    this.headersSent = true
    return this
  }

  write(chunk: string | Buffer): boolean {
    this.bodyChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf-8'))
    return true
  }

  end(chunk?: string | Buffer): this {
    if (chunk !== undefined) {
      this.write(chunk)
    }
    this.writableEnded = true
    this.headersSent = true
    this.emit('finish')
    return this
  }

  bodyText(): string {
    return Buffer.concat(this.bodyChunks).toString('utf-8')
  }
}

export function makeMockReq(
  url: string,
  headers?: Record<string, string>,
  method = 'GET',
): IncomingMessage {
  const lowered: Record<string, string> = {}
  if (headers) {
    for (const [k, v] of Object.entries(headers)) {
      lowered[k.toLowerCase()] = v
    }
  }
  const req = new EventEmitter() as unknown as IncomingMessage
  req.url = url
  ;(req as unknown as { originalUrl: string }).originalUrl = url
  req.method = method
  req.headers = lowered
  return req
}

export class MockUpgradeSocket extends EventEmitter {
  readable = true
  writable = true
  destroyed = false
  written = ''

  setTimeout(_ms: number): this {
    return this
  }
  setNoDelay(_flag: boolean): this {
    return this
  }
  setKeepAlive(_flag: boolean): this {
    return this
  }
  pause(): this {
    return this
  }
  resume(): this {
    return this
  }
  cork(): void {}
  uncork(): void {}
  write(chunk: string | Buffer): boolean {
    this.written += Buffer.isBuffer(chunk) ? chunk.toString('utf-8') : chunk
    return true
  }
  end(chunk?: string | Buffer): this {
    if (chunk !== undefined) {
      this.write(chunk)
    }
    this.writable = false
    return this
  }
  destroy(): this {
    if (!this.destroyed) {
      this.destroyed = true
      this.writable = false
      this.readable = false
      this.emit('close')
    }
    return this
  }
}

export function ensureFixtureFile(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true })
  fs.writeFileSync(filePath, content, 'utf-8')
}

export function runWsUpgradeCheck(
  vite: ViteBundleExports,
  opts: {
    host: string
    allowedHosts: string[]
    hasOrigin: boolean
    reqToken: string
    serverToken: string
    protocol?: string
  },
): Promise<{ upgraded: boolean; responseHead: string }> {
  return new Promise((resolve) => {
    const mockHttpServer = new EventEmitter()
    const cfg = makeEnvConfig(vite, '/app', {
      allowedHosts: opts.allowedHosts,
      webSocketToken: opts.serverToken,
    })
    const wsServer = vite.wsMod.createWebSocketServer(mockHttpServer, cfg)
    let connected = false
    wsServer.on('connection', () => {
      connected = true
    })

    const headers: Record<string, string> = {
      host: opts.host,
      upgrade: 'websocket',
      connection: 'Upgrade',
      'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==',
      'sec-websocket-version': '13',
      'sec-websocket-protocol': opts.protocol ?? vite.wsMod.HMR_HEADER,
    }
    if (opts.hasOrigin) {
      headers.origin = 'https://attacker.example'
    }
    const url = opts.reqToken ? `/?token=${encodeURIComponent(opts.reqToken)}` : '/'
    const req = makeMockReq(url, headers, 'GET')
    const sock = new MockUpgradeSocket()

    mockHttpServer.emit('upgrade', req, sock, Buffer.alloc(0))
    setTimeout(() => {
      const upgraded = connected || sock.written.includes('101 Switching Protocols')
      wsServer
        .close()
        .catch(() => {})
        .finally(() => {
          resolve({ upgraded, responseHead: sock.written.slice(0, 120) })
        })
    }, 15)
  })
}
