import crypto from 'node:crypto'
import fs from 'node:fs'
import { builtinModules } from 'node:module'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import * as esbuild from 'esbuild'

const HARNESS_DIR = path.dirname(fileURLToPath(import.meta.url))
const HARNESS_NODE_MODULES = path.join(HARNESS_DIR, 'node_modules')
const HARNESS_PKG_URL = pathToFileURL(path.join(HARNESS_DIR, 'package.json')).href

const NODE_BUILTINS: ReadonlySet<string> = new Set([
  ...builtinModules,
  ...builtinModules.map((m) => `node:${m}`),
])

const INSTALLED_PACKAGES: ReadonlySet<string> = new Set([
  '@rollup/pluginutils',
  'connect',
  'convert-source-map',
  'cors',
  'es-module-lexer',
  'esbuild',
  'escape-html',
  'host-validation-middleware',
  'magic-string',
  'mlly',
  'mrmime',
  'obug',
  'parse5',
  'pathe',
  'picocolors',
  'picomatch',
  'sirv',
  'std-env',
  'ufo',
  'wasm-feature-detect',
  'ws',
])

const CUSTOM_SHIMS: Readonly<Record<string, string>> = {
  '#module-sync-enabled': 'module.exports = false;\n',
  'rolldown/filter':
    'module.exports = { exactRegex: (s) => new RegExp("^" + s.replace(/[.*+?^${}()|[\\]\\\\]/g, "\\\\$&") + "$"), prefixRegex: (s) => new RegExp("^" + s.replace(/[.*+?^${}()|[\\]\\\\]/g, "\\\\$&")) };\n',
  '@voidzero-dev/vite-task-client':
    'module.exports = { disableCache: () => {}, ignoreInput: () => {}, ignoreOutput: () => {}, getEnv: () => undefined };\n',
}

export interface LoadedViteModule<T = Record<string, unknown>> {
  mod: T
  viteSrcRoot: string
  bundledViteFiles: string[]
}

function isInsideDir(parentDir: string, candidatePath: string): boolean {
  const rel = path.relative(parentDir, candidatePath)
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel)
}

function rootPackageName(spec: string): string {
  if (spec.startsWith('@')) {
    const parts = spec.split('/')
    return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : spec
  }
  return spec.split('/')[0] ?? spec
}

export function resolveExpectedViteSrc(explicitDir?: string): string {
  const raw =
    explicitDir ??
    process.env.VITE_EXPECTED_SRC ??
    path.resolve(HARNESS_DIR, '..', 'third_party', 'vite', 'packages', 'vite', 'src')
  const resolved = fs.realpathSync(path.resolve(raw))
  const sentinel = path.join(resolved, 'node', 'server', 'middlewares', 'static.ts')
  if (!fs.existsSync(sentinel)) {
    throw new Error(`ORIGIN_LOCK_ERROR: missing expected Vite source sentinel at ${sentinel}`)
  }
  return resolved
}

function resolveViteRelativeFile(importerDir: string, spec: string): string | null {
  const base = path.resolve(importerDir, spec)
  const candidates = [
    base,
    `${base}.ts`,
    `${base}.mts`,
    `${base}.js`,
    path.join(base, 'index.ts'),
    path.join(base, 'index.js'),
  ]
  for (const cand of candidates) {
    if (fs.existsSync(cand) && fs.statSync(cand).isFile()) {
      return fs.realpathSync(cand)
    }
  }
  return null
}

function makeUnusedCjsProxy(pkgName: string): string {
  const safeName = JSON.stringify(pkgName)
  return `
const makeCallable = (label) => {
  const fn = function () { throw new Error("UNEXPECTED_STUB_CALL: " + label); };
  return new Proxy(fn, {
    get(_t, prop) {
      if (prop === '__esModule') return true;
      if (prop === 'default') return fn;
      if (prop === Symbol.toPrimitive) return () => label;
      if (prop === 'then') return undefined;
      return makeCallable(label + "." + String(prop));
    },
  });
};
module.exports = new Proxy({}, {
  get(_t, prop) {
    if (prop === '__esModule') return false;
    if (prop === 'default') return makeCallable(${safeName} + ".default");
    if (prop === 'then') return undefined;
    return makeCallable(${safeName} + "." + String(prop));
  },
});
`
}

function createOriginLockPlugin(
  expectedViteSrc: string,
  expectedVitePkgJson: string,
  bundledViteFiles: Set<string>,
): esbuild.Plugin {
  const isAllowedOriginFile = (p: string): boolean =>
    isInsideDir(expectedViteSrc, p) || p === expectedVitePkgJson

  return {
    name: 'vite-codecert-origin-lock',
    setup(build) {
      build.onResolve({ filter: /^#dep-types\// }, (args) => ({
        path: args.path,
        namespace: 'vite-empty-type-shim',
      }))
      build.onResolve({ filter: /^#types\// }, (args) => ({
        path: args.path,
        namespace: 'vite-empty-type-shim',
      }))
      build.onLoad({ filter: /.*/, namespace: 'vite-empty-type-shim' }, () => ({
        contents: 'export {};\n',
        loader: 'js',
      }))

      build.onResolve({ filter: /^\./ }, (args) => {
        if (!args.importer) return null
        const importerReal = fs.existsSync(args.importer)
          ? fs.realpathSync(args.importer)
          : args.importer
        if (!isAllowedOriginFile(importerReal) && importerReal !== expectedViteSrc) {
          return null
        }
        const resolved = resolveViteRelativeFile(path.dirname(importerReal), args.path)
        if (!resolved) {
          return {
            errors: [
              {
                text: `ORIGIN_LOCK_ERROR: unresolved relative import '${args.path}' from '${importerReal}'`,
              },
            ],
          }
        }
        if (!isAllowedOriginFile(resolved)) {
          return {
            errors: [
              {
                text: `ORIGIN_LOCK_ERROR: resolved '${resolved}' escapes expected Vite root '${expectedViteSrc}'`,
              },
            ],
          }
        }
        bundledViteFiles.add(resolved)
        if (resolved === expectedVitePkgJson) {
          return { path: resolved, namespace: 'vite-pkg-json' }
        }
        return { path: resolved }
      })

      build.onLoad({ filter: /.*/, namespace: 'vite-pkg-json' }, (args) => {
        const raw = fs.readFileSync(args.path, 'utf-8')
        const parsed = JSON.parse(raw) as Record<string, unknown>
        return {
          contents: `export const version = ${JSON.stringify(parsed.version)};\nexport default ${raw};\n`,
          loader: 'js',
        }
      })

      build.onResolve({ filter: /^[^./]/ }, (args) => {
        if (NODE_BUILTINS.has(args.path)) {
          return { path: args.path, external: true }
        }
        if (args.path === 'vite/module-runner') {
          const mrPath = fs.realpathSync(path.join(expectedViteSrc, 'module-runner', 'index.ts'))
          bundledViteFiles.add(mrPath)
          return { path: mrPath }
        }
        if (path.isAbsolute(args.path) && isAllowedOriginFile(args.path)) {
          const real = fs.realpathSync(args.path)
          bundledViteFiles.add(real)
          return { path: real }
        }
        if (Object.prototype.hasOwnProperty.call(CUSTOM_SHIMS, args.path)) {
          return { path: args.path, namespace: 'vite-unused-ext-shim' }
        }
        const rootPkg = rootPackageName(args.path)
        if (INSTALLED_PACKAGES.has(rootPkg) || (args.importer !== '' && !isAllowedOriginFile(args.importer))) {
          return null
        }
        return { path: args.path, namespace: 'vite-unused-ext-shim' }
      })

      build.onLoad({ filter: /.*/, namespace: 'vite-unused-ext-shim' }, (args) => {
        const contents = CUSTOM_SHIMS[args.path] ?? makeUnusedCjsProxy(args.path)
        return { contents, loader: 'js' }
      })

      // Apply Vite v8.4.5's exact upstream `patches/sirv@3.0.2.patch` (adds `opts.shouldServe(abs)`)
      // in-memory without mutating `third_party/vite` or `harness/node_modules`.
      build.onLoad({ filter: /[/\\]sirv[/\\]build\.m?js$/ }, (args) => {
        let src = fs.readFileSync(args.path, 'utf-8')
        const checks: Array<[string, string]> = [
          [
            'function viaLocal(dir, isEtag, uri, extns) {',
            'function viaLocal(dir, isEtag, uri, extns, shouldServe) {',
          ],
          [
            'if (stats.isDirectory()) continue;',
            'if (stats.isDirectory()) continue;\n\t\t\tif (shouldServe && !shouldServe(abs)) continue;',
          ],
          [
            'let lookup = opts.dev ? viaLocal.bind(0, dir + sep, isEtag) : viaCache.bind(0, FILES);',
            'let lookup = opts.dev ? viaLocal.bind(0, dir.endsWith(sep) ? dir : dir + sep, isEtag) : viaCache.bind(0, FILES);',
          ],
          [
            'let data = lookup(pathname, extns) || isSPA && !isMatch(pathname, ignores) && lookup(fallback, extns);',
            'let data = lookup(pathname, extns, opts.shouldServe) || isSPA && !isMatch(pathname, ignores) && lookup(fallback, extns, opts.shouldServe);',
          ],
        ]
        for (const [needle, repl] of checks) {
          if (!src.includes(needle)) {
            throw new Error(`SIRV_PATCH_ANCHOR_MISSING: ${needle}`)
          }
          src = src.replace(needle, repl)
        }
        return { contents: src, loader: 'js' }
      })
    },
  }
}

export async function loadViteModulesBundle<T = Record<string, unknown>>(
  namedEntries: Readonly<Record<string, string>>,
  explicitViteSrc?: string,
  options?: { forceWindows?: boolean },
): Promise<LoadedViteModule<T>> {
  const expectedViteSrc = resolveExpectedViteSrc(explicitViteSrc)
  const expectedVitePkgJson = fs.realpathSync(path.resolve(expectedViteSrc, '..', 'package.json'))
  const isAllowedOriginFile = (p: string): boolean =>
    isInsideDir(expectedViteSrc, p) || p === expectedVitePkgJson

  const imports: string[] = []
  const exportsList: string[] = []
  let idx = 0
  for (const [alias, relPosix] of Object.entries(namedEntries)) {
    const abs = fs.realpathSync(path.resolve(expectedViteSrc, relPosix))
    if (!isInsideDir(expectedViteSrc, abs)) {
      throw new Error(`ORIGIN_LOCK_ERROR: entry ${abs} escapes ${expectedViteSrc}`)
    }
    const varName = `__m${idx++}`
    imports.push(`import * as ${varName} from ${JSON.stringify(abs)};`)
    exportsList.push(`export const ${alias} = ${varName};`)
  }

  const bundledViteFiles = new Set<string>()
  const result = await esbuild.build({
    stdin: {
      contents: `${imports.join('\n')}\n${exportsList.join('\n')}\n`,
      resolveDir: expectedViteSrc,
      loader: 'ts',
    },
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node24',
    write: false,
    logLevel: 'silent',
    define: options?.forceWindows ? { 'process.platform': '"win32"' } : undefined,
    nodePaths: [HARNESS_NODE_MODULES],
    banner: {
      js: `import { createRequire as __vcCreateRequire } from 'node:module';\nconst require = __vcCreateRequire(${JSON.stringify(HARNESS_PKG_URL)});\n`,
    },
    plugins: [createOriginLockPlugin(expectedViteSrc, expectedVitePkgJson, bundledViteFiles)],
  })

  if (result.outputFiles.length !== 1) {
    throw new Error(`ESBUILD_BUNDLE_ERROR: expected 1 output file, got ${result.outputFiles.length}`)
  }
  for (const f of bundledViteFiles) {
    if (!isAllowedOriginFile(f)) {
      throw new Error(`ORIGIN_LOCK_ERROR: bundled file ${f} escaped ${expectedViteSrc}`)
    }
  }
  const code = result.outputFiles[0].text
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vite-codecert-esm-'))
  try {
    const nodeDir = path.join(tmpDir, 'dist', 'node')
    const clientDir = path.join(tmpDir, 'dist', 'client')
    fs.mkdirSync(nodeDir, { recursive: true })
    fs.mkdirSync(clientDir, { recursive: true })
    fs.writeFileSync(path.join(clientDir, 'client.mjs'), '// ephemeral sentinel for testCaseInsensitiveFS\n', 'utf-8')
    const bundlePath = path.join(nodeDir, `bundle_${crypto.randomBytes(6).toString('hex')}.mjs`)
    fs.writeFileSync(bundlePath, code, 'utf-8')
    const mod = (await import(pathToFileURL(bundlePath).href)) as T
    return {
      mod,
      viteSrcRoot: expectedViteSrc,
      bundledViteFiles: [...bundledViteFiles].sort(),
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
}
