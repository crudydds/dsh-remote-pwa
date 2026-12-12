#!/usr/bin/env node
/**
 * Build the dsh-link phone web app into `dist/`.
 *
 * The site is plain static ESM: no bundler is used because the workspace cannot add
 * one (the lockfile belongs to T0). Instead:
 *
 *   1. `tsc` compiles `src/**` to `dist/*.js` (one module per file, imports preserved);
 *   2. `public/**` (HTML, CSS, manifest, icon) is copied verbatim;
 *   3. the `@dsh-link/shared` ESM build and the `zod` ESM tree it imports are copied to
 *      `dist/vendor/`, and bare specifiers (`@dsh-link/shared`, `zod`) are rewritten to
 *      relative paths so the browser can load them natively;
 *   4. a self-check fails the build when a page contains inline script/style/handlers
 *      (T4 serves these files with `script-src 'self'`, no `unsafe-inline`).
 */
import { spawnSync } from 'node:child_process'
import { cp, mkdir, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

const packageRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const repoRoot = resolve(packageRoot, '..', '..')
const distRoot = join(packageRoot, 'dist')
const publicRoot = join(packageRoot, 'public')
const sharedPackageRoot = join(repoRoot, 'packages', 'shared')
const sharedDistRoot = join(sharedPackageRoot, 'dist')

const webRequire = createRequire(join(packageRoot, 'package.json'))
const sharedRequire = createRequire(join(sharedPackageRoot, 'package.json'))

const INLINE_SCRIPT = /<script(?![^>]*\bsrc=)/i
const INLINE_STYLE = /<style\b/i
const INLINE_EVENT_HANDLER = /\son[a-z]+\s*=/i
const INLINE_STYLE_ATTRIBUTE = /\sstyle\s*=/i
const JAVASCRIPT_URL = /javascript:/i
const ASSET_REFERENCE = /(?:src|href)="([^"#]+)"/gi

function tscEntry(requirer) {
  return join(dirname(requirer.resolve('typescript')), 'tsc.js')
}

function runTsc(requirer, projectPath) {
  const result = spawnSync(process.execPath, [tscEntry(requirer), '-p', projectPath], {
    stdio: 'inherit',
    cwd: dirname(projectPath),
  })
  if (result.status !== 0) {
    throw new Error(`tsc 编译失败：${projectPath}（退出码 ${String(result.status)}）`)
  }
}

async function pathExists(path) {
  try {
    await stat(path)
    return true
  } catch {
    return false
  }
}

async function listFiles(root) {
  const entries = await readdir(root, { recursive: true, withFileTypes: true })
  return entries
    .filter((entry) => entry.isFile())
    .map((entry) => join(entry.parentPath, entry.name))
}

function toPosix(path) {
  return path.split(sep).join('/')
}

function relativeImport(fromFile, targetFile) {
  const value = toPosix(relative(dirname(fromFile), targetFile))
  return value.startsWith('.') ? value : `./${value}`
}

function replaceQuotedSpecifier(source, specifier, replacement) {
  const pattern = new RegExp(`(['"])${specifier.replaceAll('/', '\\/')}\\1`, 'g')
  return source.replace(pattern, `$1${replacement}$1`)
}

/** Copy every browser-loadable `.js` file and rewrite the given bare specifiers. */
async function copyModuleTree(sourceRoot, destRoot, rewrite) {
  const files = (await listFiles(sourceRoot)).filter((file) => {
    if (!file.endsWith('.js')) return false
    // Never ship sources or nested dependency trees: only browser-loadable ESM.
    const parts = relative(sourceRoot, file).split(sep)
    return !parts.includes('src') && !parts.includes('node_modules')
  })
  for (const file of files) {
    const dest = join(destRoot, relative(sourceRoot, file))
    await mkdir(dirname(dest), { recursive: true })
    const source = await readFile(file, 'utf8')
    await writeFile(dest, rewrite ? rewrite(source, dest) : source)
  }
  return files.length
}

async function copyAppModuleSpecifiers() {
  const entries = await readdir(distRoot, { withFileTypes: true })
  let count = 0
  for (const entry of entries) {
    if (!entry.isFile() || !entry.name.endsWith('.js')) continue
    const file = join(distRoot, entry.name)
    const source = await readFile(file, 'utf8')
    const rewritten = replaceQuotedSpecifier(source, '@dsh-link/shared', './vendor/shared/index.js')
    if (rewritten !== source) await writeFile(file, rewritten)
    count += 1
  }
  return count
}

async function selfCheck() {
  const problems = []
  const htmlFiles = (await readdir(distRoot)).filter((name) => name.endsWith('.html'))
  for (const name of htmlFiles) {
    const html = await readFile(join(distRoot, name), 'utf8')
    if (INLINE_SCRIPT.test(html)) problems.push(`${name}: 存在内联 <script>`)
    if (INLINE_STYLE.test(html)) problems.push(`${name}: 存在内联 <style>`)
    if (INLINE_EVENT_HANDLER.test(html)) problems.push(`${name}: 存在内联事件处理属性`)
    if (INLINE_STYLE_ATTRIBUTE.test(html)) problems.push(`${name}: 存在内联 style 属性`)
    if (JAVASCRIPT_URL.test(html)) problems.push(`${name}: 存在 javascript: URL`)
    for (const match of html.matchAll(ASSET_REFERENCE)) {
      const reference = match[1]
      if (/^[a-z]+:/i.test(reference) || reference.startsWith('//')) continue
      if (!(await pathExists(join(distRoot, reference)))) {
        problems.push(`${name}: 引用了不存在的文件 ${reference}`)
      }
    }
  }
  const expected = ['index.html', 'bind.html', 'hosts.html', 'host.html', 'style.css', 'api.js']
  for (const name of expected) {
    if (!(await pathExists(join(distRoot, name)))) problems.push(`缺少产物 ${name}`)
  }
  if (problems.length > 0) {
    throw new Error(`构建自检失败：\n- ${problems.join('\n- ')}`)
  }
  return htmlFiles.length
}

async function directorySize(root) {
  const files = await listFiles(root)
  let total = 0
  for (const file of files) total += (await stat(file)).size
  return total
}

async function main() {
  let sharedRebuilt = false
  if (!(await pathExists(join(sharedDistRoot, 'index.js')))) {
    console.log('[web] @dsh-link/shared/dist 缺失，先编译 shared…')
    runTsc(sharedRequire, join(sharedPackageRoot, 'tsconfig.build.json'))
    sharedRebuilt = true
  }

  await rm(distRoot, { recursive: true, force: true })
  await mkdir(distRoot, { recursive: true })

  runTsc(webRequire, join(packageRoot, 'tsconfig.build.json'))

  for (const entry of await readdir(publicRoot, { withFileTypes: true })) {
    await cp(join(publicRoot, entry.name), join(distRoot, entry.name), {
      recursive: entry.isDirectory(),
    })
  }

  // `require.resolve('zod')` lands on `<pkg>/index.cjs`; `dirname` is the package root.
  const zodRoot = dirname(sharedRequire.resolve('zod'))

  const zodEntryDest = join(distRoot, 'vendor', 'zod', 'index.js')
  const sharedDir = join(distRoot, 'vendor', 'shared')

  const zodCount = await copyModuleTree(zodRoot, join(distRoot, 'vendor', 'zod'))
  const sharedCount = await copyModuleTree(sharedDistRoot, sharedDir, (source, dest) =>
    replaceQuotedSpecifier(source, 'zod', relativeImport(dest, zodEntryDest)),
  )
  const appModuleCount = await copyAppModuleSpecifiers()
  const pageCount = await selfCheck()
  const size = await directorySize(distRoot)

  console.log(
    [
      `[web] shared: ${sharedRebuilt ? '重新编译' : '复用 packages/shared/dist'}`,
      `[web] 应用模块: ${appModuleCount} 个`,
      `[web] vendor: shared ${sharedCount} 个文件 / zod ${zodCount} 个文件`,
      `[web] 页面: ${pageCount} 个（内联脚本 0 / 内联样式 0 / 内联事件 0）`,
      `[web] dist 体积: ${(size / 1024 / 1024).toFixed(2)} MiB`,
    ].join('\n'),
  )
}

await main()
