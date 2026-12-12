/**
 * Build `packages/server/dist` for deployment.
 *
 * `tsc` only emits JavaScript, but the migration runner reads the numbered `.sql`
 * files that sit next to it (`src/db/migrations/*.sql`). Without this copy step
 * `node dist/main.js` boots and `/v1/healthz` answers, yet every database-backed
 * route fails with `relation "invites" does not exist` — the exact failure the
 * first T8 e2e run hit. The copy keeps `dist` self-contained for the Docker image
 * (docs/TASKS.md T9) without changing the runtime loader.
 */
import { execFileSync } from 'node:child_process'
import { cpSync, mkdirSync, readdirSync, rmSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const packageDir = join(here, '..')
const outDir = join(packageDir, 'dist')
const migrationsSrc = join(packageDir, 'src', 'db', 'migrations')
const migrationsOut = join(outDir, 'db', 'migrations')

const tsc = join(packageDir, '..', '..', 'node_modules', 'typescript', 'bin', 'tsc')
execFileSync(
  process.execPath,
  [
    tsc,
    '--noEmit', 'false',
    '--outDir', outDir,
    '--rootDir', join(packageDir, 'src'),
    ...['--types', 'node', '--target', 'ES2023', '--lib', 'ES2023',
      '--module', 'NodeNext', '--moduleResolution', 'NodeNext',
      '--moduleDetection', 'force', '--strict', '--noImplicitOverride',
      '--noFallthroughCasesInSwitch', '--verbatimModuleSyntax',
      '--isolatedModules', '--esModuleInterop', '--skipLibCheck'],
    join(packageDir, 'src', 'main.ts'),
  ],
  // `--types node` resolves from the package directory, which also has to be the
  // cwd for `tsc` to find `packages/server/node_modules/@types/node`.
  { stdio: 'inherit', cwd: packageDir },
)

// The same directory also holds the compiled `index.js`, so only stale `.sql`
// files are removed: the runner applies every `.sql` it finds, so a migration
// deleted from source must disappear from the artifact.
mkdirSync(migrationsOut, { recursive: true })
const wanted = new Set(readdirSync(migrationsSrc).filter((file) => file.endsWith('.sql')))
for (const file of readdirSync(migrationsOut)) {
  if (file.endsWith('.sql') && !wanted.has(file)) rmSync(join(migrationsOut, file))
}
let copied = 0
for (const file of wanted) {
  cpSync(join(migrationsSrc, file), join(migrationsOut, file))
  copied += 1
}
if (copied === 0) throw new Error('no .sql migrations were copied into dist')
process.stdout.write(`[build-dist] copied ${String(copied)} migrations into ${migrationsOut}\n`)
