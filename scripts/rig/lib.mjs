// Shared rig paths and defaults. Everything lives outside the repository under $DSH_RIG.
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

export const RIG = process.env.DSH_RIG ?? '/tmp/dsh-rig'
export const REPO_RIG = dirname(fileURLToPath(import.meta.url))
export const NODE_VERSION = '24.24.0'
export const DSH_VERSION = '0.3.0-alpha.1'
export const ARCH = process.arch === 'arm64' ? 'arm64' : 'x64'
export const NODE_DIR = join(RIG, `node-v${NODE_VERSION}-darwin-${ARCH}`)
export const NODE_BIN = join(NODE_DIR, 'bin')
export const DSH_DIR = join(RIG, 'dsh')
export const DSH_HOME = join(RIG, 'home')
export const PROFILE_DIR = join(DSH_HOME, 'profiles', 'web')
export const LOGS = join(RIG, 'logs')
export const CERTS = join(RIG, 'certs')
export const OVERLAY = join(RIG, 'spike-overlay.yml')
export const DSH_BIN = join(DSH_DIR, 'node_modules', '.bin', 'dsh')
export const PORT = Number(process.env.SPIKE_PORT ?? 39080)
export const NEW_PORT = PORT + 1
export const CONTROL_PORT = PORT + 10
export const NPM_CACHE = join(RIG, 'npm-cache')
export const REGISTRY = process.env.npm_config_registry ?? 'https://registry.npmmirror.com'

/** Environment for every rig child process: rig Node first, isolated npm cache, temporary DSH_HOME. */
export function rigEnv(extra = {}) {
  const env = {
    ...process.env,
    PATH: `${NODE_BIN}:${process.env.PATH}`,
    npm_config_cache: NPM_CACHE,
    npm_config_registry: REGISTRY,
    npm_config_update_notifier: 'false',
    DSH_HOME,
    DSH_TELEMETRY_DISABLED: '1',
    ...extra,
  }
  delete env.DSH_PROFILE
  delete env.DSH_PROFILE_DIR
  return env
}

export function nodeVersion() {
  return execFileSync(join(NODE_BIN, 'node'), ['-v'], { encoding: 'utf8' }).trim()
}

export function ensureDirs() {
  for (const dir of [RIG, LOGS, CERTS, DSH_HOME, join(RIG, 'dl')]) mkdirSync(dir, { recursive: true })
}
