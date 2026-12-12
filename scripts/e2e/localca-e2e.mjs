#!/usr/bin/env node
/**
 * §15 end-to-end proof: the phone's **real trust path** is a local private CA.
 *
 * Contract: docs/CONTRACTS.md §15 — the host is reached at
 * `https://[<ipv6>]:<port>/`, its leaf carries an **IP SAN** and is signed by a CA
 * that lives on the host (`$DSH_HOME/dsh-link/{ca.pem,ca-key.pem}`). The server
 * never writes DNS (`DNS_PROVIDER=none`) and hands the CA certificate to a phone
 * that is bound to the host.
 *
 * Topology (throwaway directory under /tmp, never `~/.dsh`):
 *
 *   localca-e2e.mjs ── HTTPS ──> TLS terminator (self-signed, in-process) ── HTTP ──> registration
 *        │                                                                            server (PGlite,
 *        │                                                                            DNS_PROVIDER=none)
 *        └── HTTP/HTTPS ──> DSH 0.2.3-alpha.4 (rig Node, temp DSH_HOME, dsh-link plugin,
 *                           certMode: local-ca)
 *
 * What is proven, in order:
 *   1. the plugin creates `ca.pem`/`ca-key.pem` (0600) and `cert.pem`/`key.pem`;
 *   2. the leaf's SAN has the current IPv6, `::1` and the FQDN, `serverAuth`, 90 days;
 *   3. a real TLS handshake verifies with **only** `ca.pem`, and fails without it;
 *   4. a bound phone downloads `GET /v1/hosts/{id}/ca.pem` byte-for-byte; an
 *      unbound device gets 404;
 *   5. `GET /v1/devices/me/hosts` carries `ipv6` + `hasCa`;
 *   6. `PUT /v1/hosts/{id}/address` reports the new address (and
 *      `GET /v1/hosts/{id}/status` returns it);
 *   7. `DNS_PROVIDER=none` reports `dnsUpdatedAt: null` and writes no DNS;
 *   8. an **address change** re-signs `cert.pem` with the new IPv6 as an IP SAN,
 *      moves `webserver.host` and the server-side `ipv6` to the new address;
 *   9. §16: the **same** launch token, replayed on the new authority, mints a new
 *      `dsh-auth-*` cookie and a working Web UI session with **zero** `/pairing/*`
 *      calls; the token is on no disk file and in no log; the plugin relays it to
 *      the phone only as RSA-OAEP ciphertext (decrypted here with real WebCrypto),
 *      the server/DB hold public key + ciphertext only, and a DSH restart rotates it.
 *
 * The host is bound through the plugin's **own** `bind()` flow (host code → phone
 * approval → claim → address → certificate → listener row), i.e. the phone's real
 * first-connect path; nothing here writes `cert.pem` by hand.
 *
 * The §15.4 "address change → re-sign the leaf" requirement is a **hard**
 * assertion. The change is real to the plugin: a generated `--import` shim hides
 * the applied address from the DSH process's `os.networkInterfaces()`, so the
 * monitor has to move to a second **real** local address and re-issue the leaf;
 * because the replacement really exists, the webserver can bind it.
 *
 * Env: LOCALCA_KEEP=1 keeps the workdir, LOCALCA_TMP=<dir> fixes it, DSH_RIG picks
 * another rig. Exit code 0 only when every assertion passed.
 */
import { execFileSync, spawn } from 'node:child_process'
import { X509Certificate, webcrypto as webcryptoImpl } from 'node:crypto'
import { createWriteStream, existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createServer as createHttpsServer } from 'node:https'
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import os from 'node:os'
import { dirname, join, resolve } from 'node:path'
import tls from 'node:tls'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { createAttestation, createCredential } from './authenticator.mjs'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
const RIG = process.env.DSH_RIG ?? '/tmp/dsh-rig'
const NODE = process.env.E2E_NODE ?? process.execPath
const DSH_BIN = process.env.DSH_BIN ?? join(RIG, 'dsh', 'node_modules', '.bin', 'dsh')
// §15 runs must never touch the real home: the workdir is always under /tmp.
const TMP = process.env.LOCALCA_TMP ?? `/tmp/dsh-localca-${String(Date.now())}`
const KEEP = process.env.LOCALCA_KEEP === '1'

const BASE_DOMAIN = 'dsh-link.test'
const ADMIN_TOKEN = 'localca-admin-token-0123456789'
const SESSION_SECRET = 'localca-session-secret-0123456789abcdef'
const DEVICE_NAME = 'localca-phone-A'
const OTHER_DEVICE_NAME = 'localca-phone-B'

/** A global unicast IPv6 that is not on this machine: the "reported" stale address. */
const STALE_ADDRESS = '2001:4860:4860::8888'

const DIRS = {
  root: TMP,
  home: join(TMP, 'home'),
  logs: join(TMP, 'logs'),
  certs: join(TMP, 'certs'),
  db: join(TMP, 'db'),
  state: join(TMP, 'home', 'dsh-link'),
}
const PROFILE = join(DIRS.home, 'profiles', 'web')
const PATCH = join(PROFILE, 'cordis.patch.yml')
const CERTS = {
  ca: join(DIRS.certs, 'ca.pem'),
  caKey: join(DIRS.certs, 'ca-key.pem'),
  proxy: join(DIRS.certs, 'proxy.pem'),
  proxyKey: join(DIRS.certs, 'proxy-key.pem'),
}
const STATE_FILES = {
  ca: join(DIRS.state, 'ca.pem'),
  caKey: join(DIRS.state, 'ca-key.pem'),
  cert: join(DIRS.state, 'cert.pem'),
  key: join(DIRS.state, 'key.pem'),
  state: join(DIRS.state, 'state.json'),
  token: join(DIRS.state, 'host-token'),
}
/**
 * The address-change rig: a `--import` shim for the DSH process that removes the
 * listed IPv6 addresses from `os.networkInterfaces()` (see `writeAddressShim`).
 * The plugin then has to move to the only stable address left, which is real, so
 * the webserver can actually bind it.
 */
const ADDRESS_SHIM = join(TMP, 'address-shim.mjs')
const HIDDEN_ADDRESSES = join(TMP, 'hidden-addresses.txt')

/* ------------------------------------------------------------------ */
/* Assertions                                                          */
/* ------------------------------------------------------------------ */

let passed = 0
let failed = 0
/** The number printed on the next assertion line (independent of pass/fail so §16 can buffer). */
let reported = 0
/**
 * §16 checks must run on the **live** rig, i.e. before the 063-067 teardown block,
 * but the §15 numbering this scenario already published is frozen: they have to
 * print after 067. While this holds an array, `check()` records results there and
 * {@link flushDeferredChecks} prints them (068…) once the teardown is out.
 */
let deferredChecks = null

function check(name, ok, evidence = '') {
  if (deferredChecks !== null) {
    deferredChecks.push({ name, ok, evidence })
    if (ok) passed += 1
    else failed += 1
    return ok
  }
  reported += 1
  console.log(`${ok ? 'PASS' : 'FAIL'} ${String(reported).padStart(3, '0')} ${name}${evidence === '' ? '' : ` [${evidence}]`}`)
  if (ok) passed += 1
  else failed += 1
  return ok
}

/** Print the buffered §16 assertions, continuing the 001-067 numbering. */
function flushDeferredChecks(pending) {
  const deferred = pending ?? deferredChecks ?? []
  deferredChecks = null
  for (const item of deferred) {
    reported += 1
    console.log(
      `${item.ok ? 'PASS' : 'FAIL'} ${String(reported).padStart(3, '0')} ${item.name}${item.evidence === '' ? '' : ` [${item.evidence}]`}`,
    )
  }
}

const eq = (name, actual, expected) =>
  check(name, Object.is(actual, expected), `got ${JSON.stringify(actual)} want ${JSON.stringify(expected)}`)
const truthy = (name, value, evidence) => check(name, Boolean(value), evidence ?? String(value))

/* ------------------------------------------------------------------ */
/* Small utilities                                                     */
/* ------------------------------------------------------------------ */

const sleep = (ms) => new Promise((resolveSleep) => setTimeout(resolveSleep, ms))

function run(command, args, options = {}) {
  return execFileSync(command, args, { stdio: 'pipe', encoding: 'utf8', ...options })
}

function freePort(host) {
  return new Promise((resolvePort, reject) => {
    const server = net.createServer()
    server.once('error', reject)
    server.listen(0, host, () => {
      const { port } = server.address()
      server.close(() => resolvePort(port))
    })
  })
}

function tcpOpen(host, port, timeoutMs = 1500) {
  return new Promise((resolveOpen) => {
    const socket = net.connect({ host, port })
    let settled = false
    const done = (open) => {
      if (settled) return
      settled = true
      socket.destroy()
      resolveOpen(open)
    }
    socket.once('connect', () => done(true))
    socket.once('error', () => done(false))
    setTimeout(() => done(false), timeoutMs)
  })
}

function expandIPv6(address) {
  const [head = '', tail] = address.toLowerCase().split('::')
  const left = head === '' ? [] : head.split(':')
  const right = tail === undefined ? [] : tail.split(':')
  const zeros = tail === undefined ? 0 : 8 - left.length - right.length
  return [...left, ...Array.from({ length: Math.max(0, zeros) }, () => '0'), ...right]
    .map((group) => group.replace(/^0+(?=.)/u, ''))
    .join(':')
}
const sameIPv6 = (a, b) => typeof a === 'string' && typeof b === 'string' && expandIPv6(a) === expandIPv6(b)

/**
 * Every request this harness made, as `"METHOD /pathname"`.
 *
 * §16.5 item 2 needs *hard* evidence that the recovery path never asks the owner
 * for approval: the phone here is this script, so counting `/pairing/*` entries
 * proves the run never touched a pairing route.
 */
const requestLog = []

/** One HTTP(S) round trip. `ca` makes the e2e proxy's self-signed chain verifiable. */
function request(origin, path, options = {}) {
  const { method = 'GET', body, headers = {}, ca, timeoutMs = 20_000 } = options
  return new Promise((resolveRequest, reject) => {
    const url = new URL(path, origin)
    requestLog.push(`${method} ${url.pathname}`)
    const transport = url.protocol === 'https:' ? https : http
    const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body))
    const requestHeaders = { ...headers }
    if (payload !== undefined) requestHeaders['content-length'] = String(payload.length)
    const req = transport.request(
      url,
      {
        method,
        headers: requestHeaders,
        ...(url.protocol === 'https:' ? { ca, rejectUnauthorized: true } : {}),
      },
      (res) => {
        const chunks = []
        res.on('data', (chunk) => chunks.push(chunk))
        res.on('end', () => {
          const raw = Buffer.concat(chunks)
          const text = raw.toString('utf8')
          let json = null
          try {
            json = text === '' ? null : JSON.parse(text)
          } catch {
            json = null
          }
          resolveRequest({ status: res.statusCode ?? 0, headers: res.headers, raw, text, json })
        })
      },
    )
    req.setTimeout(timeoutMs, () => req.destroy(new Error(`timeout after ${String(timeoutMs)}ms`)))
    req.on('error', reject)
    if (payload !== undefined) req.write(payload)
    req.end()
  })
}

function cookiesOf(response) {
  const raw = response.headers['set-cookie']
  if (raw === undefined) return null
  return raw.map((value) => value.split(';')[0]).join('; ')
}

/** A phone: cookie jar + the CSRF headers every `session` write needs. */
class Phone {
  constructor(origin, ca) {
    this.origin = origin
    this.ca = ca
    this.cookie = null
  }

  async api(method, path, body, options = {}) {
    const { csrf = method !== 'GET', admin = false, headers = {} } = options
    const requestHeaders = { ...headers }
    if (body !== undefined) requestHeaders['content-type'] = 'application/json'
    if (admin && requestHeaders.authorization === undefined) {
      requestHeaders.authorization = `Bearer ${ADMIN_TOKEN}`
    }
    if (csrf) {
      requestHeaders['x-dshlink-client'] = '1'
      if (requestHeaders.origin === undefined) requestHeaders.origin = this.origin
    }
    if (this.cookie !== null) requestHeaders.cookie = this.cookie
    const response = await request(this.origin, path, { method, body, headers: requestHeaders, ca: this.ca })
    const cookie = cookiesOf(response)
    if (cookie !== null) this.cookie = cookie
    return response
  }
}

/* ------------------------------------------------------------------ */
/* Child processes                                                     */
/* ------------------------------------------------------------------ */

const children = { server: null, dsh: null }
const logStreams = {}
const logPaths = {}

function spawnLogged(label, command, args, env) {
  const logPath = join(DIRS.logs, `${label}.log`)
  const stream = createWriteStream(logPath, { flags: 'w' })
  logStreams[label] = stream
  logPaths[label] = logPath
  const child = spawn(command, args, { env, stdio: ['ignore', 'pipe', 'pipe'] })
  child.stdout.on('data', (chunk) => stream.write(chunk))
  child.stderr.on('data', (chunk) => stream.write(chunk))
  return { child, logPath }
}

function waitExit(child, timeoutMs = 10_000) {
  return new Promise((resolveExit) => {
    if (child === null || child.exitCode !== null) {
      resolveExit(child?.exitCode ?? null)
      return
    }
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      resolveExit(null)
    }, timeoutMs)
    child.once('exit', (code) => {
      clearTimeout(timer)
      resolveExit(code)
    })
  })
}

async function stopChild(name) {
  const child = children[name]
  if (child === null) return
  children[name] = null
  child.kill('SIGTERM')
  await waitExit(child)
}

function tailLog(label, lines = 8) {
  try {
    const text = readFileSync(logPaths[label], 'utf8').trimEnd().split('\n')
    return text.slice(-lines).join('\n')
  } catch {
    return '(no log)'
  }
}

/* ------------------------------------------------------------------ */
/* Certificates for the e2e proxy (not the plugin's CA)                 */
/* ------------------------------------------------------------------ */

function makeProxyCertificates() {
  mkdirSync(DIRS.certs, { recursive: true })
  run('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '3',
    '-subj', '/CN=dsh-link-localca-e2e-proxy',
    '-addext', 'basicConstraints=critical,CA:TRUE',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
    '-keyout', CERTS.caKey, '-out', CERTS.ca,
  ])
  const csr = join(DIRS.certs, 'proxy.csr')
  const ext = join(DIRS.certs, 'proxy.ext')
  writeFileSync(
    ext,
    ['basicConstraints=CA:FALSE', 'keyUsage=digitalSignature,keyEncipherment', 'extendedKeyUsage=serverAuth',
      'subjectAltName=IP:127.0.0.1,DNS:localhost', ''].join('\n'),
  )
  run('openssl', ['req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=127.0.0.1', '-keyout', CERTS.proxyKey, '-out', csr])
  run('openssl', [
    'x509', '-req', '-in', csr, '-CA', CERTS.ca, '-CAkey', CERTS.caKey, '-CAcreateserial',
    '-days', '3', '-extfile', ext, '-out', CERTS.proxy,
  ])
}

/** TLS terminator in front of the registration server (the phone sees HTTPS). */
function startProxy(port, serverPort) {
  const proxy = createHttpsServer(
    { cert: readFileSync(CERTS.proxy), key: readFileSync(CERTS.proxyKey) },
    (req, res) => {
      const upstream = http.request(
        { host: '127.0.0.1', port: serverPort, method: req.method, path: req.url, headers: req.headers },
        (upstreamRes) => {
          res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers)
          upstreamRes.pipe(res)
        },
      )
      upstream.on('error', (error) => {
        res.writeHead(502, { 'content-type': 'text/plain' })
        res.end(String(error.message))
      })
      req.pipe(upstream)
    },
  )
  return new Promise((resolveProxy, reject) => {
    proxy.once('error', reject)
    proxy.listen(port, '127.0.0.1', () => resolveProxy(proxy))
  })
}

/* ------------------------------------------------------------------ */
/* node-forge (the plugin's own copy) — certificates are parsed with it */
/* ------------------------------------------------------------------ */

async function loadForge() {
  const dir = join(ROOT, 'packages', 'dsh-link', 'node_modules', 'node-forge')
  const pkg = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'))
  const module = await import(pathToFileURL(join(dir, pkg.main ?? 'lib/index.js')).href)
  return module.default ?? module
}

/** The facts about a leaf the assertions need (`type:7` = IP, `type:2` = DNS). */
function inspectLeaf(forge, certPem) {
  const certificate = forge.pki.certificateFromPem(certPem)
  const altNames = certificate.getExtension('subjectAltName')?.altNames ?? []
  const extKeyUsage = certificate.getExtension('extKeyUsage') ?? {}
  return {
    ips: altNames.filter((entry) => entry.type === 7 && typeof entry.ip === 'string').map((entry) => entry.ip),
    dns: altNames.filter((entry) => entry.type === 2 && typeof entry.value === 'string').map((entry) => entry.value),
    serverAuth: extKeyUsage.serverAuth === true,
    notBefore: certificate.validity.notBefore,
    notAfter: certificate.validity.notAfter,
  }
}

/** A real TLS handshake against the plugin's listener. */
function tlsHandshake({ host, port, ca }) {
  return new Promise((resolveProbe) => {
    const socket = tls.connect({
      host,
      port,
      ...(ca === undefined ? {} : { ca }),
      rejectUnauthorized: true,
      timeout: 8000,
    })
    let settled = false
    const done = (result) => {
      if (settled) return
      settled = true
      socket.destroy()
      resolveProbe(result)
    }
    socket.once('secureConnect', () => {
      const peer = socket.getPeerCertificate()
      done({
        ok: true,
        authorized: socket.authorized,
        peerRaw: peer !== null && peer.raw !== undefined ? Buffer.from(peer.raw) : null,
      })
    })
    socket.once('error', (error) => done({ ok: false, authorized: false, code: error.code ?? null, message: error.message }))
    socket.once('timeout', () => done({ ok: false, authorized: false, code: 'ETIMEDOUT', message: 'timeout' }))
  })
}

/* ------------------------------------------------------------------ */
/* DSH plumbing                                                        */
/* ------------------------------------------------------------------ */

function dshEnv() {
  const nodeOptions = [`--import=${ADDRESS_SHIM}`, process.env.NODE_OPTIONS ?? '']
    .filter((value) => value !== '')
    .join(' ')
  return {
    ...process.env,
    DSH_HOME: DIRS.home,
    DSH_TELEMETRY_DISABLED: '1',
    // Generated below: hides the "old" IPv6 so the monitor sees a real change.
    NODE_OPTIONS: nodeOptions,
    // The plugin talks to the e2e proxy over HTTPS with a throwaway CA.
    NODE_EXTRA_CA_CERTS: CERTS.ca,
    PATH: `${dirname(NODE)}:${process.env.PATH ?? ''}`,
  }
}

/**
 * Generate the `--import` shim that filters `os.networkInterfaces()`.
 *
 * Only the DSH process is affected, and only while `HIDDEN_ADDRESSES` exists; the
 * shim is a no-op during the bind phase. Named exports of builtin modules are not
 * live bindings, hence `syncBuiltinESMExports()`.
 */
function writeAddressShim() {
  writeFileSync(
    ADDRESS_SHIM,
    [
      "import { existsSync, readFileSync } from 'node:fs'",
      "import { syncBuiltinESMExports } from 'node:module'",
      "import os from 'node:os'",
      '',
      `const HIDE_FILE = ${JSON.stringify(HIDDEN_ADDRESSES)}`,
      'const realNetworkInterfaces = os.networkInterfaces',
      '',
      'os.networkInterfaces = () => {',
      '  const interfaces = realNetworkInterfaces()',
      "  if (!existsSync(HIDE_FILE)) return interfaces",
      '  const hidden = new Set(',
      "    readFileSync(HIDE_FILE, 'utf8').split('\\n').map((line) => line.trim()).filter((line) => line !== ''),",
      '  )',
      '  if (hidden.size === 0) return interfaces',
      '  for (const list of Object.values(interfaces)) {',
      '    if (!Array.isArray(list)) continue',
      '    for (let index = list.length - 1; index >= 0; index -= 1) {',
      '      if (hidden.has(list[index].address)) list.splice(index, 1)',
      '    }',
      '  }',
      '  return interfaces',
      '}',
      '',
      'syncBuiltinESMExports()',
      '',
    ].join('\n'),
  )
}

/**
 * Real IPv6 addresses the plugin's monitor would accept, with the same filters as
 * `OsNetworkSource` + `isStableGlobalIPv6` (global unicast, not temporary or
 * deprecated according to `ifconfig`).
 */
function stableGlobalIPv6Candidates() {
  const flags = new Map()
  try {
    for (const raw of run('ifconfig', ['-a']).split('\n')) {
      const match = /^\s*inet6\s+(\S+)(.*)$/u.exec(raw)
      if (match === null) continue
      const address = (match[1] ?? '').split('%')[0] ?? ''
      const words = new Set((match[2] ?? '').trim().split(/\s+/u))
      flags.set(address, { temporary: words.has('temporary'), deprecated: words.has('deprecated') })
    }
  } catch {
    // Flags are an optimization (mirrors OsNetworkSource): without `ifconfig`,
    // every global address counts as stable.
  }
  const candidates = []
  for (const list of Object.values(os.networkInterfaces())) {
    for (const entry of list ?? []) {
      if (!String(entry.family).endsWith('6') || entry.internal) continue
      if (/^fe80:/iu.test(entry.address) || !/^[23]/iu.test(entry.address)) continue
      const known = flags.get(entry.address)
      if (known?.temporary === true || known?.deprecated === true) continue
      candidates.push(entry.address)
    }
  }
  return [...new Set(candidates)]
}

/** Hide every candidate but `keep`, so the monitor can only settle on `keep`. */
function hideAddressesExcept(keep) {
  const hidden = stableGlobalIPv6Candidates().filter((candidate) => !sameIPv6(candidate, keep))
  writeFileSync(HIDDEN_ADDRESSES, `${hidden.join('\n')}\n`)
  return hidden
}

function prepareHome(initialPort) {
  mkdirSync(DIRS.home, { recursive: true })
  mkdirSync(DIRS.logs, { recursive: true })
  if (!existsSync(join(PROFILE, 'package.json'))) {
    run(DSH_BIN, ['--profile', 'web', '--dump-config'], { env: dshEnv() })
  }
  mkdirSync(join(PROFILE, 'node_modules'), { recursive: true })
  const link = join(PROFILE, 'node_modules', 'dsh-link')
  if (!existsSync(link)) run('ln', ['-s', join(ROOT, 'packages', 'dsh-link'), link])
  // One literal row, exactly as the T7 rig: the plugin's write is the observable change.
  writeFileSync(
    PATCH,
    [
      '- id: webserver',
      '  name: "@deepseek-ai/dsh-host-webserver"',
      '  config:',
      '    host: ::1',
      `    port: ${String(initialPort)}`,
      '    compression: gzip',
      '    compressionLevel: 1',
      '    compressionThresholdBytes: 1024',
      '',
    ].join('\n'),
  )
}

function writeOverlay(path, { serverUrl, port }) {
  writeFileSync(
    path,
    [
      '- insert:',
      '    - id: dsh-link',
      '      name: dsh-link',
      '      config:',
      `        server: ${serverUrl}`,
      `        port: ${String(port)}`,
      '        interface: auto',
      // The monitor needs one tick to see the global IPv6 and one more to confirm
      // it (debounce); 30 s leaves the CA assertions a comfortable window.
      '        addressPollSec: 30',
      '        renewBeforeDays: 30',
      // §15: the mode under test. It is the default, but pinning it makes the
      // scenario explicit and keeps it immune to a future default change.
      '        certMode: local-ca',
      '',
    ].join('\n'),
  )
}

function startDsh({ overlay, initialPort, label }) {
  const { child, logPath } = spawnLogged(
    label,
    DSH_BIN,
    ['--profile', 'web', '--patch', overlay, '--no-open', '--host', '127.0.0.1', '--port', String(initialPort)],
    dshEnv(),
  )
  children.dsh = child
  return { child, logPath }
}

function startServer(port) {
  const { child, logPath } = spawnLogged('server', NODE, [join(ROOT, 'packages', 'server', 'dist', 'main.js')], {
    ...process.env,
    PORT: String(port),
    HOST: '127.0.0.1',
    PUBLIC_URL: `https://127.0.0.1:${String(PROXY_PORT)}/`,
    DATABASE_URL: `pglite:${DIRS.db}`,
    // §15: the host is dialled directly; the server writes no DNS at all.
    DNS_PROVIDER: 'none',
    DSH_BASE_DOMAIN: BASE_DOMAIN,
    SESSION_SECRET,
    ADMIN_TOKEN,
    LOG_LEVEL: 'info',
    NODE_EXTRA_CA_CERTS: CERTS.ca,
    WEB_DIST: join(ROOT, 'packages', 'web', 'dist'),
  })
  children.server = child
  return { child, logPath }
}

async function waitFor(fn, { timeoutMs = 30_000, intervalMs = 250, label = 'condition' } = {}) {
  const deadline = Date.now() + timeoutMs
  let last = null
  while (Date.now() < deadline) {
    try {
      const value = await fn()
      last = value
      if (value) return value
    } catch (error) {
      last = error
    }
    await sleep(intervalMs)
  }
  throw new Error(`timed out waiting for ${label} (last: ${String(last)})`)
}

/* ------------------------------------------------------------------ */
/* Registration flows                                                  */
/* ------------------------------------------------------------------ */

/**
 * Onboard a phone the way the T5 UI does: admin invite, non-extractable device
 * key, Passkey attestation. Copied from `e2e.mjs` (same protocol, new scenario).
 */
async function onboardDevice(phone, name) {
  const invite = await phone.api('POST', '/v1/admin/invites', { label: name }, { csrf: false, admin: true })
  const pair = await webcryptoImpl.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])
  const jwk = await webcryptoImpl.subtle.exportKey('jwk', pair.publicKey)
  const redeem = await phone.api('POST', '/v1/invites/redeem', {
    inviteCode: invite.json?.inviteCode,
    deviceName: name,
    publicKeyJwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y },
    platform: 'localca-e2e',
  })
  const rawSignature = Buffer.from(
    await webcryptoImpl.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      pair.privateKey,
      Buffer.from(String(redeem.json?.challenge), 'utf8'),
    ),
  )
  const signed = await phone.api('POST', '/v1/auth/device', {
    deviceId: redeem.json?.deviceId,
    challenge: redeem.json?.challenge,
    signature: rawSignature.toString('base64url'),
  })
  const credential = createCredential()
  const options = signed.json?.passkeyOptions ?? {}
  const attestation = createAttestation(credential, options, phone.origin)
  const verified = await phone.api('POST', '/v1/auth/passkey/verify', {
    deviceId: redeem.json?.deviceId,
    challenge: options.challenge,
    attestation,
  })
  return { credential, deviceId: redeem.json?.deviceId, signed, verified, options, invite, redeem }
}

/** Host-side API call with the device token (bearer). */
async function hostApi(token, method, path, body) {
  const headers = { authorization: `Bearer ${String(token)}` }
  const payload = body === undefined && method !== 'GET' ? {} : body
  if (payload !== undefined) headers['content-type'] = 'application/json'
  return request(PUBLIC_ORIGIN, path, { method, body: payload, headers, ca: readFileSync(CERTS.ca) })
}
const hostPut = (token, path, body) => hostApi(token, 'PUT', path, body)

function patchText() {
  try {
    return readFileSync(PATCH, 'utf8')
  } catch {
    return ''
  }
}

/** The `webserver.host` row value the plugin wrote. */
function listenerHost() {
  const match = /^\s*host: (\S+)$/mu.exec(patchText())
  return match?.[1] ?? null
}

const fileMode = (path) => (statSync(path).mode & 0o777).toString(8)

/** The plugin's Remote Fetch surface, reached through the DSH login cookie. */
class DshClient {
  constructor(origin, ca) {
    this.origin = origin
    this.ca = ca
    this.cookie = null
  }

  async login(token) {
    const response = await request(this.origin, `/connect?token=${encodeURIComponent(token)}`, { ca: this.ca })
    this.cookie = cookiesOf(response)
    return this.cookie !== null
  }

  async post(path, body = {}) {
    const headers = { 'content-type': 'application/json' }
    if (this.cookie !== null) headers.cookie = this.cookie
    return request(this.origin, path, { method: 'POST', body, headers, ca: this.ca })
  }

  async status() {
    const response = await this.post('/api/dshLink/status')
    return response.status === 200 ? response.json?.data ?? null : null
  }
}

/** The DSH login token DSH prints on boot (`--no-open` still prints the URL). */
function loginTokenOf() {
  try {
    const match = /token=([A-Za-z0-9._~-]+)/u.exec(readFileSync(logPaths['dsh-localca'] ?? '', 'utf8'))
    return match?.[1] ?? null
  } catch {
    return null
  }
}

/** Wait for the DSH listener, log in, and return a client for the plugin's routes. */
async function connectDsh(origin, token, ca = readFileSync(CERTS.ca)) {
  const client = new DshClient(origin, ca)
  await waitFor(
    async () => {
      const probe = await request(origin, '/', { timeoutMs: 2000, ca }).catch(() => null)
      if (probe === null) return false
      return client.login(token)
    },
    { timeoutMs: 60_000, label: `DSH listener ${origin}` },
  )
  return client
}

/* ------------------------------------------------------------------ */
/* §16 bootstrap-key helpers (phone side, real WebCrypto)              */
/* ------------------------------------------------------------------ */

/**
 * Generate the phone's dedicated RSA-OAEP-256 key pair (docs/CONTRACTS.md §16.4).
 *
 * The private half is generated **non-extractable**, exactly like the Web UI's
 * IndexedDB record, so only the public half can leave the "phone": SPKI →
 * base64url → `POST /v1/devices/me/bootstrap-key`.
 */
async function generateBootstrapKeyPair() {
  const pair = await webcryptoImpl.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    false,
    ['encrypt', 'decrypt'],
  )
  const spki = Buffer.from(await webcryptoImpl.subtle.exportKey('spki', pair.publicKey)).toString('base64url')
  return { pair, spki }
}

/** Decrypt one relayed ciphertext with the phone's private key (§16.4); `null` on failure. */
async function decryptBootstrap(privateKey, ciphertextB64url) {
  try {
    const plain = await webcryptoImpl.subtle.decrypt(
      { name: 'RSA-OAEP' },
      privateKey,
      Buffer.from(String(ciphertextB64url), 'base64url'),
    )
    return new TextDecoder().decode(plain)
  } catch {
    return null
  }
}

/** Flip one character of a token: the §16.5 item 4 negative case. */
function corruptToken(token) {
  const head = token[0] === 'A' ? 'B' : 'A'
  return `${head}${token.slice(1)}`
}

/* ------------------------------------------------------------------ */
/* Main                                                                */
/* ------------------------------------------------------------------ */

const PROXY_PORT = await freePort('127.0.0.1')
const SERVER_PORT = await freePort('127.0.0.1')
const INITIAL_PORT = await freePort('::1')
const FINAL_PORT = await freePort('::1')
const PUBLIC_ORIGIN = `https://127.0.0.1:${String(PROXY_PORT)}`
const SERVER_URL = `${PUBLIC_ORIGIN}/`

let proxy = null
let forge = null

async function main() {
  mkdirSync(DIRS.logs, { recursive: true })
  writeAddressShim()
  console.log(`# localca workdir ${TMP}`)
  console.log(
    `# ports proxy=${String(PROXY_PORT)} server=${String(SERVER_PORT)} ` +
      `dsh=http://[::1]:${String(INITIAL_PORT)} local-ca=https://[<ipv6>]:${String(FINAL_PORT)}`,
  )

  /* ---- 0. artifacts, rig, throwaway trust chain ---- */
  const artifacts = [
    join(ROOT, 'packages/server/dist/main.js'),
    join(ROOT, 'packages/server/dist/db/migrations/005_host_ca.sql'),
    join(ROOT, 'packages/dsh-link/dist/index.js'),
  ]
  check(
    'built artifacts present (server dist + 005 migration, plugin dist)',
    artifacts.every((path) => existsSync(path)),
    artifacts.filter((path) => !existsSync(path)).join(',') || 'all present',
  )
  truthy('rig node available', existsSync(NODE), NODE)
  truthy('rig dsh 0.2.3-alpha.4 installed', existsSync(DSH_BIN), DSH_BIN)
  check(
    'scenario ports are high, non-default ephemeral ports',
    [PROXY_PORT, SERVER_PORT, INITIAL_PORT, FINAL_PORT].every((port) => port > 20_000),
    [PROXY_PORT, SERVER_PORT, INITIAL_PORT, FINAL_PORT].join(','),
  )
  makeProxyCertificates()
  check('e2e proxy CA + leaf generated (transport trust, not the host CA)', existsSync(CERTS.ca) && existsSync(CERTS.proxy))
  forge = await loadForge()

  proxy = await startProxy(PROXY_PORT, SERVER_PORT)
  startServer(SERVER_PORT)
  const phone = new Phone(PUBLIC_ORIGIN, readFileSync(CERTS.ca))
  const health = await waitFor(
    async () => {
      const response = await request(PUBLIC_ORIGIN, '/v1/healthz', { ca: readFileSync(CERTS.ca) }).catch(() => null)
      return response?.status === 200 ? response : null
    },
    { timeoutMs: 40_000, label: 'registration server healthz over HTTPS' },
  )
  eq('registration server up over HTTPS (DNS_PROVIDER=none)', health.json?.ok, true)

  /* ---- 1. two phones: one will be bound, one will not ---- */
  const onboard = await onboardDevice(phone, DEVICE_NAME)
  eq('phone A registered (Passkey verified)', onboard.verified.status, 200)
  const other = new Phone(PUBLIC_ORIGIN, readFileSync(CERTS.ca))
  const onboardOther = await onboardDevice(other, OTHER_DEVICE_NAME)
  eq('phone B registered but bound to nothing', onboardOther.verified.status, 200)

  /* ---- 2. bind through the plugin's own flow (host code -> approve -> ready) ---- */
  prepareHome(INITIAL_PORT)
  const overlay = join(TMP, 'overlay.yml')
  writeOverlay(overlay, { serverUrl: SERVER_URL, port: FINAL_PORT })
  check('plugin overlay pins certMode: local-ca', readFileSync(overlay, 'utf8').includes('certMode: local-ca'))
  const dshChild = startDsh({ overlay, initialPort: INITIAL_PORT, label: 'dsh-localca' }).child
  const loginToken = await waitFor(() => loginTokenOf(), { timeoutMs: 60_000, label: 'DSH login token' })
  const dsh = await connectDsh(`http://[::1]:${String(INITIAL_PORT)}`, loginToken)
  // The plugin mints the host code; the phone approves it; bind() then claims the
  // token, acquires the address, issues the local CA + IP-SAN leaf and writes the
  // listener row — the phone's real first-connect path.
  const bindRequest = dsh.post('/api/dshLink/bind').catch((error) => ({ status: 0, json: { error: String(error) } }))
  const codePresentation = await waitFor(
    async () => (await dsh.status())?.hostCode ?? null,
    { timeoutMs: 60_000, label: 'plugin host code' },
  )
  eq('plugin exposes an 8-symbol host code', String(codePresentation.hostCode).length, 8)
  const lookup = await phone.api('POST', '/v1/host-codes/lookup', { hostCode: codePresentation.hostCode })
  eq('phone looks the plugin host code up (pending)', lookup.json?.status, 'pending')
  const approve = await phone.api('POST', `/v1/host-codes/${String(codePresentation.codeId)}/approve`, {})
  eq('phone approves the host code', approve.status, 200)
  const host = approve.json
  truthy('host fqdn allocated under the base domain', String(host.fqdn).endsWith(`.${BASE_DOMAIN}`), String(host.fqdn))
  const bindResult = await Promise.race([bindRequest, sleep(120_000).then(() => null)])
  // bind() ends with the listener-row write, which reloads the webserver: the HTTP
  // response to the *old* origin can be cut short. The durable evidence is the
  // persisted state plus the plugin's status on the migrated local-CA listener.
  const persisted = await waitFor(
    () => {
      try {
        const state = JSON.parse(readFileSync(STATE_FILES.state, 'utf8'))
        return state.state === 'ready' ? state : null
      } catch {
        return null
      }
    },
    { timeoutMs: 180_000, intervalMs: 250, label: 'plugin persisting the ready state' },
  )
  eq('plugin persisted the ready state after binding', persisted.state, 'ready')
  check('plugin persisted no degradation', Array.isArray(persisted.degradation) && persisted.degradation.length === 0, JSON.stringify(persisted.degradation))
  eq('plugin persisted the approved host identity', persisted.host?.fqdn, host.fqdn)
  truthy('bind() ran to completion (a response or the reload cut it, never a throw)', bindResult !== null, String(bindResult?.json?.ok ?? 'response cut'))
  const hostToken = readFileSync(STATE_FILES.token, 'utf8').trim()
  check('device token persisted in the state directory (0600)', fileMode(STATE_FILES.token) === '600', fileMode(STATE_FILES.token))
  truthy('device token is a long secret', hostToken.length >= 32, String(hostToken.length))

  /* ---- 3. item 1: the plugin created the local CA and the leaf ---- */
  await waitFor(
    () => [STATE_FILES.ca, STATE_FILES.caKey, STATE_FILES.cert, STATE_FILES.key].every((path) => existsSync(path)),
    { timeoutMs: 120_000, intervalMs: 200, label: 'local CA + leaf material under $DSH_HOME/dsh-link' },
  )
  check(
    'plugin created ca.pem + ca-key.pem + cert.pem + key.pem in $DSH_HOME/dsh-link',
    [STATE_FILES.ca, STATE_FILES.caKey, STATE_FILES.cert, STATE_FILES.key].every((path) => existsSync(path)),
    DIRS.state,
  )
  eq('ca-key.pem is owner-only (0600)', fileMode(STATE_FILES.caKey), '600')
  eq('ca.pem is world-readable (0644)', fileMode(STATE_FILES.ca), '644')
  eq('leaf key.pem is owner-only (0600)', fileMode(STATE_FILES.key), '600')
  const caPemLocal = readFileSync(STATE_FILES.ca)
  const leafCert = readFileSync(STATE_FILES.cert)
  const address = String(
    await waitFor(
      () => {
        const value = listenerHost()
        if (value === null || !/^[0-9a-f:]+$/iu.test(value)) return null
        if (sameIPv6(value, '::1')) return null
        return value
      },
      { timeoutMs: 120_000, intervalMs: 300, label: 'listener row moved to the global IPv6' },
    ),
  )
  truthy('plugin bound the listener to a global unicast IPv6', /^[23][0-9a-f]{3}:/iu.test(address), address)

  /* ---- 3b. the plugin's own status on the local-CA listener (§15.4 card data) ---- */
  const dshHttps = await connectDsh(`https://[${address}]:${String(FINAL_PORT)}`, loginToken, readFileSync(STATE_FILES.ca))
  const snapshot = await waitFor(
    async () => {
      const current = await dshHttps.status()
      return current?.state === 'ready' ? current : null
    },
    { timeoutMs: 60_000, label: 'plugin status ready over the local-CA listener' },
  )
  eq('plugin reports ready over the local-CA listener', snapshot.state, 'ready')
  eq('plugin reports the local-CA publicUrl', snapshot.publicUrl, `https://[${address}]:${String(FINAL_PORT)}/`)
  truthy('plugin exposes the local CA fingerprint for the card', typeof snapshot.caFingerprint === 'string' && snapshot.caFingerprint.length >= 8, String(snapshot.caFingerprint))
  eq('plugin exposes the CA download URL', snapshot.caDownloadUrl, `${SERVER_URL.replace(/\/+$/u, '')}/v1/hosts/${String(host.hostId)}/ca.pem`)

  /* ---- 4. item 4: the bound phone downloads the CA byte-for-byte ---- */
  const caDownload = await waitFor(
    async () => {
      const response = await phone.api('GET', `/v1/hosts/${String(host.hostId)}/ca.pem`)
      return response.status === 200 ? response : null
    },
    { timeoutMs: 30_000, label: 'GET /v1/hosts/{id}/ca.pem' },
  )
  eq('bound phone downloads the CA (200)', caDownload.status, 200)
  truthy('CA download is text/plain', String(caDownload.headers['content-type']).includes('text/plain'), String(caDownload.headers['content-type']))
  check('served CA equals the local ca.pem byte-for-byte', caDownload.raw.equals(caPemLocal), `served ${String(caDownload.raw.length)}B vs local ${String(caPemLocal.length)}B`)
  const foreignCa = await other.api('GET', `/v1/hosts/${String(host.hostId)}/ca.pem`)
  eq('a device not bound to the host gets 404 for ca.pem', foreignCa.status, 404)

  /* ---- 5. item 2: SAN / EKU / validity of the issued leaf ---- */
  const leaf = inspectLeaf(forge, leafCert.toString('utf8'))
  check('leaf SAN (type:7) contains the current host IPv6', leaf.ips.some((ip) => sameIPv6(ip, address)), `ips=${leaf.ips.join(',')} want ${address}`)
  check('leaf SAN (type:7) contains ::1 for host self-checks', leaf.ips.some((ip) => sameIPv6(ip, '::1')), `ips=${leaf.ips.join(',')}`)
  check('leaf SAN (type:2) contains the host fqdn', leaf.dns.includes(String(host.fqdn)), `dns=${leaf.dns.join(',')} want ${String(host.fqdn)}`)
  check('leaf extKeyUsage includes serverAuth', leaf.serverAuth)
  const validityDays = (leaf.notAfter.getTime() - leaf.notBefore.getTime()) / 86_400_000
  check('leaf validity is ~90 days (§15.4)', validityDays >= 89 && validityDays <= 91, `${validityDays.toFixed(2)} days`)
  const leafIssuerCn = String(forge.pki.certificateFromPem(leafCert.toString('utf8')).issuer.getField('CN')?.value ?? '')
  check('leaf is issued by the local CA ("DSH Link Local CA")', leafIssuerCn === 'DSH Link Local CA', leafIssuerCn)

  /* ---- 6. item 3: a real TLS handshake the way the phone does it ---- */
  await waitFor(() => tcpOpen(address, FINAL_PORT), { timeoutMs: 90_000, label: `TLS listener on [${address}]:${String(FINAL_PORT)}` })
  const tlsTrusted = await waitFor(
    async () => {
      const result = await tlsHandshake({ host: address, port: FINAL_PORT, ca: readFileSync(STATE_FILES.ca) })
      return result.ok && result.authorized === true ? result : null
    },
    { timeoutMs: 90_000, intervalMs: 500, label: 'TLS handshake trusting only ca.pem' },
  )
  check('TLS handshake verifies with ONLY ca.pem (rejectUnauthorized)', tlsTrusted.authorized === true, `authorized=${String(tlsTrusted.authorized)}`)
  const leafDer = new X509Certificate(leafCert).raw
  check(
    'the served peer certificate is the plugin leaf (DER match)',
    tlsTrusted.peerRaw != null && tlsTrusted.peerRaw.equals(leafDer),
    tlsTrusted.peerRaw == null ? 'no peer cert' : `peer ${String(tlsTrusted.peerRaw.length)}B vs local ${String(leafDer.length)}B`,
  )
  const tlsUntrusted = await tlsHandshake({ host: address, port: FINAL_PORT })
  check(
    'without ca.pem the same handshake fails with a certificate error',
    !tlsUntrusted.ok &&
      ['UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'SELF_SIGNED_CERT_IN_CHAIN', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'CERT_SIGNATURE_FAILURE', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY'].includes(String(tlsUntrusted.code)),
    `ok=${String(tlsUntrusted.ok)} code=${String(tlsUntrusted.code)}`,
  )
  const listenerAnswers = await request(`https://[${address}]:${String(FINAL_PORT)}`, '/', { ca: readFileSync(STATE_FILES.ca) })
  eq('the local-CA listener serves DSH (401 without a cookie)', listenerAnswers.status, 401)

  /* ---- 7. item 5: the device list carries ipv6 + hasCa ---- */
  const deviceHosts = await waitFor(
    async () => {
      const response = await phone.api('GET', '/v1/devices/me/hosts')
      const entry = (response.json?.hosts ?? []).find((candidate) => candidate.hostId === host.hostId)
      return entry !== undefined && entry.hasCa === true && entry.ipv6 !== null ? entry : null
    },
    { timeoutMs: 60_000, label: 'devices/me/hosts with ipv6 + hasCa' },
  )
  check('GET /v1/devices/me/hosts reports the host ipv6 the plugin applied', sameIPv6(deviceHosts?.ipv6, address), `${String(deviceHosts?.ipv6)} vs ${address}`)
  eq('GET /v1/devices/me/hosts reports hasCa=true', deviceHosts?.hasCa, true)
  eq('the host summary keeps the reported port', deviceHosts?.port, FINAL_PORT)

  /* ---- 8. item 6: the address the plugin applied is the reported one ---- */
  const hostStatus = await waitFor(
    async () => {
      const response = await hostApi(hostToken, 'GET', `/v1/hosts/${String(host.hostId)}/status`)
      return response.status === 200 && sameIPv6(response.json?.ipv6, address) ? response.json : null
    },
    { timeoutMs: 60_000, label: 'GET /v1/hosts/{id}/status carrying the reported ipv6' },
  )
  check('GET /v1/hosts/{id}/status reports the ipv6 the plugin applied', sameIPv6(hostStatus?.ipv6, address), `${String(hostStatus?.ipv6)} want ${address}`)
  truthy('the server stored the certificate window', typeof hostStatus?.certNotAfter === 'string', String(hostStatus?.certNotAfter))
  // §15.4's "address change → re-sign the leaf" is proven as a hard assertion in
  // section 10, after the DNS assertions (it moves the listener away from `address`).

  /* ---- 9. item 7: DNS_PROVIDER=none writes no DNS ---- */
  const reported = await hostPut(hostToken, `/v1/hosts/${String(host.hostId)}/address`, { ipv6: STALE_ADDRESS, port: FINAL_PORT })
  eq('PUT /address accepted a "new" IPv6', reported.status, 200)
  eq('PUT /address changed the stored address', reported.json?.changed, true)
  eq('DNS_PROVIDER=none answers dnsUpdatedAt=null (no DNS write, §15.3)', reported.json?.dnsUpdatedAt, null)
  truthy('address response still carries the ttl field', Number.isInteger(reported.json?.ttl) && reported.json.ttl > 0, String(reported.json?.ttl))
  const restoredAddress = await hostPut(hostToken, `/v1/hosts/${String(host.hostId)}/address`, { ipv6: address, port: FINAL_PORT })
  eq('restoring the applied address also answers dnsUpdatedAt=null', restoredAddress.json?.dnsUpdatedAt, null)
  check('the local CA is never re-created (ca.pem unchanged)', readFileSync(STATE_FILES.ca).equals(caPemLocal))

  /* ---- 9b. §16 setup: the phone registers the RSA-OAEP public key BEFORE the
   * address change, so the address change itself is the relay trigger of §16.3.
   * Nothing is asserted here: every §16 check is appended after 067 (section 11). */
  const bootstrapKey = await generateBootstrapKeyPair()
  const bootstrapRegistration = await phone.api('POST', '/v1/devices/me/bootstrap-key', {
    publicKeySpkiB64url: bootstrapKey.spki,
  })

  /* ---- 10. item 6: an address change re-signs the leaf with the NEW IP SAN ---- */
  // The shim hides the applied IPv6 from the DSH process, so the monitor really
  // moves to a second local address (two reads + debounce). The new address exists
  // on this machine, so the webserver binds it and the phone can reach it.
  const candidates = stableGlobalIPv6Candidates()
  const nextAddress = candidates.find((candidate) => !sameIPv6(candidate, address))
  check(
    'host has a second stable IPv6 to prove the address-change reissue',
    nextAddress !== undefined,
    candidates.join(','),
  )
  if (nextAddress === undefined) {
    throw new Error(`no second stable global IPv6 on this host (candidates: ${candidates.join(',')})`)
  }
  hideAddressesExcept(nextAddress)
  const oldIpSans = inspectLeaf(forge, readFileSync(STATE_FILES.cert, 'utf8')).ips
  check('before the change the leaf still carries the OLD IPv6', oldIpSans.some((ip) => sameIPv6(ip, address)), `ips=${oldIpSans.join(',')}`)

  const reissuedLeaf = await waitFor(
    () => {
      const leafNow = inspectLeaf(forge, readFileSync(STATE_FILES.cert, 'utf8'))
      return leafNow.ips.some((ip) => sameIPv6(ip, nextAddress)) ? leafNow : null
    },
    { timeoutMs: 300_000, intervalMs: 500, label: `cert.pem re-issued with IP SAN ${nextAddress}` },
  )
  check('address change re-signs cert.pem with the NEW IPv6 as an IP SAN', reissuedLeaf.ips.some((ip) => sameIPv6(ip, nextAddress)), `ips=${reissuedLeaf.ips.join(',')} want ${nextAddress}`)
  check('the re-signed leaf no longer carries the OLD IPv6', !reissuedLeaf.ips.some((ip) => sameIPv6(ip, address)), `ips=${reissuedLeaf.ips.join(',')} old=${address}`)

  const movedHost = await waitFor(
    () => (sameIPv6(listenerHost(), nextAddress) ? listenerHost() : null),
    { timeoutMs: 120_000, intervalMs: 500, label: `webserver.host on ${nextAddress}` },
  )
  eq('webserver.host follows the NEW IPv6 in the single listener write', movedHost, nextAddress)

  const statusAfterMove = await waitFor(
    async () => {
      const response = await hostApi(hostToken, 'GET', `/v1/hosts/${String(host.hostId)}/status`)
      return response.status === 200 && sameIPv6(response.json?.ipv6, nextAddress) ? response.json : null
    },
    { timeoutMs: 120_000, label: `GET /v1/hosts/{id}/status carrying ${nextAddress}` },
  )
  check('GET /v1/hosts/{id}/status reports the NEW ipv6 after the address change', sameIPv6(statusAfterMove?.ipv6, nextAddress), `${String(statusAfterMove?.ipv6)} want ${nextAddress}`)
  const reportedAfterChange = await hostPut(hostToken, `/v1/hosts/${String(host.hostId)}/address`, { ipv6: nextAddress, port: FINAL_PORT })
  eq('the plugin already reported the NEW IPv6 (idempotent changed:false)', reportedAfterChange.json?.changed, false)
  eq('DNS_PROVIDER=none answers dnsUpdatedAt=null for the NEW IPv6', reportedAfterChange.json?.dnsUpdatedAt, null)

  const tlsAfterChange = await waitFor(
    async () => {
      const result = await tlsHandshake({ host: nextAddress, port: FINAL_PORT, ca: readFileSync(STATE_FILES.ca) })
      return result.ok && result.authorized === true ? result : null
    },
    { timeoutMs: 120_000, intervalMs: 500, label: `TLS handshake on [${nextAddress}]:${String(FINAL_PORT)}` },
  )
  check('the phone verifies the re-signed leaf on the NEW address with only ca.pem', tlsAfterChange.authorized === true, `authorized=${String(tlsAfterChange.authorized)}`)

  /* ---- 11. §16: the launch token survives the address change (zero owner
   * approval) and reaches the phone only as RSA-OAEP ciphertext --------------- */
  // The checks below run on the live rig, before the frozen 063-067 teardown, and
  // are printed after it (see `deferredChecks`): §15's published numbering stays.
  const deferred = []
  deferredChecks = deferred
  const caLocal = readFileSync(STATE_FILES.ca)
  const newOrigin = `https://[${nextAddress}]:${String(FINAL_PORT)}`
  console.log(`# §16: reusing the OLD launch token on the NEW authority ${newOrigin}`)

  // §16.5 items 2 + 5: the phone's real browser entry (`/?token=`), not `/connect`.
  const entryResponse = await request(newOrigin, `/?token=${encodeURIComponent(loginToken)}`, { ca: caLocal })
  check(
    'the OLD launch token on the NEW authority answers 303 (?token= browser entry)',
    entryResponse.status === 303,
    `got ${String(entryResponse.status)}`,
  )
  check(
    'the entry redirects to ./ (relative, so no host is baked into Location)',
    String(entryResponse.headers.location) === './',
    String(entryResponse.headers.location),
  )
  const entryCookie = cookiesOf(entryResponse)
  const entryCookieName = entryCookie === null ? '' : String(entryCookie).split('=')[0]
  check(
    'the entry mints a dsh-auth-<sha256(authority)> cookie',
    /^dsh-auth-[A-Za-z0-9_-]{43}$/u.test(entryCookieName),
    entryCookieName,
  )
  const oldCookieName = String(dshHttps.cookie ?? '').split('=')[0]
  check(
    'the new cookie is audience-bound to the NEW authority (name differs from the old one)',
    oldCookieName !== '' && oldCookieName !== entryCookieName,
    `${oldCookieName} vs ${entryCookieName}`,
  )
  const entryClient = new DshClient(newOrigin, caLocal)
  entryClient.cookie = entryCookie
  const statusOnNewAuthority = await entryClient.post('/api/dshLink/status')
  check(
    'the ?token= cookie gives a working Web UI session on the NEW authority (200)',
    statusOnNewAuthority.status === 200,
    `got ${String(statusOnNewAuthority.status)}`,
  )
  const statusOnNewAuthorityJson = statusOnNewAuthority.json?.data ?? null
  check(
    'the plugin captured the SAME launch token (card bootstrapUrl, §16.3)',
    statusOnNewAuthorityJson?.bootstrapUrl ===
      `${SERVER_URL.replace(/\/+$/u, '')}/app/#bootstrap=${String(host.hostId)}.${loginToken}`,
    String(statusOnNewAuthorityJson?.bootstrapUrl),
  )
  // The old authority's cookie must not be replayable against the new authority.
  const staleAuthorityClient = new DshClient(newOrigin, caLocal)
  staleAuthorityClient.cookie = dshHttps.cookie
  const staleAuthorityStatus = await staleAuthorityClient.post('/api/dshLink/status')
  check(
    'the OLD authority cookie is rejected on the NEW authority (401)',
    staleAuthorityStatus.status === 401,
    `got ${String(staleAuthorityStatus.status)}`,
  )
  const wrongTokenEntry = await request(newOrigin, `/?token=${encodeURIComponent(corruptToken(loginToken))}`, { ca: caLocal })
  check(
    'a wrong launch token on the same authority answers 401 (§16.5 item 4)',
    wrongTokenEntry.status === 401,
    `got ${String(wrongTokenEntry.status)}`,
  )

  // §16.5 item 2: no owner approval anywhere in this run.
  const pairingCalls = requestLog.filter((entry) => entry.includes('/pairing'))
  check(
    'zero /pairing/* requests in the whole run (zero owner approval)',
    pairingCalls.length === 0,
    pairingCalls.length === 0 ? `${String(requestLog.length)} requests, none pairing` : pairingCalls.join(','),
  )

  // §16.5 item 1: the token never reaches the disk or a log.
  const stateLeaks = Object.entries(STATE_FILES)
    .filter(([, path]) => existsSync(path) && readFileSync(path).toString('latin1').includes(loginToken))
    .map(([name]) => name)
  check(
    'the launch token is in NONE of the state files (§16.3: memory only)',
    stateLeaks.length === 0,
    stateLeaks.length === 0 ? `checked ${String(Object.keys(STATE_FILES).length)} files` : stateLeaks.join(','),
  )
  const persistedNow = JSON.parse(readFileSync(STATE_FILES.state, 'utf8'))
  check(
    'state.json serialises without the launch token',
    !JSON.stringify(persistedNow).includes(loginToken),
    `${String(JSON.stringify(persistedNow).length)}B`,
  )
  const dshLogText = readFileSync(logPaths['dsh-localca'], 'utf8')
  const tokenLogLines = dshLogText.split('\n').filter((line) => line.includes(loginToken))
  check(
    'only DSH own banner line carries the token: the plugin never logs it (§16.3)',
    tokenLogLines.length > 0 &&
      tokenLogLines.every((line) => /^dsh web: http:\/\/\[[^\]]+\]:\d+\/\?token=/u.test(line)),
    `${String(tokenLogLines.length)} line(s)`,
  )
  check(
    'no log line carries the #bootstrap= fragment URL (§16.3)',
    !dshLogText.includes('#bootstrap='),
  )
  const serverLogText = readFileSync(logPaths.server, 'utf8')
  check(
    'the registration server log never sees the launch token (§16.2)',
    !serverLogText.includes(loginToken),
    `${String(serverLogText.length)}B`,
  )

  // §16.5 item 3: the phone registered a key, the address change made the plugin
  // encrypt the token to it, and only ciphertext crossed the wire.
  check(
    'POST /v1/devices/me/bootstrap-key stored the RSA-OAEP public key (204)',
    bootstrapRegistration.status === 204,
    `got ${String(bootstrapRegistration.status)}`,
  )
  const bootstrapKeys = await hostApi(hostToken, 'GET', `/v1/hosts/${String(host.hostId)}/bootstrap-keys`)
  const bootstrapKeyEntry = (bootstrapKeys.json?.keys ?? []).find((entry) => entry.deviceId === onboard.deviceId)
  check(
    'GET /v1/hosts/{id}/bootstrap-keys lists the bound phone with its SPKI (plugin bearer)',
    bootstrapKeyEntry !== undefined && bootstrapKeyEntry.publicKeySpkiB64url === bootstrapKey.spki,
    `keys status ${String(bootstrapKeys.status)}`,
  )
  const importedSpki = await webcryptoImpl.subtle
    .importKey(
      'spki',
      Buffer.from(String(bootstrapKeyEntry?.publicKeySpkiB64url ?? ''), 'base64url'),
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      true,
      ['encrypt'],
    )
    .then(() => true)
    .catch(() => false)
  check(
    'the listed key is a usable RSA-OAEP-256 SPKI, and it is the only device listed',
    importedSpki && (bootstrapKeys.json?.keys ?? []).length === 1,
    `${String((bootstrapKeys.json?.keys ?? []).length)} key(s)`,
  )
  const bootstrapResponse = await waitFor(
    async () => {
      const response = await phone.api('GET', `/v1/hosts/${String(host.hostId)}/bootstrap`)
      return response.status === 200 ? response : null
    },
    { timeoutMs: 240_000, intervalMs: 500, label: 'GET /v1/hosts/{id}/bootstrap after the address change' },
  )
  const ciphertextB64url = String(bootstrapResponse.json?.ciphertextB64url ?? '')
  check(
    'the address change made the plugin relay a ciphertext (§16.3 trigger)',
    ciphertextB64url !== '',
    `${String(ciphertextB64url.length)} chars`,
  )
  check(
    'GET /v1/hosts/{id}/bootstrap carries updatedAt',
    typeof bootstrapResponse.json?.updatedAt === 'string' &&
      Number.isFinite(Date.parse(String(bootstrapResponse.json?.updatedAt))),
    String(bootstrapResponse.json?.updatedAt),
  )
  check(
    'the bootstrap response body carries no launch-token plaintext (§16.5 item 3)',
    !bootstrapResponse.text.includes(loginToken),
  )
  const ciphertextBytes = Buffer.from(ciphertextB64url, 'base64url')
  check(
    'the ciphertext is one 256-byte RSA-OAEP block (§16.1)',
    ciphertextBytes.length === 256,
    `${String(ciphertextBytes.length)}B`,
  )
  const decryptedToken = await decryptBootstrap(bootstrapKey.pair.privateKey, ciphertextB64url)
  check(
    'the phone decrypts the relayed token with its own private key (§16.4)',
    decryptedToken === loginToken,
    decryptedToken === null ? 'decrypt failed' : 'token match',
  )
  const foreignBootstrap = await other.api('GET', `/v1/hosts/${String(host.hostId)}/bootstrap`)
  check(
    'an unbound device gets 404 for the ciphertext (§16.5 item 4)',
    foreignBootstrap.status === 404,
    `got ${String(foreignBootstrap.status)}`,
  )
  check(
    'the plugin really called GET bootstrap-keys + PUT bootstrap (server log, ids only)',
    serverLogText.includes('device bootstrap key stored') &&
      serverLogText.includes('host bootstrap ciphertexts replaced'),
  )

  /* ---- 11b. §16.5 item 3: a DSH restart rotates the token, and the relayed
   * ciphertext lets the phone pick the new one up with no owner approval ------ */
  console.log('# §16: restarting DSH (expect a rotated launch token)')
  const tokenBeforeRestart = loginToken
  await stopChild('dsh')
  startDsh({ overlay, initialPort: INITIAL_PORT, label: 'dsh-localca' })
  const restartedToken = await waitFor(
    () => {
      const current = loginTokenOf()
      return current !== null && current !== tokenBeforeRestart ? current : null
    },
    { timeoutMs: 180_000, intervalMs: 500, label: 'a rotated DSH launch token' },
  )
  check(
    'a DSH process restart rotates the launch token (§16)',
    restartedToken !== tokenBeforeRestart,
    'new token captured from the restart banner',
  )
  await waitFor(() => tcpOpen(nextAddress, FINAL_PORT), {
    timeoutMs: 180_000,
    label: `the restarted listener on [${nextAddress}]:${String(FINAL_PORT)}`,
  })
  const restartedBootstrap = await waitFor(
    async () => {
      const response = await phone.api('GET', `/v1/hosts/${String(host.hostId)}/bootstrap`)
      if (response.status !== 200) return null
      const plain = await decryptBootstrap(bootstrapKey.pair.privateKey, String(response.json?.ciphertextB64url ?? ''))
      return plain === restartedToken ? { plain } : null
    },
    { timeoutMs: 240_000, intervalMs: 1000, label: 'the plugin relaying the rotated token' },
  )
  check(
    'after the restart the relayed ciphertext decrypts to the NEW token (§16.5 item 3)',
    restartedBootstrap.plain === restartedToken,
  )
  const restartedEntry = await request(newOrigin, `/?token=${encodeURIComponent(restartedToken)}`, { ca: caLocal })
  check(
    'the NEW token mints a cookie on the unchanged address (303)',
    restartedEntry.status === 303,
    `got ${String(restartedEntry.status)}`,
  )
  const restartedClient = new DshClient(newOrigin, caLocal)
  restartedClient.cookie = cookiesOf(restartedEntry)
  const restartedStatus = await restartedClient.post('/api/dshLink/status')
  check(
    'the restarted token gives a working Web UI session (200)',
    restartedStatus.status === 200,
    `got ${String(restartedStatus.status)}`,
  )
  const staleTokenEntry = await request(newOrigin, `/?token=${encodeURIComponent(tokenBeforeRestart)}`, { ca: caLocal })
  check(
    'the pre-restart token is dead after the restart (401)',
    staleTokenEntry.status === 401,
    `got ${String(staleTokenEntry.status)}`,
  )

  /* ---- 12. teardown ---- */
  // Frozen §15 assertions 063-067: printed in place (no buffering).
  deferredChecks = null
  await stopChild('dsh')
  check('dsh process exited after teardown', dshChild.exitCode !== null, String(dshChild.exitCode))
  await stopChild('server')
  await new Promise((resolveClose) => proxy.close(resolveClose))
  proxy = null
  await sleep(400)
  eq(`no listener left on the local-CA port [${address}]`, await tcpOpen(address, FINAL_PORT), false)
  eq('no listener left on the loopback plugin port', await tcpOpen('::1', FINAL_PORT), false)
  eq('no listener left on the e2e proxy port', await tcpOpen('127.0.0.1', PROXY_PORT), false)
  eq('no listener left on the e2e server port', await tcpOpen('127.0.0.1', SERVER_PORT), false)

  /* ---- 13. §16: the store keeps a public key + ciphertext, never the token ---
   * Read after the server stopped so the file-backed PGlite directory is quiescent
   * (a second connection during the run would race the writer, not add evidence). */
  console.log(`# §16: reading the PGlite store at ${DIRS.db}`)
  deferredChecks = deferred
  try {
    const { PGlite } = await import(
      pathToFileURL(join(ROOT, 'packages', 'server', 'node_modules', '@electric-sql', 'pglite', 'dist', 'index.js')).href
    )
    const database = await PGlite.create(DIRS.db)
    try {
      const ciphertextRows = await database.query(
        'SELECT device_id, host_id, ciphertext, updated_at FROM device_bootstrap_ciphertexts',
      )
      const ciphertextTable = JSON.stringify(ciphertextRows.rows)
      check(
        'device_bootstrap_ciphertexts: no plaintext token in any column (§16.5 item 3)',
        !ciphertextTable.includes(loginToken) && !ciphertextTable.includes(restartedToken),
        `${String(ciphertextRows.rows.length)} row(s)`,
      )
      check(
        'device_bootstrap_ciphertexts holds this device + host row with a 342-char ciphertext',
        ciphertextRows.rows.some(
          (row) =>
            row.device_id === onboard.deviceId &&
            row.host_id === host.hostId &&
            String(row.ciphertext).length === 342,
        ),
        ciphertextRows.rows.map((row) => String(row.device_id).slice(0, 8)).join(','),
      )
      const deviceRows = await database.query('SELECT * FROM devices')
      check(
        'devices: no plaintext token in any column',
        !JSON.stringify(deviceRows.rows).includes(loginToken) &&
          !JSON.stringify(deviceRows.rows).includes(restartedToken),
        `${String(deviceRows.rows.length)} row(s)`,
      )
      const deviceRow = deviceRows.rows.find((row) => row.id === onboard.deviceId)
      check(
        'devices.bootstrap_public_key stores the SPKI public key, never a token',
        deviceRow?.bootstrap_public_key === bootstrapKey.spki,
        `${String(deviceRow?.bootstrap_public_key).slice(0, 24)}…`,
      )
      const hostRows = await database.query('SELECT * FROM hosts')
      check(
        'hosts: no plaintext token in any column',
        !JSON.stringify(hostRows.rows).includes(loginToken) &&
          !JSON.stringify(hostRows.rows).includes(restartedToken),
        `${String(hostRows.rows.length)} row(s)`,
      )
    } finally {
      await database.close()
    }
  } finally {
    deferredChecks = null
    flushDeferredChecks(deferred)
  }
}

try {
  await main()
} catch (error) {
  failed += 1
  console.log(`FAIL --- harness error: ${error instanceof Error ? error.message : String(error)}`)
  console.log(`--- dsh log tail ---\n${tailLog('dsh-localca')}`)
  console.log(`--- server log tail ---\n${tailLog('server')}`)
} finally {
  await stopChild('dsh').catch(() => undefined)
  await stopChild('server').catch(() => undefined)
  try {
    proxy?.close()
  } catch {
    // already closed
  }
  for (const stream of Object.values(logStreams)) stream.end()
  const total = passed + failed
  console.log(`LOCALCA RESULT: ${String(passed)} passed, ${String(failed)} failed (${String(total)} assertions)`)
  if (!KEEP) rmSync(TMP, { recursive: true, force: true })
  else console.log(`== workdir kept in ${TMP}`)
  process.exitCode = failed === 0 ? 0 : 1
}
