#!/usr/bin/env node
/**
 * T8 end-to-end acceptance (docs/TASKS.md T8).
 *
 * Topology (all inside a throwaway directory, never `~/.dsh`):
 *
 *   e2e.mjs ── HTTPS ──> TLS terminator (in-process, self-signed CA)  ── HTTP ──> registration
 *      │                                                                           server (PGlite)
 *      └── HTTP/HTTPS ──> DSH 0.2.3-alpha.4 (rig Node, temp DSH_HOME, dsh-link plugin)
 *
 * The registration server only speaks HTTP (docs/CONTRACTS.md §14.8 requires the
 * e2e to use HTTPS because the session cookie is `Secure`); a TLS terminator in
 * front of it is the same reverse-proxy shape the deployment uses, and it lets
 * the e2e prove the cookie actually flows over TLS. `PUBLIC_URL` is the proxy
 * origin, so WebAuthn origin, CSRF same-origin and `verificationUri` all match.
 *
 * Every scenario prints one PASS/FAIL line with evidence; exit code 0 means all
 * of them passed. Use E2E_KEEP=1 to keep the logs, E2E_TMP=<dir> to fix the
 * working directory, DSK_RIG to reuse another rig.
 */
import { execFileSync, spawn } from 'node:child_process'
import { webcrypto as webcryptoImpl } from 'node:crypto'
import { createWriteStream, existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createServer as createHttpsServer } from 'node:https'
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import os from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { createAssertion, createAttestation, createCredential } from './authenticator.mjs'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
const RIG = process.env.DSH_RIG ?? '/tmp/dsh-rig'
const NODE = process.env.E2E_NODE ?? process.execPath
const DSH_BIN = process.env.DSH_BIN ?? join(RIG, 'dsh', 'node_modules', '.bin', 'dsh')
const TMP = process.env.E2E_TMP ?? join(os.tmpdir(), `dsh-e2e-${String(Date.now())}`)
const KEEP = process.env.E2E_KEEP === '1'

const BASE_DOMAIN = 'dsh-link.test'
const ADMIN_TOKEN = 'e2e-admin-token-0123456789'
const SESSION_SECRET = 'e2e-session-secret-0123456789abcdef'
const DEVICE_NAME = 'e2e-phone-A'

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
  dsh: join(DIRS.certs, 'dsh.pem'),
  dshKey: join(DIRS.certs, 'dsh-key.pem'),
}

/* ------------------------------------------------------------------ */
/* Assertions                                                          */
/* ------------------------------------------------------------------ */

let passed = 0
let failed = 0
const checks = []

function check(name, ok, evidence = '') {
  const total = passed + failed + 1
  const line = `${ok ? 'PASS' : 'FAIL'} ${String(total).padStart(3, '0')} ${name}${evidence === '' ? '' : ` [${evidence}]`}`
  checks.push({ name, ok, evidence })
  if (ok) passed += 1
  else failed += 1
  console.log(line)
  return ok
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

/** One HTTP(S) round trip. `ca` makes the self-signed chain verifiable. */
function request(origin, path, options = {}) {
  const { method = 'GET', body, headers = {}, ca, timeoutMs = 20_000 } = options
  return new Promise((resolveRequest, reject) => {
    const url = new URL(path, origin)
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
          const text = Buffer.concat(chunks).toString('utf8')
          let json = null
          try {
            json = text === '' ? null : JSON.parse(text)
          } catch {
            json = null
          }
          resolveRequest({ status: res.statusCode ?? 0, headers: res.headers, text, json })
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
    // An explicit Authorization header wins: tests need to send a *wrong* admin
    // token, and silently replacing it made the 401 assertion pass against the
    // real token.
    if (admin && requestHeaders.authorization === undefined) {
      requestHeaders.authorization = `Bearer ${ADMIN_TOKEN}`
    }
    if (csrf) {
      requestHeaders['x-dshlink-client'] = '1'
      // Explicit Origin wins: the cross-origin test sends a foreign origin on purpose.
      if (requestHeaders.origin === undefined) requestHeaders.origin = this.origin
    }
    if (this.cookie !== null) requestHeaders.cookie = this.cookie
    const response = await request(this.origin, path, {
      method,
      body,
      headers: requestHeaders,
      ca: this.ca,
    })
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

function spawnLogged(label, command, args, env) {
  const logPath = join(DIRS.logs, `${label}.log`)
  const stream = createWriteStream(logPath, { flags: 'w' })
  logStreams[label] = { stream, path: logPath }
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
  if (child === null) return true
  children[name] = null
  child.kill('SIGTERM')
  await waitExit(child)
  return child.exitCode !== null
}

/* ------------------------------------------------------------------ */
/* Certificates                                                        */
/* ------------------------------------------------------------------ */

function makeCertificates() {
  mkdirSync(DIRS.certs, { recursive: true })
  run('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '3',
    '-subj', '/CN=dsh-link-e2e-ca',
    '-addext', 'basicConstraints=critical,CA:TRUE',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
    '-keyout', CERTS.caKey, '-out', CERTS.ca,
  ])
  const makeLeaf = (name, subject, sans) => {
    const key = join(DIRS.certs, `${name}-key.pem`)
    const csr = join(DIRS.certs, `${name}.csr`)
    const cert = join(DIRS.certs, `${name}.pem`)
    const ext = join(DIRS.certs, `${name}.ext`)
    writeFileSync(
      ext,
      [
        'basicConstraints=CA:FALSE',
        'keyUsage=digitalSignature,keyEncipherment',
        'extendedKeyUsage=serverAuth',
        `subjectAltName=${sans.join(',')}`,
        '',
      ].join('\n'),
    )
    run('openssl', ['req', '-newkey', 'rsa:2048', '-nodes', '-subj', `/CN=${subject}`, '-keyout', key, '-out', csr])
    run('openssl', [
      'x509', '-req', '-in', csr, '-CA', CERTS.ca, '-CAkey', CERTS.caKey, '-CAcreateserial',
      '-days', '3', '-extfile', ext, '-out', cert,
    ])
    return { cert, key }
  }
  const proxy = makeLeaf('proxy', '127.0.0.1', ['IP:127.0.0.1', 'DNS:localhost'])
  writeFileSync(CERTS.proxy, readFileSync(proxy.cert))
  writeFileSync(CERTS.proxyKey, readFileSync(proxy.key))
  return { makeLeaf }
}

/** Called once per run: regenerating the CA would invalidate the proxy listener. */
let makeLeaf = null

/* ------------------------------------------------------------------ */
/* TLS terminator in front of the registration server                  */
/* ------------------------------------------------------------------ */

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
/* DSH plumbing                                                        */
/* ------------------------------------------------------------------ */

function dshEnv() {
  return {
    ...process.env,
    DSH_HOME: DIRS.home,
    DSH_TELEMETRY_DISABLED: '1',
    NODE_EXTRA_CA_CERTS: CERTS.ca,
    PATH: `${dirname(NODE)}:${process.env.PATH ?? ''}`,
  }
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
  // One literal row, so the plugin's write is the observable change (§13, T7 rig).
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

function writeOverlay(path, { serverUrl, port, interfaceName }) {
  writeFileSync(
    path,
    [
      '- insert:',
      '    - id: dsh-link',
      '      name: dsh-link',
      '      config:',
      `        server: ${serverUrl}`,
      `        port: ${String(port)}`,
      `        interface: ${interfaceName}`,
      '        addressPollSec: 10',
      '        renewBeforeDays: 30',
      // §15: the default is `local-ca`; this scenario keeps proving the ACME /
      // DNS-01 path (fake DNS provider), so the mode is pinned explicitly.
      '        certMode: acme',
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

function loginTokenOf(logPath) {
  try {
    const match = /token=([A-Za-z0-9._~-]+)/u.exec(readFileSync(logPath, 'utf8'))
    return match?.[1] ?? null
  } catch {
    return null
  }
}

async function waitFor(fn, { timeoutMs = 30_000, intervalMs = 300, label = 'condition' } = {}) {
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

class DshClient {
  /** `ca` is required once the plugin moves the listener to HTTPS (phase B). */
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

/** Connect to a listener: wait for it, log in and return a client. */
async function connectDsh(origin, token) {
  const ca = readFileSync(CERTS.ca)
  const client = new DshClient(origin, ca)
  await waitFor(
    async () => {
      const probe = await request(origin, '/', { timeoutMs: 2000, ca }).catch(() => null)
      if (probe === null) return false
      return client.login(token)
    },
    { timeoutMs: 40_000, label: `DSH listener ${origin}` },
  )
  return client
}

function patchText() {
  try {
    return readFileSync(PATCH, 'utf8')
  } catch {
    return ''
  }
}

const patchIds = () => [...patchText().matchAll(/^- id: (.+)$/gmu)].map((match) => match[1].trim())

/* ------------------------------------------------------------------ */
/* Registration server                                                 */
/* ------------------------------------------------------------------ */

function startServer(port) {
  const { child, logPath } = spawnLogged('server', NODE, [join(ROOT, 'packages', 'server', 'dist', 'main.js')], {
    ...process.env,
    PORT: String(port),
    HOST: '127.0.0.1',
    PUBLIC_URL: `https://127.0.0.1:${String(PROXY_PORT)}/`,
    DATABASE_URL: `pglite:${DIRS.db}`,
    DNS_PROVIDER: 'fake',
    DSH_BASE_DOMAIN: BASE_DOMAIN,
    SESSION_SECRET,
    ADMIN_TOKEN,
    LOG_LEVEL: 'info',
    // The direct prober validates the host's chain; the e2e CA is not in the
    // system store, so it is injected exactly like a private CA in production.
    NODE_EXTRA_CA_CERTS: CERTS.ca,
    WEB_DIST: join(ROOT, 'packages', 'web', 'dist'),
  })
  children.server = child
  return { child, logPath }
}

/* ------------------------------------------------------------------ */
/* Scenario helpers                                                    */
/* ------------------------------------------------------------------ */

/** Onboard a phone exactly like the T5 UI: non-extractable device key, Passkey. */
async function onboardDevice(phone, name) {
  const invite = await phone.api('POST', '/v1/admin/invites', { label: name }, { csrf: false, admin: true })
  const code = invite.json?.inviteCode
  const pair = await webcryptoImpl.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign', 'verify'],
  )
  const jwk = await webcryptoImpl.subtle.exportKey('jwk', pair.publicKey)
  const redeem = await phone.api('POST', '/v1/invites/redeem', {
    inviteCode: code,
    deviceName: name,
    publicKeyJwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y },
    platform: 'e2e-node',
  })
  // `packages/web/src/device-key.ts` signs with WebCrypto, i.e. raw r || s.
  const rawSignature = Buffer.from(
    await webcryptoImpl.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      pair.privateKey,
      Buffer.from(String(redeem.json?.challenge), 'utf8'),
    ),
  )
  // The private key must stay non-extractable (the T5 invariant).
  const exportable = await webcryptoImpl.subtle
    .exportKey('pkcs8', pair.privateKey)
    .then(() => true)
    .catch(() => false)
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
  return {
    invite,
    redeem,
    signed,
    verified,
    credential,
    deviceId: redeem.json?.deviceId,
    rawSignatureLength: rawSignature.length,
    privateKeyExportable: exportable,
    options,
    cookie: phone.cookie,
  }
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
let hostA = null
let tokenA = null

async function main() {
  mkdirSync(DIRS.logs, { recursive: true })
  console.log(`# e2e workdir ${TMP}`)
  console.log(`# ports proxy=${String(PROXY_PORT)} server=${String(SERVER_PORT)} dsh=http://[::1]:${String(INITIAL_PORT)} https=:${String(FINAL_PORT)}`)

  /* ---- 0. artifacts + HTTPS termination ---- */
  const artifacts = [
    join(ROOT, 'packages/server/dist/main.js'),
    join(ROOT, 'packages/server/dist/db/migrations/001_core.sql'),
    join(ROOT, 'packages/web/dist/index.html'),
    join(ROOT, 'packages/dsh-link/dist/index.js'),
  ]
  check('built artifacts present (server dist + migrations, web dist, plugin dist)', artifacts.every((path) => existsSync(path)), artifacts.filter((path) => !existsSync(path)).join(','))
  truthy('rig node available', existsSync(NODE), NODE)
  truthy('rig dsh 0.2.3-alpha.4 installed', existsSync(DSH_BIN), DSH_BIN)

  makeLeaf = makeCertificates().makeLeaf
  check('self-signed CA + leaf certificates generated', existsSync(CERTS.ca) && existsSync(CERTS.proxy))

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
  eq('server healthz over HTTPS (PUBLIC_URL origin)', health.json?.ok, true)
  const loopback = await request(`http://127.0.0.1:${String(SERVER_PORT)}`, '/v1/healthz')
  eq('server itself listens on plain HTTP loopback (TLS terminated by the proxy)', loopback.status, 200)

  /* ---- 1. admin onboarding ---- */
  const invite = await phone.api('POST', '/v1/admin/invites', { label: 'e2e-A' }, { csrf: false, admin: true })
  eq('admin invite created', invite.status, 200)
  const inviteCode = String(invite.json?.inviteCode ?? '')
  eq('invite code is 26 symbols (contract §2.2)', inviteCode.replace(/[- ]/gu, '').length, 26)
  const badAdmin = await phone.api('POST', '/v1/admin/invites', {}, { csrf: false, admin: true, headers: { authorization: 'Bearer wrong-token-000000' } })
  eq('admin endpoint rejects a wrong token (401)', badAdmin.status, 401)

  /* ---- 2. device registration + Passkey success path ---- */
  const onboard = await onboardDevice(phone, DEVICE_NAME)
  eq('invite redeemed with a device key', onboard.redeem.status, 200)
  eq('device key is non-extractable (T5 invariant)', onboard.privateKeyExportable, false)
  eq('device signature is the 64-byte WebCrypto form', onboard.rawSignatureLength, 64)
  eq('device signature accepted (raw r||s, T5 interop)', onboard.signed.status, 200)
  eq('Passkey creation options returned', onboard.signed.json?.passkeyRequired, true)
  eq('WebAuthn rpId follows PUBLIC_URL', onboard.options?.rp?.id, '127.0.0.1')
  eq('Passkey attestation verified', onboard.verified.status, 200)
  const sessionCookie = onboard.verified.headers['set-cookie']?.[0] ?? ''
  check('session cookie is Secure + HttpOnly + SameSite=Lax', /Secure/iu.test(sessionCookie) && /HttpOnly/iu.test(sessionCookie) && /SameSite=Lax/iu.test(sessionCookie), sessionCookie.replace(/dshlink_session=[^;]+/u, 'dshlink_session=<redacted>'))
  const me = await phone.api('GET', '/v1/devices/me')
  eq('session issued for the device', me.json?.deviceId, onboard.deviceId)
  eq('device has exactly one Passkey', me.json?.passkeys, 1)
  const recovery = await phone.api('POST', '/v1/devices/me/recovery-codes', {})
  eq('Passkey attestation counts as step-up (recovery codes issued)', recovery.status, 200)
  eq('recovery codes count (contract §12.6)', recovery.json?.codes?.length, 10)
  // Second login path: Passkey assertion.
  const requestOptions = await phone.api('POST', '/v1/auth/passkey/options', { deviceId: onboard.deviceId })
  eq('login request options returned', requestOptions.status, 200)
  const assertion = createAssertion(onboard.credential, requestOptions.json?.passkeyOptions ?? {}, PUBLIC_ORIGIN, 1)
  const assertionVerified = await phone.api('POST', '/v1/auth/passkey/verify', {
    deviceId: onboard.deviceId,
    challenge: requestOptions.json?.passkeyOptions?.challenge,
    assertion,
  })
  eq('Passkey assertion login verified', assertionVerified.status, 200)
  phone.cookie = onboard.cookie // keep the step-up session for the host flows
  const csrfMissing = await phone.api('POST', '/v1/host-codes/lookup', { hostCode: 'AAAAAAAA' }, { csrf: false, headers: { origin: PUBLIC_ORIGIN } })
  eq('session write without X-DshLink-Client is 403', csrfMissing.status, 403)
  const crossOrigin = await phone.api('POST', '/v1/host-codes/lookup', { hostCode: 'AAAAAAAA' }, { headers: { origin: 'https://evil.example' } })
  eq('session write from another origin is 403', crossOrigin.status, 403)

  /* ---- 3. host code binding through the plugin ---- */
  prepareHome(INITIAL_PORT)
  const overlayA = join(TMP, 'overlay-a.yml')
  writeOverlay(overlayA, { serverUrl: SERVER_URL, port: FINAL_PORT, interfaceName: 'lo0' })
  const patchBefore = patchText()
  const runA = startDsh({ overlay: overlayA, initialPort: INITIAL_PORT, label: 'dsh-a' })
  const token = await waitFor(() => loginTokenOf(runA.logPath), { timeoutMs: 40_000, label: 'DSH login token' })
  const dshA = await connectDsh(`http://[::1]:${String(INITIAL_PORT)}`, token)
  // A *fresh* client: `dshA` already holds a session cookie, so reusing it would
  // only re-test the authenticated path.
  const anonClient = new DshClient(`http://[::1]:${String(INITIAL_PORT)}`, readFileSync(CERTS.ca))
  const anon = await anonClient.post('/api/dshLink/status')
  eq('DSH Remote route rejects anonymous callers (401)', anon.status, 401)
  // DSH 0.2.3 gates every non-public path behind the session cookie, `/` included
  // (T7 rig, scripts/rig/run-t7.sh:151); the login page itself is `/connect`.
  const rootPage = await request(`http://[::1]:${String(INITIAL_PORT)}`, '/')
  eq('DSH refuses the app shell without a session (401, T7 baseline)', rootPage.status, 401)
  // What an unauthenticated visitor gets: the HTML login gate (401) and nothing
  // from `/api` (asserted above) — the contract's "只能看到登录页".
  check(
    'the unauthenticated response is the HTML login gate, not host data',
    rootPage.status === 401 &&
      String(rootPage.headers['content-type']).startsWith('text/html') &&
      !/<script[^>]+>\s*[^<]*(hostCode|deviceToken|session)/iu.test(rootPage.text),
    `${String(rootPage.headers['content-type'])} ${String(rootPage.text.length)}B`,
  )

  const bindRequest = dshA.post('/api/dshLink/bind').catch((error) => ({ status: 0, json: { error: String(error) } }))
  const statusA = await waitFor(async () => {
    const snapshot = await dshA.status()
    return snapshot?.hostCode === null || snapshot?.hostCode === undefined ? null : snapshot
  }, { timeoutMs: 40_000, label: 'plugin host code' })
  const hostCode = statusA.hostCode
  eq('plugin exposes an 8-symbol host code', String(hostCode.hostCode).length, 8)
  const lookup = await phone.api('POST', '/v1/host-codes/lookup', { hostCode: hostCode.hostCode })
  eq('phone looks the host code up (pending)', lookup.json?.status, 'pending')
  eq('lookup codeId matches the plugin code', lookup.json?.codeId, hostCode.codeId)
  const approve = await phone.api('POST', `/v1/host-codes/${String(hostCode.codeId)}/approve`, {})
  eq('phone approves the host code', approve.status, 200)
  hostA = approve.json
  truthy('host fqdn allocated under the base domain', String(hostA.fqdn).endsWith(`.${BASE_DOMAIN}`), hostA.fqdn)
  const bindResult = await Promise.race([bindRequest, sleep(90_000).then(() => null)])
  eq('plugin bind() completed', bindResult?.json?.ok, true)
  const bound = bindResult?.json?.data ?? {}
  eq('plugin reports bound', bound.bound, true)
  eq('plugin state is bound (no IPv6 on lo0)', bound.state, 'bound')
  check('plugin degrades to no_ipv6 instead of touching the config', Array.isArray(bound.degradation) && bound.degradation.includes('no_ipv6'), JSON.stringify(bound.degradation))
  eq('plugin identity matches the approved host', bound.host?.fqdn, hostA.fqdn)
  eq('plugin holds a working device token (bindings listed with it)', bound.bindings?.[0]?.deviceName, DEVICE_NAME)
  eq('plugin talks to the e2e registration server', bound.server, SERVER_URL)
  const hostTokenPath = join(DIRS.state, 'host-token')
  truthy('device token persisted in the state directory (0600)', existsSync(hostTokenPath) && (statSync(hostTokenPath).mode & 0o777) === 0o600, existsSync(hostTokenPath) ? (statSync(hostTokenPath).mode & 0o777).toString(8) : 'missing')
  tokenA = existsSync(hostTokenPath) ? readFileSync(hostTokenPath, 'utf8').trim() : ''
  const adminHosts = await phone.api('GET', '/v1/admin/hosts', undefined, { csrf: false, admin: true })
  const adminHost = (adminHosts.json?.hosts ?? []).find((entry) => entry.hostId === hostA.hostId)
  eq('server records the binding for the approved phone', adminHost?.bindings, 1)
  const deviceHosts = await phone.api('GET', '/v1/devices/me/hosts')
  eq('phone host list contains the bound host', deviceHosts.json?.hosts?.[0]?.hostId, hostA.hostId)
  truthy('phone host list carries the bindingId (contract §12.3)', deviceHosts.json?.hosts?.[0]?.bindingId, deviceHosts.json?.hosts?.[0]?.bindingId)

  /* ---- 4. ready state -> three rows, listener move, self-heal ---- */
  await stopChild('dsh')
  eq('plugin process stopped before the ready phase', children.dsh, null)
  // Certificate for the assigned fqdn; `n/a` for probe trust comes from the CA.
  const globalAddresses = []
  for (const list of Object.values(os.networkInterfaces())) {
    for (const entry of list ?? []) {
      if (entry.family === 'IPv6' && !entry.internal && !/^fe80:/iu.test(entry.address)) globalAddresses.push(entry.address)
    }
  }
  truthy('host has a global IPv6 to serve on', globalAddresses.length > 0, globalAddresses.join(','))
  const leaf = makeLeaf('dsh', String(hostA.fqdn), [
    `DNS:${String(hostA.fqdn)}`,
    'IP:::1',
    'IP:127.0.0.1',
    ...globalAddresses.map((address) => `IP:${address}`),
  ])
  writeFileSync(CERTS.dsh, readFileSync(leaf.cert))
  writeFileSync(CERTS.dshKey, readFileSync(leaf.key))
  mkdirSync(DIRS.state, { recursive: true })
  // Pre-seeded `ready` state, as in the T7 rig: the certificate exists, so the
  // plugin re-applies the listener rows without reaching ACME.
  writeFileSync(
    join(DIRS.state, 'state.json'),
    `${JSON.stringify({
      version: 1,
      state: 'ready',
      degradation: [],
      updatedAt: new Date().toISOString(),
      host: { hostId: hostA.hostId, subdomain: hostA.subdomain, fqdn: hostA.fqdn },
      acmeAccountUrl: null,
      certificate: { notBefore: new Date(Date.now() - 3_600_000).toISOString(), notAfter: new Date(Date.now() + 60 * 86_400_000).toISOString() },
    })}\n`,
  )
  writeFileSync(join(DIRS.state, 'cert.pem'), readFileSync(CERTS.dsh))
  writeFileSync(join(DIRS.state, 'key.pem'), readFileSync(CERTS.dshKey))

  const overlayB = join(TMP, 'overlay-b.yml')
  writeOverlay(overlayB, { serverUrl: SERVER_URL, port: FINAL_PORT, interfaceName: 'auto' })
  const runB = startDsh({ overlay: overlayB, initialPort: INITIAL_PORT, label: 'dsh-b' })
  const pidBefore = runB.child.pid
  const tokenB = await waitFor(() => loginTokenOf(runB.logPath), { timeoutMs: 40_000, label: 'DSH login token (phase B)' })
  await waitFor(() => patchIds().length === 3, { timeoutMs: 40_000, label: 'three listener rows' })
  eq('profile patch carries exactly the three listener rows', patchIds().join(' '), 'webserver web-runtime connection')
  check('the three rows were written by the plugin, not the e2e', patchText() !== patchBefore)
  eq('webserver keeps its unrelated keys (compression trio)', (patchText().match(/compression/gu) ?? []).length, 3)
  eq('webserver port moved to the plugin port', patchText().includes(`port: ${String(FINAL_PORT)}`), true)
  check('webserver tls.certFile/keyFile are absolute state paths', patchText().includes(`certFile: ${join(DIRS.state, 'cert.pem')}`) && patchText().includes(`keyFile: ${join(DIRS.state, 'key.pem')}`))
  check('web-runtime publicUrl follows the listener', /publicUrl: https:\/\/\[::1\]:\d+\//u.test(patchText()), patchText().split('\n').find((line) => line.includes('publicUrl')))
  check('connection trustedHosts gained the host fqdn', patchText().includes(String(hostA.fqdn)))
  await waitFor(async () => !(await tcpOpen('::1', INITIAL_PORT)), { timeoutMs: 30_000, label: 'initial HTTP listener closing' })
  check('old listener on the initial port is closed', !(await tcpOpen('::1', INITIAL_PORT)), `[::1]:${String(INITIAL_PORT)}`)
  const httpsListen = await waitFor(() => tcpOpen('::1', FINAL_PORT), { timeoutMs: 30_000, label: 'HTTPS listener on [::1]' })
  check('HTTPS listener is up on the plugin port', httpsListen)
  eq('dsh process survived the row reload (same pid)', runB.child.pid, pidBefore)
  const unauth = await request(`https://[::1]:${String(FINAL_PORT)}`, '/', { ca: readFileSync(CERTS.ca) })
  eq('new HTTPS listener answers 401 without a cookie', unauth.status, 401)
  const dshB1 = await connectDsh(`https://[::1]:${String(FINAL_PORT)}`, tokenB)
  const readySnapshot = await waitFor(async () => {
    const snapshot = await dshB1.status()
    return snapshot?.state === 'ready' ? snapshot : null
  }, { timeoutMs: 30_000, label: 'plugin ready' })
  eq('plugin state is ready after re-applying the rows', readySnapshot.state, 'ready')
  eq('plugin reports the public URL of the listener', String(readySnapshot.publicUrl).startsWith(`https://[::1]:${String(FINAL_PORT)}`), true)
  truthy('plugin reports the certificate window', readySnapshot.certificate?.notAfter, JSON.stringify(readySnapshot.certificate))

  /* ---- 5. address report -> DNS (the plugin's own monitor) ---- */
  // The monitor closes the ::1 listener as part of the move, so polling through
  // `dshB1` would race its own teardown: the address the plugin applied is read
  // from the rows it wrote instead.
  const applied = await waitFor(async () => {
    const match = /^\s*host: ([0-9a-f:]+)$/mu.exec(patchText())
    return match !== null && match[1] !== '::1' ? match[1] : null
  }, { timeoutMs: 90_000, label: 'address monitor applying the global IPv6', intervalMs: 500 })
  const address = String(applied)
  truthy('address monitor selected a global unicast IPv6', /^[23][0-9a-f]{3}:/iu.test(address), address)
  check('webserver.host follows the reported address', patchText().includes(`host: ${address}`), address)
  check('web-runtime publicUrl follows the reported address', patchText().includes(`publicUrl: https://[${address}]:${String(FINAL_PORT)}/`))
  check('loopback listener closed once the global address is applied', !(await tcpOpen('::1', FINAL_PORT)))
  eq('listener on the global address answers 401', (await request(`https://[${address}]:${String(FINAL_PORT)}`, '/', { ca: readFileSync(CERTS.ca) })).status, 401)
  eq('dsh pid unchanged after the address change', runB.child.pid, pidBefore)
  const statusAfter = (await phone.api('GET', '/v1/admin/hosts', undefined, { csrf: false, admin: true })).json?.hosts?.find((entry) => entry.hostId === hostA.hostId)
  check('server stored the plugin address report (AAAA write path)', sameIPv6(statusAfter?.ipv6, address), `${statusAfter?.ipv6} vs ${address}`)
  eq('server stored the plugin port', statusAfter?.port, FINAL_PORT)
  truthy('server refreshed lastSeenAt from the report', statusAfter?.lastSeenAt, statusAfter?.lastSeenAt)
  const idempotent = await hostPut(tokenA, `/v1/hosts/${String(hostA.hostId)}/address`, { ipv6: address, port: FINAL_PORT })
  eq('same address report is idempotent (changed:false)', idempotent.json?.changed, false)
  const moved = await hostPut(tokenA, `/v1/hosts/${String(hostA.hostId)}/address`, { ipv6: '2001:4860:4860::8888', port: FINAL_PORT })
  eq('address change rewrites DNS (changed:true)', moved.json?.changed, true)
  eq('address change reports the host fqdn', moved.json?.fqdn, hostA.fqdn)
  const restored = await hostPut(tokenA, `/v1/hosts/${String(hostA.hostId)}/address`, { ipv6: address, port: FINAL_PORT })
  eq('address moved back for the probe', restored.json?.changed, true)

  /* ---- 6. ACME TXT through the fake DNS ---- */
  const txt = await hostPut(tokenA, `/v1/hosts/${String(hostA.hostId)}/acme-challenge`, { values: ['e2e-txt-1', 'e2e-txt-2'] })
  eq('ACME TXT written and visible', txt.json?.visible, true)
  truthy('fake DNS reports nameservers', Array.isArray(txt.json?.nameservers) && txt.json.nameservers.length > 0, JSON.stringify(txt.json?.nameservers))
  const txtCleared = await hostApi(tokenA, 'DELETE', `/v1/hosts/${String(hostA.hostId)}/acme-challenge`, {})
  eq('ACME TXT cleared (204)', txtCleared.status, 204)
  const txtAgain = await hostPut(tokenA, `/v1/hosts/${String(hostA.hostId)}/acme-challenge`, { values: ['e2e-txt-3'] })
  eq('ACME TXT can be written again after clearing', txtAgain.json?.visible, true)
  await hostApi(tokenA, 'DELETE', `/v1/hosts/${String(hostA.hostId)}/acme-challenge`, {})

  /* ---- 7. reachability probe against the real TLS listener ---- */
  const probe = await hostApi(tokenA, 'POST', `/v1/hosts/${String(hostA.hostId)}/probe`, {})
  eq('probe reaches the DSH TLS listener (self-signed CA injected)', probe.json?.status, 'reachable')
  truthy('probe reports a latency', typeof probe.json?.latencyMs === 'number', String(probe.json?.latencyMs))
  eq('probe source is the server prober', probe.json?.source, 'prober')
  const storedProbe = (await phone.api('GET', '/v1/admin/hosts', undefined, { csrf: false, admin: true })).json?.hosts?.find((entry) => entry.hostId === hostA.hostId)?.probe
  eq('probe result recorded on the host', storedProbe?.status, 'reachable')
  const dshB2 = await connectDsh(`https://[${address}]:${String(FINAL_PORT)}`, tokenB)
  const finalStatus = await dshB2.status()
  eq('Remote routes self-healed after the edits', finalStatus?.state, 'ready')
  eq('plugin session cookie works on the new listener origin', finalStatus?.publicUrl?.includes(address), true)
  eq('dsh pid still unchanged after probe', runB.child.pid, pidBefore)

  /* ---- 8. phone pages ---- */
  const ca = readFileSync(CERTS.ca)
  const rootRedirect = await request(PUBLIC_ORIGIN, '/', { ca })
  eq('GET / redirects to the phone app', rootRedirect.status, 302)
  eq('redirect target', rootRedirect.headers.location, '/app/')
  const appIndex = await request(PUBLIC_ORIGIN, '/app/', { ca })
  eq('phone app index served', appIndex.status, 200)
  truthy('phone app is HTML', String(appIndex.headers['content-type']).startsWith('text/html'), String(appIndex.headers['content-type']))
  const csp = String(appIndex.headers['content-security-policy'] ?? '')
  check('CSP present and without unsafe-inline', csp.includes("default-src 'self'") && csp.includes("script-src 'self'") && !csp.includes('unsafe-inline'), csp)
  const bindPage = await request(PUBLIC_ORIGIN, '/app/bind', { ca })
  eq('bind page served', bindPage.status, 200)
  truthy('bind page carries the CSP', String(bindPage.headers['content-security-policy'] ?? '').includes("script-src 'self'"))
  const hostsPage = await request(PUBLIC_ORIGIN, '/app/hosts', { ca })
  eq('hosts page served', hostsPage.status, 200)
  const phoneHosts = await phone.api('GET', '/v1/devices/me/hosts')
  eq('phone sees the host over HTTPS with its session', phoneHosts.json?.hosts?.[0]?.hostId, hostA.hostId)
  truthy('phone host summary has a bindingId', phoneHosts.json?.hosts?.[0]?.bindingId, phoneHosts.json?.hosts?.[0]?.bindingId)

  /* ---- 9. isolation, rate limiting, server outage ---- */
  const phoneB = new Phone(PUBLIC_ORIGIN, ca)
  const onboardB = await onboardDevice(phoneB, 'e2e-phone-B')
  eq('second phone registered', onboardB.verified.status, 200)
  const codeB = await phoneB.api('POST', '/v1/host-codes', { hostName: 'e2e-host-b' })
  eq('second host asked for a code', codeB.status, 200)
  const lookupB = await phoneB.api('POST', '/v1/host-codes/lookup', { hostCode: codeB.json?.hostCode })
  eq('second phone sees the code', lookupB.json?.status, 'pending')
  const approveB = await phoneB.api('POST', `/v1/host-codes/${String(codeB.json?.codeId)}/approve`, {})
  eq('second phone approves the code', approveB.status, 200)
  const hostB = approveB.json
  const claimB = await phoneB.api('POST', `/v1/host-codes/${String(codeB.json?.codeId)}/token`, { hostSecret: codeB.json?.hostSecret }, { csrf: false })
  eq('second host claims its device token', claimB.status, 200)
  eq('claim returns the approved host', claimB.json?.hostId, hostB.hostId)
  truthy('device token is a long secret', String(claimB.json?.deviceToken ?? '').length >= 32, String(claimB.json?.deviceToken ?? '').length)
  const crossA = await hostPut(tokenA, `/v1/hosts/${String(hostB.hostId)}/address`, { ipv6: address, port: FINAL_PORT })
  eq('token A cannot write host B (404)', crossA.status, 404)
  const crossB = await hostPut(String(claimB.json?.deviceToken), `/v1/hosts/${String(hostA.hostId)}/address`, { ipv6: address, port: FINAL_PORT })
  eq('token B cannot write host A (404)', crossB.status, 404)
  let last = null
  let limited = null
  for (let index = 1; index <= 61; index += 1) {
    last = await phone.api('POST', '/v1/auth/challenge', { deviceId: onboard.deviceId })
    if (last.status === 429) {
      limited = index
      break
    }
  }
  eq('challenge bucket allows 60 requests per hour', limited, 61)
  eq('the 61st challenge request is rate limited', last?.status, 429)
  eq('rate limit body uses the contract error code', last?.json?.error?.code, 'rate_limited')
  truthy('429 carries Retry-After', last?.headers['retry-after'] !== undefined, String(last?.headers['retry-after']))
  // Server outage: the listener and the Remote routes must not care.
  const serverPid = children.server?.pid
  await stopChild('server')
  await sleep(500)
  eq('registration server is gone', await tcpOpen('127.0.0.1', SERVER_PORT), false)
  const outageResponse = await dshB2.post('/api/dshLink/status')
  eq('Remote status still answers 200 with the server down', outageResponse.status, 200)
  eq('plugin keeps the ready state during the outage', outageResponse.json?.data?.state, 'ready')
  eq('listener still serves HTTPS during the outage', (await request(`https://[${address}]:${String(FINAL_PORT)}`, '/', { ca })).status, 401)
  check('server process really exited', serverPid === undefined || !(await tcpOpen('127.0.0.1', SERVER_PORT)))

  /* ---- 10. cleanup ---- */
  await stopChild('dsh')
  check('dsh process gone after teardown', runB.child.exitCode !== null)
  await new Promise((resolveClose) => proxy.close(resolveClose))
  await sleep(300)
  eq('no listener left on the plugin port', await tcpOpen(address, FINAL_PORT), false)
  eq('no listener left on the e2e proxy port', await tcpOpen('127.0.0.1', PROXY_PORT), false)
  eq('no listener left on the e2e server port', await tcpOpen('127.0.0.1', SERVER_PORT), false)
}

/** Host-side API call with the device token (bearer). */
async function hostApi(token, method, path, body) {
  const headers = { authorization: `Bearer ${String(token)}` }
  const payload = body === undefined && method !== 'GET' ? {} : body
  if (payload !== undefined) headers['content-type'] = 'application/json'
  return request(PUBLIC_ORIGIN, path, { method, body: payload, headers, ca: readFileSync(CERTS.ca) })
}
const hostPut = (token, path, body) => hostApi(token, 'PUT', path, body)

/* ------------------------------------------------------------------ */
/* Run                                                                 */
/* ------------------------------------------------------------------ */

try {
  await main()
} catch (error) {
  failed += 1
  console.log(`FAIL --- harness error: ${error instanceof Error ? (error.stack ?? error.message) : String(error)}`)
} finally {
  await stopChild('dsh').catch(() => undefined)
  await stopChild('server').catch(() => undefined)
  try {
    proxy?.close()
  } catch {
    // already closed
  }
  for (const { stream } of Object.values(logStreams)) stream.end()
  const total = passed + failed
  console.log(`== result: ${String(passed)} passed, ${String(failed)} failed (${String(total)} assertions)`)
  if (!KEEP) rmSync(TMP, { recursive: true, force: true })
  else console.log(`== logs kept in ${DIRS.logs}`)
  process.exitCode = failed === 0 ? 0 : 1
}
