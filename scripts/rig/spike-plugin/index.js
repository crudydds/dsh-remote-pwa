/**
 * Spike plugin: edits the `webserver`, `web-runtime`, and `connection` rows through
 * `ctx.configEditor.edit(entry, change)` and reports what happened.
 *
 * It injects only `configEditor` and reads `webServer` / `webApp` lazily through `ctx.get`,
 * so the plugin itself survives the WebServer reload. The trigger is its own loopback HTTP
 * server (`controlPort`): every route registered on `ctx.webServer` dies with that instance.
 */
import { createServer } from 'node:http'

export const name = 'spike-config-editor'
export const inject = ['configEditor']

/** Module-level: survives this plugin's own restarts (the module is not re-imported). */
const state = { starts: 0, log: [] }

const stamp = () => new Date().toISOString().slice(11, 23)
const isExpr = value => value !== null && typeof value === 'object' && typeof value.__jsExpr === 'string'
const message = error => String(error?.message ?? error)
const ROWS = ['webserver', 'web-runtime', 'connection']
const EXTRA_HOST = 'spike.example.test'

export function apply(ctx, config) {
  state.starts += 1
  state.log = []
  const note = (kind, detail) => { state.log.push(`${stamp()} ${kind} ${detail}`) }
  note('start', `pid=${process.pid} starts=${state.starts}`)
  ctx.on('app-boot/config-reload', () => note('event', 'app-boot/config-reload'))
  ctx.on('loader/partial-dispose', entry => note('event', `loader/partial-dispose ${entry.options.id}`))

  const editor = () => ctx.configEditor
  const entryOf = id => editor().entries().find(entry => entry.options.id === id)
  /** id -> fiber uid for every Loader entry; a changed uid means the plugin was recreated. */
  const fibers = () => Object.fromEntries(ctx.get('loader').entries().map(entry => [
    entry.options.id, entry.fiber === undefined ? 'none' : String(entry.fiber.uid),
  ]))
  const web = () => {
    const server = ctx.get('webServer')
    return server === undefined ? undefined : { host: server.host, port: server.port, protocol: server.protocol, origin: server.getOrigin() }
  }
  const facts = () => ({
    pid: process.pid,
    uptimeSeconds: Math.round(process.uptime()),
    pluginStarts: state.starts,
    patchPath: editor().documentPath,
    webServer: web(),
    advertisedUrl: ctx.get('webApp')?.getAdvertisedUrl(),
    fibers: fibers(),
    // Rows an `insert` list leaves without an id get a fresh random id on every composition.
    anonymousRows: [...ctx.get('loader').entries()].filter(entry => /^[0-9a-f]{8}$/.test(String(entry.options.id))).map(entry => String(entry.options.name)),
    events: state.log.filter(line => line.includes(' event ')),
  })
  const rows = () => editor().configuration()
    .filter(row => ROWS.includes(row.entry.options.id))
    .map(row => ({ id: row.entry.options.id, name: row.entry.options.name, current: row.entry.options.config, inherited: row.inherited, override: row.override, inserted: row.inserted }))

  const tlsFor = bad => bad
    ? { certFile: `${config.rigDir}/certs/missing.pem`, keyFile: `${config.rigDir}/certs/missing-key.pem` }
    : { certFile: `${config.rigDir}/certs/server.pem`, keyFile: `${config.rigDir}/certs/server-key.pem` }

  async function edit(id, change) {
    try {
      await editor().edit(entryOf(id), change)
      return { id, ok: true }
    } catch (error) {
      return { id, ok: false, error: message(error) }
    }
  }

  /** The three edits under test. `current` is the row's raw config (`!!js` still as { __jsExpr }). */
  async function applyAll({ trustedMode = 'literal', badCert = false } = {}) {
    const before = fibers()
    const results = []
    results.push(await edit('webserver', current => ({ ...current, host: config.host, port: config.port, tls: tlsFor(badCert) })))
    results.push(await edit('web-runtime', current => ({ ...current, publicUrl: config.publicUrl })))
    results.push(await edit('connection', current => {
      // Resolved through the service: reading ctx.webStartup without inject throws in cordis.
      const hosts = (Array.isArray(current.trustedHosts) ? current.trustedHosts : ctx.get('webStartup')?.trustedHosts) ?? []
      // `expr` keeps the row responsive to --trusted-host: the editor writes a { __jsExpr } map back as `!!js`.
      const trustedHosts = trustedMode === 'expr'
        ? { __jsExpr: `[...(ctx.webStartup.trustedHosts ?? []), '${EXTRA_HOST}']` }
        : [...hosts, EXTRA_HOST]
      return { ...current, trustedHosts }
    }))
    const after = fibers()
    const restarted = [...new Set([...Object.keys(before), ...Object.keys(after)])].filter(id => before[id] !== after[id])
    return { results, restarted, before, after }
  }

  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    const json = (code, body) => {
      res.writeHead(code, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body, null, 2))
    }
    try {
      if (url.pathname === '/state') {
        const view = url.searchParams.get('view')
        const body = { facts: facts(), entryIds: editor().entries().map(entry => entry.options.id), rows: rows() }
        return json(200, view === null ? body : { [view]: body[view] })
      }
      if (url.pathname === '/apply') {
        return json(200, await applyAll({ trustedMode: url.searchParams.get('trusted') ?? 'literal', badCert: url.searchParams.get('badCert') === '1' }))
      }
      if (url.pathname === '/bad-host') {
        const before = fibers()
        const result = await edit('webserver', current => ({ ...current, host: '::' }))
        return json(200, { result, loaderUnchanged: JSON.stringify(before) === JSON.stringify(fibers()) })
      }
      if (url.pathname === '/bad-cert') {
        const before = fibers()
        const result = await edit('webserver', current => ({ ...current, tls: tlsFor(true) }))
        return json(200, { result, before, after: fibers() })
      }
      json(404, { error: 'unknown route' })
    } catch (error) {
      json(500, { error: message(error), stack: error?.stack })
    }
  })
  ctx.effect(() => {
    server.listen(config.controlPort, '127.0.0.1', () => note('listen', `control http://127.0.0.1:${config.controlPort}`))
    return () => new Promise(resolve => {
      server.closeAllConnections()
      server.close(() => { resolve() })
    })
  }, 'spike: control server')
}
