// Run `dsh --profile web` inside the rig (foreground; SIGTERM/SIGINT are forwarded).
// Usage: node start.mjs   (env: SPIKE_PORT, DSH_RIG)
import { spawn } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { DSH_BIN, OVERLAY, PORT, RIG, nodeVersion, rigEnv } from './lib.mjs'

const args = ['--profile', 'web', '--patch', OVERLAY, '--no-open', '--host', '127.0.0.1', '--port', String(PORT)]
console.log(`[start] node ${nodeVersion()} · dsh ${DSH_BIN} ${args.join(' ')}`)
const child = spawn(DSH_BIN, args, { env: rigEnv(), stdio: 'inherit' })
writeFileSync(join(RIG, 'dsh.pid'), `${String(child.pid)}\n`)
for (const signal of ['SIGTERM', 'SIGINT', 'SIGHUP']) process.on(signal, () => { child.kill(signal) })
child.on('exit', (code, signal) => {
  console.log(`[start] dsh exited code=${String(code)} signal=${String(signal)}`)
  process.exit(code ?? 1)
})
