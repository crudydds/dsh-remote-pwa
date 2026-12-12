// Holds one authenticated WebSocket (/api/remote.mux) and one keep-alive TCP connection open
// across the reload and logs when each closes. Usage: node probe-ws.mjs <ws-url> <port> <cookie-jar>
import { createRequire } from 'node:module'
import { readFileSync } from 'node:fs'
import net from 'node:net'
const require = createRequire('/tmp/dsh-rig/dsh/node_modules/@deepseek-ai/dsh/package.json')
const WebSocket = require('ws')
const [, , url, port, jar] = process.argv
const cookie = readFileSync(jar, 'utf8').trim()
const t0 = Date.now()
const log = m => console.log(`${((Date.now() - t0) / 1000).toFixed(2)}s ${m}`)
const ws = new WebSocket(url, { headers: { cookie } })
ws.on('open', () => log('WS OPEN /api/remote.mux'))
ws.on('close', (code, reason) => { log(`WS CLOSE code=${code} reason=${reason.toString()}`); wsClosed = true })
ws.on('error', e => log(`WS ERROR ${e.message}`))
let wsClosed = false
const sock = net.connect(Number(port), '127.0.0.1', () => {
  sock.write(`GET /api/probe-keepalive HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nCookie: ${cookie}\r\n\r\n`)
})
let data = ''
let answered = false
sock.on('data', d => { data += d; if (!answered && data.includes('\r\n\r\n')) { answered = true; log(`TCP keep-alive answered: ${data.split('\r\n')[0]}`) } })
sock.on('close', () => log('TCP keep-alive socket CLOSED'))
sock.on('error', e => log(`TCP ERROR ${e.code}`))
setTimeout(() => { log(`TIMEOUT 40s: wsClosed=${String(wsClosed)} tcpAnswered=${String(answered)}`); process.exit(0) }, 40000)
