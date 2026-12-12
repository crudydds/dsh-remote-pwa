import { randomInt } from 'node:crypto'
import { createSocket } from 'node:dgram'
import { resolveNs } from 'node:dns/promises'
import { createConnection } from 'node:net'
import {
  DNS_CLASS_IN,
  DNS_TYPE_TXT,
  encodeQuery,
  parseMessage,
  txtValues,
  type DnsMessage,
} from './dns-wire.js'
import { DnsProviderError, describeError, toDnsProviderError } from './errors.js'

/**
 * Direct queries against the zone's authoritative nameservers (docs/TASKS.md T3
 * and docs/CONTRACTS.md §4 `waitForTxt`).
 *
 * Why not the resolver: a recursive resolver's cache can answer "not there yet"
 * for the full TTL after the record was written, which makes ACME validation
 * flaky. Asking the NS that actually serve the zone removes the cache from the
 * loop. The system resolver is used only to discover those NS (delegation).
 *
 * Everything here is behind `AuthoritativeQuerier` so tests substitute a fake
 * and never open a socket.
 */

export interface TxtLookupResult {
  /** DNS RCODE: 0 = NOERROR, 3 = NXDOMAIN (both are "not visible yet"). */
  rcode: number
  values: string[]
  truncated: boolean
}

export interface AuthoritativeQuerier {
  /** Nameservers for `zone`, via the system resolver (trailing dots removed). */
  resolveNs(zone: string): Promise<string[]>
  /** Direct TXT query against one authoritative nameserver. */
  queryTxt(nameserver: string, ownerName: string): Promise<TxtLookupResult>
}

export interface SystemQuerierOptions {
  /** Per-query timeout (UDP and TCP). Default 2 s. */
  timeoutMs?: number
  /** Inject for deterministic tests; default is a random 16-bit id. */
  randomId?: () => number
  /** Replace the system resolver (`node:dns/promises` `resolveNs`). */
  resolver?: (zone: string) => Promise<string[]>
  /**
   * Replace the packet transports (tests feed crafted responses through this).
   * Production keeps the UDP/TCP implementations below.
   */
  transport?: DnsTransport
}

/** Raw packet exchange, one request in, one response datagram/stream out. */
export interface DnsTransport {
  udp(nameserver: string, query: Uint8Array, timeoutMs: number): Promise<Uint8Array>
  tcp(nameserver: string, query: Uint8Array, timeoutMs: number): Promise<Uint8Array>
}

const DNS_PORT = 53
const DEFAULT_TIMEOUT_MS = 2_000
/**
 * Bound on responses that are discarded because they do not answer *our*
 * question (wrong id / QR bit / QNAME / QTYPE). Without it a stream of spoofed
 * packets could keep the loop spinning for the whole timeout budget.
 */
const MAX_IGNORED_RESPONSES = 16

function stripTrailingDot(name: string): string {
  return name.endsWith('.') ? name.slice(0, -1) : name
}

function concatChunks(left: Uint8Array, right: Uint8Array): Uint8Array {
  const out = new Uint8Array(left.length + right.length)
  out.set(left, 0)
  out.set(right, left.length)
  return out
}

/** One UDP exchange, resolving with the raw response bytes. */
function udpExchange(nameserver: string, query: Uint8Array, timeoutMs: number): Promise<Uint8Array> {
  return new Promise<Uint8Array>((resolve, reject) => {
    const family = nameserver.includes(':') ? 'udp6' : 'udp4'
    const socket = createSocket({ type: family })
    let settled = false
    // Initialized to `undefined`, assigned once after the handlers are in
    // place: `finish` (declared first) closes over it and clears it on settle.
    let timer: ReturnType<typeof setTimeout> | undefined = undefined
    const finish = (action: () => void): void => {
      if (settled) return
      settled = true
      if (timer !== undefined) clearTimeout(timer)
      try {
        socket.close()
      } catch {
        /* already closed — the outcome is what matters */
      }
      action()
    }
    socket.on('error', (error) => {
      finish(() =>
        reject(new DnsProviderError('internal', `DNS UDP query to ${nameserver} failed: ${error.message}`)),
      )
    })
    socket.on('message', (message) => {
      finish(() => resolve(message))
    })
    timer = setTimeout(() => {
      finish(() =>
        reject(new DnsProviderError('internal', `DNS UDP query to ${nameserver} timed out`)),
      )
    }, timeoutMs)
    // `connect` makes the kernel drop datagrams from any other source, so an
    // off-path attacker cannot answer our query at all (a raw-socket attacker
    // can still spoof the source address, which is why the response is also
    // validated against the question in `receiveMatching`).
    socket.connect(DNS_PORT, nameserver, () => {
      socket.send(query, (error) => {
        if (error) {
          finish(() =>
            reject(new DnsProviderError('internal', `DNS UDP send to ${nameserver} failed: ${error.message}`)),
          )
        }
      })
    })
  })
}

/** One TCP exchange (RFC 1035 §4.2.2 length-prefixed framing). */
function tcpExchange(nameserver: string, query: Uint8Array, timeoutMs: number): Promise<Uint8Array> {
  return new Promise<Uint8Array>((resolve, reject) => {
    const socket = createConnection({ host: nameserver, port: DNS_PORT })
    let settled = false
    let buffer: Uint8Array = new Uint8Array(0)
    const finish = (action: () => void): void => {
      if (settled) return
      settled = true
      try {
        socket.destroy()
      } catch {
        /* already destroyed */
      }
      action()
    }
    socket.setTimeout(timeoutMs)
    socket.on('timeout', () => {
      finish(() =>
        reject(new DnsProviderError('internal', `DNS TCP query to ${nameserver} timed out`)),
      )
    })
    socket.on('error', (error) => {
      finish(() =>
        reject(new DnsProviderError('internal', `DNS TCP query to ${nameserver} failed: ${error.message}`)),
      )
    })
    socket.on('connect', () => {
      const framed = new Uint8Array(query.length + 2)
      framed[0] = (query.length >>> 8) & 0xff
      framed[1] = query.length & 0xff
      framed.set(query, 2)
      socket.write(framed)
    })
    socket.on('data', (chunk) => {
      buffer = concatChunks(buffer, chunk)
      if (buffer.length < 2) return
      const expected = (buffer[0] << 8) | buffer[1]
      if (buffer.length < 2 + expected) return
      const message = buffer.subarray(2, 2 + expected)
      finish(() => resolve(message))
    })
  })
}

/** Normalize a QNAME for comparison: case-insensitive, one trailing dot. */
function normalizeQuestionName(name: string): string {
  return stripTrailingDot(name).toLowerCase()
}

export interface ExpectedQuestion {
  id: number
  name: string
  type: number
}

/**
 * Does `message` answer exactly the query we sent?
 *
 * A DNS client must not trust a datagram just because it arrived on the right
 * socket: the id (16 bits) is spoofable, so the question section is checked too
 * (QR bit, id, QNAME, QTYPE, QCLASS). Anything else is discarded and the caller
 * keeps waiting instead of failing the lookup — a spoofed packet must not be
 * able to turn a "record is there" into an observable error, and the genuine
 * response usually shows up a moment later.
 */
export function isAnswerTo(message: DnsMessage, expected: ExpectedQuestion): boolean {
  if (!message.isResponse) return false
  if (message.id !== expected.id) return false
  if (message.questions.length !== 1) return false
  const [question] = message.questions
  if (question === undefined) return false
  return (
    question.type === expected.type &&
    question.class === DNS_CLASS_IN &&
    normalizeQuestionName(question.name) === normalizeQuestionName(expected.name)
  )
}

/** Why a message was discarded (kept for the terminal error message). */
function describeMismatch(message: DnsMessage, expected: ExpectedQuestion): string {
  if (!message.isResponse) return 'message without the QR/response bit'
  if (message.id !== expected.id) return `id ${message.id} != ${expected.id}`
  if (message.questions.length !== 1) return `${message.questions.length} question(s)`
  const [question] = message.questions
  return `question ${String(question?.name)}/${String(question?.type)} != ${expected.name}/${expected.type}`
}

/**
 * Read responses until one answers `expected`, discarding forged/mismatched
 * ones. `exchange` is re-armed with whatever is left of the deadline.
 */
async function receiveMatching(
  exchange: (timeoutMs: number) => Promise<Uint8Array>,
  expected: ExpectedQuestion,
  label: string,
  deadline: number,
): Promise<DnsMessage> {
  let ignored = 0
  let lastReason = 'no response'
  for (;;) {
    const remaining = deadline - Date.now()
    if (remaining <= 0) {
      throw new DnsProviderError('internal', `${label}: no acceptable DNS response (${lastReason})`)
    }
    if (ignored >= MAX_IGNORED_RESPONSES) {
      throw new DnsProviderError(
        'internal',
        `${label}: too many responses that did not answer the query (${lastReason})`,
      )
    }
    const response = await exchange(remaining)
    let message: DnsMessage
    try {
      message = parseMessage(response)
    } catch (error) {
      // Malformed packets are as untrusted as wrong ones: drop and keep waiting.
      ignored += 1
      lastReason = `malformed response (${describeError(error)})`
      continue
    }
    if (isAnswerTo(message, expected)) return message
    ignored += 1
    lastReason = describeMismatch(message, expected)
  }
}

/** Production querier: system resolver for NS discovery, direct UDP/TCP for TXT. */
export function createSystemQuerier(options: SystemQuerierOptions = {}): AuthoritativeQuerier {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS
  const randomId = options.randomId ?? (() => randomInt(0x10000))
  const resolver = options.resolver ?? resolveNs
  const transport: DnsTransport = options.transport ?? { udp: udpExchange, tcp: tcpExchange }

  return {
    async resolveNs(zone: string): Promise<string[]> {
      try {
        const names = await resolver(stripTrailingDot(zone))
        return names.map(stripTrailingDot).filter((name) => name.length > 0)
      } catch (error) {
        throw toDnsProviderError(error)
      }
    },

    async queryTxt(nameserver: string, ownerName: string): Promise<TxtLookupResult> {
      const server = stripTrailingDot(nameserver)
      if (server.length === 0) {
        throw new DnsProviderError('invalid_request', 'nameserver must not be empty')
      }
      const id = randomId() & 0xffff
      const query = encodeQuery({ id, name: ownerName, type: DNS_TYPE_TXT })
      const expected: ExpectedQuestion = { id, name: ownerName, type: DNS_TYPE_TXT }
      const deadline = Date.now() + timeoutMs
      try {
        let message = await receiveMatching(
          (remaining) => transport.udp(server, query, remaining),
          expected,
          `DNS UDP query to ${server}`,
          deadline,
        )
        if (message.truncated) {
          // EDNS0 already advertises 1232 bytes; a TC flag means the answer is
          // genuinely too large, so retry over TCP as RFC 1035 requires.
          message = await receiveMatching(
            (remaining) => transport.tcp(server, query, remaining),
            expected,
            `DNS TCP query to ${server}`,
            Date.now() + timeoutMs,
          )
        }
        return {
          rcode: message.rcode,
          values: txtValues(message),
          truncated: message.truncated,
        }
      } catch (error) {
        throw toDnsProviderError(error)
      }
    },
  }
}
