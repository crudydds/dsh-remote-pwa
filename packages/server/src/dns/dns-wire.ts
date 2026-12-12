import { DnsProviderError } from './errors.js'

/**
 * Minimal DNS wire-format codec: just enough to ask an authoritative server for
 * the TXT records of one name and read the answer.
 *
 * Hand-written instead of pulling in `dns2`/`native-dns` (docs/TASKS.md T3) —
 * a ~200-line codec with no dependency is easier to audit than a transitive
 * tree, and the authoritative path is the one place where a wrong answer makes
 * an ACME validation fail.
 *
 * Compression pointers are followed (real servers use them for the owner name of
 * every answer); malformed packets raise `internal` rather than being guessed at.
 */

export const DNS_TYPE_TXT = 16
export const DNS_TYPE_OPT = 41
export const DNS_CLASS_IN = 1
export const DNS_HEADER_BYTES = 12

/** EDNS0 UDP payload size advertised in the query (avoids most truncation). */
export const DNS_DEFAULT_EDNS_PAYLOAD = 1232

export const DNS_RCODE_NOERROR = 0
export const DNS_RCODE_NXDOMAIN = 3

const DNS_FLAG_RD = 0x0100
const DNS_FLAG_TC = 0x0200
const DNS_FLAG_QR = 0x8000
const MAX_POINTER_JUMPS = 64

export interface EncodeQueryOptions {
  /** 16-bit message id; the caller must verify it in the response. */
  id: number
  name: string
  type?: number
  recursionDesired?: boolean
  /** `null` disables the EDNS0 OPT record entirely. */
  ednsPayloadSize?: number | null
}

export interface DnsRecord {
  name: string
  type: number
  ttl: number
  /** Raw RDATA bytes (TXT: one or more length-prefixed character-strings). */
  data: Uint8Array
}

export interface DnsQuestion {
  name: string
  type: number
  /** QCLASS (1 = IN). */
  class: number
}

export interface DnsMessage {
  id: number
  /** QR bit: true for a response, false for anything that is still a query. */
  isResponse: boolean
  rcode: number
  truncated: boolean
  questions: DnsQuestion[]
  answers: DnsRecord[]
  authority: DnsRecord[]
}

function asciiBytes(text: string): number[] {
  const out: number[] = []
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index)
    if (code > 0x7f) {
      throw new DnsProviderError('invalid_request', 'DNS names must be ASCII')
    }
    out.push(code)
  }
  return out
}

function pushU16(target: number[], value: number): void {
  target.push((value >>> 8) & 0xff, value & 0xff)
}

function pushU32(target: number[], value: number): void {
  target.push((value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff)
}

/** Wire-format labels for a name (`''`/`'.'` encode the root). */
export function encodeName(name: string): Uint8Array {
  const trimmed = name.endsWith('.') ? name.slice(0, -1) : name
  const bytes: number[] = []
  if (trimmed.length > 0) {
    for (const label of trimmed.split('.')) {
      if (label.length === 0) {
        throw new DnsProviderError('invalid_request', `empty label in DNS name ${JSON.stringify(name)}`)
      }
      const labelBytes = asciiBytes(label)
      if (labelBytes.length > 63) {
        throw new DnsProviderError('invalid_request', `DNS label longer than 63 bytes in ${JSON.stringify(name)}`)
      }
      bytes.push(labelBytes.length, ...labelBytes)
    }
  }
  bytes.push(0)
  return Uint8Array.from(bytes)
}

/** Encode a single-question query (optionally with an EDNS0 OPT record). */
export function encodeQuery(options: EncodeQueryOptions): Uint8Array {
  const type = options.type ?? DNS_TYPE_TXT
  const edns =
    options.ednsPayloadSize === null ? null : (options.ednsPayloadSize ?? DNS_DEFAULT_EDNS_PAYLOAD)
  const bytes: number[] = []
  pushU16(bytes, options.id & 0xffff)
  pushU16(bytes, options.recursionDesired === false ? 0 : DNS_FLAG_RD)
  pushU16(bytes, 1) // QDCOUNT
  pushU16(bytes, 0) // ANCOUNT
  pushU16(bytes, 0) // NSCOUNT
  pushU16(bytes, edns === null ? 0 : 1) // ARCOUNT
  bytes.push(...encodeName(options.name))
  pushU16(bytes, type)
  pushU16(bytes, DNS_CLASS_IN)
  if (edns !== null) {
    bytes.push(0) // root name
    pushU16(bytes, DNS_TYPE_OPT)
    pushU16(bytes, edns)
    pushU32(bytes, 0) // extended RCODE / version / flags
    pushU16(bytes, 0) // RDLENGTH
  }
  return Uint8Array.from(bytes)
}

function readU16(bytes: Uint8Array, offset: number): number {
  return (bytes[offset] << 8) | bytes[offset + 1]
}

function readU32(bytes: Uint8Array, offset: number): number {
  return ((bytes[offset] << 24) >>> 0) + ((bytes[offset + 1] << 16) | (bytes[offset + 2] << 8) | bytes[offset + 3])
}

/**
 * Read a possibly-compressed name starting at `offset`.
 *
 * Returns the decoded name plus the offset just past the name *at its original
 * position* (a pointer is 2 bytes there, even when the target is elsewhere).
 */
function readName(bytes: Uint8Array, start: number): { name: string; next: number } {
  const labels: string[] = []
  let offset = start
  let next = -1
  let jumps = 0
  for (;;) {
    if (offset >= bytes.length) {
      throw new DnsProviderError('internal', 'truncated DNS name')
    }
    const length = bytes[offset]
    if ((length & 0xc0) === 0xc0) {
      if (offset + 1 >= bytes.length) {
        throw new DnsProviderError('internal', 'truncated DNS compression pointer')
      }
      const pointer = ((length & 0x3f) << 8) | bytes[offset + 1]
      if (next === -1) next = offset + 2
      jumps += 1
      if (jumps > MAX_POINTER_JUMPS) {
        throw new DnsProviderError('internal', 'DNS compression pointer loop')
      }
      offset = pointer
      continue
    }
    if ((length & 0xc0) !== 0) {
      throw new DnsProviderError('internal', 'unsupported DNS label type')
    }
    if (length === 0) {
      if (next === -1) next = offset + 1
      break
    }
    const end = offset + 1 + length
    if (end > bytes.length) {
      throw new DnsProviderError('internal', 'truncated DNS label')
    }
    let label = ''
    for (let index = offset + 1; index < end; index += 1) {
      label += String.fromCharCode(bytes[index])
    }
    labels.push(label)
    offset = end
  }
  return { name: labels.join('.'), next }
}

function readRecord(bytes: Uint8Array, start: number): { record: DnsRecord; next: number } {
  const { name, next: afterName } = readName(bytes, start)
  if (afterName + 10 > bytes.length) {
    throw new DnsProviderError('internal', 'truncated DNS resource record')
  }
  const type = readU16(bytes, afterName)
  const ttl = readU32(bytes, afterName + 4)
  const rdLength = readU16(bytes, afterName + 8)
  const rdataStart = afterName + 10
  const rdataEnd = rdataStart + rdLength
  if (rdataEnd > bytes.length) {
    throw new DnsProviderError('internal', 'truncated DNS RDATA')
  }
  return {
    record: { name, type, ttl, data: bytes.subarray(rdataStart, rdataEnd) },
    next: rdataEnd,
  }
}

/** Parse a DNS response message. Throws `internal` on malformed input. */
export function parseMessage(bytes: Uint8Array): DnsMessage {
  if (bytes.length < DNS_HEADER_BYTES) {
    throw new DnsProviderError('internal', 'DNS response shorter than a header')
  }
  const id = readU16(bytes, 0)
  const flags = readU16(bytes, 2)
  const isResponse = (flags & DNS_FLAG_QR) !== 0
  const rcode = flags & 0x000f
  const truncated = (flags & DNS_FLAG_TC) !== 0
  const questionCount = readU16(bytes, 4)
  const answerCount = readU16(bytes, 6)
  const authorityCount = readU16(bytes, 8)

  let offset = DNS_HEADER_BYTES
  const questions: DnsQuestion[] = []
  for (let index = 0; index < questionCount; index += 1) {
    const { name, next } = readName(bytes, offset)
    if (next + 4 > bytes.length) {
      throw new DnsProviderError('internal', 'truncated DNS question')
    }
    questions.push({ name, type: readU16(bytes, next), class: readU16(bytes, next + 2) })
    offset = next + 4 // QTYPE + QCLASS
  }

  const answers: DnsRecord[] = []
  for (let index = 0; index < answerCount; index += 1) {
    const parsed = readRecord(bytes, offset)
    answers.push(parsed.record)
    offset = parsed.next
  }
  const authority: DnsRecord[] = []
  for (let index = 0; index < authorityCount; index += 1) {
    const parsed = readRecord(bytes, offset)
    authority.push(parsed.record)
    offset = parsed.next
  }
  return { id, isResponse, rcode, truncated, questions, answers, authority }
}

/**
 * TXT RDATA as the record's textual value.
 *
 * One TXT resource record may hold several character-strings; RFC 1035 defines
 * their concatenation as the value, so they are joined rather than returned
 * separately (ACME validators do the same).
 */
export function txtValue(record: DnsRecord): string | null {
  if (record.type !== DNS_TYPE_TXT || record.data.length === 0) return null
  let value = ''
  let offset = 0
  while (offset < record.data.length) {
    const length = record.data[offset]
    const end = offset + 1 + length
    if (end > record.data.length) {
      throw new DnsProviderError('internal', 'truncated TXT character-string')
    }
    for (let index = offset + 1; index < end; index += 1) {
      value += String.fromCharCode(record.data[index])
    }
    offset = end
  }
  return value
}

/** Every TXT value in the answer section, in wire order. */
export function txtValues(message: DnsMessage): string[] {
  const values: string[] = []
  for (const record of message.answers) {
    const value = txtValue(record)
    if (value !== null) values.push(value)
  }
  return values
}
