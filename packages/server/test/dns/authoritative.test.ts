import { describe, expect, it } from 'vitest'
import { createSystemQuerier, type DnsTransport } from '../../src/dns/authoritative.js'
import { DNS_TYPE_TXT } from '../../src/dns/dns-wire.js'

/**
 * `queryTxt` response validation (docs/CONTRACTS.md §4, T3 review finding #2).
 *
 * A UDP datagram that merely arrives on the right socket proves nothing: the
 * transaction id is 16 bits and spoofable. The querier must check the QR bit and
 * the question section (QNAME/QTYPE/QCLASS) and, when they do not match, drop
 * the packet and keep waiting for the genuine answer instead of failing the
 * lookup. The transport is injected so no socket is ever opened here.
 */

const OWNER = '_acme-challenge.host1.example.com'
const ID = 0x1234
const VALID_VALUE = 'XKrxpRBosdIKFzxW_CT3KLZNf6q0HG9i01zxXp5CPBs'
const FORGED_VALUE = 'forged-by-an-off-path-attacker'

const ascii = (text: string): number[] => [...text].map((char) => char.charCodeAt(0))

function wireName(name: string): number[] {
  const out: number[] = []
  for (const label of name.split('.')) out.push(label.length, ...ascii(label))
  out.push(0)
  return out
}

function responseBytes(options: {
  id?: number
  qname?: string
  qtype?: number
  qclass?: number
  flags?: number
  values?: string[]
} = {}): Uint8Array {
  const id = options.id ?? ID
  const qname = options.qname ?? OWNER
  const qtype = options.qtype ?? DNS_TYPE_TXT
  const qclass = options.qclass ?? 1
  const flags = options.flags ?? 0x8180 // QR | RD | RA, NOERROR
  const values = options.values ?? [VALID_VALUE]
  const answers = values.flatMap((value) => [
    0xc0,
    0x0c, // owner name → question at offset 12
    0x00,
    DNS_TYPE_TXT,
    0x00,
    0x01,
    0x00,
    0x00,
    0x00,
    0x3c,
    0x00,
    value.length + 1,
    value.length,
    ...ascii(value),
  ])
  return Uint8Array.from([
    (id >> 8) & 0xff,
    id & 0xff,
    (flags >> 8) & 0xff,
    flags & 0xff,
    0x00,
    0x01, // QDCOUNT
    0x00,
    values.length, // ANCOUNT
    0x00,
    0x00, // NSCOUNT
    0x00,
    0x00, // ARCOUNT
    ...wireName(qname),
    (qtype >> 8) & 0xff,
    qtype & 0xff,
    (qclass >> 8) & 0xff,
    qclass & 0xff,
    ...answers,
  ])
}

interface TransportStub {
  transport: DnsTransport
  log: { udp: number; tcp: number }
}

/** Serves packets in order; the last packet repeats once the queue is drained. */
function createTransportStub(packets: (kind: 'udp' | 'tcp', call: number) => Uint8Array): TransportStub {
  const log = { udp: 0, tcp: 0 }
  return {
    log,
    transport: {
      async udp() {
        log.udp += 1
        return packets('udp', log.udp)
      },
      async tcp() {
        log.tcp += 1
        return packets('tcp', log.tcp)
      },
    },
  }
}

function createQuerier(stub: TransportStub) {
  return createSystemQuerier({
    randomId: () => ID,
    timeoutMs: 500,
    transport: stub.transport,
  })
}

describe('createSystemQuerier().queryTxt response validation', () => {
  it('ignores a response whose question does not match the query, then uses the genuine one', async () => {
    const queue = [
      responseBytes({ qname: 'evil.attacker.test', values: [FORGED_VALUE] }),
      responseBytes(),
    ]
    const stub = createTransportStub(() => queue.shift() ?? responseBytes({ values: [] }))

    const result = await createQuerier(stub).queryTxt('ns1.example.net', OWNER)

    expect(result.values).toEqual([VALID_VALUE])
    expect(stub.log.udp).toBe(2) // forged packet consumed, lookup not failed
  })

  it('ignores a response with a mismatched transaction id', async () => {
    const queue = [responseBytes({ id: 0x9999, values: [FORGED_VALUE] }), responseBytes()]
    const stub = createTransportStub(() => queue.shift() ?? responseBytes({ values: [] }))

    const result = await createQuerier(stub).queryTxt('ns1.example.net', OWNER)

    expect(result.values).toEqual([VALID_VALUE])
    expect(stub.log.udp).toBe(2)
  })

  it('ignores a reflected query (QR bit clear) and a wrong QTYPE', async () => {
    const queue = [
      responseBytes({ flags: 0x0180, values: [FORGED_VALUE] }), // still a query
      responseBytes({ qtype: 1, values: [FORGED_VALUE] }), // A instead of TXT
      responseBytes(),
    ]
    const stub = createTransportStub(() => queue.shift() ?? responseBytes({ values: [] }))

    const result = await createQuerier(stub).queryTxt('ns1.example.net', OWNER)

    expect(result.values).toEqual([VALID_VALUE])
    expect(stub.log.udp).toBe(3)
  })

  it('ignores malformed packets instead of failing the lookup', async () => {
    const queue = [Uint8Array.from([0x12, 0x34, 0x81]), responseBytes()]
    const stub = createTransportStub(() => queue.shift() ?? responseBytes({ values: [] }))

    const result = await createQuerier(stub).queryTxt('ns1.example.net', OWNER)

    expect(result.values).toEqual([VALID_VALUE])
    expect(stub.log.udp).toBe(2)
  })

  it('gives up with internal (not a false answer) after too many forged responses', async () => {
    const stub = createTransportStub(() => responseBytes({ qname: 'evil.attacker.test', values: [FORGED_VALUE] }))

    await expect(createQuerier(stub).queryTxt('ns1.example.net', OWNER)).rejects.toMatchObject({
      name: 'DnsProviderError',
      code: 'internal',
    })
    // Bounded: a spoofing stream cannot keep the query alive for the timeout.
    expect(stub.log.udp).toBe(16)
  })

  it('validates the TCP retry too when the answer is truncated', async () => {
    const queue: Record<'udp' | 'tcp', Uint8Array[]> = {
      udp: [responseBytes({ flags: 0x8380, values: [] })], // TC set, no answers
      tcp: [
        responseBytes({ qname: 'evil.attacker.test', values: [FORGED_VALUE] }),
        responseBytes({ values: [VALID_VALUE] }),
      ],
    }
    const stub = createTransportStub((kind) => queue[kind].shift() ?? responseBytes({ values: [] }))

    const result = await createQuerier(stub).queryTxt('ns1.example.net', OWNER)

    expect(result.values).toEqual([VALID_VALUE])
    expect(stub.log.udp).toBe(1)
    expect(stub.log.tcp).toBe(2)
  })

  it('rejects an empty nameserver before any packet', async () => {
    const stub = createTransportStub(() => responseBytes())

    await expect(createQuerier(stub).queryTxt('', OWNER)).rejects.toMatchObject({
      code: 'invalid_request',
    })
    expect(stub.log.udp + stub.log.tcp).toBe(0)
  })
})
