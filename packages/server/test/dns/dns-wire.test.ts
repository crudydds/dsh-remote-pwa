import { describe, expect, it } from 'vitest'
import {
  DNS_DEFAULT_EDNS_PAYLOAD,
  DNS_TYPE_TXT,
  encodeName,
  encodeQuery,
  parseMessage,
  txtValue,
  txtValues,
} from '../../src/dns/dns-wire.js'

/**
 * DNS wire-format codec tests.
 *
 * Fixed bytes in, fixed structures out: the authoritative `waitForTxt` path is
 * only as trustworthy as this parser, so compression pointers, multi-string TXT
 * records, truncation and malformed packets all get explicit coverage.
 */

const ascii = (text: string): number[] => [...text].map((char) => char.charCodeAt(0))

const ACME_VALUE = 'XKrxpRBosdIKFzxW_CT3KLZNf6q0HG9i01zxXp5CPBs'

/** `_acme.example.com` as wire labels (19 bytes, starting at offset 12). */
const QUESTION_NAME = [5, ...ascii('_acme'), 7, ...ascii('example'), 3, ...ascii('com'), 0]

function header(flags: number, counts: [number, number, number, number]): number[] {
  const [qd, an, ns, ar] = counts
  return [
    0x12,
    0x34, // id
    (flags >> 8) & 0xff,
    flags & 0xff,
    (qd >> 8) & 0xff,
    qd & 0xff,
    (an >> 8) & 0xff,
    an & 0xff,
    (ns >> 8) & 0xff,
    ns & 0xff,
    (ar >> 8) & 0xff,
    ar & 0xff,
  ]
}

/** Response with one TXT answer whose owner is a pointer back to the question. */
function txtResponse(values: string[], flags = 0x8180): Uint8Array {
  const answers = values.flatMap((value) => [
    0xc0,
    0x0c, // pointer → question name at offset 12
    0x00,
    DNS_TYPE_TXT,
    0x00,
    0x01, // class IN
    0x00,
    0x00,
    0x00,
    0x3c, // ttl 60
    0x00,
    value.length + 1,
    value.length,
    ...ascii(value),
  ])
  return Uint8Array.from([
    ...header(flags, [1, values.length, 0, 0]),
    ...QUESTION_NAME,
    0x00,
    DNS_TYPE_TXT,
    0x00,
    0x01,
    ...answers,
  ])
}

describe('encodeName', () => {
  it('encodes labels and the root terminator', () => {
    expect([...encodeName('a.b')]).toEqual([1, 0x61, 1, 0x62, 0])
  })

  it('encodes the root', () => {
    expect([...encodeName('.')]).toEqual([0])
  })

  it('rejects non-ASCII and empty labels', () => {
    expect(() => encodeName('例.example')).toThrow(/ASCII/)
    expect(() => encodeName('a..b')).toThrow(/empty label/)
  })
})

describe('encodeQuery', () => {
  it('produces the exact bytes for a TXT query without EDNS', () => {
    const query = encodeQuery({ id: 0x1234, name: 'ab.example.com', ednsPayloadSize: null })
    const expected = [
      0x12, 0x34, // id
      0x01, 0x00, // RD
      0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // counts
      2, ...ascii('ab'),
      7, ...ascii('example'),
      3, ...ascii('com'),
      0,
      0x00, DNS_TYPE_TXT,
      0x00, 0x01,
    ]
    expect([...query]).toEqual(expected)
  })

  it('appends an EDNS0 OPT record with the advertised payload size', () => {
    const query = encodeQuery({ id: 1, name: 'example.com' })
    expect(query.length).toBeGreaterThan(12)
    // ARCOUNT = 1
    expect([query[10], query[11]]).toEqual([0x00, 0x01])
    const tail = [...query.slice(-11)]
    expect(tail).toEqual([
      0x00, // root
      0x00, 0x29, // OPT
      (DNS_DEFAULT_EDNS_PAYLOAD >> 8) & 0xff, DNS_DEFAULT_EDNS_PAYLOAD & 0xff,
      0x00, 0x00, 0x00, 0x00, // ext-rcode/version/flags
      0x00, 0x00, // rdlength
    ])
  })

  it('clears the RD bit when asked to', () => {
    const query = encodeQuery({ id: 7, name: 'example.com', recursionDesired: false })
    expect([query[2], query[3]]).toEqual([0x00, 0x00])
  })
})

describe('parseMessage', () => {
  it('reads a TXT answer with a compressed owner name', () => {
    const message = parseMessage(txtResponse([ACME_VALUE]))
    expect(message.id).toBe(0x1234)
    expect(message.rcode).toBe(0)
    expect(message.truncated).toBe(false)
    expect(message.answers).toHaveLength(1)
    expect(message.answers[0].name).toBe('_acme.example.com')
    expect(message.answers[0].ttl).toBe(60)
    expect(txtValues(message)).toEqual([ACME_VALUE])
  })

  it('reads several answers in order', () => {
    const message = parseMessage(txtResponse(['first', 'second']))
    expect(txtValues(message)).toEqual(['first', 'second'])
  })

  it('exposes the question section and the QR bit', () => {
    // The authoritative path validates an answer against this section, so the
    // parser has to surface it (a forged answer is otherwise indistinguishable
    // from the genuine one).
    const message = parseMessage(txtResponse([ACME_VALUE]))
    expect(message.isResponse).toBe(true)
    expect(message.questions).toEqual([{ name: '_acme.example.com', type: DNS_TYPE_TXT, class: 1 }])
  })

  it('does not report a query packet as a response', () => {
    // A reflected copy of our own query must not be accepted as an answer.
    const query = encodeQuery({ id: 0x1234, name: '_acme.example.com' })
    const message = parseMessage(query)
    expect(message.isResponse).toBe(false)
    expect(message.questions).toEqual([{ name: '_acme.example.com', type: DNS_TYPE_TXT, class: 1 }])
  })

  it('rejects a truncated question section', () => {
    // QNAME present, QTYPE/QCLASS missing.
    const bytes = Uint8Array.from([...header(0x8180, [1, 0, 0, 0]), ...QUESTION_NAME])
    expect(() => parseMessage(bytes)).toThrow(/truncated DNS question/)
  })

  it('reports NXDOMAIN', () => {
    const message = parseMessage(
      Uint8Array.from([...header(0x8183, [0, 0, 0, 0])]),
    )
    expect(message.rcode).toBe(3)
    expect(message.answers).toEqual([])
  })

  it('reports the truncation flag so the caller can retry over TCP', () => {
    const message = parseMessage(Uint8Array.from([...header(0x8300, [0, 0, 0, 0])]))
    expect(message.truncated).toBe(true)
  })

  it('joins multiple character-strings inside one TXT record', () => {
    const rdata = [3, ...ascii('abc'), 3, ...ascii('def')]
    const bytes = Uint8Array.from([
      ...header(0x8180, [1, 1, 0, 0]),
      ...QUESTION_NAME,
      0x00,
      DNS_TYPE_TXT,
      0x00,
      0x01,
      0xc0,
      0x0c,
      0x00,
      DNS_TYPE_TXT,
      0x00,
      0x01,
      0x00,
      0x00,
      0x00,
      0x00,
      0x00,
      rdata.length,
      ...rdata,
    ])
    expect(txtValues(parseMessage(bytes))).toEqual(['abcdef'])
  })

  it('treats an empty TXT rdata as no value', () => {
    const record = { name: '_acme.example.com', type: DNS_TYPE_TXT, ttl: 0, data: new Uint8Array(0) }
    expect(txtValue(record)).toBeNull()
    expect(txtValue({ ...record, type: 1 })).toBeNull()
  })

  it('rejects a compression pointer loop', () => {
    // Answer owner points at itself (offset 12 + 19 + 4 = 35 = 0x23).
    const bytes = Uint8Array.from([
      ...header(0x8180, [1, 1, 0, 0]),
      ...QUESTION_NAME,
      0x00,
      DNS_TYPE_TXT,
      0x00,
      0x01,
      0xc0,
      0x23,
      0x00,
      DNS_TYPE_TXT,
      0x00,
      0x01,
      0x00,
      0x00,
      0x00,
      0x00,
      0x00,
      0x00,
    ])
    expect(() => parseMessage(bytes)).toThrow(/pointer loop/)
  })

  it('rejects packets that are too short or truncated mid-record', () => {
    expect(() => parseMessage(Uint8Array.from([0, 1, 2]))).toThrow(/shorter than a header/)
    expect(() =>
      parseMessage(
        Uint8Array.from([
          ...header(0x8180, [1, 1, 0, 0]),
          ...QUESTION_NAME,
          0x00,
          DNS_TYPE_TXT,
          0x00,
          0x01,
          0xc0,
          0x0c,
        ]),
      ),
    ).toThrow(/truncated DNS resource record/)
  })
})
