import { describe, expect, it } from 'vitest'
import {
  ALIYUN_DNS_API_VERSION,
  ALIYUN_DNS_ENDPOINT,
  AliyunDnsProvider,
  signAliyunV1,
} from '../../src/dns/index.js'
import { canonicalQueryString, isoUtcSecond, percentEncode } from '../../src/dns/encoding.js'
import { createFetchStub, createManualClock, parseQuery } from './helpers.js'

/**
 * Aliyun signature v1 — fixed input, fixed expected output.
 *
 * The first vector is Aliyun's **own published example** (ECS
 * `DescribeRegions`, secret `testsecret`) whose documented signature is
 * `OLeaidS1JvxuMvnyHOwuJ+uX5qY=`. Matching it proves the canonicalization
 * (sorting, `%2F` for `/`, double-encoded `StringToSign`) is right, not just
 * self-consistent.
 */

/** Aliyun docs sample: https://help.aliyun.com/zh/sdk/product-overview/rpc-mechanism */
const DOC_VECTOR_PARAMS = {
  AccessKeyId: 'testid',
  Action: 'DescribeRegions',
  Format: 'XML',
  SignatureMethod: 'HMAC-SHA1',
  SignatureNonce: '3ee8c1b8-83d3-44af-a94f-4e0ad82fd6cf',
  SignatureVersion: '1.0',
  Timestamp: '2016-02-23T12:46:24Z',
  Version: '2014-05-26',
}
const DOC_VECTOR_STRING_TO_SIGN =
  'GET&%2F&AccessKeyId%3Dtestid%26Action%3DDescribeRegions%26Format%3DXML%26SignatureMethod%3DHMAC-SHA1%26SignatureNonce%3D3ee8c1b8-83d3-44af-a94f-4e0ad82fd6cf%26SignatureVersion%3D1.0%26Timestamp%3D2016-02-23T12%253A46%253A24Z%26Version%3D2014-05-26'
const DOC_VECTOR_SIGNATURE = 'OLeaidS1JvxuMvnyHOwuJ+uX5qY='

/** Frozen DNS-request vector (independent of the Aliyun sample). */
const DNS_VECTOR_PARAMS = {
  AccessKeyId: 'AKID',
  Action: 'DescribeDomainRecords',
  DomainName: 'dsh.example.com',
  Format: 'JSON',
  RRKeyWord: '_acme-challenge.a b+~*',
  SignatureMethod: 'HMAC-SHA1',
  SignatureNonce: '00000000-0000-4000-8000-000000000000',
  SignatureVersion: '1.0',
  Timestamp: '2026-12-10T13:46:25Z',
  TypeKeyWord: 'TXT',
  Version: '2015-01-09',
}
const DNS_VECTOR_CANONICAL =
  'AccessKeyId=AKID&Action=DescribeDomainRecords&DomainName=dsh.example.com&Format=JSON&RRKeyWord=_acme-challenge.a%20b%2B~%2A&SignatureMethod=HMAC-SHA1&SignatureNonce=00000000-0000-4000-8000-000000000000&SignatureVersion=1.0&Timestamp=2026-12-10T13%3A46%3A25Z&TypeKeyWord=TXT&Version=2015-01-09'
const DNS_VECTOR_STRING_TO_SIGN = `GET&%2F&${percentEncode(DNS_VECTOR_CANONICAL)}`
const DNS_VECTOR_SIGNATURE = 'W5VfHybfQPaRJ5Pb9A0AjAtJfRE='

describe('percentEncode (RFC 3986)', () => {
  it('encodes space as %20 and never as +', () => {
    expect(percentEncode('a b')).toBe('a%20b')
    expect(percentEncode('a+b')).toBe('a%2Bb')
    expect(percentEncode('a b')).not.toContain('+')
  })

  it('leaves only the unreserved set literal', () => {
    expect(percentEncode('AZaz09-_.~')).toBe('AZaz09-_.~')
    expect(percentEncode("!'()*")).toBe('%21%27%28%29%2A')
  })

  it('encodes reserved delimiters used inside names and values', () => {
    expect(percentEncode('/')).toBe('%2F')
    expect(percentEncode(':')).toBe('%3A')
    expect(percentEncode('=')).toBe('%3D')
    expect(percentEncode('&')).toBe('%26')
  })

  it('encodes non-ASCII as UTF-8 bytes', () => {
    expect(percentEncode('中文')).toBe('%E4%B8%AD%E6%96%87')
  })
})

describe('canonicalQueryString', () => {
  it('sorts keys ASCII-ascending and percent-encodes both sides', () => {
    expect(canonicalQueryString({ b: '2', A: '1', a: '3' })).toBe('A=1&a=3&b=2')
    expect(canonicalQueryString({ 'k y': 'v w' })).toBe('k%20y=v%20w')
  })
})

describe('isoUtcSecond', () => {
  it('formats UTC seconds without millis', () => {
    expect(isoUtcSecond(Date.UTC(2026, 11, 10, 13, 46, 25, 123))).toBe('2026-12-10T13:46:25Z')
  })
})

describe('signAliyunV1', () => {
  it("reproduces Aliyun's documented sample signature", () => {
    const signed = signAliyunV1(DOC_VECTOR_PARAMS, 'testsecret')
    expect(signed.canonicalQuery).toBe(
      'AccessKeyId=testid&Action=DescribeRegions&Format=XML&SignatureMethod=HMAC-SHA1&SignatureNonce=3ee8c1b8-83d3-44af-a94f-4e0ad82fd6cf&SignatureVersion=1.0&Timestamp=2016-02-23T12%3A46%3A24Z&Version=2014-05-26',
    )
    expect(signed.stringToSign).toBe(DOC_VECTOR_STRING_TO_SIGN)
    expect(signed.signature).toBe(DOC_VECTOR_SIGNATURE)
  })

  it('appends the signature percent-encoded', () => {
    const signed = signAliyunV1(DOC_VECTOR_PARAMS, 'testsecret')
    // `+` → %2B and `=` → %3D: the query is decoded by the server, and a raw
    // `+` would arrive as a space.
    expect(signed.query.endsWith('&Signature=OLeaidS1JvxuMvnyHOwuJ%2BuX5qY%3D')).toBe(true)
  })

  it('matches the frozen DNS request vector', () => {
    const signed = signAliyunV1(DNS_VECTOR_PARAMS, 'testsecret')
    expect(signed.canonicalQuery).toBe(DNS_VECTOR_CANONICAL)
    expect(signed.stringToSign).toBe(DNS_VECTOR_STRING_TO_SIGN)
    expect(signed.signature).toBe(DNS_VECTOR_SIGNATURE)
  })

  it('is a pure function of its input', () => {
    const first = signAliyunV1(DNS_VECTOR_PARAMS, 'secret-a')
    const second = signAliyunV1(DNS_VECTOR_PARAMS, 'secret-a')
    expect(second.signature).toBe(first.signature)
    expect(signAliyunV1(DNS_VECTOR_PARAMS, 'secret-b').signature).not.toBe(first.signature)
  })

  it('uses the exact StringToSign layout GET&%2F&<encoded canonical query>', () => {
    const signed = signAliyunV1({ A: 'x', B: 'y' }, 's')
    expect(signed.stringToSign).toBe('GET&%2F&A%3Dx%26B%3Dy')
  })
})

describe('AliyunDnsProvider request shape', () => {
  it('signs every request with the common v1 parameters', async () => {
    const clock = createManualClock(Date.UTC(2026, 11, 10, 13, 46, 25))
    const stub = createFetchStub(() => ({
      body: { RequestId: 'r', DomainRecords: { Record: [] } },
    }))
    const provider = new AliyunDnsProvider({
      accessKeyId: 'AKID',
      accessKeySecret: 'testsecret',
      baseDomain: 'dsh.example.com',
      fetch: stub.fetch,
      clock,
      nonce: () => 'nonce-fixed',
    })

    await provider.deleteAaaa('abc123.dsh.example.com')

    expect(stub.requests).toHaveLength(1)
    const request = stub.requests[0]
    expect(request.method).toBe('GET')
    expect(request.url.startsWith(`${ALIYUN_DNS_ENDPOINT}/?`)).toBe(true)

    const query = parseQuery(request.url)
    expect(query.Action).toBe('DescribeDomainRecords')
    expect(query.AccessKeyId).toBe('AKID')
    expect(query.Format).toBe('JSON')
    expect(query.SignatureMethod).toBe('HMAC-SHA1')
    expect(query.SignatureVersion).toBe('1.0')
    expect(query.SignatureNonce).toBe('nonce-fixed')
    expect(query.Timestamp).toBe('2026-12-10T13:46:25Z')
    expect(query.Version).toBe(ALIYUN_DNS_API_VERSION)
    expect(query.DomainName).toBe('dsh.example.com')
    expect(query.RRKeyWord).toBe('abc123')
    expect(query.TypeKeyWord).toBe('AAAA')
    expect(query.Signature).toMatch(/^[A-Za-z0-9+/]{27}=$/)

    // The signature in the URL must be the one computed over the sent params.
    const { Signature: sentSignature, ...unsigned } = query
    expect(signAliyunV1(unsigned as Record<string, string>, 'testsecret').signature).toBe(sentSignature)
  })
})
