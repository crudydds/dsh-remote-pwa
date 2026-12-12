import { describe, expect, it } from 'vitest'
import { scrubSecrets } from '../../src/dsh/redact.js'

/**
 * Log scrubbing (T7 review #3): the Host answers a fixed message over HTTP, so the
 * logger is the only place a port failure's detail survives — and the only place a
 * rotated secret, a device token or an authorization header may leak from.
 */

const SECRET_43 = 'Zm9vYmFyYmF6cXV1eGNvcmdlZ3JhdWx0Z2FycGx5' // 40-char base64url run, above the 32-char key threshold

describe('scrubSecrets', () => {
  it('redacts the value of a token-shaped parameter', () => {
    expect(scrubSecrets('GET https://svc.test/probe?token=abc123&x=1')).toBe(
      'GET https://svc.test/probe?token=[redacted]&x=1',
    )
    expect(scrubSecrets('rotate failed: secret=s3cr3t value')).toBe('rotate failed: secret=[redacted] value')
    expect(scrubSecrets('headers: authorization=Bearer partly')).toContain('authorization=[redacted]')
  })

  it('redacts a bare base64url run of key length', () => {
    expect(scrubSecrets(`device token ${SECRET_43} rejected`)).toBe('device token [redacted] rejected')
    expect(scrubSecrets(`secret is ${SECRET_43}!`)).toBe('secret is [redacted]!')
  })

  it('leaves ordinary prose and identifiers alone', () => {
    const line = 'dsh-link: registration_not_found while rewriting the webserver row (code: not_bound)'
    expect(scrubSecrets(line)).toBe(line)
    expect(scrubSecrets('the host is not bound yet')).toBe('the host is not bound yet')
  })

  it('redacts a Bearer credential', () => {
    expect(scrubSecrets('Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig')).toBe(
      'Authorization: Bearer [redacted]',
    )
  })

  it('is idempotent so a double-scrubbed line stays stable', () => {
    const once = scrubSecrets(`token=${SECRET_43}`)
    expect(once).toBe('token=[redacted]')
    expect(scrubSecrets(once)).toBe(once)
  })
})
