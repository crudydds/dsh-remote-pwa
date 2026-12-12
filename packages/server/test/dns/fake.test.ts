import { describe, expect, it } from 'vitest'
import { FakeDnsProvider, createFakeDnsProvider } from '../../src/dns/index.js'
import { createManualClock } from './helpers.js'

/**
 * The in-memory fake used by tests and local runs (T4/T8 reuse it), so its
 * semantics have to match the port: `setTxt` replaces, `deleteAaaa` tolerates a
 * missing record, `waitForTxt` honours propagation delay and timeout.
 */

const FQDN = 'abc123.dsh.example.com'
const ADDRESS = '2001:4860:4860::8888'
const OTHER_ADDRESS = '2001:4860:4860::8844'

describe('FakeDnsProvider records', () => {
  it('exposes preloaded records', () => {
    const provider = createFakeDnsProvider({
      records: [{ fqdn: FQDN, aaaa: ADDRESS, aaaaTtl: 60, txt: ['v1'] }],
    })

    expect(provider.snapshot(FQDN)).toEqual({
      fqdn: FQDN,
      aaaa: ADDRESS,
      aaaaTtl: 60,
      txt: ['v1'],
      pendingTxt: [],
    })
  })

  it('normalizes names and addresses', async () => {
    const provider = new FakeDnsProvider()
    await provider.upsertAaaa('ABC123.dsh.example.com.', '2001:4860:0:0::8888', 60)
    expect(provider.snapshot(FQDN.toLowerCase()).aaaa).toBe('2001:4860::8888')
  })

  it('keeps the TTL and overwrites on re-upsert', async () => {
    const provider = new FakeDnsProvider()
    await provider.upsertAaaa(FQDN, ADDRESS, 60)
    await provider.upsertAaaa(FQDN, OTHER_ADDRESS, 120)
    expect(provider.snapshot(FQDN)).toMatchObject({ aaaa: OTHER_ADDRESS, aaaaTtl: 120 })
  })

  it('deleteAaaa on a missing record is a no-op', async () => {
    const provider = new FakeDnsProvider()
    await expect(provider.deleteAaaa(FQDN)).resolves.toBeUndefined()
    expect(provider.snapshot(FQDN).aaaa).toBeUndefined()
  })

  it('deleteAaaa removes the AAAA but keeps TXT values', async () => {
    const provider = createFakeDnsProvider({ records: [{ fqdn: FQDN, aaaa: ADDRESS, txt: ['v'] }] })
    await provider.deleteAaaa(FQDN)
    expect(provider.snapshot(FQDN).aaaa).toBeUndefined()
    expect(provider.snapshot(FQDN).txt).toEqual(['v'])
  })

  it('rejects a malformed address', async () => {
    const provider = new FakeDnsProvider()
    await expect(provider.upsertAaaa(FQDN, 'not-an-address', 60)).rejects.toMatchObject({
      code: 'invalid_request',
    })
  })

  it('records every call with its arguments', async () => {
    const provider = new FakeDnsProvider()
    await provider.upsertAaaa(FQDN, ADDRESS, 60)
    await provider.deleteAaaa(FQDN)

    expect(provider.history.map((call) => call.method)).toEqual(['upsertAaaa', 'deleteAaaa'])
    expect(provider.callsFor('upsertAaaa')[0].args).toEqual([ADDRESS, 60])
  })

  it('can inject a one-shot failure', async () => {
    const provider = new FakeDnsProvider()
    provider.failNext('upsertAaaa', 'internal', 'boom')
    await expect(provider.upsertAaaa(FQDN, ADDRESS, 60)).rejects.toMatchObject({ message: 'boom' })
    await expect(provider.upsertAaaa(FQDN, ADDRESS, 60)).resolves.toBeUndefined()
  })
})

describe('FakeDnsProvider TXT semantics', () => {
  it('setTxt replaces the previous value set', async () => {
    const provider = createFakeDnsProvider({
      records: [{ fqdn: `_acme-challenge.${FQDN}`, txt: ['old', 'keep'] }],
    })
    await provider.setTxt(FQDN, ['keep', 'new'])
    expect(provider.snapshot(`_acme-challenge.${FQDN}`).txt).toEqual(['keep', 'new'])
  })

  it('clearTxt empties the record', async () => {
    const provider = createFakeDnsProvider({
      records: [{ fqdn: `_acme-challenge.${FQDN}`, txt: ['a', 'b'] }],
    })
    await provider.clearTxt(FQDN)
    expect(provider.snapshot(`_acme-challenge.${FQDN}`).txt).toEqual([])
  })

  it('reports values once they are visible', async () => {
    const clock = createManualClock()
    const provider = new FakeDnsProvider({ clock })
    await provider.setTxt(FQDN, ['v1'])
    await expect(provider.waitForTxt(FQDN, ['v1'], 0)).resolves.toBe(true)
  })

  it('times out (false) when the value is not there', async () => {
    const clock = createManualClock()
    const provider = new FakeDnsProvider({ clock })
    const observation = await provider.waitForTxtReport(FQDN, ['never'], 500)
    expect(observation.visible).toBe(false)
    expect(observation.missing).toEqual(['never'])
    expect(observation.nameservers.length).toBeGreaterThan(0)
  })

  it('honours propagation delay: false before, true after', async () => {
    const clock = createManualClock()
    const provider = new FakeDnsProvider({ clock, propagationDelayMs: 10_000, pollIntervalMs: 1_000 })

    await provider.setTxt(FQDN, ['v1'])

    // Not visible yet, and a zero timeout must not wait.
    await expect(provider.waitForTxt(FQDN, ['v1'], 0)).resolves.toBe(false)
    expect(provider.snapshot(`_acme-challenge.${FQDN}`).pendingTxt).toEqual(['v1'])

    // The manual clock advances while polling, so the value appears in time.
    await expect(provider.waitForTxt(FQDN, ['v1'], 20_000)).resolves.toBe(true)
    expect(provider.snapshot(`_acme-challenge.${FQDN}`).txt).toEqual(['v1'])
  })

  it('requires every value, not just one', async () => {
    const clock = createManualClock()
    const provider = new FakeDnsProvider({ clock })
    await provider.setTxt(FQDN, ['v1'])
    const observation = await provider.waitForTxtReport(FQDN, ['v1', 'v2'], 0)
    expect(observation.visible).toBe(false)
    expect(observation.missing).toEqual(['v2'])
  })
})
