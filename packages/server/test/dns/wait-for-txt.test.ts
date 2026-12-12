import { describe, expect, it } from 'vitest'
import { inspectTxtVisibility, waitForTxt, waitForTxtVisible } from '../../src/dns/wait.js'
import { createManualClock, createQuerierStub } from './helpers.js'

/**
 * `waitForTxt` rules from docs/TASKS.md T3 acceptance #2:
 * timeout ⇒ false, partially visible ⇒ false, fully visible ⇒ true.
 *
 * The stricter "every value on every nameserver" rule is asserted explicitly,
 * because ACME validates against a single randomly chosen NS.
 */

const BASE = {
  zone: 'dsh.example.com',
  ownerName: '_acme-challenge.abc123.dsh.example.com',
  values: ['v1', 'v2'],
}

describe('inspectTxtVisibility', () => {
  it('is visible only when both values are on both nameservers', async () => {
    const querier = createQuerierStub({
      nameservers: ['ns1.example.net', 'ns2.example.net'],
      queryTxt: async () => ({ rcode: 0, values: ['v1', 'v2'], truncated: false }),
    })

    const observation = await inspectTxtVisibility({ querier, ...BASE })

    expect(observation.visible).toBe(true)
    expect(observation.missing).toEqual([])
    expect(Object.keys(observation.perNameserver).sort()).toEqual(['ns1.example.net', 'ns2.example.net'])
  })

  it('is not visible when one value is missing from one nameserver', async () => {
    const querier = createQuerierStub({
      nameservers: ['ns1.example.net', 'ns2.example.net'],
      queryTxt: async (nameserver) => ({
        rcode: 0,
        values: nameserver === 'ns1.example.net' ? ['v1', 'v2'] : ['v1'],
        truncated: false,
      }),
    })

    const observation = await inspectTxtVisibility({ querier, ...BASE })

    expect(observation.visible).toBe(false)
    expect(observation.missing).toEqual(['v2'])
  })

  it('is not visible when the resolver fails', async () => {
    const querier = createQuerierStub({
      resolveNs: async () => {
        throw new Error('SERVFAIL')
      },
    })

    const observation = await inspectTxtVisibility({ querier, ...BASE })

    expect(observation.visible).toBe(false)
    expect(observation.nameservers).toEqual([])
    expect(observation.missing).toEqual(['v1', 'v2'])
  })

  it('is not visible when the zone has no nameservers at all', async () => {
    const querier = createQuerierStub({ nameservers: [] })
    const observation = await inspectTxtVisibility({ querier, ...BASE })
    expect(observation.visible).toBe(false)
  })
})

describe('waitForTxt', () => {
  it('returns true immediately when everything is already visible', async () => {
    const clock = createManualClock()
    const querier = createQuerierStub({
      queryTxt: async () => ({ rcode: 0, values: ['v1', 'v2'], truncated: false }),
    })

    await expect(waitForTxtVisible({ querier, clock, ...BASE, timeoutMs: 5_000 })).resolves.toBe(true)
    expect(clock.sleeps).toEqual([])
  })

  it('returns false on timeout and stops at the deadline', async () => {
    const clock = createManualClock()
    const querier = createQuerierStub({
      nameservers: ['ns1.example.net'],
      queryTxt: async () => ({ rcode: 3, values: [], truncated: false }),
    })

    const observation = await waitForTxt({ querier, clock, ...BASE, timeoutMs: 4_000 })

    expect(observation.visible).toBe(false)
    expect(observation.missing).toEqual(['v1', 'v2'])
    expect(clock.now()).toBeGreaterThanOrEqual(1_700_000_000_000 + 4_000)
    // Total sleep never exceeds the timeout.
    expect(clock.sleeps.reduce((sum, ms) => sum + ms, 0)).toBeLessThanOrEqual(4_000)
  })

  it('queries nameservers in parallel and still ends at the deadline when one times out', async () => {
    // A dead nameserver costs a full transport timeout per round. Serially that
    // stretches one round past `timeoutMs`; in parallel the round costs one
    // timeout, and the round-start budget check stops polling at the deadline.
    const clock = createManualClock()
    const start = clock.now()
    let inFlight = 0
    let maxInFlight = 0
    const querier = createQuerierStub({
      nameservers: ['ns1.example.net', 'ns2.example.net'],
      queryTxt: async (nameserver) => {
        inFlight += 1
        maxInFlight = Math.max(maxInFlight, inFlight)
        await new Promise((resolve) => setTimeout(resolve, 5))
        inFlight -= 1
        if (nameserver === 'ns2.example.net') throw new Error('DNS UDP query timed out')
        return { rcode: 0, values: ['v1', 'v2'], truncated: false }
      },
    })

    const observation = await waitForTxt({ querier, clock, ...BASE, timeoutMs: 1_000 })

    expect(maxInFlight).toBe(2) // both queries were issued before either finished
    expect(observation.visible).toBe(false) // one NS never confirms
    expect(observation.perNameserver['ns2.example.net']).toEqual([])
    expect(clock.now() - start).toBeLessThanOrEqual(1_000)
    expect(clock.sleeps.reduce((sum, ms) => sum + ms, 0)).toBeLessThanOrEqual(1_000)
  })

  it('returns false for partial visibility even when some values are there', async () => {
    const clock = createManualClock()
    const querier = createQuerierStub({
      queryTxt: async () => ({ rcode: 0, values: ['v1'], truncated: false }),
    })

    const observation = await waitForTxt({ querier, clock, ...BASE, timeoutMs: 1_000 })
    expect(observation.visible).toBe(false)
    expect(observation.missing).toEqual(['v2'])
  })

  it('becomes true when propagation completes mid-wait', async () => {
    const clock = createManualClock()
    let polls = 0
    const querier = createQuerierStub({
      nameservers: ['ns1.example.net'],
      queryTxt: async () => {
        polls += 1
        const values = polls >= 3 ? ['v1', 'v2'] : ['v1']
        return { rcode: 0, values, truncated: false }
      },
    })

    await expect(waitForTxtVisible({ querier, clock, ...BASE, timeoutMs: 10_000 })).resolves.toBe(true)
    expect(polls).toBe(3)
  })

  it('backs off exponentially up to the ceiling', async () => {
    const clock = createManualClock()
    const querier = createQuerierStub({
      nameservers: ['ns1.example.net'],
      queryTxt: async () => ({ rcode: 0, values: [], truncated: false }),
    })

    await waitForTxt({ querier, clock, ...BASE, timeoutMs: 60_000, maxDelayMs: 5_000 })

    expect(clock.sleeps.length).toBeGreaterThan(3)
    expect(clock.sleeps[0]).toBe(500)
    for (const ms of clock.sleeps) expect(ms).toBeLessThanOrEqual(5_000)
    // The backoff reaches the ceiling (the final sleep may be truncated by the
    // remaining time budget, so compare the maximum, not the last element).
    expect(Math.max(...clock.sleeps)).toBe(5_000)
  })

  it('returns true for an empty value set without touching the network', async () => {
    const clock = createManualClock()
    const querier = createQuerierStub()

    await expect(
      waitForTxtVisible({ querier, clock, zone: BASE.zone, ownerName: BASE.ownerName, values: [], timeoutMs: 0 }),
    ).resolves.toBe(true)
    expect(querier.nsResolves).toEqual([])
  })

  it('honours a zero timeout as a single check', async () => {
    const clock = createManualClock()
    const querier = createQuerierStub({
      queryTxt: async () => ({ rcode: 0, values: [], truncated: false }),
    })

    const observation = await waitForTxt({ querier, clock, ...BASE, timeoutMs: 0 })
    expect(observation.visible).toBe(false)
    expect(clock.sleeps).toEqual([])
  })

  it('cannot hang when the clock never advances', async () => {
    // A buggy/never-advancing clock must not turn into an unbounded loop.
    const clock = {
      now: () => 1_700_000_000_000,
      sleep: async () => undefined,
    }
    const querier = createQuerierStub({
      queryTxt: async () => ({ rcode: 0, values: [], truncated: false }),
    })

    const observation = await waitForTxt({
      querier,
      clock,
      ...BASE,
      timeoutMs: 5_000,
      maxAttempts: 3,
    })
    expect(observation.visible).toBe(false)
  })
})
