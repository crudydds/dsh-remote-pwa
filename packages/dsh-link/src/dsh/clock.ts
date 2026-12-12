import { setTimeout as delay } from 'node:timers/promises'
import type { Clock } from '@dsh-link/shared'

/** Wall-clock and abortable sleep for the `Clock` port. */
export function createClock(): Clock {
  return {
    now: () => Date.now(),
    async sleep(ms: number, signal?: AbortSignal): Promise<void> {
      if (ms <= 0) return
      try {
        await delay(ms, undefined, signal === undefined ? {} : { signal })
      } catch (error) {
        // Abort is a normal control-flow outcome for the orchestrator's loops.
        if (signal?.aborted === true) return
        throw error
      }
    },
  }
}
