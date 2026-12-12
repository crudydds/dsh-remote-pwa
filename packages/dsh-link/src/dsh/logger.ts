import type { Logger } from '@dsh-link/shared'
import type { LogSinkLike } from './context.js'

/** Render one extra value for a printf-free log line. */
function render(value: unknown): string {
  if (typeof value === 'string') return value
  if (value instanceof Error) return value.message
  try {
    return JSON.stringify(value) ?? String(value)
  } catch {
    return String(value)
  }
}

/**
 * Adapt Cordis' printf-style logger to the `Logger` port.
 *
 * The port takes a finished message plus values, so the values are appended to
 * the line instead of being handed to the Host logger's own `%s` formatting
 * (a message that happens to contain `%s` would otherwise be rewritten).
 */
export function createLogger(sink: LogSinkLike): Logger {
  const line = (message: string, args: readonly unknown[]): string =>
    args.length === 0 ? message : `${message} ${args.map(render).join(' ')}`
  return {
    debug: (message, ...args) => {
      sink.debug(line(message, args))
    },
    info: (message, ...args) => {
      sink.info(line(message, args))
    },
    warn: (message, ...args) => {
      sink.warn(line(message, args))
    },
    error: (message, ...args) => {
      sink.error(line(message, args))
    },
  }
}

/** Logger that discards everything; used when a dependency is built without one. */
export const silentLogger: Logger = {
  debug: () => undefined,
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
}
