/**
 * Page-level bootstrap logic shared by the app pages (§16.4).
 *
 * The pages themselves are side-effect scripts that cannot be imported by a
 * unit test, so the behaviour that the review found broken lives here:
 *
 *   - {@link takeBootstrapFragment} — read the `#bootstrap=` payload and remove
 *     it from the address bar **before** any authentication branch, so the
 *     launch token never stays in the URL or in the browser history.
 *   - {@link importBootstrapFragment} — store the token and register the
 *     RSA-OAEP public key; both steps are silent on failure.
 */
import { isApiError } from './api.js'
import type { BootstrapFlow } from './bootstrap-flow.js'
import {
  BOOTSTRAP_PARSE_MESSAGES,
  clearBootstrapFragment,
  type BootstrapParseFailure,
  type HostAddressMemory,
} from './bootstrap-link.js'

/** What the caller should show after the import attempt. */
export interface BootstrapImportOutcome {
  /** `true` when a token was stored. */
  readonly imported: boolean
  /** The Chinese message for the banner / status line. */
  readonly message: string
  /** `true` when the message is a success notice. */
  readonly success: boolean
}

/**
 * Take the `#bootstrap=` payload out of the address bar.
 *
 * The fragment is removed **unconditionally** and exactly once, before the
 * caller decides what to do next — the token must not survive in the URL when
 * the page ends up showing the invite screen (§16.4).
 *
 * @param location - the location to read; injected so the pages and the tests
 *   share one implementation.
 * @param history - the history to rewrite; `undefined` disables the rewrite.
 * @returns the raw fragment, or `null` when it carries no bootstrap payload.
 */
export function takeBootstrapFragment(
  location: Pick<Location, 'hash' | 'href'>,
  history: History | undefined = globalThis.history,
): string | null {
  const fragment = location.hash
  if (!fragment.includes('bootstrap=')) return null
  clearBootstrapFragment(history, location.href)
  return fragment
}

/**
 * Import a bootstrap link and make sure the device's public key is registered.
 *
 * Every failure is silent: the page must render either way. The public key
 * registration is idempotent — an existing key is reused and re-registered,
 * never generated a second time.
 */
export async function importBootstrapFragment(
  flow: BootstrapFlow,
  fragment: string,
): Promise<BootstrapImportOutcome> {
  const result = await flow.importBootstrapLink(fragment).catch(() => null)
  if (result === null) {
    return {
      imported: false,
      message: BOOTSTRAP_PARSE_MESSAGES.malformed,
      success: false,
    }
  }
  if (!result.ok) {
    return {
      imported: false,
      message: BOOTSTRAP_PARSE_MESSAGES[result.reason as BootstrapParseFailure] ?? '启动链接格式不正确。',
      success: false,
    }
  }
  // Register the RSA-OAEP public key so the computer can encrypt a fresh token
  // for this device after a host restart (§16.4). Failures are silent.
  await flow.ensureBootstrapKey().catch(() => false)
  return {
    imported: true,
    message: '已保存这台主机的备用启动链接，主机换地址后可以自动重新登录。',
    success: true,
  }
}

/**
 * The state the host list keeps about the dsh-link session (§16.4).
 *
 * The DSH session cookie of a host lives on the host's **own** origin, so the
 * phone app cannot observe it (a cross-origin probe cannot tell 401 from 200).
 * The dsh-link API session is the one session this app *can* observe: when it
 * answers 401, the phone knows its stored state is stale and the next open of
 * a host must carry a fresh launch token.
 */
export class SessionState {
  /** `true` once the API answered 401 on this page. */
  #unauthorized = false

  /** Remember a 401; returns `true` when the error was an unauthorized one. */
  noteUnauthorized(error: unknown): boolean {
    if (isApiError(error) && error.status === 401) {
      this.#unauthorized = true
      return true
    }
    return false
  }

  /** The `unauthorized` flag for {@link BootstrapFlow.resolveOpenUrl}. */
  get unauthorized(): boolean {
    return this.#unauthorized
  }
}

/**
 * Build the URL used to open a host, with the recovery signals of §16.4.
 *
 * A plain open is the default. When the host's address changed since the last
 * visit, or the session was rejected (401), the phone needs a fresh cookie: if
 * a launch token is stored (or can be recovered from the server after a host
 * restart), the URL carries it. Every failure falls back to the plain open.
 */
export async function resolveHostOpenUrl(
  flow: BootstrapFlow | null,
  options: {
    readonly hostId: string
    readonly ipv6: string | null
    readonly port?: number | null
    readonly remembered?: HostAddressMemory | null
    readonly session: SessionState
    /** The plain URL, used when there is no flow or the recovery fails. */
    readonly plainUrl: string | null
  },
): Promise<string | null> {
  if (options.plainUrl === null) return null
  if (flow === null) return options.plainUrl
  try {
    const result = await flow.resolveOpenUrl(options.hostId, {
      ipv6: options.ipv6,
      port: options.port,
      remembered: options.remembered ?? null,
      // The session was rejected (401) at some point on this page: the host
      // cookie is stale too, so the open URL must carry a launch token (§16.4).
      unauthorized: options.session.unauthorized,
    })
    return result.url ?? options.plainUrl
  } catch {
    // A failing recovery must never hide the ordinary "open DSH" button.
    return options.plainUrl
  }
}
