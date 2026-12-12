import { homedir } from 'node:os'
import { join } from 'node:path'
import { FileStateStore } from '../ports/index.js'

/**
 * State directory wiring, docs/CONTRACTS.md §5.
 *
 * The port's `FileStateStore` already owns the 0700/0600 rules and the atomic
 * writes; this module only decides where the directory lives. It mirrors
 * `dshHomePath('dsh-link')` from `@deepseek-ai/dsh-home-paths` (read `DSH_HOME`,
 * default `~/.dsh`) instead of importing that package, which a plugin installed
 * outside the DSH repository could not resolve.
 */

/** The DSH home directory the Host process uses. */
export function dshHome(
  readEnv: (key: string) => string | undefined = (key) => process.env[key],
): string {
  const explicit = readEnv('DSH_HOME')?.trim() ?? ''
  return explicit === '' ? join(homedir(), '.dsh') : explicit
}

/**
 * State store whose host token is readable synchronously.
 *
 * `RegistrationClient.getDeviceToken` is a synchronous port, while the store is
 * asynchronous, so the token is cached on every read and write.
 */
export class TokenCachingStateStore extends FileStateStore {
  #deviceToken: string | null = null

  get deviceToken(): string | null {
    return this.#deviceToken
  }

  override async readHostToken(): Promise<string | null> {
    const token = await super.readHostToken()
    this.#deviceToken = token
    return token
  }

  override async writeHostToken(token: string): Promise<void> {
    await super.writeHostToken(token)
    this.#deviceToken = token.trim()
  }

  override async clearHostToken(): Promise<void> {
    await super.clearHostToken()
    this.#deviceToken = null
  }
}

/** Open the plugin state directory under `$DSH_HOME/dsh-link` (or an explicit root). */
export function createStateStore(root?: string): TokenCachingStateStore {
  return new TokenCachingStateStore(root ?? join(dshHome(), 'dsh-link'))
}
