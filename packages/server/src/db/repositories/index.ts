/**
 * Repository bundle.
 *
 * The domain layer receives this object; it is the only thing a use case may
 * use to read or write data. Repositories never make business decisions.
 */

import type { Queryable } from '../queryable.js'
import { AcmeChallengesRepository } from './acme-challenges-repository.js'
import { AuditRepository } from './audit-repository.js'
import { BindingsRepository } from './bindings-repository.js'
import { BootstrapRepository } from './bootstrap-repository.js'
import { ChallengesRepository } from './challenges-repository.js'
import { DevicesRepository } from './devices-repository.js'
import { HostCodesRepository } from './host-codes-repository.js'
import { HostsRepository } from './hosts-repository.js'
import { InvitesRepository } from './invites-repository.js'
import { PasskeysRepository } from './passkeys-repository.js'
import { RateLimitRepository } from './rate-limit-repository.js'
import { RecoveryCodesRepository } from './recovery-codes-repository.js'
import { SessionsRepository } from './sessions-repository.js'

export interface Repositories {
  invites: InvitesRepository
  devices: DevicesRepository
  passkeys: PasskeysRepository
  recoveryCodes: RecoveryCodesRepository
  challenges: ChallengesRepository
  sessions: SessionsRepository
  hosts: HostsRepository
  hostCodes: HostCodesRepository
  bindings: BindingsRepository
  bootstrap: BootstrapRepository
  acmeChallenges: AcmeChallengesRepository
  audit: AuditRepository
  rateLimits: RateLimitRepository
}

/** Build every repository on top of one `Queryable`. */
export function createRepositories(db: Queryable): Repositories {
  return {
    invites: new InvitesRepository(db),
    devices: new DevicesRepository(db),
    passkeys: new PasskeysRepository(db),
    recoveryCodes: new RecoveryCodesRepository(db),
    challenges: new ChallengesRepository(db),
    sessions: new SessionsRepository(db),
    hosts: new HostsRepository(db),
    hostCodes: new HostCodesRepository(db),
    bindings: new BindingsRepository(db),
    bootstrap: new BootstrapRepository(db),
    acmeChallenges: new AcmeChallengesRepository(db),
    audit: new AuditRepository(db),
    rateLimits: new RateLimitRepository(db),
  }
}

export { AcmeChallengesRepository } from './acme-challenges-repository.js'
export { AuditRepository } from './audit-repository.js'
export { BindingsRepository } from './bindings-repository.js'
export { BootstrapRepository } from './bootstrap-repository.js'
export { ChallengesRepository } from './challenges-repository.js'
export { DevicesRepository } from './devices-repository.js'
export { HostCodesRepository } from './host-codes-repository.js'
export { HostsRepository } from './hosts-repository.js'
export { InvitesRepository } from './invites-repository.js'
export { PasskeysRepository } from './passkeys-repository.js'
export { RateLimitRepository } from './rate-limit-repository.js'
export { RecoveryCodesRepository } from './recovery-codes-repository.js'
export { SessionsRepository } from './sessions-repository.js'
export type * from './types.js'
