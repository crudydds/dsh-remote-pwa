/**
 * Public surface of the domain layer.
 *
 * The route layer imports from here only; it never touches repositories or SQL
 * directly.
 */

export { DomainError, isDomainError, fail } from './errors.js'
export type { DomainContext, RandomSource } from './context.js'
export {
  base64UrlDecode,
  base64UrlEncode,
  generateSecret,
  nodeRandomBytes,
  sha256Bytes,
  sha256Hex,
  timingSafeEqualStrings,
} from './crypto.js'

export {
  MemoryRateLimiter,
  RATE_LIMIT_BUCKETS,
  RATE_LIMITS,
  RepositoryRateLimiter,
} from './rate-limit.js'
export type { RateLimiter } from './rate-limit.js'

export { createInvite, redeemInvite, revokeInvite } from './invites.js'
export type { CreatedInvite, RedeemedInvite } from './invites.js'

export {
  RECOVERY_CODE_COUNT,
  consumeChallenge,
  generateRecoveryCodes,
  hasRecoveryCodes,
  isStepUp,
  issueChallenge,
  issueSession,
  markStepUp,
  recoverDevice,
  resolveSession,
  revokeDevice,
  revokeSession,
  verifyDeviceSignature,
} from './identity.js'
export type {
  ChallengeResult,
  DevicePublicKeyJwk,
  RecoveryCodesIssued,
  ResolvedSession,
  SessionIssueResult,
} from './identity.js'

export {
  buildPasskeyCreationOptions,
  buildPasskeyRequestOptions,
  registerPasskey,
  verifyPasskeyAssertion,
} from './passkeys.js'
export type { PasskeyCreationOptions, PasskeyRequestOptions } from './passkeys.js'

export { authenticateDevice, stepUpSession, verifyPasskey } from './auth-flow.js'

export {
  SUBDOMAIN_MAX_ATTEMPTS,
  allocateSubdomain,
  approveHostCode,
  approveHostCodeForHost,
  claimHostCodeToken,
  createBinding,
  createHostCode,
  createHostCodeForHost,
  denyHostCode,
  lookupHostCode,
  revokeBinding,
} from './host-codes.js'
export type {
  HostCodeApproved,
  HostCodeCreated,
  HostCodeLookup,
  HostCodeTokenResult,
} from './host-codes.js'

export {
  assertHostScope,
  clearAcmeChallenge,
  deleteHost,
  recordProbe,
  reportHostAddress,
  resolveHostByToken,
  setAcmeChallenge,
  updateHostCertificate,
} from './hosts.js'
export type { AddressUpdateResult } from './hosts.js'
