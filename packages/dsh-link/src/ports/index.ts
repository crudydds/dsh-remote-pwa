/**
 * Ports that the `dsh-link` core needs in addition to `@dsh-link/shared` §4.
 *
 * Everything here is an interface plus, at most, a dependency-free default that the
 * DSH adapter can reuse. No DSH API is imported anywhere in `src/ports`.
 */

export {
  CA_CERT_FILE_MODE,
  FileStateStore,
  STATE_DIR_MODE,
  STATE_FILE_MODE,
  STATE_FILE_VERSION,
  emptyPluginState,
  normalizePluginState,
  stateStorePaths,
} from './state-store.js'
export type {
  HostIdentity,
  PersistedCertificateInfo,
  PersistedPluginState,
  PersistedPluginStatePatch,
  StateStore,
  StateStorePaths,
} from './state-store.js'

export { RegistrationError, isRegistrationError } from './registration-client.js'
export type {
  CertificateReport,
  HostAddressReport,
  RegistrationClient,
  RegistrationErrorInit,
  RegistrationErrorKind,
} from './registration-client.js'

export { hostCodeQrPayload } from './code-display.js'
export type { CodeDisplay, HostCodePresentation } from './code-display.js'
