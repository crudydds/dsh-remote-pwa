/**
 * Pure logic core of the `dsh-link` plugin.
 *
 * Nothing in this directory imports a DSH package: the state machine, the address
 * monitor, the registration client, the ACME orchestration and the configuration
 * plan all depend on ports only, so they run under plain `vitest` with fakes.
 * `dsh-link/src/dsh` (the DSH adapter) supplies the concrete implementations.
 */

export {
  ADDRESS_DEBOUNCE_CONFIRMATIONS,
  AddressMonitor,
} from './address-monitor.js'
export type { AddressMonitorOptions, AddressPollOutcome } from './address-monitor.js'

export {
  ACME_ARI_SUPPORTED,
  DEFAULT_ACME_DIRECTORY_URL,
  HostCertificateManager,
  MILLIS_PER_DAY,
  RegistrationDnsChallengeWriter,
  createDnsChallengeWriter,
  shouldRenew,
} from './acme.js'
export type {
  AcmeModule,
  CertificateManagerOptions,
  CertificateOutcome,
  DnsChallengeWriterOptions,
} from './acme.js'

export {
  LISTENER_ROW_IDS,
  formatPublicUrl,
  isJsExprNode,
  jsExpr,
  mergeRowConfig,
  planListenerConfig,
  trustedHostNamesFor,
} from './config-plan.js'
export type {
  ConfigPlanWarning,
  ConfigPlanWarningCode,
  JsExprNode,
  JsExprValueTable,
  ListenerConfigPlan,
  ListenerConfigPlanInput,
  ListenerRowConfigs,
  ListenerRowId,
  MergeRowConfigOptions,
  RowConfig,
} from './config-plan.js'

export {
  LOCAL_CA_COMMON_NAME,
  LOCAL_CA_KEY_BITS,
  LOCAL_CA_VALIDITY_DAYS,
  LOCAL_LEAF_VALIDITY_DAYS,
  LOCALHOST_IPV6,
  LocalCertificateManager,
  SAN_TYPE_DNS,
  SAN_TYPE_IP,
  certificateCoversIp,
  certificateFingerprint,
  createCa,
  ensureCa,
  fingerprintOfPem,
  issueLeaf,
  parseCa,
  readValidity,
  shortFingerprint,
  subjectAltNames,
} from './local-ca.js'
export type {
  EnsureCaOptions,
  IssueLeafOptions,
  IpSanEntry,
  LocalCa,
  LocalCertificateManagerOptions,
  LocalCertificateOutcome,
  LocalLeaf,
  LocalReissueReason,
} from './local-ca.js'

export {
  BootstrapReporter,
  encryptTokenForDevice,
} from './bootstrap.js'
export type {
  BootstrapRegistrationPort,
  BootstrapReportOutcome,
  BootstrapReporterOptions,
} from './bootstrap.js'

export {
  DEFAULT_CERT_CHECK_INTERVAL_MS,
  ACME_ERROR_REASON,
  CA_ERROR_REASON,
  HostOrchestrator,
  certModeOf,
} from './orchestrator.js'
export type {
  CertificateLifecycle,
  CertificateOperationOutcome,
  HostOrchestratorOptions,
  LaunchTokenPort,
  PluginStatusSnapshot,
} from './orchestrator.js'

export {
  BINDINGS_SYNC_INTERVAL_MS,
  DEFAULT_MAX_ATTEMPTS,
  DEFAULT_MAX_RETRY_AFTER_MS,
  DEFAULT_REQUEST_TIMEOUT_MS,
  DEFAULT_RETRY_BASE_DELAY_MS,
  HEARTBEAT_INITIAL_MS,
  HEARTBEAT_MAX_MS,
  HOST_CODE_POLL_FACTOR,
  HOST_CODE_POLL_INITIAL_MS,
  HOST_CODE_POLL_MAX_MS,
  MAX_RATE_LIMIT_RETRIES,
  Heartbeat,
  HttpRegistrationClient,
  createRegistrationClient,
  heartbeatDelayForFailures,
  nextHeartbeatDelay,
  nextHostCodePollDelay,
  parseRetryAfter,
  pollHostCodeClaim,
} from './registration.js'
export type {
  FetchHeadersLike,
  FetchInitLike,
  FetchLike,
  FetchRegistrationClientOptions,
  FetchResponseLike,
  HeartbeatOptions,
  HostCodeClaim,
  PollHostCodeClaimOptions,
} from './registration.js'

export {
  IllegalPluginStateTransitionError,
  PluginStateMachine,
} from './state-machine.js'
export type { PluginStateMachineOptions } from './state-machine.js'
