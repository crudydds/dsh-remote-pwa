/**
 * `@dsh-link/shared` — the contract package.
 *
 * Pure types, zod schemas, pure functions and port interfaces. No I/O, no Node
 * built-ins: the same build is imported by the Node server, the browser bundle and
 * the DSH plugin.
 *
 * Import from the package root only (the package has a single export):
 *
 *   import { HostStatusSchema, selectStableAddress, type DnsProvider } from '@dsh-link/shared'
 */

/* §1 common conventions + errors */
export {
  ERROR_CODES,
  ErrorCodeSchema,
  ErrorBodySchema,
  ApiErrorSchema,
  isErrorCode,
} from './errors.js'
export type { ErrorCode, ErrorBody, ApiError } from './errors.js'

/* IPv6 classification / normalization */
export {
  IPV6_ADDRESS_CLASSES,
  IPv6AddressClassSchema,
  parseIPv6,
  isValidIPv6,
  normalizeIPv6,
  classifyIPv6,
  isGlobalUnicastIPv6,
  normalizeGlobalUnicastIPv6,
} from './ipv6.js'
export type { IPv6AddressClass } from './ipv6.js'

/* Stable address selection */
export {
  isStableGlobalIPv6,
  rankStableAddresses,
  compareAddresses,
  selectStableAddress,
} from './address.js'
export type { NetAddress, InterfaceSelection, SelectStableAddressOptions } from './address.js'

/* Invite codes, host codes and subdomains */
export {
  BASE32_ALPHABET,
  INVITE_CODE_LENGTH,
  HOST_CODE_LENGTH,
  SUBDOMAIN_LENGTH,
  INVITE_CODE_ENTROPY_BYTES,
  HOST_CODE_ENTROPY_BYTES,
  SUBDOMAIN_ENTROPY_BYTES,
  generateInviteCode,
  formatInviteCode,
  normalizeInviteCode,
  isValidInviteCode,
  generateHostCode,
  normalizeHostCode,
  isValidHostCode,
  generateSubdomain,
  normalizeSubdomain,
  isValidSubdomain,
  buildFqdn,
} from './codes.js'
export type { RandomBytes } from './codes.js'

/* §5 plugin state machine */
export {
  PLUGIN_STATES,
  PluginStateSchema,
  DEGRADATION_REASONS,
  DegradationReasonSchema,
  READY_PLUGIN_STATES,
  canTransitionPluginState,
  pluginStateTransitions,
} from './state.js'
export type { PluginState, DegradationReason } from './state.js'

/* §4 ports */
export type {
  DnsProvider,
  Prober,
  DnsChallengeWriter,
  CertMaterial,
  AcmeClient,
  ListenerConfig,
  DshAdapter,
  NetworkSource,
  Clock,
  Logger,
} from './ports.js'

/* §6 plugin config (extra, shared with the DSH adapter) */
export {
  DEFAULT_PORT,
  DEFAULT_INTERFACE,
  DEFAULT_ADDRESS_POLL_SEC,
  DEFAULT_RENEW_BEFORE_DAYS,
  CERT_MODES,
  DEFAULT_CERT_MODE,
  PluginConfigSchema,
} from './plugin-config.js'
export type { PluginConfig, PluginConfigInput } from './plugin-config.js'
export type { CertMode } from './plugin-config.js'

/* API: common wire types */
export {
  IsoDateTimeSchema,
  UuidSchema,
  DeviceIdSchema,
  HostIdSchema,
  BindingIdSchema,
  InviteIdSchema,
  PasskeyIdSchema,
  HostCodeIdSchema,
  PortSchema,
  FqdnSchema,
  IPv6AddressSchema,
  GlobalUnicastIPv6Schema,
  HostCodeSchema,
  InviteCodeSchema,
  SubdomainSchema,
  HostCodeInputSchema,
  InviteCodeInputSchema,
  SecretSchema,
  Base64UrlSchema,
  ChallengeSchema,
  EmptyBodySchema,
  NoContentSchema,
  HealthResponseSchema,
} from './api/common.js'
export type { HealthResponse } from './api/common.js'

/* API: WebAuthn payloads */
export {
  WebAuthnCredentialDescriptorSchema,
  WebAuthnAuthenticatorSelectionSchema,
  WebAuthnUserVerificationSchema,
  WebAuthnCreationOptionsSchema,
  WebAuthnRequestOptionsSchema,
  PasskeyOptionsSchema,
  WebAuthnAttestationResponseSchema,
  WebAuthnAssertionResponseSchema,
} from './api/webauthn.js'
export type {
  WebAuthnCredentialDescriptor,
  WebAuthnCreationOptions,
  WebAuthnRequestOptions,
  PasskeyOptions,
  WebAuthnAttestationResponse,
  WebAuthnAssertionResponse,
} from './api/webauthn.js'

/* API §2.1 identity */
export {
  PlatformSchema,
  PublicKeyJwkSchema,
  DeviceNameSchema,
  InviteRedeemRequestSchema,
  InviteRedeemResponseSchema,
  AuthChallengeRequestSchema,
  AuthChallengeResponseSchema,
  AuthDeviceRequestSchema,
  AuthDeviceResponseSchema,
  PasskeyVerifyRequestSchema,
  PasskeyVerifyResponseSchema,
  PasskeyOptionsRequestSchema,
  PasskeyOptionsResponseSchema,
  PasskeyRegisterRequestSchema,
  PasskeyRegisterResponseSchema,
  RecoveryCodesRequestSchema,
  RecoveryCodesResponseSchema,
  AuthRecoverRequestSchema,
  AuthRecoverResponseSchema,
  DeviceDeleteRequestSchema,
  DeviceMeResponseSchema,
} from './api/identity.js'
export type {
  PublicKeyJwk,
  InviteRedeemRequest,
  InviteRedeemResponse,
  AuthChallengeRequest,
  AuthChallengeResponse,
  AuthDeviceRequest,
  AuthDeviceResponse,
  PasskeyVerifyRequest,
  PasskeyVerifyResponse,
  PasskeyOptionsResponse,
  PasskeyRegisterRequest,
  PasskeyRegisterResponse,
  RecoveryCodesResponse,
  AuthRecoverRequest,
  AuthRecoverResponse,
  DeviceMeResponse,
} from './api/identity.js'

/* API §2.2 host codes */
export {
  HostCodeStatusSchema,
  HostNameSchema,
  HostCodeCreateRequestSchema,
  HostCodeCreateResponseSchema,
  HostCodeLookupRequestSchema,
  HostCodeLookupResponseSchema,
  HostCodeApproveRequestSchema,
  HostCodeApproveResponseSchema,
  HostCodeDenyRequestSchema,
  HostCodeTokenRequestSchema,
  HostCodeTokenPendingResponseSchema,
  HostCodeTokenClaimedResponseSchema,
  HostCodeTokenResponseSchema,
  HostHostCodeCreateRequestSchema,
  HostHostCodeCreateResponseSchema,
  canonicalHostCode,
  hostFqdn,
} from './api/host-codes.js'
export type {
  HostCodeStatus,
  HostCodeCreateRequest,
  HostCodeCreateResponse,
  HostCodeLookupRequest,
  HostCodeLookupResponse,
  HostCodeApproveResponse,
  HostCodeTokenRequest,
  HostCodeTokenPendingResponse,
  HostCodeTokenClaimedResponse,
  HostCodeTokenResponse,
  HostHostCodeCreateResponse,
} from './api/host-codes.js'

/* API §2.3 hosts */
export {
  ProbeStatusSchema,
  ProbeSourceSchema,
  ProbeResultSchema,
  HostStatusSchema,
  HostAddressUpdateRequestSchema,
  HostAddressUpdateResponseSchema,
  HostStatusResponseSchema,
  AcmeChallengeSetRequestSchema,
  AcmeChallengeSetResponseSchema,
  AcmeChallengeClearRequestSchema,
  CertificateUpdateRequestSchema,
  HostCaPemResponseSchema,
  ProbeRequestSchema,
  ProbeResponseSchema,
  HostBindingSummarySchema,
  HostBindingsResponseSchema,
  HostBindingDeleteRequestSchema,
  ProbeReportRequestSchema,
  HostDeleteRequestSchema,
} from './api/hosts.js'
export type {
  ProbeResult,
  HostStatus,
  HostAddressUpdateRequest,
  HostAddressUpdateResponse,
  AcmeChallengeSetRequest,
  AcmeChallengeSetResponse,
  CertificateUpdateRequest,
  HostCaPemResponse,
  ProbeResponse,
  HostBindingSummary,
  HostBindingsResponse,
  ProbeReportRequest,
} from './api/hosts.js'

/* API §2.4 phone */
export {
  DeviceHostSummarySchema,
  DeviceHostsResponseSchema,
  BindingDeleteRequestSchema,
} from './api/devices.js'
export type { DeviceHostSummary, DeviceHostsResponse } from './api/devices.js'

/* API §2.5 admin */
export {
  InviteStatusSchema,
  AdminInviteCreateRequestSchema,
  AdminInviteCreateResponseSchema,
  AdminInviteSummarySchema,
  AdminInviteListResponseSchema,
  AdminInviteDeleteRequestSchema,
  AdminHostListResponseSchema,
  AdminHostDeleteRequestSchema,
} from './api/admin.js'
export type {
  InviteStatus,
  AdminInviteCreateRequest,
  AdminInviteCreateResponse,
  AdminInviteSummary,
  AdminInviteListResponse,
  AdminHostListResponse,
} from './api/admin.js'

/* API §16 bootstrap token relay */
export {
  BootstrapPublicKeyRequestSchema,
  BootstrapKeysResponseSchema,
  BootstrapPutRequestSchema,
  BootstrapCiphertextResponseSchema,
} from './api/bootstrap.js'
export type {
  BootstrapPublicKeyRequest,
  BootstrapKeysResponse,
  BootstrapPutRequest,
  BootstrapCiphertextResponse,
} from './api/bootstrap.js'

/* API endpoint registry */
export { AUTH_KINDS, API_ROUTES, findApiRoute } from './api/endpoints.js'
export type { AuthKind, ApiRouteDescriptor } from './api/endpoints.js'
