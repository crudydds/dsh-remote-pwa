/**
 * Passkey (WebAuthn) ceremony helpers.
 *
 * The server returns WebAuthn options as JSON with base64url strings; the browser
 * needs ArrayBuffers and returns ArrayBuffers, so both directions are converted here.
 * Options come from `@dsh-link/shared` schemas (loose objects: unknown extension
 * fields are preserved).
 */
import {
  type PasskeyOptions,
  type WebAuthnAssertionResponse,
  type WebAuthnAttestationResponse,
  type WebAuthnCreationOptions,
  type WebAuthnRequestOptions,
} from '@dsh-link/shared'

import { base64UrlToBytes, bufferToBase64Url, bytesToArrayBuffer } from './base64url.js'

/** The subset of `navigator.credentials` used, injectable for tests. */
export interface CredentialContainer {
  create(options?: CredentialCreationOptions): Promise<Credential | null>
  get(options?: CredentialRequestOptions): Promise<Credential | null>
}

/** What the auth flows need from the browser; implemented by `createBrowserPasskeyCeremony`. */
export interface PasskeyCeremony {
  create(options: PasskeyOptions): Promise<WebAuthnAttestationResponse>
  get(options: PasskeyOptions): Promise<WebAuthnAssertionResponse>
}

export function isCreationOptions(options: PasskeyOptions): options is WebAuthnCreationOptions {
  return 'rp' in options && 'user' in options && 'pubKeyCredParams' in options
}

export function isRequestOptions(options: PasskeyOptions): options is WebAuthnRequestOptions {
  return !isCreationOptions(options)
}

export function passkeySupported(): boolean {
  return typeof PublicKeyCredential !== 'undefined' && typeof navigator !== 'undefined' && 'credentials' in navigator
}

/**
 * Convert server creation options into `navigator.credentials.create` input.
 *
 * `userVerification: 'required'` is forced regardless of what the server asked for:
 * the Passkey is the second factor and must always require a local gesture
 * (Face ID / Touch ID / Android biometrics / device PIN).
 */
export function toCreationOptions(options: WebAuthnCreationOptions): PublicKeyCredentialCreationOptions {
  const result: PublicKeyCredentialCreationOptions = {
    challenge: bytesToArrayBuffer(base64UrlToBytes(options.challenge)),
    rp: options.rp.id === undefined ? { name: options.rp.name } : { id: options.rp.id, name: options.rp.name },
    user: {
      id: bytesToArrayBuffer(base64UrlToBytes(options.user.id)),
      name: options.user.name,
      displayName: options.user.displayName,
    },
    pubKeyCredParams: options.pubKeyCredParams.map((parameter) => ({
      type: parameter.type,
      alg: parameter.alg,
    })),
    authenticatorSelection: {
      ...(options.authenticatorSelection ?? {}),
      userVerification: 'required',
    },
  }
  if (options.timeout !== undefined) result.timeout = options.timeout
  if (options.excludeCredentials !== undefined) {
    result.excludeCredentials = options.excludeCredentials.map((descriptor) => ({
      id: bytesToArrayBuffer(base64UrlToBytes(descriptor.id)),
      type: 'public-key',
      transports: descriptor.transports as AuthenticatorTransport[] | undefined,
    }))
  }
  if (options.attestation !== undefined) result.attestation = options.attestation
  if (options.extensions !== undefined) {
    result.extensions = options.extensions as AuthenticationExtensionsClientInputs
  }
  if (options.hints !== undefined) {
    // WebAuthn hints are newer than some DOM type definitions; pass them through verbatim.
    ;(result as PublicKeyCredentialCreationOptions & { hints?: string[] }).hints = options.hints
  }
  return result
}

/** Convert server request options into `navigator.credentials.get` input. */
export function toRequestOptions(options: WebAuthnRequestOptions): PublicKeyCredentialRequestOptions {
  const result: PublicKeyCredentialRequestOptions = {
    challenge: bytesToArrayBuffer(base64UrlToBytes(options.challenge)),
    userVerification: 'required',
  }
  if (options.rpId !== undefined) result.rpId = options.rpId
  if (options.timeout !== undefined) result.timeout = options.timeout
  if (options.allowCredentials !== undefined) {
    result.allowCredentials = options.allowCredentials.map((descriptor) => ({
      id: bytesToArrayBuffer(base64UrlToBytes(descriptor.id)),
      type: 'public-key',
      transports: descriptor.transports as AuthenticatorTransport[] | undefined,
    }))
  }
  return result
}

function attachmentOf(
  credential: PublicKeyCredential,
): WebAuthnAttestationResponse['authenticatorAttachment'] {
  const attachment = credential.authenticatorAttachment
  return attachment === 'platform' || attachment === 'cross-platform' ? attachment : undefined
}

function extensionResults(credential: PublicKeyCredential): Record<string, unknown> | undefined {
  const results = credential.getClientExtensionResults?.()
  if (results === undefined || results === null || Object.keys(results).length === 0) return undefined
  return results as Record<string, unknown>
}

/** Convert a registration credential into the wire format the server expects. */
export function serializeAttestation(credential: PublicKeyCredential): WebAuthnAttestationResponse {
  const response = credential.response as AuthenticatorAttestationResponse
  const transports = typeof response.getTransports === 'function' ? response.getTransports() : undefined
  const publicKey = typeof response.getPublicKey === 'function' ? response.getPublicKey() : null
  const responseBody: WebAuthnAttestationResponse['response'] = {
    clientDataJSON: bufferToBase64Url(response.clientDataJSON),
    attestationObject: bufferToBase64Url(response.attestationObject),
  }
  if (transports !== undefined) responseBody.transports = transports
  if (publicKey !== null) responseBody.publicKey = bufferToBase64Url(publicKey)
  if (typeof response.getPublicKeyAlgorithm === 'function') {
    responseBody.publicKeyAlgorithm = response.getPublicKeyAlgorithm()
  }
  const result: WebAuthnAttestationResponse = {
    id: credential.id,
    rawId: bufferToBase64Url(credential.rawId),
    type: 'public-key',
    response: responseBody,
  }
  const extensions = extensionResults(credential)
  if (extensions !== undefined) result.clientExtensionResults = extensions
  const attachment = attachmentOf(credential)
  if (attachment !== undefined) result.authenticatorAttachment = attachment
  return result
}

/** Convert an authentication credential into the wire format the server expects. */
export function serializeAssertion(credential: PublicKeyCredential): WebAuthnAssertionResponse {
  const response = credential.response as AuthenticatorAssertionResponse
  const responseBody: WebAuthnAssertionResponse['response'] = {
    clientDataJSON: bufferToBase64Url(response.clientDataJSON),
    authenticatorData: bufferToBase64Url(response.authenticatorData),
    signature: bufferToBase64Url(response.signature),
  }
  if (response.userHandle !== null) responseBody.userHandle = bufferToBase64Url(response.userHandle)
  const result: WebAuthnAssertionResponse = {
    id: credential.id,
    rawId: bufferToBase64Url(credential.rawId),
    type: 'public-key',
    response: responseBody,
  }
  const extensions = extensionResults(credential)
  if (extensions !== undefined) result.clientExtensionResults = extensions
  const attachment = attachmentOf(credential)
  if (attachment !== undefined) result.authenticatorAttachment = attachment
  return result
}

export function createBrowserPasskeyCeremony(
  container: CredentialContainer = navigator.credentials,
): PasskeyCeremony {
  return {
    async create(options: PasskeyOptions) {
      if (!isCreationOptions(options)) {
        throw new Error('服务器返回的不是 Passkey 创建选项，请刷新页面重试')
      }
      const credential = await container.create({ publicKey: toCreationOptions(options) })
      if (credential === null || credential.type !== 'public-key') {
        throw new Error('Passkey 创建没有完成')
      }
      return serializeAttestation(credential as PublicKeyCredential)
    },
    async get(options: PasskeyOptions) {
      if (isCreationOptions(options)) {
        throw new Error('服务器返回的是 Passkey 创建选项，无法用于登录')
      }
      const credential = await container.get({ publicKey: toRequestOptions(options) })
      if (credential === null || credential.type !== 'public-key') {
        throw new Error('Passkey 验证没有完成')
      }
      return serializeAssertion(credential as PublicKeyCredential)
    },
  }
}
