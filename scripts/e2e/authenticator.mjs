/**
 * Minimal software WebAuthn authenticator for the T8 e2e (docs/TASKS.md T8).
 *
 * The registration server's Passkey verification needs a real WebAuthn
 * ceremony; no browser is available in the rig, so this module plays the
 * authenticator: it owns an ES256 credential and produces the exact JSON a
 * browser would return (`navigator.credentials.create` / `.get`).
 *
 * Only what `@simplewebauthn/server` v14 actually verifies is implemented:
 * `fmt: "none"` attestation, `UP|UV|AT` flags, a COSE P-256 public key and DER
 * ECDSA signatures (WebAuthn requires ASN.1 DER for ES256, unlike the raw
 * `r || s` the *device* key uses).
 *
 * No dependency outside `node:crypto`, so the e2e has no extra install step.
 */
import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
} from 'node:crypto'

/* ------------------------------------------------------------------ */
/* CBOR (only the subset an attestation object needs)                  */
/* ------------------------------------------------------------------ */

function cborHead(major, length) {
  if (length < 24) return Buffer.from([(major << 5) | length])
  if (length < 0x100) return Buffer.from([(major << 5) | 24, length])
  if (length < 0x10000) {
    const out = Buffer.alloc(3)
    out[0] = (major << 5) | 25
    out.writeUInt16BE(length, 1)
    return out
  }
  const out = Buffer.alloc(5)
  out[0] = (major << 5) | 26
  out.writeUInt32BE(length, 1)
  return out
}

/** Encode a value as CBOR (integers, strings, byte strings, maps). */
export function cborEncode(value) {
  if (typeof value === 'number') {
    if (!Number.isInteger(value)) throw new Error('CBOR: only integers are supported')
    return value >= 0 ? cborHead(0, value) : cborHead(1, -1 - value)
  }
  if (typeof value === 'string') {
    const bytes = Buffer.from(value, 'utf8')
    return Buffer.concat([cborHead(3, bytes.length), bytes])
  }
  if (Buffer.isBuffer(value)) return Buffer.concat([cborHead(2, value.length), value])
  if (value instanceof Uint8Array) return cborEncode(Buffer.from(value))
  if (value instanceof Map) {
    const parts = [cborHead(5, value.size)]
    for (const [key, item] of value) parts.push(cborEncode(key), cborEncode(item))
    return Buffer.concat(parts)
  }
  if (typeof value === 'object' && value !== null) {
    const entries = Object.entries(value)
    const parts = [cborHead(5, entries.length)]
    for (const [key, item] of entries) parts.push(cborEncode(key), cborEncode(item))
    return Buffer.concat(parts)
  }
  throw new Error(`CBOR: unsupported value ${String(value)}`)
}

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

const sha256 = (data) => createHash('sha256').update(data).digest()
const b64u = (data) => Buffer.from(data).toString('base64url')

function jwkOf(key) {
  const jwk = key.export({ format: 'jwk' })
  if (jwk.x === undefined || jwk.y === undefined) throw new Error('not an EC key')
  return { x: jwk.x, y: jwk.y }
}

/** COSE_Key for ES256/P-256: `{1:2, 3:-7, -1:1, -2:x, -3:y}`. */
function coseP256(publicKey) {
  const { x, y } = jwkOf(publicKey)
  return cborEncode(
    new Map([
      [1, 2],
      [3, -7],
      [-1, 1],
      [-2, Buffer.from(x, 'base64url')],
      [-3, Buffer.from(y, 'base64url')],
    ]),
  )
}

function clientData(type, challenge, origin) {
  return b64u(
    Buffer.from(
      JSON.stringify({ type, challenge, origin, crossOrigin: false }),
      'utf8',
    ),
  )
}

/** The credential id and key material a phone would keep after registration. */
/**
 * @typedef {object} SoftwareCredential
 * @property {Buffer} credentialId
 * @property {import('node:crypto').KeyObject} privateKey
 * @property {import('node:crypto').KeyObject} publicKey
 */

export function createCredential() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  return { credentialId: randomBytes(32), privateKey, publicKey }
}

/* ------------------------------------------------------------------ */
/* Ceremonies                                                          */
/* ------------------------------------------------------------------ */

/** The subset of the server's creation options this authenticator reads. */
/**
 * @typedef {object} CreationOptionsLike
 * @property {string} challenge
 * @property {{ id?: string, name?: string }} rp
 */

/** `navigator.credentials.create()` result, as the server stores it. */
export function createAttestation(credential, options, origin) {
  const rpId = options.rp.id ?? new URL(origin).hostname
  const authData = Buffer.concat([
    sha256(rpId),
    Buffer.from([0x45]), // UP | UV | AT
    Buffer.alloc(4), // signature counter: 0
    Buffer.alloc(16), // AAGUID: all zeroes ("none" attestation)
    (() => {
      const length = Buffer.alloc(2)
      length.writeUInt16BE(credential.credentialId.length, 0)
      return length
    })(),
    credential.credentialId,
    coseP256(credential.publicKey),
  ])
  const attestationObject = cborEncode(
    new Map([
      ['fmt', 'none'],
      ['attStmt', new Map()],
      ['authData', authData],
    ]),
  )
  return {
    id: b64u(credential.credentialId),
    rawId: b64u(credential.credentialId),
    type: 'public-key',
    clientExtensionResults: {},
    response: {
      clientDataJSON: clientData('webauthn.create', options.challenge, origin),
      attestationObject: b64u(attestationObject),
      transports: ['internal'],
    },
  }
}

/** The subset of the server's request options this authenticator reads. */
/**
 * @typedef {object} RequestOptionsLike
 * @property {string} challenge
 */

/** `navigator.credentials.get()` result, with the supplied counter. */
export function createAssertion(credential, options, origin, counter) {
  const rpId = new URL(origin).hostname
  const counterBuffer = Buffer.alloc(4)
  counterBuffer.writeUInt32BE(counter, 0)
  const authenticatorData = Buffer.concat([
    sha256(rpId),
    Buffer.from([0x05]), // UP | UV
    counterBuffer,
  ])
  const clientDataJSON = clientData('webauthn.get', options.challenge, origin)
  const signature = cryptoSign(
    'sha256',
    Buffer.concat([authenticatorData, sha256(Buffer.from(clientDataJSON, 'base64url'))]),
    { key: credential.privateKey, dsaEncoding: 'der' },
  )
  return {
    id: b64u(credential.credentialId),
    rawId: b64u(credential.credentialId),
    type: 'public-key',
    clientExtensionResults: {},
    response: {
      clientDataJSON,
      authenticatorData: b64u(authenticatorData),
      signature: b64u(signature),
      userHandle: null,
    },
  }
}
