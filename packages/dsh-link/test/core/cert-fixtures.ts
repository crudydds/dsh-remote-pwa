/**
 * Real (self-signed, throwaway) EC P-256 certificate/key pairs.
 *
 * `FileStateStore.readCertificate()` verifies that the stored key belongs to the
 * stored certificate (T6 review fix #1), so the pairing tests need PEMs that
 * `node:crypto` can actually parse. Two independent pairs let a test stage the
 * crash window "new cert + old key".
 *
 * Regenerate with:
 * ```
 * openssl ecparam -name prime256v1 -genkey -noout -out key.pem
 * openssl req -new -x509 -key key.pem -out cert.pem -days 3650 -sha256 \
 *   -subj "/CN=abc234.dsh.example.test"
 * ```
 */

export const CERT_A_PEM = `-----BEGIN CERTIFICATE-----
MIIBmTCCAT+gAwIBAgIUJu96oIHa2KSzUbV4mT+jxihBcfcwCgYIKoZIzj0EAwIw
IjEgMB4GA1UEAwwXYWJjMjM0LmRzaC5leGFtcGxlLnRlc3QwHhcNMjYxMjEwMTQx
ODMyWhcNMzYxMjA3MTQxODMyWjAiMSAwHgYDVQQDDBdhYmMyMzQuZHNoLmV4YW1w
bGUudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABI1jI1uWlqqZ9uD6/hv1
Mww8UGJYqY9vhusnoMKx8Z6/mfPK45MRsbRoCATzNvCHQ+gRklFifoeco8YnJ723
lQ+jUzBRMB0GA1UdDgQWBBR3LcQ5dmhpIpiuER7jL6HqFBZkjDAfBgNVHSMEGDAW
gBR3LcQ5dmhpIpiuER7jL6HqFBZkjDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49
BAMCA0gAMEUCIDwh+Ds6Hjf2ttWHeNDl+rAzTJCmkrdbfTtXFcUN4NT7AiEAyDyu
SRP3BYpA9a4cEWK/pIE6tH1bmQljjvO2eNFuHkE=
-----END CERTIFICATE-----
`

export const KEY_A_PEM = `-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIAbMaVtgKLh23qvvpbIXZaqo6CmckZ/fY1pVgIT2BH40oAoGCCqGSM49
AwEHoUQDQgAEjWMjW5aWqpn24Pr+G/UzDDxQYlipj2+G6yegwrHxnr+Z88rjkxGx
tGgIBPM28IdD6BGSUWJ+h5yjxicnvbeVDw==
-----END EC PRIVATE KEY-----
`

export const CERT_B_PEM = `-----BEGIN CERTIFICATE-----
MIIBmTCCAT+gAwIBAgIULmOkzkdOAAKfVn8Dae5JU8w+ENYwCgYIKoZIzj0EAwIw
IjEgMB4GA1UEAwwXYWJjMjM0LmRzaC5leGFtcGxlLnRlc3QwHhcNMjYxMjEwMTQx
ODMyWhcNMzYxMjA3MTQxODMyWjAiMSAwHgYDVQQDDBdhYmMyMzQuZHNoLmV4YW1w
bGUudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABFDVR7CqJOTsPD+ukhKh
RfTCfj9uMKAxBAMiGxizoj3230x38jseT7lXwcWjTOWsp02YiBvGmG8kaf8lrWoo
C+ujUzBRMB0GA1UdDgQWBBSix8+y3aBI1mBvROxxdh8yNszZyDAfBgNVHSMEGDAW
gBSix8+y3aBI1mBvROxxdh8yNszZyDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49
BAMCA0gAMEUCIQD4UO2oJAvYwXhqhV1uWEDLHTfci0y0ohUZrqhlCohR6QIgIjVI
gSqllVeatPUx3JpQzApH+KsONkm/WxsYZl+5s5I=
-----END CERTIFICATE-----
`

export const KEY_B_PEM = `-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIF8/ksULxXX0CUkDUJaaUMy9LDJztD6B4u61LmPNj0cVoAoGCCqGSM49
AwEHoUQDQgAEUNVHsKok5Ow8P66SEqFF9MJ+P24woDEEAyIbGLOiPfbfTHfyOx5P
uVfBxaNM5aynTZiIG8aYbyRp/yWtaigL6w==
-----END EC PRIVATE KEY-----
`
