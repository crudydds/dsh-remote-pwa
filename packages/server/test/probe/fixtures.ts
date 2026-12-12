/**
 * TLS fixtures for the prober tests (docs/TASKS.md T4, acceptance item 4).
 *
 * Generated once with OpenSSL 3.5 (ECDSA P-256, 20-year validity) and embedded so
 * the tests never shell out and never touch the network:
 *
 * - `TEST_CA_PEM` — self-signed CA, injected through the prober is `ca` option;
 * - `TEST_SERVER_KEY_PEM` / `TEST_SERVER_CERT_PEM` — leaf for `DNS:probe.dsh.test`.
 *
 * Regenerate (commands in the T4 report) if they ever expire.
 */

/** Servername the leaf certificate is valid for. */
export const TEST_SERVER_NAME = "probe.dsh.test"

/** A servername the leaf certificate is NOT valid for (name-mismatch test). */
export const TEST_WRONG_NAME = "not-probe.dsh.test"

export const TEST_CA_PEM = `-----BEGIN CERTIFICATE-----
MIIBnDCCAUGgAwIBAgIUckng0nzt4HgGF4vsBQPkNw0vRCAwCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQZHNoLWxpbmsgdGVzdCBDQTAeFw0yNjEyMTAxNDIxMTZaFw00
NjEyMDUxNDIxMTZaMBsxGTAXBgNVBAMMEGRzaC1saW5rIHRlc3QgQ0EwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAASczLflIqJD72L5nn6PtfA2flzv4CI1hMANBouw
lKJthdI30bPEQa19covR1IXx5O97Wp2bV/0fh5HEABela/V6o2MwYTAdBgNVHQ4E
FgQUD/F3kWJY2yfnP1Btwl2ogSAC4ScwHwYDVR0jBBgwFoAUD/F3kWJY2yfnP1Bt
wl2ogSAC4ScwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZI
zj0EAwIDSQAwRgIhAKRtbMG95B3DgRK8Jbj6Z6WDkf+CD6J0ASiMWL3CN/8YAiEA
5CUZ4L5h18ySswscpm8iiIk47lRD1Wc2SBHMFDdhwbc=
-----END CERTIFICATE-----
`

export const TEST_SERVER_KEY_PEM = `-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIGGBY17g4zsCfPB5At5P7n5dvXvs4dAPCC74A3kecfgVoAoGCCqGSM49
AwEHoUQDQgAE5Bpk4j/+VfbpDyiFsRaFPLxkJxx8ziVBAhKBaGXLe1DqNAOco9zR
X9ypQb/8u+2PEPULbk4OYdK8Wi3KE947gA==
-----END EC PRIVATE KEY-----
`

export const TEST_SERVER_CERT_PEM = `-----BEGIN CERTIFICATE-----
MIIBxzCCAW6gAwIBAgIUK6FeP4H+PKdNyWlGDEh0L/QfnB4wCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQZHNoLWxpbmsgdGVzdCBDQTAeFw0yNjEyMTAxNDIxMTZaFw00
NjEyMDUxNDIxMTZaMBkxFzAVBgNVBAMMDnByb2JlLmRzaC50ZXN0MFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAE5Bpk4j/+VfbpDyiFsRaFPLxkJxx8ziVBAhKBaGXL
e1DqNAOco9zRX9ypQb/8u+2PEPULbk4OYdK8Wi3KE947gKOBkTCBjjAZBgNVHREE
EjAQgg5wcm9iZS5kc2gudGVzdDAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIH
gDATBgNVHSUEDDAKBggrBgEFBQcDATAdBgNVHQ4EFgQUx0qIS6LQd8j5bQP2IhvK
8LOmzVIwHwYDVR0jBBgwFoAUD/F3kWJY2yfnP1Btwl2ogSAC4ScwCgYIKoZIzj0E
AwIDRwAwRAIgG4woTryUVe9DlHwCXWzf9GmGqRij4IpBxL23gsvHUhECICvJJZiW
r0ssJNXuhLWjLCCDjB9b86XCCYFZaKqzing5
-----END CERTIFICATE-----
`
