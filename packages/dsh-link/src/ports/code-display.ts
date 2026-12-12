/**
 * Display port for the host code (docs/ARCHITECTURE.md §3.B).
 *
 * The core owns the binding flow but must not know how the card renders: it hands
 * the host code plus its QR payload to this port and clears it afterwards.
 */

export interface HostCodePresentation {
  readonly codeId: string
  /** 8-symbol typed code (`23456789ABCDEFGHJKLMNOPQRSTVWXYZ`). */
  readonly hostCode: string
  /** `https://api.<domain>/bind?code=<hostCode>` — what the phone opens. */
  readonly verificationUri: string
  /** Exactly what the QR code should encode. */
  readonly qrPayload: string
  readonly expiresAt: string
}

export interface CodeDisplay {
  /** Show the pending host code (and its QR code) on the settings card. */
  showHostCode(presentation: HostCodePresentation): void | Promise<void>
  /** Remove the host code once it is claimed, denied or expired. */
  clearHostCode(): void | Promise<void>
}

/**
 * QR payload for a host code.
 *
 * The server already returns a `verificationUri` that embeds the code; when it does
 * not, the code is appended so a scan always identifies the pending request. An
 * unparseable URI is returned unchanged rather than throwing — showing the code
 * alone is more useful than failing the whole binding flow.
 */
export function hostCodeQrPayload(verificationUri: string, hostCode: string): string {
  try {
    const url = new URL(verificationUri)
    if (!url.searchParams.has('code')) url.searchParams.set('code', hostCode)
    return url.toString()
  } catch {
    return verificationUri
  }
}
