// Minimal JWT decode -- no dependency needed. A JWT is three base64url
// segments separated by dots; the middle one is the payload (claims).
// This does NOT verify the signature (the browser can't -- it doesn't
// have the server's secret) -- it only reads claims for UI purposes
// (showing the user's email/role, checking expiry to decide whether to
// show a login screen). The backend independently re-verifies the
// signature on every request, so nothing security-relevant depends on
// this decode being trustworthy.
export interface AuthClaims {
  email: string
  role: string
  expiresAtSeconds: number
}

export function decodeAccessToken(token: string): AuthClaims | null {
  try {
    const payload = token.split('.')[1]
    const base64 = payload.replace(/-/g, '+').replace(/_/g, '/')
    const json = decodeURIComponent(
      atob(base64)
        .split('')
        .map((c) => '%' + c.charCodeAt(0).toString(16).padStart(2, '0'))
        .join(''),
    )
    const claims = JSON.parse(json) as { sub: string; role: string; exp: number }
    return { email: claims.sub, role: claims.role, expiresAtSeconds: claims.exp }
  } catch {
    return null
  }
}

export function isClaimsValid(claims: AuthClaims | null): claims is AuthClaims {
  if (!claims) return false
  return claims.expiresAtSeconds * 1000 > Date.now()
}

// Pulls whatever error message the backend sent back, regardless of
// whether it came from GlobalExceptionHandler's ApiResponse shape
// ({ message: "..." }) or Spring's default @Valid failure shape
// ({ errors: [{ defaultMessage: "..." }] }).
export function extractErrorMessage(err: unknown, fallback: string): string {
  if (err && typeof err === 'object' && 'response' in err) {
    const response = (err as { response?: { data?: unknown } }).response
    const data = response?.data as
      | { message?: string; errors?: { defaultMessage?: string }[] }
      | undefined

    if (data?.message) return data.message
    if (data?.errors?.[0]?.defaultMessage) return data.errors[0].defaultMessage
  }
  return fallback
}
