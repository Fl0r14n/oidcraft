import { DpopProofError, type HeaderValue, verifyDpopJwt } from './dpop-verify'

/** An API's request, as plain values, so any framework's will do. */
export type ResourceRequest = {
  method: string
  /** The URL as the client saw it: behind a proxy the public one, never what the request happened to arrive on (NFR-S6). */
  url: string
  authorization: HeaderValue
  dpop: HeaderValue
}

/** Records a value once: `true` the first time within `seconds`, `false` after. `Adapter.replay` is one. */
export type ProofReplay = { claim: (namespace: string, value: string, seconds: number) => Promise<boolean> }

export type TokenBindingOptions = {
  /** Shared by every instance of the API, or a captured proof works once at each (RFC 9449 §11.1). */
  replay: ProofReplay
  algorithms?: string[] | undefined
  /**
   * Seconds a proof may be old, 60 by default. More for a route whose bodies a proxy collects before passing them on: the proof was made
   * before the upload began. Chosen by method and route alone, which the proof names: `replay` keeps a proof for the `maxAge` it was first
   * checked with, so one chosen by a body or a header lets the sender have a longer one the second time, and use the proof twice.
   */
  maxAge?: number | undefined
}

export type TokenBindingCheck =
  /** `jkt` is the key a bound token was proved with; a plain token has none. */
  | { ok: true; jkt: string | undefined }
  /** `challenge` is the `WWW-Authenticate` of the 401 to answer. */
  | { ok: false; reason: 'invalid_token' | 'invalid_dpop_proof'; description: string; challenge: string }

/** A verified token's claims, or an introspection answer; `jose`'s `JWTPayload` is one. */
export type BindingClaims = { cnf?: unknown } | Record<string, unknown>

/** The access token a request presents, under either scheme; `undefined` when there is none to verify. */
export const accessTokenOf = (authorization: HeaderValue) => {
  const match = typeof authorization === 'string' ? /^(bearer|dpop) +([^\s,]+)$/i.exec(authorization.trim()) : null
  if (!match) return undefined
  return { scheme: match[1]?.toLowerCase() === 'dpop' ? ('DPoP' as const) : ('Bearer' as const), token: match[2] as string }
}

const refused = (reason: 'invalid_token' | 'invalid_dpop_proof', description: string): TokenBindingCheck => ({
  ok: false,
  reason,
  description,
  challenge: `DPoP error="${reason}", error_description="${description.replace(/[^\x20-\x21\x23-\x5b\x5d-\x7e]/g, ' ')}"`
})

/**
 * FR-L10: whether a request may use the access token it carries, for an API that verified the token itself. `claims` are that
 * token's, already verified: this checks only who holds it.
 */
export const checkTokenBinding = async (
  request: ResourceRequest,
  claims: BindingClaims,
  { replay, algorithms, maxAge }: TokenBindingOptions
): Promise<TokenBindingCheck> => {
  const presented = accessTokenOf(request.authorization)
  if (!presented) return refused('invalid_token', 'no access token was presented')

  const { cnf } = claims
  if (cnf === undefined) {
    return presented.scheme === 'Bearer'
      ? { ok: true, jkt: undefined }
      : refused('invalid_token', 'this access token is not bound to a key and must be presented with the Bearer scheme')
  }
  // Anything but one `jkt` is a binding this does not check, and what is not checked is not accepted.
  const { jkt, ...others } = (typeof cnf === 'object' && cnf ? cnf : {}) as Record<string, unknown>
  if (typeof jkt !== 'string' || Object.keys(others).length) {
    return refused('invalid_token', 'this access token is bound by a method this resource does not check')
  }
  // RFC 9449 §7.1: a bound token presented as a Bearer is exactly the theft this prevents.
  if (presented.scheme !== 'DPoP') {
    return refused('invalid_token', 'this access token is DPoP-bound and must be presented with the DPoP scheme')
  }

  try {
    const { method, url, dpop } = request
    const proof = await verifyDpopJwt(dpop, { method, url, accessToken: presented.token, jkt, algorithms, maxAge })
    // NFR-S5: claimed last, so a proof refused for something else spends nothing.
    if (await replay.claim('dpop', proof.jti, proof.claimFor)) return { ok: true, jkt }
    return refused('invalid_dpop_proof', 'this DPoP proof has already been used')
  } catch (error) {
    if (error instanceof DpopProofError) return refused('invalid_dpop_proof', error.message)
    throw error
  }
}
