import { calculateJwkThumbprint, decodeProtectedHeader, importJWK, type JWK, jwtVerify } from 'jose'
import { accessTokenHash } from './dpop'

/** Every algorithm a proof or a client's own JWT may be signed with; never symmetric or `none` (RFC 9449 §4.2, RFC 9101 §8.2). */
export const ASYMMETRIC_ALGS = ['ES256', 'ES384', 'ES512', 'PS256', 'PS384', 'PS512', 'RS256', 'RS384', 'RS512', 'EdDSA']

/** How old, in seconds, a proof may be. */
export const DPOP_MAX_AGE = 60
/** How far, in seconds, a proof may be dated ahead of this clock. */
export const DPOP_FUTURE_SKEW = 5

/** Why a proof does not prove what it must, and the clause that says so. */
export class DpopProofError extends Error {
  readonly spec: string

  constructor(message: string, spec = 'RFC 9449 §4.3') {
    super(message)
    this.name = 'DpopProofError'
    this.spec = spec
  }
}

/** A header as `Request`, Node or a framework hands it over. */
export type HeaderValue = string | string[] | null | undefined

export type DpopExpectations = {
  method: string
  /** The URL as the client saw it, behind a proxy the public one; its query and fragment do not count. */
  url: string
  /** The access token the proof came with; none at a token endpoint. */
  accessToken?: string | undefined
  /** The key the access token is bound to, its `cnf.jkt`. */
  jkt?: string | undefined
  algorithms?: string[] | undefined
  /** Seconds a proof may be dated ahead of this clock. */
  futureSkew?: number | undefined
}

/** What a proof proved. Its `jti` is still to be claimed: without that, a captured proof works again for as long as it is fresh. */
export type VerifiedDpopProof = { jkt: string; jti: string; nonce: string | undefined; claimFor: number }

/** §4.3: the query and fragment are ignored, and scheme and host compare as URLs do, case-insensitively. */
const comparableHtu = (uri: unknown) => {
  if (typeof uri !== 'string' || !URL.canParse(uri)) return undefined
  const url = new URL(uri)
  return `${url.origin}${url.pathname}`
}

const headerOf = (proof: string) => {
  try {
    return decodeProtectedHeader(proof)
  } catch {
    throw new DpopProofError('the DPoP proof is not a JWT')
  }
}

/** Every check of RFC 9449 §4.3 that needs no memory; a `DpopProofError` names the one that failed. */
export const verifyDpopJwt = async (proof: HeaderValue, expected: DpopExpectations): Promise<VerifiedDpopProof> => {
  const { algorithms = ASYMMETRIC_ALGS, futureSkew = DPOP_FUTURE_SKEW } = expected
  const presented = Array.isArray(proof) ? proof.join(',') : proof
  if (!presented) throw new DpopProofError('no DPoP proof was presented')
  if (presented.includes(',')) throw new DpopProofError('more than one DPoP proof was presented')

  const header = headerOf(presented)
  if (header.typ !== 'dpop+jwt') throw new DpopProofError(`the DPoP proof must have typ "dpop+jwt", got ${String(header.typ)}`)
  if (!header.alg || !algorithms.includes(header.alg)) throw new DpopProofError(`${String(header.alg)} is not an acceptable DPoP algorithm`)
  const jwk = header.jwk as JWK | undefined
  if (!jwk) throw new DpopProofError('the DPoP proof carries no jwk')
  // A private member in the header means the client leaked its own key; refuse rather than use it.
  if ('d' in jwk || 'k' in jwk || 'p' in jwk) throw new DpopProofError('the DPoP proof jwk carries private key material')

  const key = await importJWK(jwk, header.alg).catch(() => {
    throw new DpopProofError('the DPoP proof jwk is unusable')
  })
  const { payload } = await jwtVerify(presented, key, { algorithms: [header.alg], clockTolerance: futureSkew }).catch(() => {
    throw new DpopProofError('the DPoP proof signature does not verify')
  })

  if (payload.htm !== expected.method) throw new DpopProofError(`the DPoP proof is bound to ${String(payload.htm)}, not ${expected.method}`)
  const htu = comparableHtu(expected.url)
  if (!htu || comparableHtu(payload.htu) !== htu) {
    throw new DpopProofError(`the DPoP proof is bound to ${String(payload.htu)}, not ${expected.url}`)
  }

  if (typeof payload.iat !== 'number') throw new DpopProofError('the DPoP proof has no iat')
  const age = Math.floor(Date.now() / 1000) - payload.iat
  if (age > DPOP_MAX_AGE || age < -futureSkew) throw new DpopProofError('the DPoP proof is too old or not yet valid')

  const { jti, nonce } = payload
  if (typeof jti !== 'string' || !jti) throw new DpopProofError('the DPoP proof has no jti')

  if (expected.accessToken !== undefined && payload.ath !== (await accessTokenHash(expected.accessToken))) {
    throw new DpopProofError('the DPoP proof is not bound to this access token')
  }

  const jkt = await calculateJwkThumbprint(jwk)
  if (expected.jkt !== undefined && jkt !== expected.jkt) {
    throw new DpopProofError('this access token is bound to a different key', 'RFC 9449 §7.1')
  }
  return { jkt, jti, nonce: typeof nonce === 'string' ? nonce : undefined, claimFor: DPOP_MAX_AGE + futureSkew }
}
