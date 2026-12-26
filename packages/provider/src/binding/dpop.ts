import type { Client } from '@oidcraft/adapter'
import { DpopProofError, randomString, verifyDpopJwt } from '@oidcraft/core'
import { publicUrl, type ResolvedConfig } from '../config'
import { OAuthError } from '../errors'
import { readArtifact, writeArtifact } from '../payloads'
import { FAPI_ALGS, FAPI_IAT_SKEW, underFapi } from '../profile/fapi'

export type DpopProof = { jkt: string; jti: string }

// RFC 9449 §8: issued nonces are only read back, never recorded on sight, or a client could name its own.
export const issueNonce = async (config: ResolvedConfig, clientId: string) => {
  const nonce = randomString()
  await writeArtifact(config.adapter.artifacts, {
    id: nonce,
    kind: 'dpop_nonce',
    clientId,
    payload: {},
    expiresAt: Date.now() + config.ttl.dpopNonce * 1000
  })
  return nonce
}

const requireNonce = async (config: ResolvedConfig, clientId: string, presented: unknown) => {
  const nonce = await issueNonce(config, clientId)
  const description = presented === undefined ? 'a DPoP nonce is required' : 'that DPoP nonce is not one we issued, or it has expired'
  throw new OAuthError('use_dpop_nonce', {
    description,
    spec: 'RFC 9449 §8',
    status: 400,
    headers: { 'dpop-nonce': nonce }
  })
}

const invalid = (description: string, spec = 'RFC 9449 §4.3') =>
  new OAuthError('invalid_dpop_proof', { description, spec, headers: { 'www-authenticate': 'DPoP error="invalid_dpop_proof"' } })

export type VerifyOptions = {
  /** Demand a nonce this provider issued to this client (RFC 9449 §8). */
  requireNonceFor?: string | undefined
  /** Required when proving possession at a resource: binds the proof to one access token (§4.3). */
  accessToken?: string | undefined
  /** The thumbprint the token was issued against; a mismatch means a different key is presenting it. */
  expectedJkt?: string | undefined
  /** The URI the proof must name. Defaults to the request's URL; behind a proxy, pass the public one (NFR-S6). */
  htu?: string | undefined
  /** Narrower than every asymmetric algorithm, as FAPI 2.0 requires of its clients (FR-C21). */
  algorithms?: string[] | undefined
  /** Seconds an `iat` may run ahead of this clock; FAPI 2.0 requires accepting ten (FR-C21). */
  futureSkew?: number | undefined
}

export const proofOptions = (config: ResolvedConfig, request: Request, clientId: string, client: Client | undefined): VerifyOptions => {
  const fapi = underFapi(config, client)
  return {
    htu: publicUrl(config, request),
    requireNonceFor: config.features.dpopNonces ? clientId : undefined,
    algorithms: fapi ? FAPI_ALGS : undefined,
    futureSkew: fapi ? FAPI_IAT_SKEW : undefined
  }
}

/**
 * Verifies a DPoP proof and returns the key's thumbprint (RFC 9449 §4.3). It proves possession of a key the
 * client chose and nothing else; binding a token to the thumbprint is what makes it useful.
 */
export const verifyDpopProof = async (config: ResolvedConfig, request: Request, options: VerifyOptions = {}): Promise<DpopProof> => {
  const { jkt, jti, nonce, claimFor } = await verifyDpopJwt(request.headers.get('dpop'), {
    method: request.method,
    url: options.htu ?? request.url,
    accessToken: options.accessToken,
    jkt: options.expectedJkt,
    algorithms: options.algorithms,
    futureSkew: options.futureSkew
  }).catch((error: unknown) => {
    throw error instanceof DpopProofError ? invalid(error.message, error.spec) : error
  })

  // NFR-S5: one proof, one use. Without this a captured proof is replayable for its whole window.
  if (!(await config.adapter.replay.claim('dpop', jti, claimFor))) throw invalid('this DPoP proof has already been used')

  if (options.requireNonceFor) {
    // A nonce stays usable until it expires; the jti check above is what stops replay (RFC 9449 §8).
    const issued = nonce ? await readArtifact(config.adapter.artifacts, 'dpop_nonce', nonce) : undefined
    if (issued?.clientId !== options.requireNonceFor) await requireNonce(config, options.requireNonceFor, nonce)
  }

  return { jkt, jti }
}
