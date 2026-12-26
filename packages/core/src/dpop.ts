import { base64url, calculateJwkThumbprint, exportJWK, generateKeyPair, SignJWT } from 'jose'
import { randomString, sha256 } from './random'
import type { OAuthToken } from './types'

/** The one algorithm this library makes a DPoP key for; every WebCrypto has it. */
export const DPOP_ALG = 'ES256'

export type DpopKeys = { publicKey: CryptoKey; privateKey: CryptoKey }

export type DpopProofRequest = {
  method: string
  /** Absolute; its query and fragment are left out of the proof (RFC 9449 §4.2). */
  url: string
  /** The token the proof accompanies at a resource; none at the token endpoint. */
  accessToken?: string | undefined
}

/** An answer as whichever HTTP client read it, with the proof its request carried: a refusal is judged against that one. */
export type DpopAnswer = {
  status: number
  headers: { get: (name: string) => unknown }
  body?: unknown
  proof: string | undefined
}

/** Signs one key's proofs. Whoever builds it holds the key, the nonces and the clock, which the core does not (FR-L1). */
export type DpopSigner = {
  /** The key's thumbprint (RFC 7638), sent as `dpop_jkt`. */
  jkt: string
  proof: (request: DpopProofRequest) => Promise<string>
  /** Keeps what the answer teaches, and says whether it refused the proof for something a new one cures (FR-L9). */
  needsNewProof: (url: string, answer: DpopAnswer) => boolean
}

/** How many times a refused proof is made again: once for the clock, once for the nonce. */
export const DPOP_RETRIES = 2

/** The `ath` a proof carries beside an access token (RFC 9449 §4.2). */
export const accessTokenHash = async (accessToken: string) => base64url.encode(await sha256(accessToken))

/** A key pair whose private half no script can read out (FR-L9). */
export const generateDpopKeys = () => generateKeyPair(DPOP_ALG, { extractable: false })

export const dpopThumbprint = async (keys: DpopKeys) => calculateJwkThumbprint(await exportJWK(keys.publicKey))

export const createDpopProof = async (
  keys: DpopKeys,
  { method, url, accessToken }: DpopProofRequest,
  { nonce, now = Date.now() }: { nonce?: string | undefined; now?: number } = {}
) => {
  const { origin, pathname } = new URL(url)
  const { kty, crv, x, y } = await exportJWK(keys.publicKey)
  return new SignJWT({
    jti: randomString(),
    htm: method,
    htu: `${origin}${pathname}`,
    ...(accessToken && { ath: await accessTokenHash(accessToken) }),
    ...(nonce && { nonce })
  })
    .setProtectedHeader({ typ: 'dpop+jwt', alg: DPOP_ALG, jwk: { kty, crv, x, y } as never })
    .setIssuedAt(Math.floor(now / 1000))
    .sign(keys.privateKey)
}

export const isDpopToken = (token?: OAuthToken) => token?.token_type?.toLowerCase() === 'dpop'
