import {
  createDpopProof,
  DPOP_ALG,
  type DpopAnswer,
  type DpopKeys,
  type DpopSigner,
  dpopThumbprint,
  generateDpopKeys,
  isDpopToken,
  type OAuthToken,
  type OpenIdConfig
} from '@oidcraft/core'
import type { ConfigContext } from './config'
import { createDpopKey, destroyDpopKey, findDpopKey, listDpopKeys } from './dpop-keys'
import { readSlot } from './storage'

/** An unfinished sign-in is given up after ten minutes; its key is kept twice that, so no exchange in flight loses it. */
const ORPHANED_AFTER = 20 * 60_000

/** A `Date` header has whole seconds, so a smaller difference says nothing about the clock. */
const CLOCK_TOLERANCE = 2_000

const REFUSED_PROOF = /\berror="?(use_dpop_nonce|invalid_dpop_proof)\b/

/** `dpop: true` where it cannot be had: a provider that publishes none, a flow without a token request, a page without IndexedDB. */
export class DpopUnavailableError extends Error {
  constructor(reason: string, options?: ErrorOptions) {
    super(`dpop is required and unavailable: ${reason}`, options)
    this.name = 'DpopUnavailableError'
  }
}

/** The session's key is gone from this browser while its token is not, so only a new sign-in helps (FR-L9). */
export const LOST_KEY: OAuthToken = {
  error: 'login_required',
  error_description: 'this browser no longer holds the key the session is bound to'
}

/** The provider was to bind the token and did not. */
export const UNBOUND: OAuthToken = {
  error: 'invalid_token',
  error_description: 'the token endpoint answered with a token not bound by DPoP'
}

const absolute = (url: string | undefined) => new URL(url ?? '', globalThis.location?.href)

const headerOf = (answer: DpopAnswer, name: string) => {
  const value = answer.headers.get(name)
  return typeof value === 'string' ? value : undefined
}

export const createDpop = ({ config, storageKey }: Pick<ConfigContext, 'config' | 'storageKey'>) => {
  // RFC 9449 §8.2: a nonce belongs to the server that issued it.
  const nonces = new Map<string, string>()
  let clockOffset = 0
  const signers = new Map<string, DpopSigner>()

  const needsNewProof = (url: string | undefined, answer: DpopAnswer) => {
    const { origin } = absolute(url)
    const nonce = headerOf(answer, 'dpop-nonce')
    const renewed = !!nonce && nonces.get(origin) !== nonce
    if (nonce) nonces.set(origin, nonce)
    if (answer.status !== 400 && answer.status !== 401) return false

    const challenge = headerOf(answer, 'www-authenticate')
    const error = challenge ? REFUSED_PROOF.exec(challenge)?.[1] : (answer.body as { error?: unknown } | undefined)?.error
    if (error === 'use_dpop_nonce') return renewed
    if (error !== 'invalid_dpop_proof') return false
    const date = Date.parse(headerOf(answer, 'date') ?? '')
    if (Number.isNaN(date)) return false
    const offset = date - Date.now()
    if (Math.abs(offset - clockOffset) < CLOCK_TOLERANCE) return false
    clockOffset = offset
    return true
  }

  const signerOf = (jkt: string, keys: DpopKeys): DpopSigner => ({
    jkt,
    proof: ({ method, url, accessToken }) => {
      const target = absolute(url)
      return createDpopProof(
        keys,
        { method: method.toUpperCase(), url: target.href, accessToken },
        { nonce: nonces.get(target.origin), now: Date.now() + clockOffset }
      )
    },
    needsNewProof
  })

  /** The signer for a key this browser holds; `undefined` when it no longer does. */
  const signerFor = async (jkt: string) => {
    const known = signers.get(jkt)
    if (known) return known
    const keys = await findDpopKey(jkt).catch(() => undefined)
    if (!keys) return undefined
    const signer = signerOf(jkt, keys)
    signers.set(jkt, signer)
    return signer
  }

  // FR-L9: one origin may hold several sessions, each under its own storage key, so only this one's leftovers are swept.
  const sweep = async (current: string | undefined) => {
    const slot = storageKey()
    const kept = [current, (readSlot(slot) as OAuthToken | undefined)?.dpop_jkt]
    for (const { jkt, createdAt } of await listDpopKeys(slot)) {
      if (!kept.includes(jkt) && createdAt + ORPHANED_AFTER < Date.now()) await forget(jkt)
    }
  }

  const forget = async (jkt: string | undefined) => {
    if (!jkt) return
    signers.delete(jkt)
    await destroyDpopKey(jkt).catch(() => undefined)
  }

  const createSigner = async () => {
    const keys = await generateDpopKeys()
    const jkt = await dpopThumbprint(keys)
    await createDpopKey({ jkt, storageKey: storageKey(), createdAt: Date.now(), keys })
    const signer = signerOf(jkt, keys)
    signers.set(jkt, signer)
    return signer
  }

  const options = () => (config() ?? {}) as Partial<OpenIdConfig>
  const published = () => options().dpopSigningAlgs?.includes(DPOP_ALG) ?? false

  /** A new key for a sign-in or, with `session`, for a live one to move to; `undefined` when its tokens stay plain. */
  const newSigner = async (session?: OAuthToken) => {
    const { dpop, dpopSigningAlgs } = options()
    if (dpop === false || (dpop === undefined && !published())) return undefined
    // A session already here is not ended for want of DPoP; the next sign-in is what `true` refuses.
    const required = dpop === true && !session
    if (dpopSigningAlgs && !published()) {
      if (!required) return undefined
      throw new DpopUnavailableError(`the provider does not publish ${DPOP_ALG} in dpop_signing_alg_values_supported`)
    }
    try {
      const signer = await createSigner()
      void sweep(session?.dpop_jkt).catch(() => undefined)
      return signer
    } catch (cause) {
      if (!required) return undefined
      throw new DpopUnavailableError('this page can neither make nor keep a key; it takes https and IndexedDB', { cause })
    }
  }

  /** The token as it is stored: naming its key when it is bound to one, and never when it is not. */
  const bindToken = (token: OAuthToken, signer: DpopSigner | undefined): OAuthToken => {
    const { dpop_jkt: _, ...plain } = token
    return signer && isDpopToken(token) ? { ...plain, dpop_jkt: signer.jkt } : plain
  }

  /** The call's configuration, with the signer the core proves possession through. */
  const withSigner = (signer: DpopSigner | undefined) => (signer ? { ...options(), dpopSigner: signer } : config())

  return { signerFor, newSigner, bindToken, withSigner, needsNewProof, forget }
}

export type DpopContext = ReturnType<typeof createDpop>
