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
import { decodeJwt } from 'jose'
import type { ConfigContext } from './config'
import { dpopKeys } from './dpop-keys'
import { readSlot } from './storage'

/** An unfinished sign-in is given up after ten minutes; its key is kept twice that, so no exchange in flight loses it. */
const ORPHANED_AFTER = 20 * 60_000

/** A `Date` header has whole seconds, so a smaller difference says nothing about the clock. */
const CLOCK_TOLERANCE = 2_000

const REFUSED_PROOF = /\berror="?(use_dpop_nonce|invalid_dpop_proof)\b/

/** `dpop: true` where it cannot be had: a provider that wants another algorithm, a flow without a token request, a page without IndexedDB. */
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

/** Resolved as `fetch` will: against the document's base, which a `<base>` moves off the page's own address. */
const absolute = (url: string | undefined) => new URL(url ?? '', globalThis.document?.baseURI ?? globalThis.location?.href)

const headerOf = (answer: Pick<DpopAnswer, 'headers'>, name: string) => {
  const value = answer.headers.get(name)
  return typeof value === 'string' ? value : undefined
}

const claimsOf = (proof: string) => {
  try {
    return decodeJwt(proof)
  } catch {
    return {}
  }
}

/** FR-L9: the URL as a proof names it, without query and fragment (RFC 9449 §4.2). */
const htuOf = ({ origin, pathname }: URL) => `${origin}${pathname}`

/** What an answer refused a DPoP proof for; `undefined` when it refused something else, or nothing. */
export const proofRefusalOf = (answer: { headers?: DpopAnswer['headers'] | undefined; body?: unknown }) => {
  const challenge = answer.headers && headerOf({ headers: answer.headers }, 'www-authenticate')
  const named = challenge && REFUSED_PROOF.exec(challenge)?.[1]
  const error = named || (answer.body as { error?: unknown } | undefined)?.error
  return error === 'use_dpop_nonce' || error === 'invalid_dpop_proof' ? error : undefined
}

export const createDpop = ({ config, storageKey }: Pick<ConfigContext, 'config' | 'storageKey'>) => {
  // RFC 9449 §8.2: a nonce belongs to the server that issued it.
  const nonces = new Map<string, string>()
  let clockOffset = 0
  const signers = new Map<string, DpopSigner>()

  // Judged by what the refused proof said, never by what changed since: another request may have learnt the same thing first.
  // `url` is where the answer came from: a redirect carries a proof on to a URL it does not name.
  const needsNewProof = (url: string | undefined, answer: DpopAnswer) => {
    const target = absolute(url)
    const { origin } = target
    const issued = headerOf(answer, 'dpop-nonce')
    if (issued) nonces.set(origin, issued)
    if (!answer.proof || (answer.status !== 400 && answer.status !== 401)) return false

    const refusal = proofRefusalOf(answer)
    const { nonce, iat, htu } = claimsOf(answer.proof)
    if (refusal === 'use_dpop_nonce') return nonces.has(origin) && nonces.get(origin) !== nonce
    if (refusal === 'invalid_dpop_proof' && htu !== htuOf(target)) return true
    const date = Date.parse(headerOf(answer, 'date') ?? '')
    if (refusal !== 'invalid_dpop_proof' || iat === undefined || Number.isNaN(date)) return false
    if (Math.abs(iat * 1000 - date) < CLOCK_TOLERANCE) return false
    clockOffset = date - Date.now()
    return true
  }

  const createSigner = (jkt: string, keys: DpopKeys) => {
    const signer: DpopSigner = {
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
    }
    signers.set(jkt, signer)
    return signer
  }

  /** The signer for a key this browser holds, `undefined` when it no longer does; rejects when that could not be read. */
  const findSigner = async (jkt: string) => {
    const known = signers.get(jkt)
    if (known) return known
    const record = await dpopKeys.find(jkt)
    return record && createSigner(jkt, record.keys)
  }

  const destroyKey = async (jkt: string | undefined) => {
    if (!jkt) return
    signers.delete(jkt)
    await dpopKeys.destroy(jkt).catch(() => undefined)
  }

  // FR-L9: one origin may hold several sessions, each under its own storage key, so only this one's leftovers are swept.
  const sweep = async (slot: string, current: string | undefined) => {
    const kept = [current, (readSlot(slot) as OAuthToken | undefined)?.dpop_jkt]
    for (const { jkt, createdAt } of await dpopKeys.listByStorageKey(slot)) {
      if (!kept.includes(jkt) && createdAt + ORPHANED_AFTER < Date.now()) await destroyKey(jkt)
    }
  }

  const issueSigner = async (slot: string) => {
    const keys = await generateDpopKeys()
    const jkt = await dpopThumbprint(keys)
    await dpopKeys.upsert({ jkt, storageKey: slot, createdAt: Date.now(), keys })
    return createSigner(jkt, keys)
  }

  const options = () => (config() ?? {}) as Partial<OpenIdConfig>
  const published = () => options().dpopSigningAlgs?.includes(DPOP_ALG) ?? false

  /** A signer with a new key, for a sign-in or, with `session`, for a live one to move to; `undefined` when its tokens stay plain.
   * `slot` is the storage key its session is kept under. */
  const signerFor = async (session?: OAuthToken, slot = storageKey()) => {
    const { dpop, dpopSigningAlgs } = options()
    if (dpop === false || (dpop === undefined && !published())) return undefined
    // A session already here is not ended for want of DPoP; the next sign-in is what `true` refuses.
    const required = dpop === true && !session
    // As with `pkce: true`, a provider may do what its discovery leaves out; one that names other algorithms has answered.
    if (dpopSigningAlgs?.length && !published()) {
      if (!required) return undefined
      throw new DpopUnavailableError(`the provider accepts proofs signed with ${dpopSigningAlgs.join(', ')}, not ${DPOP_ALG}`)
    }
    try {
      const signer = await issueSigner(slot)
      void sweep(slot, session?.dpop_jkt).catch(() => undefined)
      return signer
    } catch (cause) {
      if (!required) return undefined
      throw new DpopUnavailableError('this page can neither make nor keep a key; it takes https and IndexedDB', { cause })
    }
  }

  /** The token as it is stored: naming its key when it is bound to one, and never when it is not. */
  const bindToken = (token: OAuthToken, signer: DpopSigner | undefined) => {
    const { dpop_jkt: _, ...plain } = token
    return signer && isDpopToken(token) ? { ...plain, dpop_jkt: signer.jkt } : plain
  }

  /** The call's configuration, with the signer the core proves possession through. */
  const withSigner = (signer: DpopSigner | undefined) => (signer ? { ...options(), dpopSigner: signer } : config())

  return { findSigner, signerFor, bindToken, withSigner, needsNewProof, destroyKey }
}

export type DpopContext = ReturnType<typeof createDpop>
