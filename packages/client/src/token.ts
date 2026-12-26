import {
  applyDiscovery,
  createDiscovery,
  type Discovery,
  type DpopSigner,
  isDpopToken,
  needsDiscovery,
  type OAuthFunctions,
  OAuthStatus,
  type OAuthToken,
  type OAuthType,
  type OpenIdConfig
} from '@oidcraft/core'
import type { ConfigContext } from './config'
import { type DpopContext, LOST_KEY, proofRefusalOf, UNBOUND } from './dpop'
import { answeredWithin, ELAPSED } from './patience'
import { createStorageStore, readSlot, writeSlot } from './storage'
import { watchStore } from './store'

// A token stored before `expiresAt` holds `expires`; read without it, it would never expire nor be refreshed (NFR-D6).
const fromStorage = ({ expires, ...token }: OAuthToken) =>
  typeof expires === 'number' && token.expiresAt === undefined ? { ...token, expiresAt: expires } : token

export const isExpiredToken = (token?: OAuthToken) => (token?.expiresAt && Date.now() > token.expiresAt) || false

const refreshAhead = (token: OAuthToken) => Math.min(30_000, ((Number(token.expires_in) || Number.POSITIVE_INFINITY) * 1e3) / 2)
const isExpiringToken = (token?: OAuthToken) => (token?.expiresAt && Date.now() + refreshAhead(token) > token.expiresAt) || false

// How long a caller waits on discovery, then on the refresh itself.
const REFRESH_PATIENCE = 30_000
/** setTimeout's ceiling, about 24.8 days; a later expiry is waited for in steps. */
const LONGEST_TIMER = 2 ** 31 - 1

// FR-L5: the refresh holds the cross-tab lock, so whatever it waits on is waited on for so long and no longer.
/** How long the refresh lock waits on an answer before giving up on it; the caller stops waiting long before. */
const LOCK_CEILING = 5 * 60_000

const UNREADABLE = Symbol('unreadable')

export interface TokenState {
  type: OAuthType | undefined
  accessToken: string | undefined
  status: OAuthStatus
  isAuthorized: boolean
  error: string | undefined
  hasError: boolean
  errorDescription: string | undefined
}

/** The derived token state a binding renders and the instance's getters read. */
export const tokenState = (token?: OAuthToken): TokenState => {
  const { token_type, access_token, error, error_description, type } = token || {}
  const expired = isExpiredToken(token)
  const status = (error && OAuthStatus.DENIED) || (access_token && !expired && OAuthStatus.AUTHORIZED) || OAuthStatus.NOT_AUTHORIZED
  return {
    type,
    accessToken: (token_type && access_token && !expired && `${token_type} ${access_token}`) || undefined,
    status,
    isAuthorized: status === OAuthStatus.AUTHORIZED,
    error,
    hasError: !!error,
    errorDescription: error_description
  }
}

export const createToken = (
  { configStore, config, setConfig, storageKey }: Pick<ConfigContext, 'configStore' | 'config' | 'setConfig' | 'storageKey'>,
  functions: OAuthFunctions,
  dpop: DpopContext,
  discovery: Discovery = createDiscovery({ functions })
) => {
  const storage = createStorageStore<OAuthToken>(storageKey(), {}, fromStorage)
  const token = storage.get
  const setToken = storage.set

  const derived = () => tokenState(token())
  const type = () => derived().type
  const accessToken = () => derived().accessToken
  const status = () => derived().status
  const isAuthorized = () => derived().isAuthorized
  const error = () => derived().error
  const hasError = () => derived().hasError
  const errorDescription = () => derived().errorDescription

  const autoconfigOauth = async () => {
    const c = (config() || {}) as OpenIdConfig
    if (!needsDiscovery(c)) return
    const discovered = await discovery(c)
    // an issuer mismatch throws from `applyDiscovery` and propagates to the caller (OIDC Discovery 1.0 §4.3)
    if (discovered) setConfig(applyDiscovery(c, discovered))
  }

  const withExpiry = (t: OAuthToken) => {
    const expiresIn = Number(t?.expires_in) || 0
    return expiresIn && !t.expiresAt ? { ...t, expiresAt: Date.now() + expiresIn * 1e3 } : t
  }

  const setExpires = (t: OAuthToken) => {
    const dated = withExpiry(t)
    if (dated !== t) setToken(dated)
  }

  let inFlight: Promise<void> | undefined

  // FR-L5: Web Locks span the origin's tabs; without them, a queue spans this instance's calls.
  let queue: Promise<unknown> = Promise.resolve()
  const exclusively = (name: string, task: () => Promise<void>): Promise<void> => {
    const locks = globalThis.navigator?.locks
    if (locks) return locks.request(name, task)
    const run = queue.then(task)
    queue = run.catch(() => undefined)
    return run
  }

  /** The key a refresh proves: the session's own, or a new one for a plain session to move to. */
  const signerToRefresh = async (t: OAuthToken, slot: string) => {
    if (!t.dpop_jkt) return t.refresh_token ? dpop.signerFor(t, slot) : undefined
    // FR-L9: a key store that failed has not lost the key, so the session waits for the next attempt.
    return dpop.findSigner(t.dpop_jkt).catch((): typeof UNREADABLE => UNREADABLE)
  }

  const refreshWith = async (t: OAuthToken, signer: DpopSigner | undefined) => {
    const refreshed = await functions.refresh(t, dpop.withSigner(signer))
    if (!signer || !proofRefusalOf({ body: refreshed })) return refreshed
    // FR-L9: the proof was refused, not the token. A bound session waits for the next attempt; a plain one, which moves to a key
    // only where the provider lets it, is refreshed as it was.
    return t.dpop_jkt ? undefined : functions.refresh(t, config())
  }

  const checkToken = () => {
    if (inFlight) return inFlight
    inFlight = (async () => {
      if (!isExpiringToken(token())) {
        setExpires(token())
        return
      }
      const key = storageKey()
      const held = exclusively(`oidcraft.refresh.${key}`, async () => {
        // FR-L5, FR-T3: another tab may have rotated the refresh token while this one waited
        storage.reload()
        const t = token()
        if (!isExpiringToken(t)) return
        if ((await answeredWithin(REFRESH_PATIENCE, autoconfigOauth())) === ELAPSED) return
        const signer = await signerToRefresh(t, key)
        if (signer === UNREADABLE) return
        if (t.dpop_jkt && !signer) {
          if (storageKey() !== key) return
          // Another tab may have signed in again while this one looked.
          storage.reload()
          if (token().dpop_jkt === t.dpop_jkt) setToken(LOST_KEY)
          return
        }
        const request = refreshWith(t, signer)
        // The answer belongs to the slot it was asked for, rekeyed or not, and only while that slot still holds what was sent.
        const settle = (refreshed: OAuthToken | undefined) => {
          if (!refreshed || isExpiredToken(refreshed)) return
          const here = storageKey() === key
          if (here) storage.reload()
          const current = here ? token() : (readSlot(key) as OAuthToken | undefined)
          if (current?.refresh_token !== t.refresh_token) return
          // FR-L5: stored even without an expiry; RFC 6749 §6 and OIDC Core §12.2 let it omit the refresh and ID tokens
          const kept = { ...(t.refresh_token && { refresh_token: t.refresh_token }), ...(t.id_token && { id_token: t.id_token }) }
          // FR-L9: a bound session never turns plain; it ends, as its refresh token was just spent on the answer.
          const unbound = !!t.dpop_jkt && !refreshed.error && !isDpopToken(refreshed)
          const next = unbound ? UNBOUND : refreshed.error ? refreshed : withExpiry(dpop.bindToken({ ...kept, ...refreshed }, signer))
          if (storageKey() === key) setToken(next)
          else writeSlot(key, next)
        }
        // FR-L5, FR-T3: held until the answer. Released with the request in flight, another tab presents the same refresh token,
        // which a provider that rotates takes for a replay; and a rotated token arriving late is the only one left.
        const refreshed = await answeredWithin(LOCK_CEILING, request)
        if (refreshed !== ELAPSED) settle(refreshed)
      })
      // The caller stops waiting, the lock does not.
      await answeredWithin(2 * REFRESH_PATIENCE, held)
    })().finally(() => {
      inFlight = undefined
    })
    return inFlight
  }

  // raw, not `accessToken()`, which is undefined once expired: the very case this refreshes
  const rawAccessToken = () => token()?.access_token
  const revalidate = () => {
    if (config() && rawAccessToken()) {
      // nobody awaits this; a discovery failure surfaces at the next call that has a caller
      void checkToken().catch(() => undefined)
    }
  }

  // Whether a token is live is read off the clock, so nothing in the store changes when it lapses: a binding kept showing it
  // signed in until the next request. At its expiry it is refreshed, or written again so every reader recomputes.
  const watchExpiry = () => {
    let timer: ReturnType<typeof setTimeout> | undefined
    const schedule = (expiresAt: number | undefined) => {
      clearTimeout(timer)
      if (!expiresAt) return
      timer = setTimeout(
        () => {
          const t = token()
          if (t?.expiresAt !== expiresAt) return
          if (Date.now() < expiresAt) return schedule(expiresAt)
          const lapse = () => {
            const still = token()
            if (still?.expiresAt === expiresAt && still.access_token) setToken({ ...still })
          }
          if (t.refresh_token)
            void checkToken()
              .catch(() => undefined)
              .finally(lapse)
          else lapse()
        },
        Math.min(Math.max(0, expiresAt - Date.now()), LONGEST_TIMER)
      )
    }
    const off = watchStore(storage.store, () => token()?.expiresAt, schedule, { immediate: true })
    return () => {
      clearTimeout(timer)
      off()
    }
  }

  let teardowns: Array<() => void> = []

  const start = () => {
    if (teardowns.length) return
    // the watchers fire only on change, so a storageKey set while inert must be reconciled first
    storage.rekey(storageKey())
    teardowns = [
      storage.listen(),
      watchStore(configStore, storageKey, key => storage.rekey(key)),
      watchStore(configStore, config, revalidate),
      watchStore(storage.store, rawAccessToken, revalidate),
      watchExpiry()
    ]
    revalidate()
  }

  return {
    tokenStore: storage.store,
    token,
    setToken,
    type,
    accessToken,
    status,
    isAuthorized,
    error,
    hasError,
    errorDescription,
    autoconfigOauth,
    checkToken,
    start,
    dispose: () => {
      for (const teardown of teardowns) {
        teardown()
      }
      teardowns = []
    }
  }
}

export type TokenContext = ReturnType<typeof createToken>
