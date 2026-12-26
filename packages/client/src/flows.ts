import type {
  AuthorizationCodeParameters,
  ClientCredentialConfig,
  DpopSigner,
  OAuthFunctions,
  OAuthParameters,
  OpenIdConfig,
  ResourceOwnerConfig,
  ResourceOwnerParameters
} from '@oidcraft/core'
import {
  type AuthorizationHandoff,
  type AuthorizationResult,
  assertSecure,
  beginAuthorization,
  completeAuthorization,
  isDpopToken,
  type OAuthToken,
  parseRedirectParameters
} from '@oidcraft/core'
import type { ConfigContext } from './config'
import { type DpopContext, DpopUnavailableError, UNBOUND } from './dpop'
import type { Jwt } from './jwt'
import { browserStorage } from './storage'
import { createStore } from './store'
import type { TokenContext } from './token'
import type { RedirectOptions } from './types'

const CALLBACK_PARAMETERS = ['code', 'state', 'iss', 'session_state', 'id_token', 'error', 'error_description', 'error_uri']

const REVOCATION_PATIENCE = 3_000

const isAddressBar = (source: string | URL | Location) =>
  source === globalThis.location || (globalThis.location !== undefined && String(source) === globalThis.location.href)

const settledWithin = async (ms: number, task: () => unknown) => {
  let timer: ReturnType<typeof setTimeout> | undefined
  const elapsed = new Promise<void>(resolve => {
    timer = setTimeout(resolve, ms)
  })
  const settled = Promise.resolve()
    .then(task)
    .then(
      () => undefined,
      () => undefined
    )
  await Promise.race([settled, elapsed])
  clearTimeout(timer)
}

// FR-L6: a callback that ended without a token becomes the token state.
const failureState = (failure: Exclude<AuthorizationResult, { ok: true }>): OAuthToken => {
  if (failure.reason === 'refused') {
    return { error: failure.error, ...(failure.errorDescription && { error_description: failure.errorDescription }) }
  }
  if (failure.reason === 'invalid') return { error: failure.message }
  return { error: 'temporarily_unavailable', error_description: 'the sign-in could not be completed; try again' }
}

// FR-L3: an abandoned sign-in's code_verifier is kept no longer than this.
const HANDOFF_TTL = 10 * 60_000

export const createFlows = (
  { config, storageKey }: Pick<ConfigContext, 'config' | 'storageKey'>,
  { token, setToken, autoconfigOauth }: Pick<TokenContext, 'token' | 'setToken' | 'autoconfigOauth'>,
  functions: OAuthFunctions,
  jwt: Jwt,
  dpop: DpopContext
) => {
  // FR-L4: keyed by its state, never in the shared token, where starting a sign-in signed the other tabs out; any tab may finish it.
  const handoffPrefix = () => `${storageKey()}.handoff.`
  let pending: Partial<AuthorizationHandoff> | undefined
  const saveHandoff = (handoff: Partial<AuthorizationHandoff>) => {
    pending = handoff
    try {
      const store = browserStorage()
      if (!store || !handoff.state) return
      for (let i = store.length - 1; i >= 0; i--) {
        const key = store.key(i)
        if (key?.startsWith(handoffPrefix()) && !(Number(JSON.parse(store.getItem(key) ?? '{}').expiresAt) > Date.now()))
          store.removeItem(key)
      }
      store.setItem(`${handoffPrefix()}${handoff.state}`, JSON.stringify({ ...handoff, expiresAt: Date.now() + HANDOFF_TTL }))
    } catch {}
  }
  const takeHandoff = (state: string | undefined): Partial<AuthorizationHandoff> | undefined => {
    let stored: Partial<AuthorizationHandoff> | undefined
    try {
      const store = browserStorage()
      // An error answered without its state, as RFC 6749 §4.1.2.1 forbids but servers do, is matched only when one is pending.
      const keys = Array.from({ length: store?.length ?? 0 }, (_, i) => store?.key(i)).filter(key => key?.startsWith(handoffPrefix()))
      const key = state ? `${handoffPrefix()}${state}` : keys.length === 1 ? keys[0] : undefined
      if (key) {
        const raw = store?.getItem(key)
        // RFC 9700 §4.7: anyone can send a browser to the callback with an error and no state; only a callback naming it spends the sign-in.
        if (state) store?.removeItem(key)
        const { expiresAt, ...handoff } = raw ? JSON.parse(raw) : { expiresAt: 0 }
        if (Number(expiresAt) > Date.now()) stored = handoff
      }
    } catch {}
    const handoff = stored ?? (state === undefined || pending?.state === state ? pending : undefined)
    if (state) pending = undefined
    return handoff
  }

  const stateStore = createStore<{ state?: string | undefined }>({})
  const state = () => stateStore.getState().state
  const setState = (value?: string) => stateStore.setState({ state: value })

  const toAuthorizationUrl = async (parameters: AuthorizationCodeParameters, redirect: boolean) => {
    if (!(config() as OpenIdConfig)?.authorizePath) {
      throw new Error(
        'cannot start the authorization flow: no authorizePath. Set it, or set issuerPath so autoconfigOauth() can discover it — and check that the discovery request succeeded.'
      )
    }
    const responseTypes = parameters.responseType.split(' ')
    const bindable = responseTypes.includes('code') && !responseTypes.includes('token')
    if (!bindable && (config() as OpenIdConfig).dpop) {
      throw new DpopUnavailableError(`response_type ${parameters.responseType} returns its token without a token request to prove a key at`)
    }
    const signer = bindable ? await dpop.signerFor() : undefined
    const { url, handoff } = await beginAuthorization(dpop.withSigner(signer), parameters, { functions })
    saveHandoff(handoff)
    // a dead session's error is not carried into the new attempt; a live session stays until the callback replaces it
    if (token().error) setToken({})
    if (redirect) {
      globalThis.location?.replace(url)
    }
    return url
  }

  /** FR-L9: a token answered without a callback is held to `dpop: true` as a callback's is by the core. */
  const acceptToken = (answer: OAuthToken | undefined, signer: DpopSigner | undefined) => {
    if (!answer) return {}
    const { dpop: required } = (config() ?? {}) as Partial<OpenIdConfig>
    return required && answer.access_token && !isDpopToken(answer) ? UNBOUND : dpop.bindToken(answer, signer)
  }

  const login = async (parameters?: OAuthParameters, { redirect = true }: RedirectOptions = {}) => {
    await autoconfigOauth()
    if (parameters && (parameters as ResourceOwnerParameters).password) {
      const signer = await dpop.signerFor()
      const answer = await functions.resourceOwnerLogin(
        parameters as ResourceOwnerParameters,
        dpop.withSigner(signer) as ResourceOwnerConfig
      )
      setToken(acceptToken(answer, signer))
    } else if (
      parameters &&
      (parameters as AuthorizationCodeParameters).redirectUri &&
      (parameters as AuthorizationCodeParameters).responseType
    ) {
      return await toAuthorizationUrl(parameters as AuthorizationCodeParameters, redirect)
    } else {
      const signer = await dpop.signerFor()
      setToken(acceptToken(await functions.clientCredentialLogin(dpop.withSigner(signer) as ClientCredentialConfig), signer))
    }
  }

  const endSession = () => {
    const { dpop_jkt } = token()
    setToken({})
    void dpop.destroyKey(dpop_jkt)
  }

  const logout = async (logoutRedirectUri?: string, logoutState?: string, { redirect = true }: RedirectOptions = {}) => {
    await autoconfigOauth()
    const { logoutPath, clientId, logoutRedirectUri: configLogoutRedirectUri } = (config() as OpenIdConfig) || {}
    const returnUri = logoutRedirectUri || configLogoutRedirectUri
    if (returnUri && logoutPath) {
      assertSecure(logoutPath, (config() as OpenIdConfig)?.allowInsecure)
      const { id_token } = token()
      const params = new URLSearchParams({ post_logout_redirect_uri: returnUri })
      if (clientId) params.set('client_id', clientId)
      if (id_token) params.set('id_token_hint', id_token)
      if (logoutState) params.set('state', logoutState)
      // revoked first, as ending the session leaves an offline refresh token working; a failing revocation never blocks sign-out
      await settledWithin(REVOCATION_PATIENCE, () => functions.revoke(token(), config()))
      endSession()
      const url = `${logoutPath}${logoutPath.includes('?') ? '&' : '?'}${params}`
      if (redirect) {
        globalThis.location?.replace(url)
      }
      return url
    }
    // a revocation that hangs or fails never keeps the person signed in
    await settledWithin(REVOCATION_PATIENCE, () => functions.revoke(token(), config()))
    endSession()
    return undefined
  }

  const forgetCallback = (flow: 'code' | 'implicit') => {
    const url = new URL(globalThis.location.href)
    for (const name of CALLBACK_PARAMETERS) url.searchParams.delete(name)
    const fragment = new URLSearchParams(url.hash.slice(1))
    for (const name of CALLBACK_PARAMETERS) fragment.delete(name)
    url.hash = flow === 'implicit' ? '' : fragment.toString()
    globalThis.history?.replaceState(globalThis.history.state, '', url.toString())
  }

  /** The key a sign-in began with; `unread` when the browser's storage failed, so the code cannot be redeemed and it is reported. */
  const handoffSigner = async (handoff: Partial<AuthorizationHandoff> | undefined) => {
    if (!handoff?.dpop_jkt) return { signer: undefined, unread: false }
    return dpop.findSigner(handoff.dpop_jkt).then(
      signer => ({ signer, unread: false }),
      () => ({ signer: undefined, unread: true })
    )
  }

  const runCallback = async (source: string | URL | Location) => {
    const { flow, parameters } = parseRedirectParameters(source as never)
    setState(parameters.state)
    try {
      // an implicit callback after a reload still needs the discovered `jwks_uri` to verify its ID token
      await autoconfigOauth()
      const handoff = takeHandoff(parameters.state)
      const { signer, unread } = await handoffSigner(handoff)
      const result = unread
        ? ({ ok: false, reason: 'unreachable' } as const)
        : await completeAuthorization(dpop.withSigner(signer), source as never, handoff, { functions, verifyIdToken: jwt })
      // A callback that failed, or that nobody started, never ends a live session: it is reported only to one with none.
      if (result?.ok) setToken(dpop.bindToken(result.token, signer))
      else if (result && !token()?.access_token) setToken(failureState(result))
    } finally {
      // after the exchange, not before: a live Location is read again inside it
      // a URL handed in is cleaned too when it is the address bar's, as a router passing `location.href` does
      if (flow !== 'none' && isAddressBar(source)) forgetCallback(flow)
    }
  }

  const inFlight = new Map<string, Promise<void>>()

  const oauthCallback = async (url?: string | URL) => {
    // never on the server: the handoff this code must match is in the browser's storage
    if (typeof window === 'undefined') return
    const source = (url && new URL(url)) || globalThis.location
    if (!source) return
    const { flow } = parseRedirectParameters(source as never)
    if (flow === 'none') return

    // kept for the instance's life: a Back into the callback would re-exchange a spent code and end a working session
    const key = `${source.search || ''}${source.hash || ''}`
    const existing = inFlight.get(key)
    if (existing) return existing

    const run = runCallback(source)
    inFlight.set(key, run)
    return run
  }

  return { stateStore, state, login, logout, oauthCallback }
}

export type FlowsContext = ReturnType<typeof createFlows>
