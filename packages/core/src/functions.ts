import { authorizationUrl } from './authorization'
import { DPOP_RETRIES, type DpopSigner } from './dpop'
import { assertSecure } from './secure'
import { type ClientCredentials, type OAuthFetch, type OAuthFunctions, OAuthType, type TokenAuthMethod } from './types'

const FORM_HEADERS = {
  'Content-Type': 'application/x-www-form-urlencoded',
  Accept: 'application/json'
}

type Credentials = Partial<ClientCredentials> & { tokenEndpointAuthMethod?: TokenAuthMethod }

const form = (fields: Record<string, string | undefined>) => {
  const body = new URLSearchParams()
  for (const [key, value] of Object.entries(fields)) {
    if (value !== undefined) {
      body.set(key, value)
    }
  }
  return body
}

// RFC 6749 §2.3.1: Basic form-urlencodes each half before base64, or a secret with `+`, `/`, `:` or a space fails.
const credentials = (config: Credentials | undefined) => {
  const { clientId, clientSecret, tokenEndpointAuthMethod = 'client_secret_post' } = config || {}
  if (tokenEndpointAuthMethod === 'none') return { fields: { client_id: clientId }, headers: undefined }
  if (tokenEndpointAuthMethod === 'client_secret_basic' && clientId && clientSecret !== undefined) {
    const basic = btoa(`${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`)
    return { fields: {}, headers: { Authorization: `Basic ${basic}` } }
  }
  return { fields: { client_id: clientId, client_secret: clientSecret }, headers: undefined }
}

const request = async (url: string, init?: RequestInit, fetchImpl: OAuthFetch = fetch): Promise<any> => {
  try {
    const response = await fetchImpl(url, init)
    return await response.json().catch(() => undefined)
  } catch {
    return undefined
  }
}

const post = (url: string, fields: Record<string, string | undefined>, headers?: Record<string, string>) =>
  request(url, { method: 'POST', headers: { ...FORM_HEADERS, ...headers }, body: form(fields) })

const signedPost = async (
  url: string,
  fields: Record<string, string | undefined>,
  signer: DpopSigner,
  headers?: Record<string, string>
) => {
  for (let attempt = 0; ; attempt++) {
    const proof = await signer.proof({ method: 'POST', url })
    let answer: { response: Response; body: any }
    try {
      const response = await fetch(url, { method: 'POST', headers: { ...FORM_HEADERS, ...headers, DPoP: proof }, body: form(fields) })
      answer = { response, body: await response.json().catch(() => undefined) }
    } catch {
      return undefined
    }
    const { response, body } = answer
    if (!signer.needsNewProof(url, { status: response.status, headers: response.headers, body, proof }) || attempt === DPOP_RETRIES)
      return body
  }
}

// assertSecure stays outside `request`'s catch, so a misconfigured scheme throws rather than becoming `undefined`.
const authenticatedPost = (
  url: string,
  fields: Record<string, string | undefined>,
  config: (Credentials & { allowInsecure?: boolean }) | undefined
) => {
  assertSecure(url, config?.allowInsecure)
  const { fields: auth, headers } = credentials(config)
  return post(url, { ...auth, ...fields }, headers)
}

const tokenRequest = (
  url: string,
  fields: Record<string, string | undefined>,
  config: (Credentials & { allowInsecure?: boolean; dpopSigner?: DpopSigner }) | undefined
) => {
  if (!config?.dpopSigner) return authenticatedPost(url, fields, config)
  assertSecure(url, config.allowInsecure)
  const { fields: auth, headers } = credentials(config)
  return signedPost(url, { ...auth, ...fields }, config.dpopSigner, headers)
}

export const defaultOAuthFunctions: OAuthFunctions = {
  authorizationUrl,

  refresh: async (token, config) => {
    const { tokenPath, scope } = config || {}
    const { refresh_token, type } = token || {}
    if (!refresh_token || !tokenPath) return token
    const refreshed = await tokenRequest(tokenPath, { grant_type: 'refresh_token', refresh_token, scope }, config)
    return (refreshed && { ...refreshed, type }) || token
  },

  revoke: async (token, config) => {
    const { revokePath } = config || {}
    if (!revokePath) return
    const { access_token, refresh_token } = token || {}
    // both, and in this order: an IdP that only honours one still ends up with nothing usable
    for (const [value, hint] of [
      [access_token, 'access_token'],
      [refresh_token, 'refresh_token']
    ] as const) {
      if (value) {
        await authenticatedPost(revokePath, { token: value, token_type_hint: hint }, config)
      }
    }
  },

  authorize: async (token, config) => {
    const { tokenPath, scope } = config || {}
    const { code, redirect_uri, code_verifier } = token || {}
    if (!code) return token
    // Nowhere to exchange it: reported as no answer, never the redirect's own parameters taken for one (FR-L2).
    if (!tokenPath) return undefined
    const exchanged = await tokenRequest(tokenPath, { code, redirect_uri, grant_type: 'authorization_code', scope, code_verifier }, config)
    // No answer is `undefined`, not the input echoed: the caller must tell an unreachable endpoint from a bad answer (FR-L2).
    return exchanged && { ...exchanged, type: OAuthType.AUTHORIZATION_CODE }
  },

  clientCredentialLogin: async config => {
    const { tokenPath, scope } = config || {}
    if (!tokenPath) return undefined
    const token = await tokenRequest(tokenPath, { grant_type: OAuthType.CLIENT_CREDENTIAL, scope }, config)
    return (token && { ...token, type: OAuthType.CLIENT_CREDENTIAL }) || undefined
  },

  resourceOwnerLogin: async (parameters, config) => {
    const { tokenPath, clientId, scope } = config || {}
    const { username, password } = parameters
    if (!tokenPath || !clientId) return undefined
    const token = await tokenRequest(tokenPath, { grant_type: OAuthType.RESOURCE, scope, username, password }, config)
    return (token && { ...token, type: OAuthType.RESOURCE }) || undefined
  },

  // OIDC Discovery 1.0 §4.1 defines no query parameters; Entra answers a `client_id` with AADSTS1004008
  openIdConfiguration: async config => {
    const { issuerPath, allowInsecure } = config || {}
    if (!issuerPath) return undefined
    const url = assertSecure(`${issuerPath}/.well-known/openid-configuration`, allowInsecure)
    return (await request(url, { headers: { Accept: 'application/json' } })) || undefined
  },

  userInfo: async (config, oauthFetch = fetch) => {
    const { userPath, allowInsecure } = config || {}
    if (!userPath) return undefined
    assertSecure(userPath, allowInsecure)
    return (await request(userPath, { headers: { Accept: 'application/json' } }, oauthFetch)) || undefined
  },

  introspect: async (token, config) => {
    const { introspectionPath, clientId, tokenEndpointAuthMethod = 'client_secret_basic' } = config || {}
    const { access_token } = token || {}
    if (!introspectionPath || !access_token || !clientId) return undefined
    // RFC 7662 §2.1 leaves the method open; Basic is the one RFC 6749 §2.3.1 obliges every server to accept.
    return (await authenticatedPost(introspectionPath, { token: access_token }, { ...config, tokenEndpointAuthMethod })) || undefined
  }
}

export const resolveOAuthFunctions = (functions?: Partial<OAuthFunctions>): OAuthFunctions => ({ ...defaultOAuthFunctions, ...functions })
