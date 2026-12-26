import { DPOP_RETRIES, type DpopAnswer, type OAuthFetch } from '@oidcraft/core'
import type { ConfigContext } from './config'
import { type DpopContext, LOST_KEY } from './dpop'
import type { TokenContext } from './token'

export const createFetch = (
  { isPathIgnored, isResourceUrl }: Pick<ConfigContext, 'isPathIgnored' | 'isResourceUrl'>,
  { token, setToken, accessToken, checkToken }: Pick<TokenContext, 'token' | 'setToken' | 'accessToken' | 'checkToken'>,
  dpop: Pick<DpopContext, 'signerFor' | 'needsNewProof'>
) => {
  const carriesToken = (url?: string) => !isPathIgnored(url) && isResourceUrl(url)

  /** `method` is part of what a DPoP proof covers, so a request other than a GET names its own (FR-L9). */
  const authHeaders = async (url?: string, method = 'GET'): Promise<Record<string, string>> => {
    if (!carriesToken(url)) return {}
    await checkToken()
    const authorization = accessToken()
    if (!authorization) return {}
    const { dpop_jkt, access_token } = token()
    if (!dpop_jkt) return { Authorization: authorization }
    const signer = await dpop.signerFor(dpop_jkt)
    if (!signer) {
      if (token().dpop_jkt === dpop_jkt) setToken(LOST_KEY)
      return {}
    }
    return { Authorization: authorization, DPoP: await signer.proof({ method, url: url ?? '', accessToken: access_token }) }
  }

  // FR-L9: such a 401 refused the proof and not the token, so the request is sent again and the session stands.
  const needsNewProof = (url: string | undefined, answer: DpopAnswer) =>
    carriesToken(url) && !!token().dpop_jkt && dpop.needsNewProof(url, answer)

  const send = async (input: string | URL | Request, init: RequestInit | undefined, url: string) => {
    const method = init?.method ?? (input instanceof Request ? input.method : 'GET')
    // FR-L6: a Request's own headers are its call's, and passing new ones in `init` would replace them all.
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined))
    for (const [key, value] of Object.entries(await authHeaders(url, method))) {
      headers.set(key, value)
    }
    if (typeof init?.body === 'string' && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json')
    }
    if (!headers.has('Accept')) {
      headers.set('Accept', 'application/json')
    }
    return fetch(input, { ...init, headers })
  }

  const oauthFetch: OAuthFetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
    // A stream is spent once sent: its request is answered as it was, and the next one carries what this one learnt.
    const repeatable = !(init?.body instanceof ReadableStream)
    for (let attempt = 0; ; attempt++) {
      const again = attempt < DPOP_RETRIES && repeatable
      // Cloned while its body is unread, and only where the token has a proof that could be refused.
      const next = again && input instanceof Request && token().dpop_jkt ? input.clone() : input
      const response = await send(input, init, url)
      const body =
        response.status === 401
          ? await response
              .clone()
              .json()
              .catch(() => undefined)
          : undefined
      if (needsNewProof(url, { status: response.status, headers: response.headers, body })) {
        if (!again) return response
        input = next
        continue
      }
      if (response.status === 401) onUnauthorized(url, body)
      return response
    }
  }

  // FR-L6: a 401 from where the token went ends it; only the body's error fields become the token state.
  const onUnauthorized = (url: string | undefined, body: unknown) => {
    if (!carriesToken(url)) return
    const { error, error_description } = (typeof body === 'object' && body ? body : {}) as Record<string, unknown>
    setToken({
      ...(typeof error === 'string' && { error }),
      ...(typeof error_description === 'string' && { error_description })
    })
  }

  return { authHeaders, oauthFetch, onUnauthorized, needsNewProof }
}

export type FetchContext = ReturnType<typeof createFetch>
