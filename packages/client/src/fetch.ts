import { DPOP_RETRIES, type DpopAnswer, type OAuthFetch } from '@oidcraft/core'
import type { ConfigContext } from './config'
import { type DpopContext, LOST_KEY, proofRefusalOf } from './dpop'
import type { TokenContext } from './token'

export const createFetch = (
  { isPathIgnored, isResourceUrl }: Pick<ConfigContext, 'isPathIgnored' | 'isResourceUrl'>,
  { token, setToken, accessToken, checkToken }: Pick<TokenContext, 'token' | 'setToken' | 'accessToken' | 'checkToken'>,
  dpop: Pick<DpopContext, 'findSigner' | 'needsNewProof'>
) => {
  const carriesToken = (url?: string) => !isPathIgnored(url) && isResourceUrl(url)

  /** `method` is part of what a DPoP proof covers, so a request other than a GET names its own (FR-L9). */
  const authHeaders = async (url?: string, method = 'GET'): Promise<Record<string, string>> => {
    if (!carriesToken(url)) return {}
    await checkToken()
    // Read together: a sign-out or another tab's refresh may land while the key is looked up.
    const { dpop_jkt, access_token } = token()
    const authorization = accessToken()
    const signer = dpop_jkt ? await dpop.findSigner(dpop_jkt) : undefined
    if (dpop_jkt && !signer && token().dpop_jkt === dpop_jkt) setToken(LOST_KEY)
    if (!authorization || (dpop_jkt && !signer)) return {}
    if (!signer) return { Authorization: authorization }
    return { Authorization: authorization, DPoP: await signer.proof({ method, url: url ?? '', accessToken: access_token }) }
  }

  /** Whether the request is worth sending again, with new headers: its proof was refused for a nonce or for the clock (FR-L9). */
  const needsNewProof = (url: string | undefined, answer: DpopAnswer) => carriesToken(url) && dpop.needsNewProof(url, answer)

  const headersFor = async (input: string | URL | Request, init: RequestInit | undefined, url: string) => {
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
    return { method, headers, proof: headers.get('DPoP') ?? undefined }
  }

  const oauthFetch: OAuthFetch = async (input, init) => {
    let target = input
    for (let attempt = 0; ; attempt++) {
      const url = typeof target === 'string' ? target : target instanceof URL ? target.toString() : target.url
      const { method, headers, proof } = await headersFor(target, init, url)
      // Cloned while its body is unread. A stream in `init` cannot be, so its answer is final, and the next request does better.
      const again = attempt < DPOP_RETRIES && !!proof && !(init?.body instanceof ReadableStream)
      const unread = again && target instanceof Request ? target.clone() : target
      const response = await fetch(target, { ...init, headers })
      if (response.status !== 401) {
        needsNewProof(url, { status: response.status, headers: response.headers, proof })
        return response
      }
      const body = await response
        .clone()
        .json()
        .catch(() => undefined)
      const renewable = needsNewProof(url, { status: response.status, headers: response.headers, body, proof })
      // A redirect carries the proof on to a URL it does not name, so where it led is asked directly.
      const redirected = response.redirected && /^(get|head)$/i.test(method) && carriesToken(response.url)
      if (again && redirected && proofRefusalOf({ headers: response.headers, body })) {
        target = unread instanceof Request ? new Request(response.url, unread) : response.url
      } else if (again && renewable) {
        target = unread
      } else {
        onUnauthorized(url, body, response.headers)
        return response
      }
    }
  }

  // FR-L6: a 401 from where the token went ends it; only the body's error fields become the token state.
  // FR-L9: one that refused the proof said nothing of the token, and an ended session keeps the reason it ended for.
  const onUnauthorized = (url: string | undefined, body: unknown, headers?: DpopAnswer['headers']) => {
    if (!carriesToken(url)) return
    const { dpop_jkt, access_token, error: ended } = token()
    if ((dpop_jkt && proofRefusalOf({ headers, body })) || (ended && !access_token)) return
    const { error, error_description } = (typeof body === 'object' && body ? body : {}) as Record<string, unknown>
    setToken({
      ...(typeof error === 'string' && { error }),
      ...(typeof error_description === 'string' && { error_description })
    })
  }

  return { authHeaders, oauthFetch, onUnauthorized, needsNewProof }
}

export type FetchContext = ReturnType<typeof createFetch>
