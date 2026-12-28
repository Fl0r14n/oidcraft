import { DPOP_RETRIES, type DpopAnswer, type OAuthFetch, type OAuthToken, parseIdToken } from '@oidcraft/core'
import type { ConfigContext } from './config'
import { type DpopContext, LOST_KEY, proofRefusalOf } from './dpop'
import type { TokenContext } from './token'

const authorizationOf = ({ token_type, access_token }: OAuthToken) => `${token_type} ${access_token}`

/** Whether one is the other refreshed: the same key, or the same person. Another's token must not carry what this one asked for. */
const isSameSession = (one: OAuthToken, other: OAuthToken) => {
  if (one.dpop_jkt && one.dpop_jkt === other.dpop_jkt) return true
  const { sub } = parseIdToken(one.id_token)
  return !!sub && sub === parseIdToken(other.id_token).sub
}

export const createFetch = (
  { isPathIgnored, isResourceUrl, storageKey }: Pick<ConfigContext, 'isPathIgnored' | 'isResourceUrl' | 'storageKey'>,
  { token, setToken, accessToken, checkToken }: Pick<TokenContext, 'token' | 'setToken' | 'accessToken' | 'checkToken'>,
  dpop: Pick<DpopContext, 'findSigner' | 'needsNewProof'>
) => {
  const carriesToken = (url?: string) => !isPathIgnored(url) && isResourceUrl(url)

  /** The headers, and the session whose token they carry. */
  const authorize = async (url: string | undefined, method: string): Promise<{ headers: Record<string, string>; session?: OAuthToken }> => {
    if (!carriesToken(url)) return { headers: {} }
    await checkToken()
    // Read together: a sign-out or another tab's refresh may land while the key is looked up.
    const session = token()
    const { dpop_jkt, access_token } = session
    const authorization = accessToken()
    const signer = dpop_jkt ? await dpop.findSigner(dpop_jkt) : undefined
    if (dpop_jkt && !signer && token().dpop_jkt === dpop_jkt) setToken(LOST_KEY)
    if (!authorization || (dpop_jkt && !signer)) return { headers: {} }
    if (!signer) return { headers: { Authorization: authorization }, session }
    const DPoP = await signer.proof({ method, url: url ?? '', accessToken: access_token })
    return { headers: { Authorization: authorization, DPoP }, session }
  }

  /** `method` is part of what a DPoP proof covers, so a request other than a GET names its own (FR-L9). */
  const authHeaders = async (url?: string, method = 'GET') => (await authorize(url, method)).headers

  /** FR-L6: a request may outlast its token, as a slow upload does; whether the session it was sent for goes on with another. */
  const isRenewed = async (sent: OAuthToken) => {
    const slot = storageKey()
    await checkToken().catch(() => undefined)
    return storageKey() === slot && !!accessToken() && token().access_token !== sent.access_token && isSameSession(sent, token())
  }

  /**
   * Whether a request to `url` is worth sending again, with new headers: its proof was refused for a nonce, for the clock, or for
   * naming another URL, as it does where a redirect led (FR-L9).
   */
  const needsNewProof = (url: string | undefined, answer: DpopAnswer) => carriesToken(url) && dpop.needsNewProof(url, answer)

  const headersFor = async (input: string | URL | Request, init: RequestInit | undefined, url: string) => {
    const method = init?.method ?? (input instanceof Request ? input.method : 'GET')
    // FR-L6: a Request's own headers are its call's, and passing new ones in `init` would replace them all.
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined))
    const { headers: authorization, session } = await authorize(url, method)
    for (const [key, value] of Object.entries(authorization)) {
      headers.set(key, value)
    }
    if (typeof init?.body === 'string' && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json')
    }
    if (!headers.has('Accept')) {
      headers.set('Accept', 'application/json')
    }
    return { method, headers, session, proof: headers.get('DPoP') ?? undefined }
  }

  const oauthFetch: OAuthFetch = async (input, init) => {
    let target = input
    let renewed = false
    for (let attempt = 0; ; attempt++) {
      const url = typeof target === 'string' ? target : target instanceof URL ? target.toString() : target.url
      const { method, headers, session, proof } = await headersFor(target, init, url)
      // Cloned while its body is unread. A stream in `init` cannot be, so its answer is final, and the next request does better.
      const repeatable = !(init?.body instanceof ReadableStream)
      const again = repeatable && attempt < DPOP_RETRIES && !!proof
      const unread = repeatable && (again || session) && target instanceof Request ? target.clone() : target
      const response = await fetch(target, { ...init, headers })
      if (response.status !== 401) {
        needsNewProof(response.url || url, { status: response.status, headers: response.headers, proof })
        return response
      }
      const body = await response
        .clone()
        .json()
        .catch(() => undefined)
      // Where a redirect led is asked directly; anything but a GET goes back to where it was sent.
      const answered = response.redirected && /^(get|head)$/i.test(method) ? response.url : url
      const renewable = needsNewProof(answered, { status: response.status, headers: response.headers, body, proof })
      if (!again || !renewable) {
        if (session && !renewable && !renewed && repeatable && (await isRenewed(session))) {
          renewed = true
          target = unread
          continue
        }
        onUnauthorized(url, body, response.headers, session && authorizationOf(session))
        return response
      }
      if (answered === url) target = unread
      else target = unread instanceof Request ? new Request(answered, unread) : answered
    }
  }

  // FR-L6: a 401 from where the token went ends it; only the body's error fields become the token state.
  // FR-L9: one that refused the proof said nothing of the token, and an ended session keeps the reason it ended for.
  // `sent` is the `Authorization` the request carried: a token the session has since replaced ends nothing.
  const onUnauthorized = (url: string | undefined, body: unknown, headers?: DpopAnswer['headers'], sent?: string) => {
    if (!carriesToken(url) || (sent && sent !== authorizationOf(token()))) return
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
