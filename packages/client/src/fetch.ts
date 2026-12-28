import { DPOP_RETRIES, type DpopAnswer, type OAuthFetch, type OAuthToken, parseIdToken } from '@oidcraft/core'
import type { ConfigContext } from './config'
import { type DpopContext, LOST_KEY, proofRefusalOf } from './dpop'
import type { TokenContext } from './token'

const authorizationOf = ({ token_type, access_token }: OAuthToken) => `${token_type} ${access_token}`

/** A token as a request took it, and the storage key it was under. */
type Session = { slot: string; token: OAuthToken }

/** Whether one is the other, or the other refreshed: by its key, or by who signed in, a `sub` being one person only at its issuer. */
const isSameSession = (one: Session, other: Session) => {
  if (one.slot !== other.slot) return false
  if (one.token.access_token === other.token.access_token) return true
  if (one.token.dpop_jkt && one.token.dpop_jkt === other.token.dpop_jkt) return true
  const [was, is] = [parseIdToken(one.token.id_token), parseIdToken(other.token.id_token)]
  return !!was.sub && was.sub === is.sub && was.iss === is.iss
}

/** What `fetch` reads anew each time it is given; a stream or an iterator is spent by the first. */
const isRepeatable = (body: unknown) =>
  body == null ||
  typeof body === 'string' ||
  [Blob, FormData, URLSearchParams, ArrayBuffer].some(kind => body instanceof kind) ||
  ArrayBuffer.isView(body)

export const createFetch = (
  { isPathIgnored, isResourceUrl, storageKey }: Pick<ConfigContext, 'isPathIgnored' | 'isResourceUrl' | 'storageKey'>,
  { token, setToken, accessToken, checkToken }: Pick<TokenContext, 'token' | 'setToken' | 'accessToken' | 'checkToken'>,
  dpop: Pick<DpopContext, 'findSigner' | 'needsNewProof'>
) => {
  const carriesToken = (url?: string) => !isPathIgnored(url) && isResourceUrl(url)

  /** The headers, and the session whose token they carry. */
  const authorize = async (url: string | undefined, method: string): Promise<{ headers: Record<string, string>; session?: Session }> => {
    if (!carriesToken(url)) return { headers: {} }
    await checkToken()
    // Read together: a sign-out or another tab's refresh may land while the key is looked up.
    const session = { slot: storageKey(), token: token() }
    const { dpop_jkt, access_token } = session.token
    const authorization = accessToken()
    const signer = dpop_jkt ? await dpop.findSigner(dpop_jkt) : undefined
    if (dpop_jkt && !signer && token().dpop_jkt === dpop_jkt) setToken(LOST_KEY)
    if (!authorization || (dpop_jkt && !signer)) return { headers: {} }
    if (!signer) return { headers: { Authorization: authorization }, session }
    const DPoP = await signer.proof({ method, url: url ?? '', accessToken: access_token })
    return { headers: { Authorization: authorization, DPoP }, session }
  }

  const sessions = new WeakMap<Record<string, string>, Session>()

  /** `method` is part of what a DPoP proof covers, so a request other than a GET names its own (FR-L9). */
  const authHeaders = async (url?: string, method = 'GET') => {
    const { headers, session } = await authorize(url, method)
    if (session) sessions.set(headers, session)
    return headers
  }

  /**
   * The headers to send a request again with, `first` being the very object `authHeaders` answered for its first attempt; `undefined`
   * where that session is no longer the one here, and the request must not be repeated (FR-L6).
   */
  const repeatHeadersFor = async (first: Record<string, string>, url?: string, method = 'GET') => {
    const { headers, session } = await authorize(url, method)
    const sent = sessions.get(first)
    return sent && session && isSameSession(sent, session) ? headers : undefined
  }

  /** FR-L6: a request may outlast its token, as a slow upload does; whether the session it was sent for goes on with another. */
  const isRenewed = async (sent: Session) => {
    if (storageKey() !== sent.slot) return false
    await checkToken().catch(() => undefined)
    const now = { slot: storageKey(), token: token() }
    return !!accessToken() && now.token.access_token !== sent.token.access_token && isSameSession(sent, now)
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
    let proofs = 0
    let renewed = false
    let first: Session | undefined
    let refused: Response | undefined
    for (;;) {
      const url = typeof target === 'string' ? target : target instanceof URL ? target.toString() : target.url
      const { method, headers, session, proof } = await headersFor(target, init, url)
      // FR-L6: whoever signed in since the first attempt did not ask for this request.
      if (refused && !(first && session ? isSameSession(first, session) : first === session)) return refused
      first ??= session
      const repeatable = isRepeatable(init?.body)
      const again = repeatable && proofs < DPOP_RETRIES && !!proof
      // Cloned while its body is unread, which keeps all of it in memory: only where a proof may be refused.
      const unread = again && target instanceof Request ? target.clone() : target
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
      refused = response
      if (again && renewable) {
        proofs++
        if (answered === url) target = unread
        else target = unread instanceof Request ? new Request(answered, unread) : answered
        continue
      }
      const spent = !repeatable || (unread instanceof Request && unread.bodyUsed)
      if (session && !renewable && !renewed && !spent && (await isRenewed(session))) {
        renewed = true
        target = unread
        continue
      }
      onUnauthorized(url, body, response.headers, session ? authorizationOf(session.token) : '')
      return response
    }
  }

  // FR-L6: a 401 from where the token went ends it; only the body's error fields become the token state.
  // FR-L9: one that refused the proof said nothing of the token, and an ended session keeps the reason it ended for.
  // `sent` is the `Authorization` the request carried, empty for none: a 401 about another token than the session's ends nothing.
  const onUnauthorized = (url: string | undefined, body: unknown, headers?: DpopAnswer['headers'], sent?: string) => {
    if (!carriesToken(url) || (sent && sent !== authorizationOf(token())) || (sent === '' && accessToken())) return
    const { dpop_jkt, access_token, error: ended } = token()
    if ((dpop_jkt && proofRefusalOf({ headers, body })) || (ended && !access_token)) return
    const { error, error_description } = (typeof body === 'object' && body ? body : {}) as Record<string, unknown>
    setToken({
      ...(typeof error === 'string' && { error }),
      ...(typeof error_description === 'string' && { error_description })
    })
  }

  return { authHeaders, repeatHeadersFor, oauthFetch, onUnauthorized, needsNewProof }
}

export type FetchContext = ReturnType<typeof createFetch>
