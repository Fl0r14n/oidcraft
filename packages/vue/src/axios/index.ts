import { DPOP_RETRIES, type DpopAnswer } from '@oidcraft/core'
import { createOAuth, type OAuth, type OAuthConfig } from '@oidcraft/vue'
import axios, { type AxiosAdapter, type AxiosInstance, type CreateAxiosDefaults, type InternalAxiosRequestConfig } from 'axios'
import { type App, hasInjectionContext, inject, type InjectionKey } from 'vue'

// `@oidcraft/vue` by package name, never relatively: an inlined copy would carry a second `oauthKey`.

const parsed = (data: unknown) => {
  if (typeof data !== 'string') return data
  try {
    return JSON.parse(data)
  } catch {
    return undefined
  }
}

const answerOf = (response: any, config: InternalAxiosRequestConfig): DpopAnswer => {
  const proof = config.headers.get('DPoP')
  return {
    status: response?.status ?? 0,
    headers: response?.headers ?? new Headers(),
    body: parsed(response?.data),
    proof: typeof proof === 'string' ? proof : undefined
  }
}

/** The URL a redirect led a GET to; only XHR says, and anything but a GET goes back to where it was sent. */
const redirectOf = (response: any, config: InternalAxiosRequestConfig) => {
  const answered = response?.request?.responseURL
  if (typeof answered !== 'string' || !answered || !/^(get|head)$/i.test(config.method ?? 'get')) return undefined
  const sent = new URL(axios.getUri(config), globalThis.document?.baseURI)
  sent.hash = ''
  return answered === sent.href ? undefined : answered
}

/** Each proving adapter: whose it is, and the one it wraps. */
const proving = new WeakMap<AxiosAdapter, { oauth: OAuth; chosen: InternalAxiosRequestConfig['adapter'] }>()

/** What a request was given, by the mark on its config: a function, which axios merges by reference and leaves out of its JSON. */
type Marked = InternalAxiosRequestConfig & { oidcraft?: () => void }
const given = new WeakMap<() => void, { oauth: OAuth; first: Record<string, string>; headers: Record<string, string> }>()

/**
 * The `Authorization` a request was given, empty where it had none: a 401 about another token ends nothing (FR-L6). Read off the
 * mark first, as a host may move or rewrite the header after it was set.
 */
const sentBy = (oauth: OAuth, config?: Marked) => {
  const mark = config?.oidcraft && given.get(config.oidcraft)
  if (mark?.oauth === oauth) return mark.headers.Authorization
  if (typeof config?.headers?.get !== 'function') return undefined
  const authorization = config.headers.get('Authorization')
  return typeof authorization === 'string' ? authorization : ''
}

/** Takes back what was given, but for what the host has since changed. */
const takeBack = (req: InternalAxiosRequestConfig, headers: Record<string, string>) => {
  for (const [key, value] of Object.entries(headers)) {
    if (req.headers.get(key) === value) req.headers.delete(key)
  }
}

/** FR-L6: a config its host sends again still carries what it was given, which may be another session's or meant for another origin. */
const withdraw = (oauth: OAuth, req: Marked) => {
  const before = req.oidcraft && given.get(req.oidcraft)
  if (before?.oauth !== oauth) return
  takeBack(req, before.headers)
  delete req.oidcraft
}

const authorize = (oauth: OAuth, req: Marked, headers: Record<string, string>) => {
  // A host's interceptor may have left a plain object; older than axios 1.2 there is nothing to make it whole with.
  if (axios.AxiosHeaders) req.headers = axios.AxiosHeaders.from(req.headers)
  withdraw(oauth, req)
  for (const [key, value] of Object.entries(headers)) {
    req.headers.set(key, value)
  }
  if (headers.Authorization) {
    req.oidcraft = () => undefined
    given.set(req.oidcraft, { oauth, first: headers, headers })
  }
  const wrapped = typeof req.adapter === 'function' ? proving.get(req.adapter) : undefined
  // Another instance's stays while its headers do: this one may have nothing to say about the URL.
  const chosen = wrapped && (headers.DPoP || wrapped.oauth === oauth) ? wrapped.chosen : req.adapter
  const adapter = headers.DPoP ? provingAdapter(oauth, chosen, headers) : chosen
  if (adapter) req.adapter = adapter
  else delete req.adapter
  return req
}

/**
 * FR-L9: a request whose proof was refused is sent again beneath the interceptors, so each of them, the host's included, sees one
 * answer. Older than axios 1.5 there is no way to name the adapter, and the refusal is passed on. `first` is what `authHeaders`
 * answered for the request: it is repeated in that session or not at all (FR-L6).
 */
const provingAdapter = (oauth: OAuth, chosen: InternalAxiosRequestConfig['adapter'], first: Record<string, string>) => {
  if (!axios.getAdapter) return chosen
  const adapter: AxiosAdapter = async initial => {
    let config = initial
    for (let attempt = 0; ; attempt++) {
      const sent = await axios
        .getAdapter(
          chosen ?? axios.defaults.adapter,
          config
        )(config)
        .then(
          response => ({ response, failed: false, error: undefined }),
          error => ({ response: error?.response, failed: true, error })
        )
      const redirect = redirectOf(sent.response, config)
      const url = redirect ?? axios.getUri(config)
      // Asked of every answer, a success too: that is where a server hands out its next nonce.
      const renewable = oauth.needsNewProof(url, answerOf(sent.response, config))
      const repeatable = renewable && attempt < DPOP_RETRIES && !(config.data instanceof ReadableStream)
      const headers = repeatable ? await oauth.repeatHeadersFor(first, url, config.method) : undefined
      if (!headers) {
        if (sent.failed) throw sent.error
        return sent.response
      }
      if (redirect) {
        const { baseURL: _base, params: _params, ...rest } = config
        config = { ...rest, url: redirect }
      }
      const mark = (config as Marked).oidcraft
      if (mark) given.set(mark, { oauth, first, headers })
      for (const [key, value] of Object.entries(headers)) {
        config.headers.set(key, value)
      }
    }
  }
  proving.set(adapter, { oauth, chosen })
  return adapter
}

/** What is spent by being sent: a stream, web or Node, or an iterator. */
const isReadOnce = (data: any) =>
  typeof data === 'object' &&
  !!data &&
  (typeof data.getReader === 'function' || typeof data.pipe === 'function' || Symbol.asyncIterator in data)

/** Lets go of an answer nobody will read: a stream left open keeps its socket, which the next attempt may be waiting for. */
const release = (response: any) => {
  const data = response?.data
  if (typeof data?.destroy === 'function') {
    data.destroy()
    // Under `maxContentLength` axios answers with a wrapper, which does not pass its end on to the socket.
    response.request?.destroy?.()
  } else if (typeof data?.cancel === 'function') void Promise.resolve(data.cancel()).catch(() => undefined)
}

const CANCELLED = Symbol('cancelled')
const cancelled = ({ signal, cancelToken }: InternalAxiosRequestConfig) =>
  new Promise<typeof CANCELLED>(resolve => {
    const cancel = () => resolve(CANCELLED)
    if (signal?.aborted) cancel()
    signal?.addEventListener?.('abort', cancel, { once: true })
    void cancelToken?.promise.then(cancel)
  })

/** No host's interceptors: they saw the request once, and its answer goes on to those after ours. No defaults: it has its headers. */
const bare = () => {
  const client = axios.create()
  client.defaults.headers = {} as typeof client.defaults.headers
  return client
}

/**
 * FR-L6: a request whose token was replaced or lapsed on the way, as a slow upload's does, is sent again, once, in the session it was
 * first sent for; `undefined` where it is not. What the second attempt answers is the caller's, a 401 too: the host may have put the
 * old token elsewhere in the request, so it says nothing of the new one.
 */
const resend = async (oauth: OAuth, { config, response }: { config?: Marked; response: any }) => {
  const mark = config?.oidcraft
  const before = mark && given.get(mark)
  if (!config || !mark || before?.oauth !== oauth || isReadOnce(config.data)) return undefined
  if (config.headers?.get?.('Authorization') !== before.headers.Authorization) return undefined
  // A refresh that failed leaves the 401 the answer.
  const renewal = oauth.repeatHeadersFor(before.first, axios.getUri(config), config.method).catch(() => undefined)
  const headers = await Promise.race([renewal, cancelled(config)])
  // axios refuses a cancelled request before it is sent, with the error its caller expects.
  if (headers === CANCELLED) return bare().request(config)
  if (!headers || headers.Authorization === before.headers.Authorization) return undefined
  release(response)
  takeBack(config, before.headers)
  for (const [key, value] of Object.entries(headers)) {
    config.headers.set(key, value)
  }
  given.set(mark, { ...before, headers })
  const { adapter, transformRequest } = config
  // A plain session is bound by its refresh, and only then has a proof to be refused (FR-L9).
  const isProving = typeof adapter === 'function' && proving.has(adapter)
  const next = headers.DPoP && !isProving ? provingAdapter(oauth, adapter, before.first) : adapter
  const restored = (answer: any) => {
    if (answer?.config && transformRequest) answer.config.transformRequest = transformRequest
    return answer
  }
  // Its body is already transformed, and a transform of the host's need not bear a second run. axios 1.0 merges plain headers only.
  return bare()
    .request({ ...config, ...(next && { adapter: next }), headers: { ...config.headers } as Record<string, string>, transformRequest: [] })
    .then(restored, error => Promise.reject(restored(error)))
}

/**
 * For attaching to an axios instance you already have. Attach the response one before any response interceptor of your own: those before it do not see the answer to a request sent again.
 */
export const axiosInterceptors = (oauth: OAuth) => ({
  authorizationInterceptor: async (req: InternalAxiosRequestConfig) => {
    // the full URL, baseURL included: the token goes only where it is meant for (FR-L6)
    return authorize(oauth, req, await oauth.authHeaders(axios.getUri(req), req.method))
  },
  unauthorizedInterceptor: async (error: any): Promise<any> => {
    if (401 === error?.response?.status) {
      const answer = await resend(oauth, error)
      if (answer) return answer
      oauth.onUnauthorized(
        error.config && axios.getUri(error.config),
        error.response.data,
        error.response.headers,
        sentBy(oauth, error.config)
      )
    }
    return Promise.reject(error)
  }
})

/** A fresh axios instance with both interceptors attached; one per OAuth instance, never a shared default. */
export const createAxiosClient = (oauth: OAuth, defaults?: CreateAxiosDefaults): AxiosInstance => {
  const client = axios.create({ headers: { 'Content-Type': 'application/json' }, ...defaults })
  const { authorizationInterceptor: onRequest, unauthorizedInterceptor: onError } = axiosInterceptors(oauth)
  client.interceptors.request.use(onRequest)
  client.interceptors.response.use(response => response, onError)
  return client
}

export const httpKey: InjectionKey<AxiosInstance> = Symbol('@oidcraft/vue/axios')
export type AxiosOAuth = OAuth & { http: AxiosInstance }

export const createAxiosOAuth = (cfg?: OAuthConfig, defaults?: CreateAxiosDefaults): AxiosOAuth => {
  const oauth = createOAuth(cfg)
  const http = createAxiosClient(oauth, defaults)
  const install = oauth.install
  return Object.assign(oauth, {
    http,
    install: (app: App) => {
      install(app)
      app.provide(httpKey, http)
      // also under the plain 'http' key, for `inject('http')` callers
      app.provide('http', http)
    }
  })
}

export const useOAuthHttp = (): AxiosInstance => {
  const http = hasInjectionContext() && inject(httpKey, undefined)
  if (!http) {
    throw new Error(
      '[@oidcraft/vue/axios]: no axios client in this injection context. Create the instance with createAxiosOAuth() instead of createOAuth() and install it with app.use(), then resolve inside a component/store setup, a navigation guard (before the first await), or app.runWithContext(). To manage a client yourself, use createAxiosClient(oauth).'
    )
  }
  return http
}
