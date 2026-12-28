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

/** The `Authorization` a request carried: a 401 about a token the session has since replaced ends nothing (FR-L6). */
const sentBy = (config?: InternalAxiosRequestConfig) => {
  const authorization = config?.headers?.get?.('Authorization')
  return typeof authorization === 'string' ? authorization : undefined
}

/** The URL a redirect led a GET to; only XHR says, and anything but a GET goes back to where it was sent. */
const redirectOf = (response: any, config: InternalAxiosRequestConfig) => {
  const answered = response?.request?.responseURL
  if (typeof answered !== 'string' || !answered || !/^(get|head)$/i.test(config.method ?? 'get')) return undefined
  const sent = new URL(axios.getUri(config), globalThis.document?.baseURI)
  sent.hash = ''
  return answered === sent.href ? undefined : answered
}

/** Each proving adapter, and the one it wraps: a config sent again by its host is wrapped anew, for the session it now carries. */
const proving = new WeakMap<AxiosAdapter, InternalAxiosRequestConfig['adapter']>()

/**
 * FR-L9: a request whose proof was refused is sent again beneath the interceptors, so each of them, the host's included, sees one
 * answer. Older than axios 1.5 there is no way to name the adapter, and the refusal is passed on. `first` is what `authHeaders`
 * answered for the request: it is repeated in that session or not at all (FR-L6).
 */
const provingAdapter = (oauth: OAuth, configured: InternalAxiosRequestConfig['adapter'], first: Record<string, string>) => {
  if (!axios.getAdapter) return configured
  const chosen = typeof configured === 'function' && proving.has(configured) ? proving.get(configured) : configured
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
      for (const [key, value] of Object.entries(headers)) {
        config.headers.set(key, value)
      }
    }
  }
  proving.set(adapter, chosen)
  return adapter
}

export const axiosInterceptors = (oauth: OAuth) => ({
  authorizationInterceptor: async (req: InternalAxiosRequestConfig) => {
    // the full URL, baseURL included: the token goes only where it is meant for (FR-L6)
    const headers = await oauth.authHeaders(axios.getUri(req), req.method)
    for (const [key, value] of Object.entries(headers)) {
      req.headers.set(key, value)
    }
    const adapter = headers.DPoP && provingAdapter(oauth, req.adapter, headers)
    if (adapter) req.adapter = adapter
    return req
  },
  unauthorizedInterceptor: (error: any) => {
    if (401 === error?.response?.status) {
      oauth.onUnauthorized(error.config && axios.getUri(error.config), error.response.data, error.response.headers, sentBy(error.config))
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
