import { DPOP_RETRIES, type DpopAnswer } from '@oidcraft/core'
import type { OAuth } from '@oidcraft/react/core'
import axios, { type AxiosAdapter, type AxiosInstance, type CreateAxiosDefaults, type InternalAxiosRequestConfig } from 'axios'

const parsed = (data: unknown) => {
  if (typeof data !== 'string') return data
  try {
    return JSON.parse(data)
  } catch {
    return undefined
  }
}

const answerOf = (error: any): DpopAnswer => {
  const { response, config } = error ?? {}
  const proof = config?.headers?.get('DPoP')
  return {
    status: response?.status ?? 0,
    headers: response?.headers ?? new Headers(),
    body: parsed(response?.data),
    proof: typeof proof === 'string' ? proof : undefined
  }
}

const proving = new WeakSet<AxiosAdapter>()

/**
 * FR-L9: a request whose proof was refused is sent again beneath the interceptors, so each of them, the host's included, sees one
 * answer. Older than axios 1.5 there is no way to name the adapter, and the refusal is passed on.
 */
const provingAdapter = (oauth: OAuth, chosen: InternalAxiosRequestConfig['adapter']) => {
  if ((typeof chosen === 'function' && proving.has(chosen)) || !axios.getAdapter) return chosen
  const adapter: AxiosAdapter = async config => {
    const url = axios.getUri(config)
    for (let attempt = 0; ; attempt++) {
      try {
        return await axios.getAdapter(chosen ?? axios.defaults.adapter, config)(config)
      } catch (error) {
        const spent = attempt === DPOP_RETRIES || config.data instanceof ReadableStream
        if (spent || !oauth.needsNewProof(url, answerOf(error))) throw error
        for (const [key, value] of Object.entries(await oauth.authHeaders(url, config.method))) {
          config.headers.set(key, value)
        }
      }
    }
  }
  proving.add(adapter)
  return adapter
}

/** Attaches the token, refreshing an expired one first, and skips URLs registered with `oauth.ignorePath()`. */
export const authorizationInterceptor =
  (oauth: OAuth) =>
  async (req: InternalAxiosRequestConfig): Promise<InternalAxiosRequestConfig> => {
    // the full URL, baseURL included: the token goes only where it is meant for (FR-L6)
    const headers = await oauth.authHeaders(axios.getUri(req), req.method)
    for (const [key, value] of Object.entries(headers)) {
      req.headers.set(key, value)
    }
    const adapter = headers.DPoP && provingAdapter(oauth, req.adapter)
    if (adapter) req.adapter = adapter
    return req
  }

/** A 401 from where the token went ends it, as with the instance's `fetch`; the error is re-rejected. */
export const unauthorizedInterceptor = (oauth: OAuth) => (error: any) => {
  if (error?.response?.status === 401) {
    oauth.onUnauthorized(error.config && axios.getUri(error.config), error.response.data, error.response.headers)
  }
  return Promise.reject(error)
}

export interface AxiosInterceptors {
  authorizationInterceptor: (req: InternalAxiosRequestConfig) => Promise<InternalAxiosRequestConfig>
  unauthorizedInterceptor: (error: any) => Promise<never>
}

/** For attaching to an axios instance you already have. */
export const createAxiosInterceptors = (oauth: OAuth): AxiosInterceptors => ({
  authorizationInterceptor: authorizationInterceptor(oauth),
  unauthorizedInterceptor: unauthorizedInterceptor(oauth)
})

/** A fresh axios instance with both interceptors attached; one per OAuth instance, never a shared default. */
export const createAxiosClient = (oauth: OAuth, defaults?: CreateAxiosDefaults): AxiosInstance => {
  const client = axios.create({ headers: { 'Content-Type': 'application/json' }, ...defaults })
  const { authorizationInterceptor: onRequest, unauthorizedInterceptor: onError } = createAxiosInterceptors(oauth)
  client.interceptors.request.use(onRequest)
  client.interceptors.response.use(response => response, onError)
  return client
}
