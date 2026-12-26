import { DPOP_RETRIES } from '@oidcraft/core'
import type { OAuth } from '@oidcraft/react/core'
import axios, { type AxiosInstance, type AxiosResponse, type CreateAxiosDefaults, type InternalAxiosRequestConfig } from 'axios'

/** Attaches the token, refreshing an expired token first, and skips URLs registered with `oauth.ignorePath()`. */
export const authorizationInterceptor =
  (oauth: OAuth) =>
  async (req: InternalAxiosRequestConfig): Promise<InternalAxiosRequestConfig> => {
    // the full URL, baseURL included: the token goes only where it is meant for (FR-L6)
    for (const [key, value] of Object.entries(await oauth.authHeaders(axios.getUri(req), req.method))) {
      req.headers.set(key, value)
    }
    return req
  }

/**
 * A 401 from where the token went ends it, as with the instance's `fetch`, and the error is re-rejected; one that refused only
 * the DPoP proof is sent again instead (FR-L9).
 */
export const unauthorizedInterceptor = (oauth: OAuth) => async (error: any) => {
  let failure = error
  for (let attempt = 0; failure?.response?.status === 401; attempt++) {
    const { config, response } = failure
    const url = config && axios.getUri(config)
    if (!config || !oauth.needsNewProof(url, { status: response.status, headers: response.headers, body: response.data })) {
      oauth.onUnauthorized(url, response.data)
      break
    }
    if (attempt === DPOP_RETRIES) break
    try {
      return await axios.request(await authorizationInterceptor(oauth)(config))
    } catch (again) {
      failure = again
    }
  }
  throw failure
}

export interface AxiosInterceptors {
  authorizationInterceptor: (req: InternalAxiosRequestConfig) => Promise<InternalAxiosRequestConfig>
  unauthorizedInterceptor: (error: any) => Promise<AxiosResponse>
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
