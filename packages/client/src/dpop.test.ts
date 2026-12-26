import 'fake-indexeddb/auto'
import { afterAll, beforeEach, describe, expect, it } from 'bun:test'
import {
  createDpopProof,
  type DpopSigner,
  defaultOAuthFunctions,
  dpopThumbprint,
  generateDpopKeys,
  type OAuthFunctions,
  type OAuthToken,
  type OpenIdConfig,
  sha256
} from '@oidcraft/core'
import { base64url, calculateJwkThumbprint, decodeJwt, decodeProtectedHeader, importJWK, type JWK, jwtVerify } from 'jose'
import { DpopUnavailableError } from './dpop'
import { createDpopKey, destroyDpopKey, findDpopKey, listDpopKeys } from './dpop-keys'
import type { OAuth } from './module'
import { createOAuth, handoffOf, installStorage, mockOAuthFunctions, registerOAuthCleanup } from './test-utils'
import type { OAuthConfig } from './types'

const local = installStorage()
registerOAuthCleanup()

type Seen = { method: string; path: string; authorization: string | null; proof: string | null; body: string }
let seen: Seen[]
let answer: (request: Seen, count: number) => Response

/** A real server, so what is asserted is what was sent. */
const server = Bun.serve({
  port: 0,
  fetch: async request => {
    const { headers, method, url } = request
    const entry = {
      method,
      path: new URL(url).pathname,
      authorization: headers.get('authorization'),
      proof: headers.get('dpop'),
      body: await request.text()
    }
    seen.push(entry)
    return answer(entry, seen.length)
  }
})
afterAll(() => server.stop(true))
const origin = `http://localhost:${server.port}`

const PUBLISHED = { dpopSigningAlgs: ['ES256'] }
const endpoints = {
  authorizePath: `${origin}/authorize`,
  tokenPath: `${origin}/token`,
  clientId: 'c',
  scope: 'offline_access',
  allowInsecure: true
}

const instance = (config: Partial<OpenIdConfig> = PUBLISHED, over: OAuthConfig = {}) =>
  createOAuth({ config: { ...endpoints, ...config }, resourceOrigins: [origin], ...over })

/** What a resource or the token endpoint checks of a proof (RFC 9449 §4.3). */
const verified = async (proof: string | null) => {
  const { jwk, alg, typ } = decodeProtectedHeader(proof ?? '') as { jwk: JWK; alg: string; typ: string }
  const { payload } = await jwtVerify(proof ?? '', await importJWK(jwk, alg), { clockTolerance: 1e9 })
  return { payload, typ, jkt: await calculateJwkThumbprint(jwk) }
}

/** A live session bound to a key this browser holds. */
const boundSession = async (oauth: OAuth, over: OAuthToken = {}) => {
  const keys = await generateDpopKeys()
  const jkt = await dpopThumbprint(keys)
  await createDpopKey({ jkt, storageKey: oauth.storageKey(), createdAt: Date.now(), keys })
  oauth.setToken({ access_token: 'at', token_type: 'DPoP', refresh_token: 'r', expiresAt: Date.now() + 600_000, ...over, dpop_jkt: jkt })
  return jkt
}

const login = (oauth: OAuth) => oauth.login({ redirectUri: `${origin}/cb`, responseType: 'code' }, { redirect: false })

const nonceRefusal = (nonce: string, status = 401) =>
  Response.json(
    { error: 'use_dpop_nonce' },
    { status, headers: { 'dpop-nonce': nonce, 'www-authenticate': 'DPoP error="use_dpop_nonce"' } }
  )

beforeEach(async () => {
  local.clear()
  seen = []
  answer = () => Response.json({ ok: true })
  for (const slot of ['token', 'site-a', 'site-b']) {
    for (const { jkt } of await listDpopKeys(slot)) await destroyDpopKey(jkt)
  }
})

describe('whether a sign-in is bound (FR-L9)', () => {
  const jktOf = async (config: Partial<OpenIdConfig>) => new URL((await login(instance(config))) ?? '').searchParams.get('dpop_jkt')

  it('follows discovery when `dpop` is left out', async () => {
    expect(await jktOf(PUBLISHED)).toBeTruthy()
    expect(await jktOf({ dpopSigningAlgs: [] })).toBeNull()
    expect(await jktOf({ dpopSigningAlgs: ['ES512'] })).toBeNull()
    expect(await jktOf({})).toBeNull()
  })

  it('never binds with `dpop: false`, whatever is published', async () => {
    expect(await jktOf({ ...PUBLISHED, dpop: false })).toBeNull()
  })

  it('binds with `dpop: true` where endpoints are set by hand, and refuses a provider that publishes none', async () => {
    expect(await jktOf({ dpop: true })).toBeTruthy()
    await expect(jktOf({ dpop: true, dpopSigningAlgs: [] })).rejects.toBeInstanceOf(DpopUnavailableError)
  })

  it('refuses `dpop: true` for a flow with no token request', async () => {
    const started = instance({ dpop: true }).login({ redirectUri: `${origin}/cb`, responseType: 'token' }, { redirect: false })
    await expect(started).rejects.toBeInstanceOf(DpopUnavailableError)
  })

  it('goes on without a key where the browser cannot keep one, unless `dpop: true`', async () => {
    const { indexedDB } = globalThis
    Object.defineProperty(globalThis, 'indexedDB', { value: undefined, configurable: true, writable: true })
    try {
      expect(await jktOf(PUBLISHED)).toBeNull()
      await expect(jktOf({ dpop: true })).rejects.toBeInstanceOf(DpopUnavailableError)
    } finally {
      Object.defineProperty(globalThis, 'indexedDB', { value: indexedDB, configurable: true, writable: true })
    }
  })

  it('keeps a key no script can export', async () => {
    const jkt = await jktOf(PUBLISHED)
    const keys = await findDpopKey(jkt ?? '')
    expect(keys?.privateKey.extractable).toBe(false)
    await expect(crypto.subtle.exportKey('jwk', keys?.privateKey as CryptoKey)).rejects.toThrow()
    expect(handoffOf().dpop_jkt).toBe(jkt as string)
  })

  it('holds a grant without a redirect to `dpop: true`', async () => {
    answer = () => Response.json({ access_token: 'plain', token_type: 'Bearer' })
    const strict = instance({ dpop: true })
    await strict.login()
    expect(strict.isAuthorized()).toBe(false)
    expect(strict.token().error).toBe('invalid_token')

    const lenient = instance(PUBLISHED, { storageKey: 'site-a' })
    await lenient.login()
    expect(lenient.accessToken()).toBe('Bearer plain')
    expect(lenient.token().dpop_jkt).toBeUndefined()
  })
})

describe('a request carrying a bound token', () => {
  it('proves the method, the URL without its query, and the token', async () => {
    const oauth = instance()
    const jkt = await boundSession(oauth)

    await oauth.fetch(`${origin}/api/orders?page=2#top`, { method: 'post', body: '{}' })

    expect(seen[0]?.authorization).toBe('DPoP at')
    const proof = await verified(seen[0]?.proof ?? null)
    expect(proof.typ).toBe('dpop+jwt')
    expect(proof.jkt).toBe(jkt)
    expect(proof.payload).toMatchObject({ htm: 'POST', htu: `${origin}/api/orders`, ath: base64url.encode(await sha256('at')) })
  })

  it('makes a new proof for every request, and none for a plain token', async () => {
    const oauth = instance()
    await boundSession(oauth)
    const one = await oauth.authHeaders(`${origin}/a`, 'delete')
    const two = await oauth.authHeaders(`${origin}/a`, 'delete')
    expect(decodeJwt(one.DPoP ?? '').jti).not.toBe(decodeJwt(two.DPoP ?? '').jti)
    expect(decodeJwt(one.DPoP ?? '').htm).toBe('DELETE')

    oauth.setToken({ access_token: 'at', token_type: 'Bearer' })
    expect(await oauth.authHeaders(`${origin}/a`)).toEqual({ Authorization: 'Bearer at' })
  })

  it('sends neither token nor proof to an origin that is not its own', async () => {
    const oauth = instance()
    await boundSession(oauth)
    expect(await oauth.authHeaders('https://evil.example/a')).toEqual({})
  })

  it('answers a nonce by sending the request again, body and all, and keeps the session', async () => {
    const oauth = instance()
    await boundSession(oauth)
    answer = (_, count) => (count === 1 ? nonceRefusal('n1') : Response.json({ ok: true }))

    const response = await oauth.fetch(new Request(`${origin}/api`, { method: 'PUT', body: 'payload' }))

    expect(response.status).toBe(200)
    expect(seen.map(({ body }) => body)).toEqual(['payload', 'payload'])
    expect(seen.map(({ proof }) => decodeJwt(proof ?? '').nonce)).toEqual([undefined, 'n1'])
    expect(oauth.isAuthorized()).toBe(true)

    await oauth.fetch(`${origin}/api`)
    expect(seen).toHaveLength(3)
  })

  it('gives up on a server that never accepts its own nonce, and keeps the session', async () => {
    const oauth = instance()
    await boundSession(oauth)
    answer = (_, count) => nonceRefusal(`n${count}`)

    expect((await oauth.fetch(`${origin}/api`)).status).toBe(401)
    expect(seen).toHaveLength(3)
    expect(oauth.isAuthorized()).toBe(true)
  })

  it('does not send a stream twice, and keeps the session', async () => {
    const oauth = instance()
    await boundSession(oauth)
    answer = () => nonceRefusal('n1')
    const body = new Blob(['streamed']).stream()

    expect((await oauth.fetch(`${origin}/api`, { method: 'POST', body })).status).toBe(401)
    expect(seen).toHaveLength(1)
    expect(oauth.isAuthorized()).toBe(true)
  })

  it('corrects its clock by the `Date` of a refusal', async () => {
    const oauth = instance()
    await boundSession(oauth)
    const server = Date.now() - 3_600_000
    answer = ({ proof }) =>
      Math.abs((decodeJwt(proof ?? '').iat ?? 0) * 1000 - server) < 5_000
        ? Response.json({ ok: true })
        : Response.json(
            { error: 'invalid_dpop_proof' },
            { status: 401, headers: { 'www-authenticate': 'DPoP error="invalid_dpop_proof"', date: new Date(server).toUTCString() } }
          )

    expect((await oauth.fetch(`${origin}/api`)).status).toBe(200)
    expect(seen).toHaveLength(2)
  })

  it('ends the session on any other 401', async () => {
    const oauth = instance()
    await boundSession(oauth)
    answer = () => Response.json({ error: 'invalid_token' }, { status: 401, headers: { 'dpop-nonce': 'n1' } })

    await oauth.fetch(`${origin}/api`)

    expect(seen).toHaveLength(1)
    expect(oauth.token()).toEqual({ error: 'invalid_token' })
  })

  it('ends a session whose key this browser lost', async () => {
    const oauth = instance()
    oauth.setToken({ access_token: 'at', token_type: 'DPoP', dpop_jkt: 'gone' })
    expect(await oauth.authHeaders(`${origin}/api`)).toEqual({})
    expect(oauth.token().error).toBe('login_required')
  })
})

describe('refresh', () => {
  const expired = { expiresAt: Date.now() - 10_000 }
  const refreshed = (over: OAuthToken = {}) =>
    Response.json({ access_token: 'fresh', refresh_token: 'r2', token_type: 'DPoP', expires_in: 600, ...over })

  it('proves the same key, through a nonce, and stays bound', async () => {
    const oauth = instance()
    answer = (_, count) => (count === 1 ? nonceRefusal('n1', 400) : refreshed())
    const jkt = await boundSession(oauth, expired)

    await oauth.checkToken()

    expect((await verified(seen[1]?.proof ?? null)).jkt).toBe(jkt)
    expect(oauth.token()).toMatchObject({ access_token: 'fresh', refresh_token: 'r2', dpop_jkt: jkt })
  })

  it('stays bound when `dpop` was turned off since: the token decides', async () => {
    const oauth = instance({ dpop: false })
    answer = () => refreshed()
    const jkt = await boundSession(oauth, expired)
    await oauth.checkToken()
    expect(oauth.token().dpop_jkt).toBe(jkt)
  })

  it('moves a plain session to a key without a new sign-in', async () => {
    const oauth = instance()
    answer = () => refreshed()
    oauth.setToken({ access_token: 'old', token_type: 'Bearer', refresh_token: 'r', ...expired })
    await oauth.checkToken()

    expect(oauth.token().dpop_jkt).toBe((await verified(seen[0]?.proof ?? null)).jkt)
    expect(oauth.accessToken()).toBe('DPoP fresh')
  })

  it('leaves a plain session plain where the provider refuses the proof or ignores it', async () => {
    for (const refuses of [true, false]) {
      local.clear()
      const oauth = instance({ ...PUBLISHED, dpop: true })
      answer = ({ proof }) =>
        refuses && proof ? Response.json({ error: 'invalid_dpop_proof' }, { status: 400 }) : refreshed({ token_type: 'Bearer' })
      oauth.setToken({ access_token: 'old', token_type: 'Bearer', refresh_token: 'r', ...expired })
      await oauth.checkToken()
      expect(oauth.accessToken()).toBe('Bearer fresh')
      expect(oauth.token().dpop_jkt).toBeUndefined()
    }
  })

  it('ends a bound session answered with a plain token', async () => {
    const oauth = instance()
    answer = () => refreshed({ token_type: 'Bearer' })
    await boundSession(oauth, expired)
    await oauth.checkToken()
    expect(oauth.token().error).toBe('invalid_token')
    expect(oauth.token().refresh_token).toBeUndefined()
  })

  it('does not spend the refresh token of a session whose key is lost', async () => {
    const oauth = instance()
    oauth.setToken({ access_token: 'at', token_type: 'DPoP', refresh_token: 'r', dpop_jkt: 'gone', ...expired })
    await oauth.checkToken()
    expect(seen).toHaveLength(0)
    expect(oauth.token().error).toBe('login_required')
  })

  it('hands the signer to a `refresh` of the host, which wraps the default one', async () => {
    let given: DpopSigner | undefined
    const refresh: OAuthFunctions['refresh'] = (token, config) => {
      given = config?.dpopSigner
      return defaultOAuthFunctions.refresh(token, config)
    }
    const oauth = instance(PUBLISHED, { functions: { refresh } })
    answer = () => refreshed()
    const jkt = await boundSession(oauth, expired)
    await oauth.checkToken()
    expect(given?.jkt).toBe(jkt)
    expect(oauth.token().dpop_jkt).toBe(jkt)
  })
})

describe('two sites on one origin, each under its storage key', () => {
  const HOUR = 3_600_000

  it('keep their own keys through a sign-out and a sweep of the other', async () => {
    const functions = { ...mockOAuthFunctions(), authorizationUrl: defaultOAuthFunctions.authorizationUrl }
    const a = instance(PUBLISHED, { storageKey: 'site-a', functions })
    const b = instance(PUBLISHED, { storageKey: 'site-b', functions })
    const keyA = await boundSession(a)
    const keyB = await boundSession(b)
    expect(keyA).not.toBe(keyB)

    const old = async (storageKey: string) => {
      const keys = await generateDpopKeys()
      const jkt = await dpopThumbprint(keys)
      await createDpopKey({ jkt, storageKey, createdAt: Date.now() - HOUR, keys })
      return jkt
    }
    const orphanA = await old('site-a')
    const orphanB = await old('site-b')
    await login(a)
    await Bun.sleep(20)

    expect(await findDpopKey(orphanA)).toBeUndefined()
    expect(await findDpopKey(orphanB)).toBeDefined()
    expect(await findDpopKey(keyA)).toBeDefined()

    await a.logout()
    await Bun.sleep(20)
    expect(await findDpopKey(keyA)).toBeUndefined()
    expect((await b.authHeaders(`${origin}/api`)).DPoP).toBeTruthy()
  })

  it('follow the storage key when it changes', async () => {
    const a = instance(PUBLISHED, { storageKey: 'site-a' })
    const keyA = await boundSession(a)
    const b = instance(PUBLISHED, { storageKey: 'site-b' })
    const keyB = await boundSession(b)

    expect((await verified((await a.authHeaders(`${origin}/api`)).DPoP ?? null)).jkt).toBe(keyA)
    a.setStorageKey('site-b')
    expect((await verified((await a.authHeaders(`${origin}/api`)).DPoP ?? null)).jkt).toBe(keyB)
  })
})

describe('createDpopProof', () => {
  it('carries only the public key', async () => {
    const proof = await createDpopProof(await generateDpopKeys(), { method: 'GET', url: 'https://rs.example/a?b=c' })
    const { jwk } = decodeProtectedHeader(proof)
    expect(Object.keys(jwk ?? {}).sort()).toEqual(['crv', 'kty', 'x', 'y'])
    expect(decodeJwt(proof)).not.toHaveProperty('ath')
  })
})
