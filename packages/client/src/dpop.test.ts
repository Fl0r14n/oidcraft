import 'fake-indexeddb/auto'
import { afterAll, afterEach, beforeEach, describe, expect, it, jest, spyOn } from 'bun:test'
import {
  createDpopProof,
  defaultOAuthFunctions,
  type DpopSigner,
  dpopThumbprint,
  generateDpopKeys,
  type OAuthFunctions,
  type OAuthToken,
  type OpenIdConfig,
  type OpenIdConfiguration,
  sha256
} from '@oidcraft/core'
import { base64url, calculateJwkThumbprint, decodeJwt, decodeProtectedHeader, importJWK, type JWK, jwtVerify } from 'jose'
import { DpopUnavailableError } from './dpop'
import { dpopKeys } from './dpop-keys'
import type { OAuth } from './module'
import { createOAuth, handoffOf, idToken, installStorage, mockOAuthFunctions, registerOAuthCleanup } from './test-utils'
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
  await dpopKeys.upsert({ jkt, storageKey: oauth.storageKey(), createdAt: Date.now(), keys })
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
    for (const { jkt } of await dpopKeys.listByStorageKey(slot)) await dpopKeys.destroy(jkt)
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

  it('binds with `dpop: true` where nothing is published, and refuses a provider that wants another algorithm', async () => {
    expect(await jktOf({ dpop: true })).toBeTruthy()
    expect(await jktOf({ dpop: true, dpopSigningAlgs: [] })).toBeTruthy()
    await expect(jktOf({ dpop: true, dpopSigningAlgs: ['ES512'] })).rejects.toBeInstanceOf(DpopUnavailableError)
  })

  it('signs in with a password on an instance without a configuration', async () => {
    const resourceOwnerLogin = async () => ({ access_token: 'at', token_type: 'Bearer' })
    const oauth = createOAuth({ functions: { resourceOwnerLogin } })
    await oauth.login({ username: 'ada', password: 'pw' })
    expect(oauth.accessToken()).toBe('Bearer at')
  })

  it('refuses `dpop: true` for a flow with no token request', async () => {
    for (const responseType of ['token', 'code token', 'code id_token token']) {
      const started = instance({ dpop: true }).login({ redirectUri: `${origin}/cb`, responseType }, { redirect: false })
      await expect(started).rejects.toBeInstanceOf(DpopUnavailableError)
    }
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
    const keys = (await dpopKeys.find(jkt ?? ''))?.keys
    expect(keys?.privateKey.extractable).toBe(false)
    await expect(crypto.subtle.exportKey('jwk', keys?.privateKey as CryptoKey)).rejects.toThrow()
    expect(handoffOf().dpop_jkt).toBe(jkt as string)
  })

  it('holds a sign-in without a redirect to `dpop: true`', async () => {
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

  it('gives headers to repeat a request with only in the session it was first sent for (FR-L6)', async () => {
    const oauth = instance()
    await boundSession(oauth, { id_token: idToken({ sub: 'ada' }) })
    const first = await oauth.authHeaders(`${origin}/a`, 'PUT')

    oauth.setToken({ ...oauth.token(), access_token: 'fresh' })
    const again = await oauth.repeatHeadersFor(first, `${origin}/b`, 'PUT')
    expect(again?.Authorization).toBe('DPoP fresh')
    expect(decodeJwt(again?.DPoP ?? '')).toMatchObject({ htm: 'PUT', htu: `${origin}/b` })
    expect(await oauth.repeatHeadersFor({ ...first }, `${origin}/b`)).toBeUndefined()

    await boundSession(oauth, { access_token: 'hers', id_token: idToken({ sub: 'grace' }) })
    expect(await oauth.repeatHeadersFor(first, `${origin}/b`, 'PUT')).toBeUndefined()

    oauth.setToken({})
    expect(await oauth.repeatHeadersFor(first, `${origin}/b`, 'PUT')).toBeUndefined()
    expect(await oauth.repeatHeadersFor(await oauth.authHeaders(`${origin}/b`), `${origin}/b`)).toBeUndefined()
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

  const CLOCK = 'DPoP error="invalid_dpop_proof"'
  const misdated = (date: number) =>
    Response.json(
      { error: 'invalid_dpop_proof' },
      { status: 401, headers: { 'www-authenticate': CLOCK, date: new Date(date).toUTCString() } }
    )

  it('keeps the session when requests sent together are refused for the same nonce, or the same clock', async () => {
    const oauth = instance()
    await boundSession(oauth)
    answer = ({ proof }) => (decodeJwt(proof ?? '').nonce === 'shared' ? Response.json({ ok: true }) : nonceRefusal('shared'))
    const byNonce = await Promise.all([1, 2, 3].map(() => oauth.fetch(`${origin}/api`)))
    expect(byNonce.map(({ status }) => status)).toEqual([200, 200, 200])

    const server = Date.now() - 600_000
    answer = ({ proof }) =>
      Math.abs((decodeJwt(proof ?? '').iat ?? 0) * 1000 - server) < 5_000 ? Response.json({ ok: true }) : misdated(server)
    const byClock = await Promise.all([1, 2, 3].map(() => oauth.fetch(`${origin}/api`)))
    expect(byClock.map(({ status }) => status)).toEqual([200, 200, 200])
    expect(oauth.isAuthorized()).toBe(true)
  })

  it('keeps the session when a proof is refused for something no new one cures', async () => {
    const oauth = instance()
    await boundSession(oauth)
    answer = () => misdated(Date.now())
    expect((await oauth.fetch(`${origin}/api`)).status).toBe(401)
    expect(seen).toHaveLength(1)
    expect(oauth.isAuthorized()).toBe(true)
  })

  it('asks where a redirect led with a proof for that URL', async () => {
    const oauth = instance()
    await boundSession(oauth)
    answer = ({ path, proof }) => {
      if (path === '/api/items') return new Response(null, { status: 301, headers: { location: '/api/items/' } })
      return decodeJwt(proof ?? '').htu === `${origin}/api/items/` ? Response.json({ ok: true }) : misdated(Date.now())
    }
    expect((await oauth.fetch(`${origin}/api/items`)).status).toBe(200)
    expect((await oauth.fetch(new Request(`${origin}/api/items`))).status).toBe(200)

    expect((await oauth.fetch(`${origin}/api/items`, { method: 'POST', body: '{}' })).status).toBe(401)
    expect(oauth.isAuthorized()).toBe(true)
  })

  it('names the URL a relative one resolves to under a <base>, and sends nothing to a foreign one', async () => {
    const oauth = instance()
    await boundSession(oauth)
    const base = jest.spyOn(document, 'baseURI', 'get').mockReturnValue(`${origin}/deep/`)
    try {
      expect(decodeJwt((await oauth.authHeaders('api/items')).DPoP ?? '').htu).toBe(`${origin}/deep/api/items`)
      base.mockReturnValue('https://static.example.net/')
      expect(await oauth.authHeaders('api/items')).toEqual({})
      expect(await oauth.authHeaders(`${origin}/api`)).toHaveProperty('DPoP')
    } finally {
      base.mockRestore()
    }
  })

  it('repeats a Request whose session became bound as it was sent', async () => {
    const oauth = instance()
    oauth.setToken({ access_token: 'old', token_type: 'Bearer', refresh_token: 'r', expiresAt: Date.now() - 10_000 })
    answer = ({ path, proof }) => {
      if (path === '/token') return Response.json({ access_token: 'fresh', token_type: 'DPoP', expires_in: 600 })
      return decodeJwt(proof ?? '').nonce ? Response.json({ ok: true }) : nonceRefusal('n1')
    }
    const response = await oauth.fetch(new Request(`${origin}/api`, { method: 'POST', body: 'payload' }))
    expect(response.status).toBe(200)
    expect(seen.filter(({ path }) => path === '/api').map(({ body }) => body)).toEqual(['payload', 'payload'])
  })

  it('ends the session on any other 401', async () => {
    const oauth = instance()
    await boundSession(oauth)
    answer = () => Response.json({ error: 'invalid_token' }, { status: 401, headers: { 'dpop-nonce': 'n1' } })

    await oauth.fetch(`${origin}/api`)

    expect(seen).toHaveLength(1)
    expect(oauth.token()).toEqual({ error: 'invalid_token' })
  })

  it('sends a request again, newly proved, when its token was refreshed while it was under way (FR-L6)', async () => {
    const oauth = instance()
    const jkt = await boundSession(oauth)
    answer = (_, count) => {
      if (count > 1) return Response.json({ ok: true })
      oauth.setToken({ ...oauth.token(), access_token: 'fresh' })
      return new Response(null, { status: 401 })
    }

    const response = await oauth.fetch(`${origin}/api/upload`, { method: 'POST', body: 'file' })

    expect(response.status).toBe(200)
    expect(seen.map(({ authorization, body }) => [authorization, body])).toEqual([
      ['DPoP at', 'file'],
      ['DPoP fresh', 'file']
    ])
    const proof = await verified(seen[1]?.proof ?? null)
    expect(proof.jkt).toBe(jkt)
    expect(proof.payload.ath).toBe(base64url.encode(await sha256('fresh')))
  })

  it('does not repeat a request whose proof was refused once someone else has signed in', async () => {
    const oauth = instance()
    await boundSession(oauth, { id_token: idToken({ sub: 'ada' }) })
    const keys = await generateDpopKeys()
    const jkt = await dpopThumbprint(keys)
    await dpopKeys.upsert({ jkt, storageKey: oauth.storageKey(), createdAt: Date.now(), keys })
    const grace = { ...oauth.token(), access_token: 'grace', id_token: idToken({ sub: 'grace' }), dpop_jkt: jkt }
    answer = () => {
      oauth.setToken(grace)
      return nonceRefusal('n1')
    }

    const response = await oauth.fetch(`${origin}/api/upload`, { method: 'POST', body: 'file' })

    expect(response.status).toBe(401)
    expect(seen.map(({ authorization }) => authorization)).toEqual(['DPoP at'])
    expect(oauth.token()).toEqual(grace)
  })

  it('has its proofs repeated as often after its token was refreshed', async () => {
    const oauth = instance()
    await boundSession(oauth)
    answer = (_, count) => {
      if (count === 4) return Response.json({ ok: true })
      if (count !== 2) return nonceRefusal(`n${count}`)
      oauth.setToken({ ...oauth.token(), access_token: 'fresh' })
      return new Response(null, { status: 401 })
    }

    expect((await oauth.fetch(new Request(`${origin}/api/upload`, { method: 'POST', body: 'file' }))).status).toBe(200)
    expect(seen.map(({ authorization, body }) => `${authorization} ${body}`)).toEqual([
      'DPoP at file',
      'DPoP at file',
      'DPoP fresh file',
      'DPoP fresh file'
    ])
  })

  it('ends a session whose key this browser lost', async () => {
    const oauth = instance()
    oauth.setToken({ access_token: 'at', token_type: 'DPoP', dpop_jkt: 'gone' })
    expect(await oauth.authHeaders(`${origin}/api`)).toEqual({})
    expect(oauth.token().error).toBe('login_required')
  })

  it('still says why it ended after the API answers the request that went without a token', async () => {
    const oauth = instance()
    oauth.setToken({ access_token: 'at', token_type: 'DPoP', dpop_jkt: 'gone' })
    answer = () => Response.json({ error: 'invalid_token' }, { status: 401 })
    await oauth.fetch(`${origin}/api`)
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

describe('a refresh whose proof is refused', () => {
  const lapsing = { expiresAt: Date.now() - 10_000 }
  const refusingProofs = (error: string) => (request: Seen) =>
    request.proof
      ? Response.json({ error }, { status: 400 })
      : Response.json({ access_token: 'plain', token_type: 'Bearer', expires_in: 600 })

  for (const error of ['invalid_dpop_proof', 'use_dpop_nonce']) {
    it(`leaves a bound session for the next attempt after ${error}`, async () => {
      const oauth = instance()
      await boundSession(oauth, lapsing)
      answer = refusingProofs(error)
      await oauth.checkToken()
      expect(seen.map(({ proof }) => !!proof)).toEqual([true])
      expect(oauth.token()).toMatchObject({ access_token: 'at', refresh_token: 'r', token_type: 'DPoP' })
    })

    it(`refreshes a plain session as it was after ${error}`, async () => {
      const oauth = instance()
      oauth.setToken({ access_token: 'old', token_type: 'Bearer', refresh_token: 'r', ...lapsing })
      answer = refusingProofs(error)
      await oauth.checkToken()
      expect(seen.map(({ proof }) => !!proof)).toEqual([true, false])
      expect(oauth.token()).toMatchObject({ access_token: 'plain', token_type: 'Bearer' })
      expect(oauth.token().dpop_jkt).toBeUndefined()
    })
  }

  it('files the new key under the session it was made for, though the storage key changed meanwhile', async () => {
    const { promise, resolve: discovered } = Promise.withResolvers<OpenIdConfiguration>()
    const openIdConfiguration = () => promise
    const config = { issuerPath: origin, clientId: 'c', allowInsecure: true }
    const oauth = createOAuth({ config, storageKey: 'site-a', functions: { openIdConfiguration } })
    oauth.setToken({ access_token: 'old', token_type: 'Bearer', refresh_token: 'r', ...lapsing })
    answer = () => Response.json({ access_token: 'new', token_type: 'DPoP', expires_in: 600 })
    const refreshing = oauth.checkToken()
    await Bun.sleep(0)
    oauth.setStorageKey('site-b')
    discovered({ issuer: origin, token_endpoint: `${origin}/token`, dpop_signing_alg_values_supported: ['ES256'] } as OpenIdConfiguration)
    await refreshing
    expect(await dpopKeys.listByStorageKey('site-a')).toHaveLength(1)
    expect(await dpopKeys.listByStorageKey('site-b')).toHaveLength(0)
  })

  it('does not write a lost key over a sign-in another tab finished meanwhile', async () => {
    const oauth = instance()
    oauth.setToken({ access_token: 'old', token_type: 'DPoP', refresh_token: 'r', dpop_jkt: 'gone', ...lapsing })
    const find = spyOn(dpopKeys, 'find').mockImplementationOnce(async () => {
      local.setItem('token', JSON.stringify({ access_token: 'theirs', token_type: 'Bearer', expiresAt: Date.now() + 600_000 }))
      return undefined
    })
    try {
      await oauth.checkToken()
      expect(oauth.token()).toMatchObject({ access_token: 'theirs' })
    } finally {
      find.mockRestore()
    }
  })
})

describe('a key store that fails, as opposed to one without the key', () => {
  let find: ReturnType<typeof spyOn<typeof dpopKeys, 'find'>> | undefined
  afterEach(() => {
    find?.mockRestore()
    Object.defineProperty(globalThis, 'indexedDB', { value: working, configurable: true, writable: true })
  })
  const working = globalThis.indexedDB

  /** The session as a reload finds it: stored, its key not read yet. */
  const reloaded = async (over: OAuthToken = {}) => {
    await boundSession(instance(), over)
    return instance()
  }

  it('fails the call and keeps the session', async () => {
    const oauth = await reloaded()
    find = spyOn(dpopKeys, 'find').mockRejectedValueOnce(new Error('connection lost'))
    await expect(oauth.fetch(`${origin}/api`)).rejects.toThrow('connection lost')
    expect(oauth.isAuthorized()).toBe(true)
    expect((await oauth.fetch(`${origin}/api`)).status).toBe(200)
  })

  it('leaves an expired session to be refreshed later', async () => {
    find = spyOn(dpopKeys, 'find').mockRejectedValue(new Error('connection lost'))
    const oauth = await reloaded({ expiresAt: Date.now() - 10_000 })
    await oauth.checkToken()
    await expect(oauth.fetch(`${origin}/api`)).rejects.toThrow('connection lost')
    expect(seen).toHaveLength(0)
    expect(oauth.token()).toMatchObject({ access_token: 'at', refresh_token: 'r' })
  })

  it('ends a callback with a reason, not a rejection', async () => {
    const oauth = instance()
    const url = new URL((await login(oauth)) ?? '')
    find = spyOn(dpopKeys, 'find').mockRejectedValue(new Error('connection lost'))
    const reloadedPage = instance()
    await reloadedPage.oauthCallback(`${origin}/cb?code=c&state=${url.searchParams.get('state')}`)
    expect(reloadedPage.error()).toBe('temporarily_unavailable')
    expect(seen).toHaveLength(0)
  })

  it('is not waited on forever', async () => {
    Object.defineProperty(globalThis, 'indexedDB', { value: { open: () => ({}) }, configurable: true, writable: true })
    jest.useFakeTimers()
    try {
      const read = dpopKeys.find('any').then(
        () => 'answered',
        (error: Error) => error.message
      )
      jest.advanceTimersByTime(5_000)
      expect(await read).toBe('IndexedDB did not answer')
    } finally {
      jest.useRealTimers()
    }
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
      await dpopKeys.upsert({ jkt, storageKey, createdAt: Date.now() - HOUR, keys })
      return jkt
    }
    const orphanA = await old('site-a')
    const orphanB = await old('site-b')
    await login(a)
    await Bun.sleep(20)

    expect(await dpopKeys.find(orphanA)).toBeUndefined()
    expect(await dpopKeys.find(orphanB)).toBeDefined()
    expect(await dpopKeys.find(keyA)).toBeDefined()

    await a.logout()
    await Bun.sleep(20)
    expect(await dpopKeys.find(keyA)).toBeUndefined()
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
