import { beforeEach, describe, expect, setSystemTime, test } from 'bun:test'
import type { FullAdapter } from '@oidcraft/adapter'
import { ConfigurationError, generateKey, staticKeyStore } from '@oidcraft/adapter'
import { memoryAdapter } from '@oidcraft/adapter/memory'
import { randomString, sha256 } from '@oidcraft/core'
import { base64url, decodeProtectedHeader, exportJWK, generateKeyPair, SignJWT } from 'jose'
import { ASSERTION_TYPE } from '../clients/assertion'
import type { Client } from '../index'
import { createProvider, type Provider } from '../provider'
import { SESSION_COOKIE } from '../session/session'
import { browserOf, ISSUER, REDIRECT } from '../test-flow'

type KeyPair = { privateKey: CryptoKey; publicKey: CryptoKey }

let adapter: FullAdapter
let provider: Provider
let clientKey: KeyPair
let dpopKey: KeyPair
let verifier: string

const accounts = {
  async find(accountId: string) {
    return { accountId, claims: {} }
  },
  async claims() {
    return {}
  }
}

const fapiClient = async (over: Partial<Client> = {}): Promise<Client> => ({
  clientId: 'bank',
  redirectUris: [REDIRECT],
  grantTypes: ['authorization_code', 'refresh_token'],
  responseTypes: ['code'],
  scopes: ['openid', 'offline_access'],
  tokenEndpointAuthMethod: 'private_key_jwt',
  jwks: { keys: [{ ...(await exportJWK(clientKey.publicKey)), alg: 'ES256', use: 'sig' }] },
  createdAt: Date.now(),
  updatedAt: Date.now(),
  ...over
})

const build = (over: Record<string, unknown> = {}) =>
  createProvider({
    issuer: ISSUER,
    adapter,
    interactionUrl: `${ISSUER}/interaction`,
    features: { dpop: true, pushedAuthorizationRequests: true },
    ...over
  } as Parameters<typeof createProvider>[0])

beforeEach(async () => {
  const [es256, rs256] = await Promise.all([generateKey('ES256'), generateKey('RS256')])
  // RS256 first, so a token signed with anything else was chosen by the profile, not by the order.
  adapter = await memoryAdapter({ accounts, keys: staticKeyStore([rs256, es256]) })
  clientKey = await generateKeyPair('ES256', { extractable: true })
  dpopKey = await generateKeyPair('ES256', { extractable: true })
  verifier = randomString() + randomString()
  await adapter.clients.upsert?.(await fapiClient())
  provider = build({ profile: 'fapi2' })
})

const assertion = async (over: { aud?: string; iat?: number; nbf?: number; key?: KeyPair; alg?: string } = {}) => {
  const now = Math.floor(Date.now() / 1000)
  return new SignJWT({ jti: randomString(), ...(over.nbf !== undefined && { nbf: over.nbf }) })
    .setProtectedHeader({ alg: over.alg ?? 'ES256' })
    .setIssuer('bank')
    .setSubject('bank')
    .setAudience(over.aud ?? ISSUER)
    .setIssuedAt(over.iat ?? now)
    .setExpirationTime(now + 60)
    .sign((over.key ?? clientKey).privateKey)
}

const dpop = async (method: string, uri: string, key = dpopKey, iat = Math.floor(Date.now() / 1000)) =>
  new SignJWT({ jti: randomString(), htm: method, htu: uri })
    .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: await exportJWK(key.publicKey) })
    .setIssuedAt(iat)
    .sign(key.privateKey)

const post = (path: string, body: Record<string, string>, headers: Record<string, string> = {}) =>
  provider.handle(
    new Request(`${ISSUER}${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
      body: new URLSearchParams(body).toString()
    })
  )

const authenticated = async (body: Record<string, string>) => ({
  ...body,
  client_assertion_type: ASSERTION_TYPE,
  client_assertion: await assertion()
})

const authorizationParams = async () => ({
  client_id: 'bank',
  redirect_uri: REDIRECT,
  response_type: 'code',
  scope: 'openid offline_access',
  code_challenge: base64url.encode(await sha256(verifier)),
  code_challenge_method: 'S256'
})

const push = async (withDpop = true) => {
  const response = await post(
    '/request',
    await authenticated(await authorizationParams()),
    withDpop ? { dpop: await dpop('POST', `${ISSUER}/request`) } : {}
  )
  return (await response.json()) as { request_uri: string }
}

const codeFor = async (requestUri: string) => {
  let response = await provider.handle(
    new Request(`${ISSUER}/authorize?${new URLSearchParams({ client_id: 'bank', request_uri: requestUri })}`)
  )
  let cookie = ''
  for (let i = 0; i < 3; i++) {
    const location = new URL(response.headers.get('location') as string)
    if (!location.pathname.startsWith('/interaction/')) return location.searchParams.get('code') as string
    const id = location.pathname.split('/').pop() as string
    const view = await provider.interactions.find(id)
    const done = await provider.interactions.complete(
      id,
      view.kind === 'login' ? { login: { accountId: 'ada' } } : { consent: { scopes: view.scopes } },
      browserOf(response)
    )
    if (done.setCookie) cookie = `__Host-${SESSION_COOKIE}=${done.setCookie.split('=')[1]?.split(';')[0]}`
    response = await provider.handle(new Request(done.redirectTo, { headers: cookie ? { cookie } : {} }))
  }
  throw new Error('never reached the redirect')
}

const redeem = async (code: string, withDpop = true) =>
  post(
    '/token',
    await authenticated({ grant_type: 'authorization_code', code, redirect_uri: REDIRECT, code_verifier: verifier }),
    withDpop ? { dpop: await dpop('POST', `${ISSUER}/token`) } : {}
  )

const refresh = async (token: string, key = dpopKey) =>
  post('/token', await authenticated({ grant_type: 'refresh_token', refresh_token: token }), {
    dpop: await dpop('POST', `${ISSUER}/token`, key)
  })

describe('FR-C21: a provider under FAPI 2.0 refuses to start without what the profile needs', () => {
  test('pushed authorization requests', () => {
    expect(() => build({ profile: 'fapi2', features: { dpop: true } })).toThrow(/pushedAuthorizationRequests/)
  })

  test('a way to sender-constrain tokens', () => {
    expect(() => build({ profile: 'fapi2', features: { pushedAuthorizationRequests: true } })).toThrow(/sender-constrained/)
  })

  test('a client authentication method that is not a shared secret', () => {
    expect(() => build({ profile: 'fapi2', clientAuthMethods: ['client_secret_basic', 'none'] })).toThrow(ConfigurationError)
  })

  test('a profile it does not know', () => {
    expect(() => build({ profile: 'fapi1' })).toThrow(/profile fapi1/)
  })
})

describe('FR-C21: clients the profile does not allow', () => {
  test('the management API refuses a shared secret or an http redirect for a web client', async () => {
    const management = build().management.clients
    const base = { redirectUris: [REDIRECT], grantTypes: ['authorization_code'], responseTypes: ['code'], scopes: ['openid'] }
    await expect(
      management.create({ ...base, clientId: 'a', profile: 'fapi2', tokenEndpointAuthMethod: 'client_secret_basic' })
    ).rejects.toThrow(/client_secret_basic/)
    await expect(
      management.create({
        ...base,
        clientId: 'b',
        profile: 'fapi2',
        tokenEndpointAuthMethod: 'private_key_jwt',
        redirectUris: ['http://rp.example.com/cb']
      })
    ).rejects.toThrow(/http/)
    expect(await management.create({ ...base, clientId: 'c', tokenEndpointAuthMethod: 'client_secret_basic' })).toBeTruthy()
  })

  // §5.3.2.2: FR-C3's nonce exemption is the host vouching for a client; FAPI 2.0 takes no one's word for it.
  test('a client opted out of PKCE is refused', async () => {
    const management = build().management.clients
    const { clientId: _, ...compliant } = await fapiClient()
    await expect(management.create({ ...compliant, clientId: 'nopkce', profile: 'fapi2', requirePkce: false })).rejects.toThrow(/PKCE/)
  })

  test('a public client is refused at the authorization endpoint under a provider-wide profile', async () => {
    await adapter.clients.upsert?.({ ...(await fapiClient()), clientId: 'spa', tokenEndpointAuthMethod: 'none', jwks: undefined as never })
    const params = new URLSearchParams({ ...(await authorizationParams()), client_id: 'spa' })
    const response = await provider.handle(new Request(`${ISSUER}/authorize?${params}`))
    expect(response.status).toBe(401)
    expect((await response.json()).error).toBe('invalid_client')
  })

  test('an authorization request that was not pushed is refused', async () => {
    const response = await provider.handle(new Request(`${ISSUER}/authorize?${new URLSearchParams(await authorizationParams())}`))
    expect(response.status).toBe(400)
    expect((await response.json()).error_description).toContain('must push')
  })
})

describe('FR-C21: the flow under the profile', () => {
  test('PAR, a DPoP-bound code, and a sender-constrained token signed with a profile algorithm', async () => {
    const response = await redeem(await codeFor((await push()).request_uri))
    expect(response.status).toBe(200)
    const body = await response.json()
    expect(body.token_type).toBe('DPoP')
    expect(decodeProtectedHeader(body.id_token).alg).toBe('ES256')
  })

  test('a token request with neither a DPoP proof nor a certificate is refused', async () => {
    const code = await codeFor((await push(false)).request_uri)
    expect((await (await redeem(code, false)).json()).error_description).toContain('sender-constrained')
  })

  // FAPI 2.0 has the server support dpop_jkt, not require it: the suite's own happy flow sends none.
  test('a code the push did not bind to a key is still redeemed with DPoP', async () => {
    const code = await codeFor((await push(false)).request_uri)
    expect((await (await redeem(code)).json()).token_type).toBe('DPoP')
  })

  // RFC 9449 §5: a confidential client's refresh token is held to it by authentication, not to a key.
  test('a refresh may present a new DPoP key, and the new access token is bound to it', async () => {
    const issued = await (await redeem(await codeFor((await push()).request_uri))).json()
    const rotatedKey = await generateKeyPair('ES256', { extractable: true })
    const refreshed = await refresh(issued.refresh_token, rotatedKey)
    expect(refreshed.status).toBe(200)
    expect((await refreshed.json()).token_type).toBe('DPoP')
  })

  test('a DPoP proof issued up to ten seconds ahead is accepted', async () => {
    const pushed = await post('/request', await authenticated(await authorizationParams()), {
      dpop: await dpop('POST', `${ISSUER}/request`, dpopKey, Math.floor(Date.now() / 1000) + 8)
    })
    expect(pushed.status).toBe(201)
  })

  // FR-T3's one exception: the client keeps one refresh token, so a dropped response loses nothing.
  test('the refresh token does not rotate, and presenting it again is not a replay', async () => {
    const issued = await (await redeem(await codeFor((await push()).request_uri))).json()
    const first = await (await refresh(issued.refresh_token)).json()
    expect(first.refresh_token).toBe(issued.refresh_token)
    const second = await refresh(issued.refresh_token)
    expect(second.status).toBe(200)
    expect((await second.json()).access_token).not.toBe(first.access_token)
  })

  // FR-T3: not rotating is not a shorter life. Each use restarts the idle lifetime, within the family's.
  test('the refresh token that does not rotate still restarts its idle lifetime on use', async () => {
    provider = build({ profile: 'fapi2', ttl: { refreshToken: 100, refreshTokenFamily: 250 } })
    const start = Date.now()
    const issued = await (await redeem(await codeFor((await push()).request_uri))).json()
    try {
      setSystemTime(new Date(start + 80_000))
      expect((await refresh(issued.refresh_token)).status).toBe(200)
      setSystemTime(new Date(start + 160_000))
      expect((await refresh(issued.refresh_token)).status).toBe(200)
      setSystemTime(new Date(start + 240_000))
      expect((await refresh(issued.refresh_token)).status).toBe(200)
      // The family's absolute lifetime still ends it, however recently it was used.
      setSystemTime(new Date(start + 260_000))
      expect((await (await refresh(issued.refresh_token)).json()).error).toBe('invalid_grant')
    } finally {
      setSystemTime()
    }
  })
})

describe('FR-C21: client assertions under the profile', () => {
  const pushWith = async (clientAssertion: string) =>
    post('/request', { ...(await authorizationParams()), client_assertion_type: ASSERTION_TYPE, client_assertion: clientAssertion })

  test('the audience must be the issuer alone, not the token endpoint', async () => {
    expect((await pushWith(await assertion({ aud: `${ISSUER}/token` }))).status).toBe(401)
    expect((await pushWith(await assertion())).status).toBe(201)
  })

  test('an audience array is refused even when it holds the issuer alone', async () => {
    const now = Math.floor(Date.now() / 1000)
    const arrayAud = await new SignJWT({ jti: randomString() })
      .setProtectedHeader({ alg: 'ES256' })
      .setIssuer('bank')
      .setSubject('bank')
      .setAudience([ISSUER])
      .setIssuedAt(now)
      .setExpirationTime(now + 60)
      .sign(clientKey.privateKey)
    expect((await pushWith(arrayAud)).status).toBe(401)
  })

  // §5.3.2.1 bounds iat and nbf in the future only: an nbf in the past is any JWT's normal state.
  test('an iat or nbf up to ten seconds ahead is accepted, further is not, and an old nbf is fine', async () => {
    const now = Math.floor(Date.now() / 1000)
    expect((await pushWith(await assertion({ iat: now + 8 }))).status).toBe(201)
    expect((await pushWith(await assertion({ nbf: now + 8 }))).status).toBe(201)
    expect((await pushWith(await assertion({ nbf: now - 120 }))).status).toBe(201)
    expect((await pushWith(await assertion({ iat: now + 30 }))).status).toBe(401)
    expect((await pushWith(await assertion({ nbf: now + 30 }))).status).toBe(401)
  })

  test('an algorithm outside PS256, ES256 and EdDSA is refused', async () => {
    const es384 = await generateKeyPair('ES384', { extractable: true })
    await adapter.clients.upsert?.(
      await fapiClient({ jwks: { keys: [{ ...(await exportJWK(es384.publicKey)), alg: 'ES384', use: 'sig' }] } })
    )
    expect((await pushWith(await assertion({ key: es384, alg: 'ES384' }))).status).toBe(401)
  })

  // §5.4.1: an RSA key under 2048 bits. jose will not sign with one, so the assertion is put together by hand.
  test('an assertion from an RSA key under 2048 bits is refused', async () => {
    const pushedBy = async (modulusLength: number) => {
      const rsa = await crypto.subtle.generateKey(
        { name: 'RSA-PSS', modulusLength, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
        true,
        ['sign', 'verify']
      )
      await adapter.clients.upsert?.(
        await fapiClient({ jwks: { keys: [{ ...(await exportJWK(rsa.publicKey)), alg: 'PS256', use: 'sig' }] } })
      )
      const now = Math.floor(Date.now() / 1000)
      const part = (value: object) => base64url.encode(JSON.stringify(value))
      const input = `${part({ alg: 'PS256' })}.${part({ iss: 'bank', sub: 'bank', aud: ISSUER, jti: randomString(), iat: now, exp: now + 60 })}`
      const signature = await crypto.subtle.sign({ name: 'RSA-PSS', saltLength: 32 }, rsa.privateKey, new TextEncoder().encode(input))
      return (await pushWith(`${input}.${base64url.encode(new Uint8Array(signature))}`)).status
    }
    expect(await pushedBy(2048)).toBe(201)
    expect(await pushedBy(1024)).toBe(401)
  })

  // §5.3.2.2: a pushed request names its redirect_uri; here every authorization request does.
  test('a pushed request without redirect_uri is refused', async () => {
    const { redirect_uri: _, ...params } = await authorizationParams()
    const response = await post('/request', await authenticated(params), { dpop: await dpop('POST', `${ISSUER}/request`) })
    expect(response.status).toBe(400)
    expect((await response.json()).error_description).toContain('redirect_uri is required')
  })
})

describe('FR-C21: one client under the profile, the rest as before', () => {
  beforeEach(async () => {
    provider = build()
    await adapter.clients.upsert?.(await fapiClient({ profile: 'fapi2' }))
    await adapter.clients.upsert?.({
      ...(await fapiClient()),
      clientId: 'spa',
      tokenEndpointAuthMethod: 'none',
      jwks: undefined as never
    })
  })

  test('the FAPI client must push; a public client beside it need not', async () => {
    const fapi = await provider.handle(new Request(`${ISSUER}/authorize?${new URLSearchParams(await authorizationParams())}`))
    expect((await fapi.json()).error_description).toContain('must push')
    const spa = await provider.handle(
      new Request(`${ISSUER}/authorize?${new URLSearchParams({ ...(await authorizationParams()), client_id: 'spa' })}`)
    )
    expect(spa.status).toBe(303)
  })

  test('discovery does not narrow for a per-client profile', async () => {
    const metadata = await (await provider.handle(new Request(`${ISSUER}/.well-known/openid-configuration`))).json()
    expect(metadata.require_pushed_authorization_requests).toBe(false)
    expect(metadata.token_endpoint_auth_methods_supported).toContain('none')
  })
})

describe('FR-C21: discovery under a provider-wide profile', () => {
  test('advertises only what the profile accepts', async () => {
    const metadata = await (await provider.handle(new Request(`${ISSUER}/.well-known/openid-configuration`))).json()
    expect(metadata.require_pushed_authorization_requests).toBe(true)
    expect(metadata.token_endpoint_auth_methods_supported).toEqual(['private_key_jwt'])
    expect(metadata.id_token_signing_alg_values_supported).toEqual(['ES256'])
    expect(metadata.dpop_signing_alg_values_supported).toEqual(['PS256', 'ES256', 'EdDSA'])
  })
})

// FR-T1, FR-C21: DCR's RS256 default would make every registration that omits an algorithm fail the profile.
describe('dynamic registration under a provider-wide profile', () => {
  test('a client naming no ID token algorithm gets one the profile allows', async () => {
    const fapi = build({ profile: 'fapi2', features: { dpop: true, pushedAuthorizationRequests: true, dynamicRegistration: true } })
    const response = await fapi.handle(
      new Request(`${ISSUER}/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          redirect_uris: [REDIRECT],
          token_endpoint_auth_method: 'private_key_jwt',
          jwks: { keys: [{ ...(await exportJWK(clientKey.publicKey)), alg: 'ES256', use: 'sig' }] }
        })
      })
    )
    expect(response.status).toBe(201)
    expect((await response.json()).id_token_signed_response_alg).toBe('ES256')
  })
})

// NFR-S5: an assertion that still verifies is still remembered — under FAPI that is up to 10 s past its exp.
test('a client assertion a few seconds past its exp is not accepted twice', async () => {
  const now = Math.floor(Date.now() / 1000)
  const expired = await new SignJWT({ jti: randomString() })
    .setProtectedHeader({ alg: 'ES256' })
    .setIssuer('bank')
    .setSubject('bank')
    .setAudience(ISSUER)
    .setIssuedAt(now - 30)
    .setExpirationTime(now - 7)
    .sign(clientKey.privateKey)
  const present = async () =>
    (await post('/token', { grant_type: 'client_credentials', client_assertion_type: ASSERTION_TYPE, client_assertion: expired })).json()
  const first = await present()
  expect(first.error_description ?? '').not.toContain('already been used')
  expect((await present()).error_description).toContain('already been used')
})

// An RFC 7592 update of a client the operator put under the profile names the profile's algorithm, as registration does.
test('updating a per-client FAPI registration without an ID token algorithm keeps one the profile allows', async () => {
  const open = build({ features: { dpop: true, pushedAuthorizationRequests: true, dynamicRegistration: true } })
  const metadata = {
    redirect_uris: [REDIRECT],
    token_endpoint_auth_method: 'private_key_jwt',
    id_token_signed_response_alg: 'ES256',
    jwks: { keys: [{ ...(await exportJWK(clientKey.publicKey)), alg: 'ES256', use: 'sig' }] }
  }
  const json = (method: string, url: string, body: unknown, token?: string) =>
    open.handle(
      new Request(url, {
        method,
        headers: { 'content-type': 'application/json', ...(token && { authorization: `Bearer ${token}` }) },
        body: JSON.stringify(body)
      })
    )
  const registered = await (await json('POST', `${ISSUER}/register`, metadata)).json()
  const stored = (await adapter.clients.find(registered.client_id)) as Client
  await adapter.clients.upsert?.({ ...stored, profile: 'fapi2' })
  const { id_token_signed_response_alg: _omitted, ...withoutAlg } = metadata
  const updated = await json(
    'PUT',
    registered.registration_client_uri,
    { ...withoutAlg, client_id: registered.client_id },
    registered.registration_access_token
  )
  expect(updated.status).toBe(200)
  expect((await updated.json()).id_token_signed_response_alg).toBe('ES256')
})
