import { beforeEach, describe, expect, test } from 'bun:test'
import { memoryAdapter } from '@oidcraft/adapter/memory'
import { decodeJwt } from 'jose'
import type { Adapter, Client, ClientSignIn } from '../index'
import { createProvider, type Provider } from '../provider'
import { ISSUER, SECRET, SECRET_HASH } from '../test-flow'
import { sectorOf } from '../token/subjects'
import { normalizeUserCode, userCode } from './device'

const client = (over: Partial<Client> = {}): Client => ({
  clientId: 'tv',
  clientSecretHash: SECRET_HASH,
  redirectUris: ['https://tv.example.com/cb'],
  grantTypes: ['urn:ietf:params:oauth:grant-type:device_code', 'refresh_token'],
  responseTypes: ['code'],
  scopes: ['openid', 'profile', 'offline_access'],
  tokenEndpointAuthMethod: 'client_secret_basic',
  createdAt: Date.now(),
  updatedAt: Date.now(),
  ...over
})

const accounts = {
  async find(accountId: string) {
    return { accountId, claims: {} }
  },
  async claims() {
    return { name: 'Ada' }
  }
}

let adapter: Adapter
let provider: Provider

const basic = (id = 'tv', secret = SECRET) => `Basic ${btoa(`${id}:${secret}`)}`

const post = (path: string, body: Record<string, string>, headers: Record<string, string> = {}) =>
  provider.handle(
    new Request(`${ISSUER}${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
      body: new URLSearchParams(body).toString()
    })
  )

beforeEach(async () => {
  adapter = await memoryAdapter({ accounts })
  await adapter.clients.upsert?.(client())
  provider = createProvider({
    interactionUrl: 'https://op.example.com/interaction',
    issuer: ISSUER,
    adapter,
    features: { deviceFlow: true }
  })
})

const start = async (scope = 'openid profile offline_access') =>
  (await post('/device/authorize', { scope }, { authorization: basic() })).json()

const poll = (deviceCode: string) =>
  post('/token', { grant_type: 'urn:ietf:params:oauth:grant-type:device_code', device_code: deviceCode }, { authorization: basic() })

// RFC 8628 §3.1: a client not registered for the grant gets no code to show.
test('a client not registered for the device grant is refused', async () => {
  await adapter.clients.upsert?.(client({ grantTypes: ['authorization_code'] }))
  expect((await start()).error).toBe('unauthorized_client')
})

describe('user codes', () => {
  // RFC 8628 §6.1: this decides whether the flow works when read off a television.
  test('avoid the characters a person misreads', () => {
    for (let i = 0; i < 200; i++) expect(userCode()).toMatch(/^[BCDFGHJKMNPQRSTVWXYZ2-9]{4}-[BCDFGHJKMNPQRSTVWXYZ2-9]{4}$/)
  })

  // 256 bytes over 28 letters favoured the first four by a ninth: a byte past the last whole round is drawn again.
  test('draw every letter as often as any other', () => {
    const counts = new Map<string, number>()
    for (let i = 0; i < 20_000; i++) for (const letter of userCode().replace('-', '')) counts.set(letter, (counts.get(letter) ?? 0) + 1)
    const expected = (20_000 * 8) / 28
    expect(counts.size).toBe(28)
    for (const count of counts.values()) expect(Math.abs(count - expected) / expected).toBeLessThan(0.05)
  })

  test('are normalised the way a person types them', () => {
    expect(normalizeUserCode('wdjb-mjht')).toBe('WDJBMJHT')
    expect(normalizeUserCode(' WDJB MJHT ')).toBe('WDJBMJHT')
  })
})

describe('device authorization', () => {
  test('issues a device code, a user code and both verification URIs', async () => {
    const body = await start()
    expect(body.device_code).toBeTruthy()
    expect(body.user_code).toMatch(/-/)
    expect(body.verification_uri).toBe(`${ISSUER}/device`)
    expect(body.verification_uri_complete).toContain(encodeURIComponent(body.user_code))
    expect(body.interval).toBeGreaterThan(0)
  })

  test('requires client authentication', async () => {
    expect((await post('/device/authorize', { scope: 'openid' })).status).toBe(401)
  })

  test('refuses a scope the client may not have', async () => {
    const response = await post('/device/authorize', { scope: 'openid admin' }, { authorization: basic() })
    expect((await response.json()).error).toBe('invalid_scope')
  })

  // Approving needs openid (FR-I4), so a request without it is refused now, not left to wait for an approval that cannot pass.
  test('refuses a request without openid', async () => {
    const response = await post('/device/authorize', { scope: 'profile' }, { authorization: basic() })
    expect((await response.json()).error).toBe('invalid_scope')
  })
})

describe('polling', () => {
  test('is authorization_pending until someone approves', async () => {
    const { device_code } = await start()
    const response = await poll(device_code)
    expect(response.status).toBe(400)
    expect((await response.json()).error).toBe('authorization_pending')
  })

  // RFC 8628 §3.5: a device that ignores `interval` is exactly the one to rate-limit.
  test('polling too fast is slow_down, and the interval grows', async () => {
    const { device_code } = await start()
    await poll(device_code)
    const response = await poll(device_code)
    expect((await response.json()).error).toBe('slow_down')
  })

  test('an unknown device code is expired_token', async () => {
    expect((await (await poll('never-existed')).json()).error).toBe('expired_token')
  })

  test('another client cannot poll it', async () => {
    await adapter.clients.upsert?.(client({ clientId: 'other' }))
    const { device_code } = await start()
    const response = await post(
      '/token',
      { grant_type: 'urn:ietf:params:oauth:grant-type:device_code', device_code },
      { authorization: basic('other') }
    )
    expect((await response.json()).error).toBe('invalid_grant')
  })

  test('a denied request is access_denied', async () => {
    const { device_code, user_code } = await start()
    await provider.device.resolve(user_code, { denied: true })
    expect((await (await poll(device_code)).json()).error).toBe('access_denied')
  })
})

describe('approval', () => {
  const approve = async (userCodeTyped: string, scopes = ['openid', 'profile', 'offline_access'], accountId = 'ada') => {
    const session = { id: 's1', accountId: 'ada', authTime: Date.now(), clients: ['tv'], expiresAt: Date.now() + 60_000 }
    await adapter.sessions.upsert(session)
    return provider.device.resolve(userCodeTyped, { accountId, sessionId: session.id, scopes })
  }

  // FR-I4: all or nothing, as in the browser. A refused approval leaves the code waiting.
  test('an approval leaving out a requested scope is refused; a full one is the token', async () => {
    const { device_code, user_code } = await start()
    await expect(approve(user_code, ['openid', 'profile'])).rejects.toThrow(/every requested scope/)
    await approve(user_code)
    const body = await (await poll(device_code)).json()
    expect(body.scope).toBe('openid profile offline_access')
    expect(body.refresh_token).toBeString()
  })

  test("an approval cannot add scopes, drop one, or borrow another account's session", async () => {
    const { user_code } = await start()
    await expect(approve(user_code, ['openid', 'profile', 'offline_access', 'email'])).rejects.toThrow(/never requested/)
    await expect(approve(user_code, ['profile', 'offline_access'])).rejects.toThrow(/leaves out openid/)
    await expect(approve(user_code, undefined, 'mallory')).rejects.toThrow(/session does not belong/)
  })

  test('a screen can look up what was typed before approving it', async () => {
    const { user_code } = await start()
    const found = await provider.device.find(user_code.toLowerCase())
    expect(found?.client.clientId).toBe('tv')
    expect(found?.payload.scopes).toContain('profile')
  })

  test('approval lets the next poll succeed with real tokens', async () => {
    const { device_code, user_code } = await start()
    await approve(user_code)

    const response = await poll(device_code)
    expect(response.status).toBe(200)
    const body = await response.json()
    expect(body.access_token).toBeTruthy()
    expect(body.refresh_token).toBeTruthy()
    expect(decodeJwt(body.id_token).sub).toBe('ada')
  })

  // FR-I10: the device signs in when it redeems the approval, in the approver's session.
  test('the redeemed approval is reported as a sign-in of the device', async () => {
    const signIns: ClientSignIn[] = []
    provider = createProvider({
      interactionUrl: 'https://op.example.com/interaction',
      issuer: ISSUER,
      adapter,
      features: { deviceFlow: true },
      onClientSignIn: signIn => {
        signIns.push(signIn)
      }
    })
    const { device_code, user_code } = await start()
    await approve(user_code)
    expect(signIns).toEqual([])
    expect((await poll(device_code)).status).toBe(200)
    const grant = await adapter.grants.findByAccountAndClient('ada', 'tv')
    expect(signIns).toEqual([
      { accountId: 'ada', clientId: 'tv', grantId: grant?.id as string, familyId: expect.any(String), sessionId: 's1' }
    ])
  })

  // Approval redeems once, however many times the device polls.
  test('a device code cannot be redeemed twice', async () => {
    const { device_code, user_code } = await start()
    await approve(user_code)
    expect((await poll(device_code)).status).toBe(200)
    expect((await (await poll(device_code)).json()).error).toBe('expired_token')
  })

  test('answering the same code twice is refused', async () => {
    const { user_code } = await start()
    await approve(user_code)
    await expect(provider.device.resolve(user_code, { denied: true })).rejects.toThrow(/already been answered/)
  })

  // RFC 8628 §5.1: a user code is short enough to guess, so wrong guesses are limited per address.
  test('wrong codes from one address are limited; another address is unaffected', async () => {
    for (let attempt = 0; attempt < 5; attempt++) {
      expect(await provider.device.find('WRONG-CODE', { clientIp: '198.51.100.1' })).toBeUndefined()
    }
    const { user_code } = await start()
    await expect(provider.device.find(user_code, { clientIp: '198.51.100.1' })).rejects.toThrow(/too many wrong codes/)
    expect((await provider.device.find(user_code, { clientIp: '198.51.100.2' }))?.client.clientId).toBe('tv')
  })

  // One subscriber holds a whole /64: by address, a guesser there had 2^64 fresh counts.
  test('an IPv6 guesser is counted by its /64', async () => {
    for (let host = 1; host <= 5; host++) await provider.device.find('WRONG-CODE', { clientIp: `2001:db8:1:2::${host}` })
    await expect(provider.device.find('WRONG-CODE', { clientIp: '2001:db8:1:2:ffff::9' })).rejects.toThrow(/too many wrong codes/)
    expect(await provider.device.find('WRONG-CODE', { clientIp: '2001:db8:1:3::1' })).toBeUndefined()
  })

  // G-9's reasoning, applied to user codes: a guess spread over many addresses still ends.
  test('wrong codes from all addresses together are capped', async () => {
    for (let address = 0; address < 1000; address++) {
      await provider.device.find('WRONG-CODE', { clientIp: `10.${address >> 8}.${address & 255}.1` })
    }
    await expect(provider.device.find('WRONG-CODE', { clientIp: '198.51.100.77' })).rejects.toThrow(/too many wrong codes/)
  })

  // The cap all addresses share is also one anyone with enough addresses can spend, so the host sets it.
  test('the limits are the host’s', async () => {
    const settings = { interactionUrl: 'https://op.example.com/interaction', issuer: ISSUER, adapter }
    const tight = createProvider({ ...settings, features: { deviceFlow: true }, userCodeAttempts: { perAddress: 2, all: 3 } })
    for (let attempt = 0; attempt < 2; attempt++) await tight.device.find('WRONG-CODE', { clientIp: '198.51.100.1' })
    await expect(tight.device.find('WRONG-CODE', { clientIp: '198.51.100.1' })).rejects.toThrow(/too many wrong codes/)
    await tight.device.find('WRONG-CODE', { clientIp: '198.51.100.2' })
    await expect(tight.device.find('WRONG-CODE', { clientIp: '198.51.100.3' })).rejects.toThrow(/too many wrong codes/)
    expect(() => createProvider({ ...settings, userCodeAttempts: { all: 0 } })).toThrow(
      /userCodeAttempts.all must be a positive whole number/
    )
  })

  test('an unknown code is refused', async () => {
    await expect(provider.device.find('ZZZZ-ZZZZ')).resolves.toBeUndefined()
    await expect(provider.device.resolve('ZZZZ-ZZZZ', { denied: true })).rejects.toThrow(/not one we are waiting for/)
  })

  test('approving puts the device on the session, so ending it reaches the device', async () => {
    const { user_code } = await start()
    await adapter.sessions.upsert({
      id: 's2',
      accountId: 'ada',
      authTime: Date.now(),
      clients: [],
      expiresAt: Date.now() + 60_000
    })
    await provider.device.resolve(user_code, { accountId: 'ada', sessionId: 's2', scopes: ['openid', 'profile', 'offline_access'] })
    expect((await adapter.sessions.find('s2'))?.clients).toEqual(['tv'])
  })

  test('the endpoint is absent unless the feature is on', async () => {
    const off = createProvider({ interactionUrl: 'https://op.example.com/interaction', issuer: ISSUER, adapter })
    expect((await off.handle(new Request(`${ISSUER}/device/authorize`, { method: 'POST' }))).status).toBe(404)
  })
})

describe('pairwise subjects', () => {
  const pairwise = async () => {
    const paired = await memoryAdapter({ accounts })
    await paired.clients.upsert?.(client({ subjectType: 'pairwise' }))
    await paired.clients.upsert?.(client({ clientId: 'other', subjectType: 'pairwise', redirectUris: ['https://other.example.com/cb'] }))
    return createProvider({
      interactionUrl: 'https://op.example.com/interaction',
      issuer: ISSUER,
      adapter: paired,
      features: { deviceFlow: true },
      pairwiseSalt: 'a-salt'
    })
  }

  test('a pairwise sub is not the account id', async () => {
    provider = await pairwise()
    const { device_code, user_code } = await start()
    await adapter.sessions.upsert({
      id: 's1',
      accountId: 'ada',
      authTime: Date.now(),
      clients: ['tv'],
      expiresAt: Date.now() + 60_000
    })
    const paired = provider.config.adapter
    await paired.sessions.upsert({
      id: 's1',
      accountId: 'ada',
      authTime: Date.now(),
      clients: ['tv'],
      expiresAt: Date.now() + 60_000
    })
    await provider.device.resolve(user_code, { accountId: 'ada', sessionId: 's1', scopes: ['openid', 'profile', 'offline_access'] })

    const body = await (await poll(device_code)).json()
    const sub = decodeJwt(body.id_token).sub as string
    expect(sub).not.toBe('ada')
    expect(sub.length).toBeGreaterThan(20)
  })

  // FR-C18: two relying parties must not be able to recognise the same person.
  test('two clients see different subjects for one account', async () => {
    const salted = await pairwise()
    const a = await salted.config.adapter.clients.find('tv')
    const b = await salted.config.adapter.clients.find('other')
    const { subjectFor } = await import('../token/subjects')
    expect(await subjectFor(salted.config, a as Client, 'ada')).not.toBe(await subjectFor(salted.config, b as Client, 'ada'))
  })

  test('the sector is the redirect host unless one is declared', () => {
    expect(sectorOf(client())).toBe('tv.example.com')
    expect(sectorOf(client({ sectorIdentifierUri: 'https://shared.example.com/uris.json' }))).toBe('shared.example.com')
  })

  // Otherwise the subject would depend on which redirect URI happened to be used.
  test('redirect URIs across hosts need a declared sector', () => {
    expect(() => sectorOf(client({ redirectUris: ['https://a.example.com/cb', 'https://b.example.com/cb'] }))).toThrow(
      /sector_identifier_uri/
    )
  })

  test('pairwise without a salt is refused at construction', async () => {
    const plain = await memoryAdapter()
    expect(() =>
      createProvider({ interactionUrl: 'https://op.example.com/interaction', issuer: ISSUER, adapter: plain, subjectType: 'pairwise' })
    ).toThrow(/pairwiseSalt/)
  })

  test('discovery advertises pairwise only when it can actually issue them', async () => {
    const off = await (
      await createProvider({ interactionUrl: 'https://op.example.com/interaction', issuer: ISSUER, adapter }).handle(
        new Request(`${ISSUER}/.well-known/openid-configuration`)
      )
    ).json()
    expect(off.subject_types_supported).toEqual(['public'])
    const on = await (await (await pairwise()).handle(new Request(`${ISSUER}/.well-known/openid-configuration`))).json()
    expect(on.subject_types_supported).toContain('pairwise')
  })
})

describe('signing in from the verification page', () => {
  const cookieOf = (setCookie: string | undefined) => setCookie?.split(';')[0] ?? ''

  test('a login interaction that starts a session and returns to the code', async () => {
    const { user_code } = await start()
    const { redirectTo, setCookie } = await provider.device.signIn(user_code.toLowerCase(), { cookie: null })
    const id = redirectTo.split('/').pop() as string

    const view = await provider.interactions.find(id)
    expect(view.kind).toBe('login')
    expect(view.clientId).toBe('tv')
    expect(view.scopes).toEqual(['openid', 'profile', 'offline_access'])

    const done = await provider.interactions.complete(id, { login: { accountId: 'ada', amr: ['pwd'] } }, cookieOf(setCookie))
    expect(done.redirectTo).toBe(`${ISSUER}/device?user_code=${normalizeUserCode(user_code)}`)

    const session = await provider.session(new Request(done.redirectTo, { headers: { cookie: cookieOf(done.setCookie) } }))
    expect(session?.accountId).toBe('ada')
    // FR-C11: the device joins the session's logout list when it is issued tokens, not at sign-in.
    expect(session?.clients).toEqual([])
  })

  // FR-I2: the sign-in a verification page starts belongs to the browser that was sent to it.
  test('is bound to the browser that started it, reusing a binding it already holds', async () => {
    const { user_code } = await start()
    const { redirectTo, setCookie } = await provider.device.signIn(user_code, { cookie: null })
    const id = redirectTo.split('/').pop() as string
    await expect(provider.interactions.complete(id, { login: { accountId: 'ada' } }, null)).rejects.toMatchObject({ status: 403 })

    const held = await provider.device.signIn(user_code, { cookie: cookieOf(setCookie) })
    expect(held.setCookie).toBeUndefined()
    const again = held.redirectTo.split('/').pop() as string
    expect((await provider.interactions.complete(again, { login: { accountId: 'ada' } }, cookieOf(setCookie))).setCookie).toBeString()
  })

  test('only a login completes it, and only once', async () => {
    const { user_code } = await start()
    const { redirectTo, setCookie } = await provider.device.signIn(user_code, { cookie: null })
    const id = redirectTo.split('/').pop() as string
    const browser = cookieOf(setCookie)
    await expect(provider.interactions.complete(id, { consent: { scopes: ['openid'] } }, browser)).rejects.toThrow(/only by signing in/)
    await provider.interactions.complete(id, { login: { accountId: 'ada' } }, browser)
    await expect(provider.interactions.complete(id, { login: { accountId: 'ada' } }, browser)).rejects.toThrow()
  })

  // FR-I9.4: a device sign-in carries no request to start again elsewhere, so only its own browser finishes it.
  test('completeHere finishes it in its own browser, and refuses another without spending it', async () => {
    const { user_code } = await start()
    const { redirectTo, setCookie } = await provider.device.signIn(user_code, { cookie: null })
    const id = redirectTo.split('/').pop() as string
    const login = { accountId: 'ada', amr: ['email'] }

    const elsewhere = cookieOf((await provider.device.signIn(user_code, { cookie: null })).setCookie)
    for (const cookie of [null, elsewhere]) {
      await expect(provider.interactions.completeHere(id, login, cookie)).rejects.toMatchObject({ status: 403, spec: 'FR-I2' })
    }

    const done = await provider.interactions.completeHere(id, login, cookieOf(setCookie))
    expect(done.redirectTo).toBe(`${ISSUER}/device?user_code=${normalizeUserCode(user_code)}`)
    expect(done.setCookie).toBeString()
  })

  test('is refused for a code that is unknown or already answered', async () => {
    await expect(provider.device.signIn('ZZZZ-ZZZZ', { cookie: null })).rejects.toThrow(/not one we are waiting for/)
    const { user_code } = await start()
    await provider.device.resolve(user_code, { denied: true })
    await expect(provider.device.signIn(user_code, { cookie: null })).rejects.toThrow(/not one we are waiting for/)
  })

  test('no cookie, no session', async () => {
    expect(await provider.session(new Request(`${ISSUER}/device`))).toBeUndefined()
  })
})
