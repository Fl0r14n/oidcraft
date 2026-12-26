/// <reference types="bun" />
import { afterAll, describe, expect, test } from 'bun:test'
import { hashClientSecret } from '@oidcraft/adapter'
import { memoryAdapter } from '@oidcraft/adapter/memory'
import { decodeJwt, exportJWK, generateKeyPair, SignJWT } from 'jose'
import { createProvider } from '../provider'
import { browserOf } from '../test-flow'
import { createBroker } from './broker'
import { linkIdentity } from './link'

/**
 * The upstream is a second oidcraft instance (ARCHITECTURE.md §10). Brokering to ourselves
 * exercises both legs for real — discovery, PKCE, the code exchange, the ID token — without
 * depending on Google being up.
 */
const upstreamAdapter = await memoryAdapter({
  accounts: {
    async find(accountId) {
      return { accountId, claims: {} }
    },
    async claims(accountId, scopes) {
      return scopes.includes('email') ? { email: `${accountId}@upstream.test`, email_verified: true, name: accountId } : {}
    }
  }
})

// Set to make the upstream's UserInfo answer for someone other than the ID token's subject.
let tamperUserInfo = false
// Set to make the upstream's ID token carry no auth_time, as an upstream may: re-signed with a key its JWKS also publishes.
let withoutAuthTime = false
const reSigning = await generateKeyPair('ES256', { extractable: true })
const reSigningJwk = { ...(await exportJWK(reSigning.publicKey)), kid: 'no-auth-time', alg: 'ES256', use: 'sig' }
const server = Bun.serve({
  port: 0,
  fetch: async request => {
    const response = await upstream.handle(request)
    const path = new URL(request.url).pathname
    if (withoutAuthTime && path === '/jwks') {
      const jwks = (await response.json()) as { keys: unknown[] }
      return Response.json({ keys: [...jwks.keys, reSigningJwk] })
    }
    if (withoutAuthTime && path === '/token') {
      const tokens = (await response.json()) as { id_token: string }
      const { auth_time: _, ...claims } = decodeJwt(tokens.id_token)
      const id_token = await new SignJWT(claims).setProtectedHeader({ alg: 'ES256', kid: 'no-auth-time' }).sign(reSigning.privateKey)
      return Response.json({ ...tokens, id_token })
    }
    if (!tamperUserInfo || path !== '/userinfo') return response
    return Response.json({ ...(await response.json()), sub: 'mallory', email: 'mallory@evil.test' })
  }
})
const ISSUER = `http://127.0.0.1:${server.port}`
const CALLBACK = 'http://127.0.0.1:9999/federation/callback'
const LOGGED_OUT = 'http://127.0.0.1:9999/federation/logged-out'

const upstream = createProvider({ issuer: ISSUER, adapter: upstreamAdapter, interactionUrl: `${ISSUER}/interaction` })

await upstreamAdapter.clients.upsert?.({
  clientId: 'broker',
  clientSecretHash: await hashClientSecret('a-long-enough-upstream-secret'),
  redirectUris: [CALLBACK],
  postLogoutRedirectUris: [LOGGED_OUT],
  grantTypes: ['authorization_code'],
  responseTypes: ['code'],
  scopes: ['openid', 'email', 'profile'],
  // @oidcraft/core sends client_id/client_secret in the body unless `tokenEndpointAuthMethod` says otherwise,
  // and the core enforces the method a client registered, so the two have to agree.
  tokenEndpointAuthMethod: 'client_secret_post',
  createdAt: Date.now(),
  updatedAt: Date.now()
})

afterAll(() => server.stop(true))

const downstream = await memoryAdapter()
const broker = createBroker({
  adapter: downstream,
  callbackUri: CALLBACK,
  allowInsecure: true,
  providers: [
    { id: 'self', issuer: ISSUER, clientId: 'broker', clientSecret: 'a-long-enough-upstream-secret', scopes: ['openid', 'email'] }
  ]
})

/** The upstream session cookie the last sign-in left in the browser. */
let upstreamCookie = ''

/**
 * Drives whatever the upstream asks for, rather than assuming a fixed number of legs: consent is
 * remembered (FR-I4), so a second sign-in for the same account and client skips it entirely.
 */
const authenticateUpstream = async (authorizationUrl: string) => {
  let response = await upstream.handle(new Request(authorizationUrl))
  let cookie = ''

  for (let leg = 0; leg < 4; leg++) {
    const location = new URL(response.headers.get('location') as string)
    if (!location.pathname.startsWith('/interaction/')) {
      upstreamCookie = cookie
      return location
    }

    const id = location.pathname.split('/').pop() as string
    const view = await upstream.interactions.find(id)
    const outcome = view.kind === 'login' ? { login: { accountId: 'ada' } } : { consent: { scopes: view.scopes } }

    const completed = await upstream.interactions.complete(id, outcome, browserOf(response))
    if (completed.setCookie) cookie = completed.setCookie.split(';')[0] as string
    response = await upstream.handle(new Request(completed.redirectTo, { headers: cookie ? { cookie } : {} }))
  }
  throw new Error('the upstream kept asking for interactions')
}

/** What a browser sends back: the name and value of the cookie, without its attributes. */
const cookieOf = (setCookie: string) => setCookie.split(';')[0] as string

describe('brokering to a live upstream', () => {
  test('completes both legs and yields a mapped identity', async () => {
    const { url, setCookie } = await broker.start('downstream-interaction-1', 'self')
    expect(url).toStartWith(`${ISSUER}/authorize`)
    expect(new URL(url).searchParams.get('code_challenge_method')).toBe('S256')

    const callback = await authenticateUpstream(url)
    const { interactionId, identity } = await broker.complete(callback, cookieOf(setCookie))

    // FR-F3: the handoff is what makes this a resume of one downstream request.
    expect(interactionId).toBe('downstream-interaction-1')
    expect(identity.upstream).toBe('self')
    expect(identity.subject).toBe('ada')
    // FR-F7: mapped, not passed through wholesale.
    expect(identity.email).toBe('ada@upstream.test')
    expect(identity.claims).not.toHaveProperty('sub')
    expect(identity.claims).not.toHaveProperty('iss')
    // FR-F6: provenance from the upstream.
    expect(identity.authTime).toBeNumber()
    // FR-F10: not retained unless the provider opted in.
    expect(identity.upstreamTokens).toBeUndefined()
  })

  // OIDC Core §5.3.4: a UserInfo response for another subject must not be used.
  test('UserInfo answering for a different subject is ignored', async () => {
    tamperUserInfo = true
    try {
      const { url, setCookie } = await broker.start('downstream-interaction-tampered', 'self')
      const { identity } = await broker.complete(await authenticateUpstream(url), cookieOf(setCookie))
      expect(identity.subject).toBe('ada')
      expect(identity.email).toBeUndefined()
    } finally {
      tamperUserInfo = false
    }
  })

  test('the handoff is single-use, so a replayed callback is refused', async () => {
    const { url, setCookie } = await broker.start('downstream-interaction-2', 'self')
    const callback = await authenticateUpstream(url)
    await broker.complete(callback, cookieOf(setCookie))
    await expect(broker.complete(callback, cookieOf(setCookie))).rejects.toThrow(/did not start here/)
  })

  // FR-F3: login CSRF — the attacker's callback URL, opened in the victim's browser.
  test('a callback completed without the cookie of the browser that started it is refused', async () => {
    const { url, setCookie } = await broker.start('downstream-interaction-csrf', 'self')
    const callback = await authenticateUpstream(url)
    await expect(broker.complete(callback, undefined)).rejects.toThrow(/did not start in this browser/)
    await expect(broker.complete(callback, `${cookieOf(setCookie).split('=')[0]}=someone-elses`)).rejects.toThrow(/this browser/)
    // Refusing it did not spend it: the browser that did start it can still finish.
    const { interactionId, setCookie: cleared } = await broker.complete(callback, cookieOf(setCookie))
    expect(interactionId).toBe('downstream-interaction-csrf')
    expect(cleared).toContain('Max-Age=0')
  })

  test('two sign-ins in one browser keep separate bindings', async () => {
    const first = await broker.start('downstream-interaction-tab-1', 'self')
    const second = await broker.start('downstream-interaction-tab-2', 'self')
    const jar = `${cookieOf(first.setCookie)}; ${cookieOf(second.setCookie)}`
    expect((await broker.complete(await authenticateUpstream(second.url), jar)).interactionId).toBe('downstream-interaction-tab-2')
    expect((await broker.complete(await authenticateUpstream(first.url), jar)).interactionId).toBe('downstream-interaction-tab-1')
  })

  test('the binding cookie is HttpOnly, Lax and scoped to the callback', async () => {
    const { setCookie } = await broker.start('downstream-interaction-flags', 'self')
    expect(setCookie).toContain('HttpOnly')
    expect(setCookie).toContain('SameSite=Lax')
    expect(setCookie).toContain(`Path=${new URL(CALLBACK).pathname}`)
  })

  test('over https the binding cookie is __Host-, so a sibling subdomain cannot plant one', async () => {
    const secure = createBroker({
      adapter: downstream,
      callbackUri: 'https://op.example.test/federation/callback',
      allowInsecure: true,
      providers: [{ id: 'self', issuer: ISSUER, clientId: 'broker', clientSecret: 'a-long-enough-upstream-secret', scopes: ['openid'] }]
    })
    const { url, setCookie } = await secure.start('downstream-interaction-host', 'self')
    expect(setCookie).toStartWith('__Host-oidcraft.fed.')
    expect(setCookie).toContain('Path=/;')
    expect(setCookie).toContain('Secure')
    expect(setCookie).not.toContain('Domain')
    const state = new URL(url).searchParams.get('state') as string
    const callback = new URL(`https://op.example.test/federation/callback?code=whatever&state=${state}`)
    const planted = `oidcraft.fed.${state}=${cookieOf(setCookie).split('=')[1]}`
    await expect(secure.complete(callback, planted)).rejects.toThrow(/did not start in this browser/)
  })

  test('a callback whose state was never issued is refused', async () => {
    const forged = new URL(`${CALLBACK}?code=whatever&state=never-issued`)
    await expect(broker.complete(forged, undefined)).rejects.toThrow(/did not start here/)
  })

  test('a callback with no state at all is refused', async () => {
    await expect(broker.complete(new URL(`${CALLBACK}?code=whatever`), undefined)).rejects.toThrow(/no state/)
  })

  test('the brokered identity links to a local account', async () => {
    const { url, setCookie } = await broker.start('downstream-interaction-3', 'self')
    const { identity } = await broker.complete(await authenticateUpstream(url), cookieOf(setCookie))

    const first = await linkIdentity(downstream, identity, { createAccount: async () => 'local-1' })
    expect(first).toEqual({ accountId: 'local-1', created: true })

    // The second time the same upstream subject arrives it must resolve to the same local account.
    const { url: again, setCookie: againCookie } = await broker.start('downstream-interaction-4', 'self')
    const { identity: repeat } = await broker.complete(await authenticateUpstream(again), cookieOf(againCookie))
    expect(await linkIdentity(downstream, repeat, { createAccount: async () => 'local-2' })).toEqual({
      accountId: 'local-1',
      created: false
    })
  })

  test('retainTokens is what decides whether upstream tokens are kept', async () => {
    const keeping = createBroker({
      adapter: downstream,
      callbackUri: CALLBACK,
      allowInsecure: true,
      providers: [
        {
          id: 'self',
          issuer: ISSUER,
          clientId: 'broker',
          clientSecret: 'a-long-enough-upstream-secret',
          scopes: ['openid', 'email'],
          retainTokens: true
        }
      ]
    })
    const { url, setCookie } = await keeping.start('downstream-interaction-5', 'self')
    const { identity } = await keeping.complete(await authenticateUpstream(url), cookieOf(setCookie))
    expect(identity.upstreamTokens?.accessToken).toBeTruthy()
  })

  // FR-F9: the downstream client asked for these; satisfying them from whatever session the
  // upstream already holds would answer a question nobody asked.
  test('prompt, max_age and acr_values reach the upstream authorization request', async () => {
    const { url } = await broker.start('downstream-interaction-6', 'self', {
      prompt: ['login'],
      maxAge: 60,
      acrValues: ['mfa'],
      loginHint: 'ada@upstream.test',
      uiLocales: ['de', 'en']
    })
    const params = new URL(url).searchParams
    expect(params.get('prompt')).toBe('login')
    expect(params.get('max_age')).toBe('60')
    expect(params.get('acr_values')).toBe('mfa')
    expect(params.get('login_hint')).toBe('ada@upstream.test')
    expect(params.get('ui_locales')).toBe('de en')
  })

  // A-7: an upstream session answers at once, and with no auth_time the sign-in passed for one made now.
  test('a fresh login required downstream asks the upstream for one', async () => {
    const params = async (options: Parameters<typeof broker.start>[2]) =>
      new URL((await broker.start('downstream-interaction-8', 'self', options)).url).searchParams
    expect((await params({ maxAge: 300 })).get('prompt')).toBe('login')
    expect((await params({ maxAge: 300, prompt: ['consent'] })).get('prompt')).toBe('consent login')
    expect((await params({ maxAge: 300, prompt: ['none'] })).get('prompt')).toBe('none')
    expect((await params({})).get('prompt')).toBeNull()
  })

  test('without an upstream auth_time, the sign-in is as old as the round trip that made it', async () => {
    // A broker of its own: jose keeps the key set it fetched, and does not fetch again for an unknown kid within 30 s.
    const fresh = createBroker({
      adapter: downstream,
      callbackUri: CALLBACK,
      allowInsecure: true,
      providers: [{ id: 'self', issuer: ISSUER, clientId: 'broker', clientSecret: 'a-long-enough-upstream-secret', scopes: ['openid'] }]
    })
    const { url, setCookie, state } = await fresh.start('downstream-interaction-9', 'self')
    const started = (await downstream.artifacts.find('broker_handoff', state))?.payload as { createdAt?: number }
    withoutAuthTime = true
    try {
      const { identity } = await fresh.complete(await authenticateUpstream(url), cookieOf(setCookie))
      expect(identity.authTime).toBeNumber()
      expect(identity.authTime).toBe(started.createdAt as number)
    } finally {
      withoutAuthTime = false
    }
  })

  test('a handoff is recorded against the downstream interaction it will resume', async () => {
    const { state } = await broker.start('downstream-interaction-7', 'self')
    const stored = await downstream.artifacts.find('broker_handoff', state)
    expect((stored?.payload as { interactionId?: string } | undefined)?.interactionId).toBe('downstream-interaction-7')
  })

  test('an unknown provider id is refused', async () => {
    await expect(broker.start('x', 'nope')).rejects.toThrow(/unknown upstream provider/)
  })
})

/**
 * FR-F11. The relying-party core reports a failure by returning a token that carries `error` and no
 * credential; what the downstream client must never see is that shape, a stack trace, or silence.
 */
// FR-F8: RP-initiated logout of a brokered session continues at the upstream, and comes back.
describe('logout propagated to the upstream', () => {
  const propagating = createBroker({
    adapter: downstream,
    callbackUri: CALLBACK,
    postLogoutRedirectUri: LOGGED_OUT,
    allowInsecure: true,
    providers: [
      {
        id: 'self',
        issuer: ISSUER,
        clientId: 'broker',
        clientSecret: 'a-long-enough-upstream-secret',
        scopes: ['openid', 'email'],
        propagateLogout: true
      }
    ]
  })

  const signedIn = async (with_: typeof broker) => {
    const { url, setCookie } = await with_.start('downstream-interaction-logout', 'self')
    const { identity } = await with_.complete(await authenticateUpstream(url), cookieOf(setCookie))
    const session = {
      id: 'downstream-session',
      accountId: 'local-ada',
      authTime: Date.now(),
      idp: 'self',
      ...(identity.upstreamSessionId && { upstreamSessionId: identity.upstreamSessionId }),
      clients: [],
      expiresAt: Date.now() + 60_000
    }
    return { identity, session }
  }

  test('signs the upstream session out with its ID token as the hint, and returns to where the downstream was going', async () => {
    const { identity, session } = await signedIn(propagating)
    expect(identity.upstreamSessionId).toBeString()
    const then = 'https://rp.example.com/bye?state=downstream-state'

    const url = new URL((await propagating.logoutUrl(session, then)) as string)
    expect(`${url.origin}${url.pathname}`).toBe(`${ISSUER}/session/end`)
    expect(url.searchParams.get('id_token_hint')).toBeString()
    expect(url.searchParams.get('post_logout_redirect_uri')).toBe(LOGGED_OUT)
    // The downstream target never travels through the upstream.
    expect(url.toString()).not.toContain('rp.example.com')

    const answered = await upstream.handle(new Request(url, { headers: { cookie: upstreamCookie } }))
    expect(answered.status).toBe(303)
    const back = new URL(answered.headers.get('location') as string)
    expect(`${back.origin}${back.pathname}`).toBe(LOGGED_OUT)
    expect(await upstreamAdapter.sessions.find(identity.upstreamSessionId as string)).toBeUndefined()

    expect(await propagating.completeLogout(back)).toBe(then)
    await expect(propagating.completeLogout(back)).rejects.toThrow(/already completed/)
    // The hint is spent with the logout.
    expect(await propagating.logoutUrl(session, then).then(again => new URL(again as string).searchParams.get('id_token_hint'))).toBeNull()
  })

  test('a provider that does not propagate logout keeps no hint and builds no request', async () => {
    const { identity, session } = await signedIn(broker)
    expect(await broker.logoutUrl(session, undefined)).toBeUndefined()
    expect(await downstream.artifacts.find('upstream_id_token', `self:${identity.upstreamSessionId}`)).toBeUndefined()
  })

  test('a return the broker did not send is refused', async () => {
    await expect(propagating.completeLogout(new URL(`${LOGGED_OUT}?state=never-issued`))).rejects.toThrow(/did not start here/)
    await expect(propagating.completeLogout(new URL(LOGGED_OUT))).rejects.toThrow(/did not start here/)
  })

  test('propagating logout without a place to come back to is refused at construction', () => {
    expect(() =>
      createBroker({
        adapter: downstream,
        callbackUri: CALLBACK,
        providers: [{ id: 'self', issuer: ISSUER, clientId: 'broker', scopes: ['openid'], propagateLogout: true }]
      })
    ).toThrow(/postLogoutRedirectUri/)
  })
})

describe('an upstream that fails produces an OAuth error', () => {
  test('a provider configured without openid is refused at construction, not at the callback', () => {
    expect(() =>
      createBroker({
        adapter: downstream,
        callbackUri: CALLBACK,
        allowInsecure: true,
        providers: [{ id: 'self', issuer: ISSUER, clientId: 'broker', scopes: ['email'] }]
      })
    ).toThrow(/never return an ID token/)
  })

  test('an unreachable upstream is temporarily_unavailable rather than a discovery stack trace', async () => {
    const dead = createBroker({
      adapter: downstream,
      callbackUri: CALLBACK,
      allowInsecure: true,
      providers: [{ id: 'dead', issuer: 'http://127.0.0.1:1', clientId: 'broker', scopes: ['openid'] }]
    })
    await expect(dead.start('downstream-interaction-8', 'dead')).rejects.toThrow(/returned no usable endpoints/)
  })

  // RFC 9207 §2.4: with more than one upstream configured, a code minted elsewhere is otherwise
  // indistinguishable from one minted here, and gets exchanged here.
  test('a callback carrying someone else’s iss is refused before the code is exchanged', async () => {
    const { url, setCookie } = await broker.start('downstream-interaction-9', 'self')
    const callback = await authenticateUpstream(url)
    callback.searchParams.set('iss', 'https://evil.example')

    await expect(broker.complete(callback, cookieOf(setCookie))).rejects.toThrow(/did not name the authorization server/)
  })

  test('the upstream’s own refusal reaches the downstream client as access_denied', async () => {
    const { state, setCookie } = await broker.start('downstream-interaction-10', 'self')
    const refused = new URL(
      `${CALLBACK}?state=${state}&error=access_denied&error_description=user+said+no&iss=${encodeURIComponent(ISSUER)}`
    )

    await expect(broker.complete(refused, cookieOf(setCookie))).rejects.toThrow(/refused the request with access_denied: user said no/)
  })

  test('a replayed handoff is refused whatever the callback carries', async () => {
    const { state, setCookie } = await broker.start('downstream-interaction-11', 'self')
    const callback = new URL(`${CALLBACK}?state=${state}&code=whatever&iss=${encodeURIComponent(ISSUER)}`)
    await broker.complete(callback, cookieOf(setCookie)).catch(() => undefined)

    await expect(broker.complete(callback, cookieOf(setCookie))).rejects.toThrow(/did not start here/)
  })
})
