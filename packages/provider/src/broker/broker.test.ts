import { describe, expect, test } from 'bun:test'
import { memoryAdapter } from '@oidcraft/adapter/memory'
import { selectUpstream } from '@oidcraft/provider'
import { localSubject, pickClaims, renameClaims } from './claims'
import { linkIdentity } from './link'
import type { BrokeredIdentity, UpstreamProvider } from './types'

const provider = (over: Partial<UpstreamProvider> = {}): UpstreamProvider => ({
  id: 'entra',
  issuer: 'https://login.microsoftonline.com/common/v2.0',
  clientId: 'c',
  scopes: ['openid', 'email'],
  ...over
})

const identity = (over: Partial<BrokeredIdentity> = {}): BrokeredIdentity => ({
  upstream: 'entra',
  subject: 'up-1',
  claims: {},
  ...over
})

describe('home-realm discovery', () => {
  const providers = [provider({ id: 'entra', domains: ['corp.example'] }), provider({ id: 'google', domains: ['gmail.com'] })]

  test('an explicit id wins', () => {
    expect(selectUpstream(providers, {}, 'google').chosen?.id).toBe('google')
  })

  test('an explicit id outside the allowed list is refused', () => {
    expect(selectUpstream(providers, { allowed: ['entra'] }, 'google').chosen).toBeUndefined()
  })

  test('the email domain selects the provider that owns it', () => {
    expect(selectUpstream(providers, { loginHint: 'ada@corp.example' }).chosen?.id).toBe('entra')
  })

  test('acr_values can name a provider', () => {
    expect(selectUpstream(providers, { acrValues: ['urn:oidcraft:idp:google'] }).chosen?.id).toBe('google')
  })

  test('a single allowed provider is chosen without a hint', () => {
    expect(selectUpstream(providers, { allowed: ['google'] }).chosen?.id).toBe('google')
  })

  // FR-F4: it asks rather than guessing.
  test('an ambiguous request returns the candidates and chooses nothing', () => {
    const { chosen, candidates } = selectUpstream(providers, {})
    expect(chosen).toBeUndefined()
    expect(candidates).toHaveLength(2)
  })

  test('an unknown domain does not fall through to an arbitrary provider', () => {
    expect(selectUpstream(providers, { loginHint: 'ada@elsewhere.test' }).chosen).toBeUndefined()
  })
})

describe('claim mapping', () => {
  const upstream = { sub: 'up-1', iss: 'https://up', name: 'Ada', email: 'ada@corp.example', email_verified: true, secret: 'x' }

  // FR-F7: nothing crosses without the mapper saying so.
  test('only allowed claims cross', () => {
    const mapped = pickClaims()(upstream)
    expect(mapped.name).toBe('Ada')
    expect(mapped).not.toHaveProperty('secret')
  })

  // The subject is meaningful only within its upstream, so it never becomes a local one.
  test('sub and the protocol claims are never mapped', () => {
    const mapped = pickClaims(['sub', 'iss', 'name'])(upstream)
    expect(mapped).not.toHaveProperty('sub')
    expect(mapped).not.toHaveProperty('iss')
    expect(mapped.name).toBe('Ada')
  })

  test('renaming cannot smuggle a value into sub', () => {
    expect(renameClaims({ name: 'sub' })(upstream)).not.toHaveProperty('sub')
  })

  test('renaming maps what it is told to', () => {
    expect(renameClaims({ name: 'preferred_username' })(upstream).preferred_username).toBe('Ada')
  })

  // FR-F5, NFR-S8: a flag vouches for one value; on another address it vouches for nothing checked.
  test('email_verified does not follow an email taken from another claim', () => {
    const withMail = { ...upstream, mail: 'someone@else.example' }
    const renamed = renameClaims({ mail: 'email' })(withMail)
    expect(renamed.email).toBe('someone@else.example')
    expect(renamed).not.toHaveProperty('email_verified')
    expect(renameClaims({ mail: 'email', mail_verified: 'email_verified' })({ ...withMail, mail_verified: false }).email_verified).toBe(
      false
    )
    expect(renameClaims({ name: 'nickname' })(upstream).email_verified).toBe(true)
  })

  // FR-F6: how the user signed in is the session's record, not a profile claim.
  test('acr, amr, sid and auth_time cannot be mapped', () => {
    const claims = { ...upstream, acr: 'mfa', amr: ['otp'], sid: 's', auth_time: 1 }
    const mapped = renameClaims({ name: 'acr' }, pickClaims(['acr', 'amr', 'sid', 'auth_time', 'name']))(claims)
    expect(Object.keys(mapped)).toEqual(['name'])
  })

  test('a local subject is namespaced by provider', () => {
    expect(localSubject('entra', 'up-1')).toBe('entra:up-1')
  })
})

describe('account linking', () => {
  const fresh = () => memoryAdapter()

  test('an existing (upstream, subject) link is reused', async () => {
    const adapter = await fresh()
    await adapter.identities.upsert({ accountId: 'u1', upstream: 'entra', subject: 'up-1', claims: {}, createdAt: Date.now() })
    expect(await linkIdentity(adapter, identity())).toEqual({ accountId: 'u1', created: false })
  })

  test('an unknown identity creates an account when allowed to', async () => {
    const adapter = await fresh()
    const result = await linkIdentity(adapter, identity(), { createAccount: async () => 'new-1' })
    expect(result).toEqual({ accountId: 'new-1', created: true })
    expect((await adapter.identities.find('entra', 'up-1'))?.accountId).toBe('new-1')
  })

  // Q9, FR-F5: an id that is a local account's is that account, not a new one for whoever signed in upstream.
  test('a created account whose id a local account holds is refused', async () => {
    const adapter = await fresh()
    const now = Date.now()
    await adapter.credentials.create({ accountId: 'ada', username: 'ada', claims: {}, failedAttempts: 0, createdAt: now, updatedAt: now })
    await expect(linkIdentity(adapter, identity(), { createAccount: async () => 'ada' })).rejects.toThrow(/already holds/)
    expect(await adapter.identities.find('entra', 'up-1')).toBeUndefined()
  })

  test('an unknown identity with no createAccount is refused rather than silently made', async () => {
    const adapter = await fresh()
    await expect(linkIdentity(adapter, identity())).rejects.toThrow(/no local account matches/)
  })

  // NFR-S8: this is the account-takeover primitive, and it must stay off by default.
  test('the default policy never matches on email, even a verified one', async () => {
    const adapter = await fresh()
    const result = await linkIdentity(adapter, identity({ email: 'ada@corp.example', claims: { email_verified: true } }), {
      findByEmail: async () => 'existing-user',
      createAccount: async () => 'new-1'
    })
    expect(result).toEqual({ accountId: 'new-1', created: true })
  })

  test('verified-email matches only when the upstream says the address is verified', async () => {
    const adapter = await fresh()
    const unverified = await linkIdentity(adapter, identity({ email: 'ada@corp.example', claims: { email_verified: false } }), {
      policy: 'verified-email',
      findByEmail: async () => 'existing-user',
      createAccount: async () => 'new-1'
    })
    expect(unverified).toEqual({ accountId: 'new-1', created: true })

    const adapter2 = await fresh()
    const verified = await linkIdentity(adapter2, identity({ email: 'ada@corp.example', claims: { email_verified: true } }), {
      policy: 'verified-email',
      findByEmail: async () => 'existing-user',
      createAccount: async () => 'new-1'
    })
    expect(verified).toEqual({ accountId: 'existing-user', created: false })
  })

  // FR-F5, NFR-S8: an upstream marked subject-only stays so, whatever policy the call passes for the trusted ones.
  test("an upstream's own linkPolicy is never loosened by the call's", async () => {
    const verified = { email: 'ada@corp.example', claims: { email_verified: true } }
    const options = { policy: 'verified-email' as const, findByEmail: async () => 'existing-user', createAccount: async () => 'new-1' }
    const strict = await linkIdentity(await fresh(), identity({ ...verified, linkPolicy: 'subject' }), options)
    expect(strict).toEqual({ accountId: 'new-1', created: true })
    const interactive = await linkIdentity(await fresh(), identity({ ...verified, linkPolicy: 'interactive' }), options)
    expect(interactive).toEqual({ needsInteraction: 'link', candidate: 'existing-user' })
    const loose = await linkIdentity(await fresh(), identity({ ...verified, linkPolicy: 'verified-email' }), {
      findByEmail: options.findByEmail,
      createAccount: options.createAccount
    })
    expect(loose).toEqual({ accountId: 'existing-user', created: false })
  })

  test('interactive refuses to decide and hands the question back', async () => {
    const adapter = await fresh()
    const result = await linkIdentity(adapter, identity({ email: 'ada@corp.example', claims: { email_verified: true } }), {
      policy: 'interactive',
      findByEmail: async () => 'existing-user',
      createAccount: async () => 'new-1'
    })
    expect(result).toEqual({ needsInteraction: 'link', candidate: 'existing-user' })
    expect(await adapter.identities.find('entra', 'up-1')).toBeUndefined()
  })

  test('an adapter without a LinkedIdentityStore does not type-check', async () => {
    const { identities: _, ...adapter } = await memoryAdapter()
    // @ts-expect-error linking needs a BrokeringAdapter (FR-F5)
    await expect(linkIdentity(adapter, identity())).rejects.toThrow()
  })
})

describe('the provider choosing an upstream', () => {
  const ISSUER = 'https://op.example.com'
  const REDIRECT = 'https://rp.example.com/cb'

  const upstreams = [
    { id: 'entra', label: 'Work account', domains: ['corp.example'] },
    { id: 'google', label: 'Google', domains: ['gmail.com'] }
  ]

  const providerWith = async (over: Record<string, unknown> = {}) => {
    const { createProvider } = await import('../provider')
    const adapter = await memoryAdapter()
    await adapter.clients.upsert?.({
      clientId: 'rp',
      redirectUris: [REDIRECT],
      grantTypes: ['authorization_code'],
      responseTypes: ['code'],
      scopes: ['openid'],
      tokenEndpointAuthMethod: 'none',
      createdAt: Date.now(),
      updatedAt: Date.now(),
      ...((over.client as object) ?? {})
    })
    return createProvider({ issuer: ISSUER, adapter, interactionUrl: `${ISSUER}/interaction`, upstreams } as never)
  }

  const viewFor = async (query: Record<string, string> = {}, over: Record<string, unknown> = {}) => {
    const provider = await providerWith(over)
    const params = new URLSearchParams({
      client_id: 'rp',
      redirect_uri: REDIRECT,
      response_type: 'code',
      scope: 'openid',
      code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
      code_challenge_method: 'S256',
      ...query
    })
    const response = await provider.handle(new Request(`${ISSUER}/authorize?${params}`))
    const id = new URL(response.headers.get('location') as string).pathname.split('/').pop() as string
    return provider.interactions.find(id)
  }

  test('an email domain decides it, and the screen is told which', async () => {
    const view = await viewFor({ login_hint: 'ada@corp.example' })
    expect(view.upstream?.chosen).toBe('entra')
  })

  test('acr_values naming a provider decides it', async () => {
    expect((await viewFor({ acr_values: 'urn:oidcraft:idp:google' })).upstream?.chosen).toBe('google')
  })

  // Guessing here would sign the user in somewhere they did not ask for.
  test('an ambiguous request offers the candidates and chooses nothing', async () => {
    const view = await viewFor()
    expect(view.upstream?.chosen).toBeUndefined()
    expect(view.upstream?.candidates).toEqual(['entra', 'google'])
  })

  // FR-F2: a client may restrict which upstreams it will accept.
  test("a client's allowed list narrows the candidates, and one left decides it", async () => {
    const view = await viewFor({}, { client: { allowedUpstreams: ['google'] } })
    expect(view.upstream?.chosen).toBe('google')
  })

  test('no upstreams configured means no upstream decision at all', async () => {
    const { createProvider } = await import('../provider')
    const adapter = await memoryAdapter()
    await adapter.clients.upsert?.({
      clientId: 'rp',
      redirectUris: [REDIRECT],
      grantTypes: ['authorization_code'],
      responseTypes: ['code'],
      scopes: ['openid'],
      tokenEndpointAuthMethod: 'none',
      createdAt: Date.now(),
      updatedAt: Date.now()
    })
    const provider = createProvider({ issuer: ISSUER, adapter, interactionUrl: `${ISSUER}/interaction` })
    const params = new URLSearchParams({
      client_id: 'rp',
      redirect_uri: REDIRECT,
      response_type: 'code',
      scope: 'openid',
      code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
      code_challenge_method: 'S256'
    })
    const response = await provider.handle(new Request(`${ISSUER}/authorize?${params}`))
    const id = new URL(response.headers.get('location') as string).pathname.split('/').pop() as string
    expect((await provider.interactions.find(id)).upstream).toBeUndefined()
  })
})
