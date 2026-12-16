import { beforeEach, describe, expect, test } from 'bun:test'
import { memoryAdapter } from '@oidcraft/adapter/memory'
import { OAuthError } from '../errors'
import { MAX_BODY_BYTES } from '../form'
import type { Adapter, AuditEvent, Client } from '../index'
import { createProvider, type Provider } from '../provider'
import { ISSUER, REDIRECT } from '../test-flow'

let adapter: Adapter
let provider: Provider
let audit: AuditEvent[]

beforeEach(async () => {
  adapter = await memoryAdapter()
  audit = []
  provider = createProvider({
    interactionUrl: 'https://op.example.com/interaction',
    issuer: ISSUER,
    adapter,
    features: { dynamicRegistration: true },
    onAudit: event => {
      audit.push(event)
    },
    onLogout: () => undefined,
    onFrontChannelLogout: () => undefined
  })
})

const register = (body: Record<string, unknown>, headers: Record<string, string> = {}) =>
  provider.handle(
    new Request(`${ISSUER}/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify(body)
    })
  )

const valid = { redirect_uris: [REDIRECT], client_name: 'Demo', scope: 'openid profile' }

// FR-C9: the request is a stranger's JSON, so a wrong shape is the client's error, never a 500.
describe('a malformed registration is invalid_client_metadata', () => {
  const raw = (body: string) =>
    provider.handle(new Request(`${ISSUER}/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body }))
  const refused = async (response: Response) => {
    expect(response.status).toBe(400)
    return (await response.json()).error
  }

  test('a body that is not an object', async () => {
    for (const body of ['null', '[]', '"text"', '7']) expect(await refused(await raw(body))).toBe('invalid_client_metadata')
  })

  test('a member of the wrong type', async () => {
    for (const wrong of [
      { scope: 7 },
      { scope: ['openid'] },
      { token_endpoint_auth_method: {} },
      { id_token_signed_response_alg: 5 },
      { sector_identifier_uri: 5 },
      { client_name: {} }
    ]) {
      expect(await refused(await register({ ...valid, ...wrong }))).toBe('invalid_client_metadata')
    }
  })

  test('a jwks that is not a key set, or that carries private members', async () => {
    const key = { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' }
    for (const jwks of [
      'text',
      {},
      { keys: 'no' },
      { keys: ['no'] },
      { keys: [{}] },
      { keys: [{ ...key, d: 'private' }] },
      { keys: [{ kty: 'oct', k: 's' }] }
    ]) {
      expect(await refused(await register({ ...valid, jwks }))).toBe('invalid_client_metadata')
    }
    expect((await register({ ...valid, jwks: { keys: [key] } })).status).toBe(201)
  })

  test('jwks together with jwks_uri', async () => {
    const jwks = { keys: [{ kty: 'EC', crv: 'P-256', x: 'x', y: 'y' }] }
    expect(await refused(await register({ ...valid, jwks, jwks_uri: 'https://rp.example.com/jwks' }))).toBe('invalid_client_metadata')
  })
})

describe('dynamic client registration', () => {
  test('registers a client and returns its credentials', async () => {
    const response = await register(valid)
    expect(response.status).toBe(201)
    const body = await response.json()
    expect(body.client_id).toBeTruthy()
    expect(body.client_secret).toBeTruthy()
    expect(body.registration_access_token).toBeTruthy()
    expect(body.registration_client_uri).toContain(body.client_id)
    expect(response.headers.get('cache-control')).toBe('no-store')
  })

  test('the registered client can actually be used', async () => {
    const { client_id } = await (await register(valid)).json()
    expect((await adapter.clients.find(client_id))?.redirectUris).toEqual([REDIRECT])
  })

  // OIDC DCR 1.0 §2: RS256 when omitted, whatever the provider signs with by default (FR-T1).
  test('a dynamic client gets RS256 ID tokens unless it asks otherwise', async () => {
    const { client_id, id_token_signed_response_alg } = await (await register(valid)).json()
    expect(id_token_signed_response_alg).toBe('RS256')
    expect((await adapter.clients.find(client_id))?.idTokenSignedResponseAlg).toBe('RS256')
    expect((await (await register({ ...valid, id_token_signed_response_alg: 'ES256' })).json()).id_token_signed_response_alg).toBe('ES256')
  })

  test('an ID token algorithm the provider holds no key for is refused, none included', async () => {
    expect((await register({ ...valid, id_token_signed_response_alg: 'none' })).status).toBe(400)
    expect((await register({ ...valid, id_token_signed_response_alg: 'PS512' })).status).toBe(400)
  })

  // FR-C3: a client registering itself cannot vouch for itself.
  test('PKCE is forced on regardless of what was asked for', async () => {
    const { client_id } = await (await register({ ...valid, require_pkce: false })).json()
    expect((await adapter.clients.find(client_id))?.requirePkce).toBe(true)
  })

  test('a public client gets no secret', async () => {
    const body = await (await register({ ...valid, token_endpoint_auth_method: 'none' })).json()
    expect(body.client_secret).toBeUndefined()
  })

  // This endpoint lets a stranger write to the client store, so the metadata is checked hard.
  test('redirect_uris is required', async () => {
    expect((await register({ client_name: 'x' })).status).toBe(400)
  })

  test('a non-loopback http redirect_uri is refused', async () => {
    const response = await register({ redirect_uris: ['http://rp.example.com/cb'] })
    expect((await response.json()).error_description).toContain('must be https')
  })

  test('a refusal carries RFC 7591 §3.2.2’s own code, telling a redirect URI from other metadata', async () => {
    const missing = await register({ client_name: 'x' })
    expect((await missing.json()).error).toBe('invalid_redirect_uri')
    const insecure = await register({ redirect_uris: ['http://rp.example.com/cb'] })
    expect(insecure.status).toBe(400)
    expect((await insecure.json()).error).toBe('invalid_redirect_uri')
    const metadata = await register({
      redirect_uris: ['https://rp.example.com/cb'],
      post_logout_redirect_uris: ['http://rp.example.com/bye']
    })
    expect((await metadata.json()).error).toBe('invalid_client_metadata')
  })

  test('a loopback http redirect_uri is allowed', async () => {
    expect((await register({ redirect_uris: ['http://127.0.0.1:8080/cb'] })).status).toBe(201)
  })

  // MCP 2026-07-28: an MCP client says which it is, and a native one commonly listens on localhost.
  test('a native client may redirect to http://localhost on any port; a web client may not', async () => {
    const native = await register({ ...valid, application_type: 'native', redirect_uris: ['http://localhost:8080/cb'] })
    expect(native.status).toBe(201)
    const body = await native.json()
    expect(body.application_type).toBe('native')
    expect((await register({ ...valid, application_type: 'web', redirect_uris: ['http://localhost:8080/cb'] })).status).toBe(400)

    const authorize = (port: string) =>
      provider.handle(
        new Request(
          `${ISSUER}/authorize?${new URLSearchParams({
            client_id: body.client_id,
            redirect_uri: `http://localhost:${port}/cb`,
            response_type: 'code',
            scope: 'openid',
            code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
            code_challenge_method: 'S256'
          })}`
        )
      )
    expect((await authorize('8080')).status).toBe(303)
    // NFR-S2: a native app picks its port per request, on localhost as on a loopback IP literal.
    expect((await authorize('9999')).status).toBe(303)
  })

  test('application_type defaults to web and must be web or native', async () => {
    expect((await (await register(valid)).json()).application_type).toBe('web')
    expect((await register({ ...valid, application_type: 'desktop' })).status).toBe(400)
  })

  // RFC 8252 §8.3: loopback is the IP literal; `localhost` can resolve somewhere else.
  test('http on localhost is refused for a web client, and so are schemes that run script', async () => {
    for (const uri of ['http://localhost:8080/cb', 'javascript:alert(1)', 'data:text/html,hi']) {
      const response = await register({ redirect_uris: [uri] })
      expect({ uri, status: response.status }).toEqual({ uri, status: 400 })
    }
    expect((await register({ redirect_uris: ['com.example.app:/cb'] })).status).toBe(201)
  })

  test('post_logout_redirect_uris are held to the same rules', async () => {
    const response = await register({ ...valid, post_logout_redirect_uris: ['http://rp.example.com/bye'] })
    expect((await response.json()).error_description).toContain('must be https')
  })

  // The host fetches jwks_uri and posts to backchannel_logout_uri on a stranger's say-so.
  test('server-side URIs must be https on a public name, never an address or localhost', async () => {
    for (const body of [
      { jwks_uri: 'https://169.254.169.254/latest/meta-data' },
      { jwks_uri: 'http://rp.example.com/jwks' },
      { backchannel_logout_uri: 'https://localhost/logout' },
      { backchannel_logout_uri: 'https://[::1]/logout' },
      { jwks_uri: 'https://user:secret@rp.example.com/jwks' }
    ]) {
      const response = await register({ ...valid, ...body })
      expect({ body, status: response.status }).toEqual({ body, status: 400 })
    }
    expect((await register({ ...valid, jwks_uri: 'https://rp.example.com/jwks' })).status).toBe(201)
  })

  // FR-C9, RFC 8252 §7: loopback and app schemes are a native app's; a client that omits its type and uses only those is one.
  test('a web client redirects over https only, and one with only native redirects is native', async () => {
    const loopback = 'http://127.0.0.1:8123/cb'
    const scheme = 'com.example.app:/oauth/cb'
    for (const redirect_uris of [[loopback], [scheme]]) {
      const response = await register({ ...valid, redirect_uris })
      expect(response.status).toBe(201)
      expect((await adapter.clients.find((await response.json()).client_id))?.applicationType).toBe('native')
    }
    expect((await register({ ...valid, application_type: 'web', redirect_uris: [loopback] })).status).toBe(400)
    expect((await register({ ...valid, application_type: 'web', redirect_uris: [scheme] })).status).toBe(400)
    expect((await register({ ...valid, redirect_uris: ['https://rp.example.com/cb', loopback] })).status).toBe(400)
  })

  // FR-C11: without a host that delivers them, a logout URI promises notifications that never come.
  test('a backchannel_logout_uri is refused where nothing delivers logout tokens', async () => {
    const quiet = createProvider({
      interactionUrl: 'https://op.example.com/interaction',
      issuer: ISSUER,
      adapter,
      features: { dynamicRegistration: true }
    })
    const response = await quiet.handle(
      new Request(`${ISSUER}/register`, {
        method: 'POST',
        body: JSON.stringify({ ...valid, backchannel_logout_uri: 'https://rp.example.com/bc' })
      })
    )
    expect((await response.json()).error_description).toContain('onLogout')
    const metadata = await (await quiet.handle(new Request(`${ISSUER}/.well-known/openid-configuration`))).json()
    expect(metadata).not.toHaveProperty('backchannel_logout_supported')
    expect(metadata).not.toHaveProperty('frontchannel_logout_supported')
    const advertised = await (await provider.handle(new Request(`${ISSUER}/.well-known/openid-configuration`))).json()
    expect(advertised).toMatchObject({ backchannel_logout_supported: true, frontchannel_logout_supported: true })
  })

  test('a redirect_uri with a fragment is refused', async () => {
    const response = await register({ redirect_uris: ['https://rp.example.com/cb#x'] })
    expect((await response.json()).error_description).toContain('fragment')
  })

  test('a response_type that issues a token is refused', async () => {
    const response = await register({ ...valid, response_types: ['code token'] })
    expect((await response.json()).error_description).toContain('no tokens from the authorization endpoint')
  })

  // FR-C9: the registered grant_types are what the token endpoint enforces, so a stranger cannot pick them.
  test('a grant type the provider does not offer is refused', async () => {
    for (const grant_types of [['urn:ietf:params:oauth:grant-type:device_code'], ['implicit'], ['password']]) {
      const response = await register({ ...valid, grant_types })
      expect({ grant_types, error: (await response.json()).error_description }).toEqual({
        grant_types,
        error: expect.stringContaining('not offered by this provider')
      })
    }
  })

  test('grant_types and response_types must be arrays of strings', async () => {
    for (const body of [{ grant_types: 'authorization_code' }, { grant_types: [1] }, { response_types: 'code' }, { grant_types: [] }]) {
      expect((await register({ ...valid, ...body })).status).toBe(400)
    }
  })

  test('a public client cannot register for client_credentials', async () => {
    const response = await register({ ...valid, token_endpoint_auth_method: 'none', grant_types: ['client_credentials'] })
    expect((await response.json()).error_description).toContain('public client')
  })

  test('response_types must agree with grant_types', async () => {
    const mismatched = await register({ ...valid, grant_types: ['client_credentials'], response_types: ['code'] })
    expect((await mismatched.json()).error_description).toContain('go together')
    expect((await register({ ...valid, response_types: [] })).status).toBe(400)
    expect((await register({ ...valid, response_types: ['id_token'] })).status).toBe(400)

    const machine = await register({ ...valid, grant_types: ['client_credentials'] })
    expect(machine.status).toBe(201)
    expect(await machine.json()).toMatchObject({ grant_types: ['client_credentials'], response_types: [] })
  })

  // OIDC CIBA 1.0 §4: how a CIBA client gets its result, and for ping, where.
  describe('CIBA delivery metadata', () => {
    const ciba = () =>
      createProvider({
        interactionUrl: 'https://op.example.com/interaction',
        issuer: ISSUER,
        adapter,
        features: { dynamicRegistration: true, ciba: true },
        resolveCibaUser: () => undefined
      })
    const registerWith = (body: Record<string, unknown>) =>
      ciba().handle(new Request(`${ISSUER}/register`, { method: 'POST', body: JSON.stringify({ ...valid, ...body }) }))
    const CIBA = 'urn:openid:params:grant-type:ciba'

    test('a ping client registers with its notification endpoint, and gets both back', async () => {
      const response = await registerWith({
        grant_types: [CIBA],
        backchannel_token_delivery_mode: 'ping',
        backchannel_client_notification_endpoint: 'https://rp.example.com/ping'
      })
      expect(response.status).toBe(201)
      const body = await response.json()
      expect(body).toMatchObject({
        backchannel_token_delivery_mode: 'ping',
        backchannel_client_notification_endpoint: 'https://rp.example.com/ping'
      })
      expect((await adapter.clients.find(body.client_id))?.backchannelClientNotificationEndpoint).toBe('https://rp.example.com/ping')
    })

    test('ping needs a public https endpoint; push and a missing mode are refused', async () => {
      for (const body of [
        { grant_types: [CIBA], backchannel_token_delivery_mode: 'ping' },
        { grant_types: [CIBA], backchannel_token_delivery_mode: 'ping', backchannel_client_notification_endpoint: 'https://10.0.0.1/ping' },
        { grant_types: [CIBA], backchannel_token_delivery_mode: 'push' },
        { grant_types: [CIBA] },
        { backchannel_token_delivery_mode: 'poll' }
      ]) {
        const response = await registerWith(body)
        expect({ body, status: response.status }).toEqual({ body, status: 400 })
      }
      expect((await registerWith({ grant_types: [CIBA], backchannel_token_delivery_mode: 'poll' })).status).toBe(201)
    })
  })

  test('an unknown scope is refused', async () => {
    const response = await register({ ...valid, scope: 'openid wat' })
    expect((await response.json()).error_description).toContain('unknown scope')
  })

  // tls_client_auth is absent from the defaults because this runtime cannot supply a client
  // certificate at all (FR-R5, G-8), so a client asking to register for it is refused.
  test('an auth method the provider does not offer is refused', async () => {
    const response = await register({ ...valid, token_endpoint_auth_method: 'tls_client_auth' })
    expect((await response.json()).error_description).toContain('not offered')
  })

  test('an auth method the provider does offer is accepted', async () => {
    expect((await register({ ...valid, token_endpoint_auth_method: 'client_secret_jwt' })).status).toBe(201)
  })

  // FR-C9: disabled is the default, and the route does not exist at all.
  test('the endpoint is absent unless the feature is on', async () => {
    const off = createProvider({ interactionUrl: 'https://op.example.com/interaction', issuer: ISSUER, adapter })
    const response = await off.handle(new Request(`${ISSUER}/register`, { method: 'POST', body: '{}' }))
    expect(response.status).toBe(404)
  })

  // OIDC DCR 1.0 §5, FR-C18.
  describe('sector_identifier_uri', () => {
    const SECTOR = 'https://rp.example.com/sector.json'
    const OTHER = 'https://other.example.net/cb'
    const withSectors = (listed: Record<string, unknown>) =>
      createProvider({
        interactionUrl: 'https://op.example.com/interaction',
        issuer: ISSUER,
        adapter,
        pairwiseSalt: 'a-salt-long-enough-for-pairwise-subjects',
        features: { dynamicRegistration: true },
        resolveSectorIdentifier: async uri => {
          if (!(uri in listed)) throw new Error('unreachable')
          return listed[uri]
        }
      })
    const registerWith = (op: Provider, body: Record<string, unknown>) =>
      op.handle(new Request(`${ISSUER}/register`, { method: 'POST', body: JSON.stringify(body) }))

    test('registers when the sector lists every redirect_uri', async () => {
      const op = withSectors({ [SECTOR]: [REDIRECT, OTHER] })
      const response = await registerWith(op, { ...valid, subject_type: 'pairwise', sector_identifier_uri: SECTOR })
      expect(response.status).toBe(201)
      const { client_id, sector_identifier_uri } = await response.json()
      expect(sector_identifier_uri).toBe(SECTOR)
      expect((await adapter.clients.find(client_id))?.subjectType).toBe('pairwise')
    })

    test('refuses a redirect_uri the sector does not list', async () => {
      const op = withSectors({ [SECTOR]: [OTHER] })
      expect((await registerWith(op, { ...valid, sector_identifier_uri: SECTOR })).status).toBe(400)
    })

    test('refuses a sector that is unreachable, not an array, or not https', async () => {
      const op = withSectors({ [SECTOR]: { redirect_uris: [REDIRECT] } })
      expect((await registerWith(op, { ...valid, sector_identifier_uri: 'https://rp.example.com/missing.json' })).status).toBe(400)
      expect((await registerWith(op, { ...valid, sector_identifier_uri: SECTOR })).status).toBe(400)
      expect((await registerWith(op, { ...valid, sector_identifier_uri: 'http://rp.example.com/sector.json' })).status).toBe(400)
    })

    // NFR-S14: the host's resolver is never handed an address, and its failures all read alike, so a prober learns nothing.
    test('never hands the resolver an address or localhost, and answers every unreadable sector alike', async () => {
      const asked: string[] = []
      const op = createProvider({
        interactionUrl: 'https://op.example.com/interaction',
        issuer: ISSUER,
        adapter,
        features: { dynamicRegistration: true },
        resolveSectorIdentifier: async uri => {
          asked.push(uri)
          if (uri.endsWith('/object.json')) return { redirect_uris: [REDIRECT] }
          throw new Error('connection refused')
        }
      })
      for (const sector of ['https://169.254.169.254/latest/meta-data', 'https://localhost/x', 'https://user:pw@rp.example.com/s']) {
        expect((await registerWith(op, { ...valid, sector_identifier_uri: sector })).status).toBe(400)
      }
      expect(asked).toEqual([])

      const refused = await registerWith(op, { ...valid, sector_identifier_uri: 'https://rp.example.com/missing.json' })
      const notAList = await registerWith(op, { ...valid, sector_identifier_uri: 'https://rp.example.com/object.json' })
      const description = (body: { error_description: string }) => body.error_description.replace(/https:\S+/, '<uri>')
      expect(description(await refused.json())).toBe(description(await notAList.json()))
    })

    test('refuses a sector the provider has no way to fetch', async () => {
      expect((await register({ ...valid, sector_identifier_uri: SECTOR })).status).toBe(400)
    })

    // OIDC Core §8.1: otherwise the subject would depend on which redirect_uri was used.
    test('a pairwise client on several hosts must name a sector', async () => {
      const op = withSectors({})
      expect((await registerWith(op, { ...valid, redirect_uris: [REDIRECT, OTHER], subject_type: 'pairwise' })).status).toBe(400)
    })

    test('pairwise is refused where the provider issues none', async () => {
      expect((await register({ ...valid, subject_type: 'pairwise' })).status).toBe(400)
    })
  })

  describe('registrationPolicy exempting a client from PKCE (FR-C3)', () => {
    const vouching = (decision: { requirePkce: boolean }) =>
      createProvider({
        interactionUrl: 'https://op.example.com/interaction',
        issuer: ISSUER,
        adapter,
        features: { dynamicRegistration: true },
        registrationPolicy: () => decision
      })
    const registerWith = (provider: ReturnType<typeof vouching>, body: Record<string, unknown>) =>
      provider.handle(new Request(`${ISSUER}/register`, { method: 'POST', body: JSON.stringify(body) }))

    test('exempts a confidential client the host vouched for', async () => {
      const { client_id } = await (await registerWith(vouching({ requirePkce: false }), valid)).json()
      expect((await adapter.clients.find(client_id))?.requirePkce).toBe(false)
    })

    test('refuses to exempt a public client', async () => {
      const response = await registerWith(vouching({ requirePkce: false }), { ...valid, token_endpoint_auth_method: 'none' })
      expect(response.status).toBe(400)
    })

    test('leaves the body readable for the hook and for registration', async () => {
      let seen: unknown
      const reading = createProvider({
        interactionUrl: 'https://op.example.com/interaction',
        issuer: ISSUER,
        adapter,
        features: { dynamicRegistration: true },
        registrationPolicy: async request => {
          seen = await request.json()
        }
      })
      expect((await registerWith(reading, valid)).status).toBe(201)
      expect(seen).toEqual(valid)
    })
  })

  // FR-C9: the default stays strict; only the host can say that a client which names no type is native.
  describe('registrationPolicy vouching for a native client', () => {
    // As Cursor 3.34.23 registers, captured 2026-12-16, `application_type` missing.
    const cursor = {
      client_name: 'Cursor',
      redirect_uris: ['https://www.cursor.com/agents/mcp/oauth/callback', 'http://localhost:8787/callback'],
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code']
    }
    let vouch: boolean
    let vouching: Provider
    beforeEach(() => {
      vouch = true
      vouching = createProvider({
        interactionUrl: 'https://op.example.com/interaction',
        issuer: ISSUER,
        adapter,
        features: { dynamicRegistration: true },
        registrationPolicy: () => (vouch ? { applicationType: 'native' } : undefined)
      })
    })
    const send = (body: unknown, init: RequestInit = {}, query = '') =>
      vouching.handle(new Request(`${ISSUER}/register${query}`, { method: 'POST', body: JSON.stringify(body), ...init }))

    test('a mix of https and localhost is refused without it, and native with it', async () => {
      expect((await register(cursor)).status).toBe(400)
      const response = await send(cursor)
      expect(response.status).toBe(201)
      const body = await response.json()
      expect(body.application_type).toBe('native')
      expect(body.redirect_uris).toEqual(cursor.redirect_uris)
    })

    test('a client that says it is web is held to https all the same', async () => {
      expect((await send({ ...cursor, application_type: 'web' })).status).toBe(400)
      expect((await send({ ...cursor, application_type: 'desktop' })).status).toBe(400)
    })

    test('it lifts nothing a native client is held to', async () => {
      for (const uri of ['http://rp.example.com/cb', 'javascript:alert(1)']) {
        expect((await send({ ...cursor, redirect_uris: [uri] })).status).toBe(400)
      }
    })

    test('an update is vouched for again, or refused', async () => {
      const created = await (await send(cursor)).json()
      const init = { method: 'PUT', headers: { authorization: `Bearer ${created.registration_access_token}` } }
      const query = `?client_id=${created.client_id}`
      expect((await send(cursor, init, query)).status).toBe(200)
      vouch = false
      expect((await send(cursor, init, query)).status).toBe(400)
    })
  })

  // NFR-S12: a policy that reads the body would otherwise hold one of any size before the cap saw it.
  test('registrationPolicy never sees a body over the cap, by its declared length or as it streams in', async () => {
    const seen: number[] = []
    const reading = createProvider({
      interactionUrl: 'https://op.example.com/interaction',
      issuer: ISSUER,
      adapter,
      features: { dynamicRegistration: true },
      registrationPolicy: async request => {
        seen.push((await request.text()).length)
      }
    })
    const small = JSON.stringify(valid)
    const created = await (await reading.handle(new Request(`${ISSUER}/register`, { method: 'POST', body: small }))).json()
    const big = JSON.stringify({ ...valid, client_name: 'x'.repeat(MAX_BODY_BYTES) })
    const streamed = () => new Blob([big]).stream()
    const authorization = `Bearer ${created.registration_access_token}`
    for (const body of [() => big, streamed]) {
      const post = new Request(`${ISSUER}/register`, { method: 'POST', body: body() })
      expect((await reading.handle(post)).status).toBe(413)
      const put = new Request(`${ISSUER}/register?client_id=${created.client_id}`, {
        method: 'PUT',
        headers: { authorization },
        body: body()
      })
      expect((await reading.handle(put)).status).toBe(413)
    }
    expect(seen).toEqual([small.length])
  })

  test('registrationPolicy can refuse an open registration', async () => {
    const gated = createProvider({
      interactionUrl: 'https://op.example.com/interaction',
      issuer: ISSUER,
      adapter,
      features: { dynamicRegistration: true },
      registrationPolicy: request => {
        if (request.headers.get('authorization') !== 'Bearer initial') {
          throw new OAuthError('access_denied', { description: 'an initial access token is required' })
        }
      }
    })
    const refused = await gated.handle(new Request(`${ISSUER}/register`, { method: 'POST', body: JSON.stringify(valid) }))
    expect(refused.status).toBe(403)
    const allowed = await gated.handle(
      new Request(`${ISSUER}/register`, { method: 'POST', headers: { authorization: 'Bearer initial' }, body: JSON.stringify(valid) })
    )
    expect(allowed.status).toBe(201)
  })

  // RFC 7592: an update is new metadata; skipping the hook would let it bypass whatever the host vets.
  test('an update runs registrationPolicy too, which decides the PKCE exemption again', async () => {
    const seen: (string | undefined)[] = []
    let exempt = true
    const vetted = createProvider({
      interactionUrl: 'https://op.example.com/interaction',
      issuer: ISSUER,
      adapter,
      features: { dynamicRegistration: true },
      registrationPolicy: (_request, { existing }) => {
        seen.push(existing?.clientId)
        return { requirePkce: !exempt }
      }
    })
    const created = await (await vetted.handle(new Request(`${ISSUER}/register`, { method: 'POST', body: JSON.stringify(valid) }))).json()
    const update = (body: unknown) =>
      vetted.handle(
        new Request(`${ISSUER}/register?client_id=${created.client_id}`, {
          method: 'PUT',
          headers: { authorization: `Bearer ${created.registration_access_token}` },
          body: JSON.stringify(body)
        })
      )

    expect((await update({ ...valid, client_name: 'Renamed' })).status).toBe(200)
    expect(seen).toEqual([undefined, created.client_id])
    expect((await adapter.clients.find(created.client_id))?.requirePkce).toBe(false)

    exempt = false
    await update(valid)
    expect((await adapter.clients.find(created.client_id))?.requirePkce).toBe(true)
  })

  test('registration emits an audit event', async () => {
    await register(valid)
    expect(audit.map(event => event.action)).toEqual(['client.register'])
  })
})

describe('registration management (RFC 7592)', () => {
  const registered = async () => (await register(valid)).json()

  const call = (method: string, clientId: string, accessToken?: string, body?: unknown) =>
    provider.handle(
      new Request(`${ISSUER}/register?client_id=${encodeURIComponent(clientId)}`, {
        method,
        headers: { 'content-type': 'application/json', ...(accessToken && { authorization: `Bearer ${accessToken}` }) },
        ...(body ? { body: JSON.stringify(body) } : {})
      })
    )

  test('reads itself back with its token', async () => {
    const client = await registered()
    const response = await call('GET', client.client_id, client.registration_access_token)
    expect(response.status).toBe(200)
    expect((await response.json()).client_id).toBe(client.client_id)
  })

  test('updates itself', async () => {
    const client = await registered()
    const response = await call('PUT', client.client_id, client.registration_access_token, {
      ...valid,
      redirect_uris: ['https://rp.example.com/other']
    })
    expect(response.status).toBe(200)
    expect((await adapter.clients.find(client.client_id))?.redirectUris).toEqual(['https://rp.example.com/other'])
  })

  // FR-C9, FR-C21: the operator's settings are not metadata, so new metadata does not wipe them.
  test('an update keeps what the operator set, and drops registered metadata it leaves out', async () => {
    const client = await registered()
    const stored = (await adapter.clients.find(client.client_id)) as Client
    const operator = {
      requirePushedAuthorizationRequests: true,
      resourceServer: true,
      allowedUpstreams: ['corp'],
      accessTokenFormat: 'jwt' as const,
      frontchannelLogoutUri: 'https://rp.example.com/fc'
    }
    await adapter.clients.upsert?.({ ...stored, ...operator, backchannelLogoutUri: 'https://rp.example.com/bc' })

    const response = await call('PUT', client.client_id, client.registration_access_token, {
      ...valid,
      redirect_uris: ['https://rp.example.com/other']
    })
    expect(response.status).toBe(200)
    const updated = await adapter.clients.find(client.client_id)
    expect(updated).toMatchObject({ ...operator, redirectUris: ['https://rp.example.com/other'] })
    expect(updated?.backchannelLogoutUri).toBeUndefined()
  })

  // FR-C9, FR-C8: a resource server switching itself to `none` would let anyone introspect under its name.
  test('an update that changes how the client authenticates drops what the operator vouched for', async () => {
    const client = await registered()
    const stored = (await adapter.clients.find(client.client_id)) as Client
    await adapter.clients.upsert?.({ ...stored, resourceServer: true, allowedUpstreams: ['corp'] })

    const same = await call('PUT', client.client_id, client.registration_access_token, valid)
    expect(same.status).toBe(200)
    expect((await adapter.clients.find(client.client_id))?.resourceServer).toBe(true)

    const changed = await call('PUT', client.client_id, client.registration_access_token, {
      ...valid,
      token_endpoint_auth_method: 'none'
    })
    expect(changed.status).toBe(200)
    const updated = await adapter.clients.find(client.client_id)
    expect(updated?.resourceServer).toBeUndefined()
    expect(updated?.allowedUpstreams).toEqual(['corp'])
  })

  // Identity and the token guarding it are the server's to set, not the client's to choose.
  test('an update cannot change the client_id or its registration token', async () => {
    const client = await registered()
    await call('PUT', client.client_id, client.registration_access_token, {
      ...valid,
      client_id: 'chosen-by-me',
      registration_access_token: 'chosen-by-me'
    })
    const stored = await adapter.clients.find(client.client_id)
    expect(stored?.clientId).toBe(client.client_id)
    expect((await call('GET', client.client_id, client.registration_access_token)).status).toBe(200)
    expect((await call('GET', client.client_id, 'chosen-by-me')).status).toBe(401)
  })

  test('deletes itself', async () => {
    const client = await registered()
    const grant = {
      id: 'g1',
      accountId: 'u1',
      clientId: client.client_id,
      scopes: ['openid'],
      claims: [],
      resources: {},
      createdAt: Date.now()
    }
    await adapter.grants.upsert(grant)
    const token = {
      id: 't1',
      kind: 'access_token' as const,
      clientId: client.client_id,
      payload: {},
      expiresAt: Date.now() + 60_000
    }
    await adapter.artifacts.upsert(token)

    expect((await call('DELETE', client.client_id, client.registration_access_token)).status).toBe(204)
    expect(await adapter.clients.find(client.client_id)).toBeUndefined()
    // FR-T7: what it held goes with it.
    expect(await adapter.artifacts.find('access_token', 't1')).toBeUndefined()
    expect(await adapter.grants.find('g1')).toBeUndefined()
  })

  test('without the token it is refused', async () => {
    const client = await registered()
    expect((await call('GET', client.client_id)).status).toBe(401)
    expect((await call('GET', client.client_id, 'wrong')).status).toBe(401)
  })

  test("another client's token does not work", async () => {
    const mine = await registered()
    const theirs = await registered()
    expect((await call('DELETE', mine.client_id, theirs.registration_access_token)).status).toBe(401)
  })

  // Otherwise the endpoint enumerates which client ids exist.
  test('an unknown client is indistinguishable from a wrong token', async () => {
    const unknown = await call('GET', 'does-not-exist', 'whatever')
    const wrong = await call('GET', (await registered()).client_id, 'whatever')
    expect(unknown.status).toBe(wrong.status)
    expect(await unknown.json()).toEqual(await wrong.json())
  })
})

// RFC 8705 §2.1.2: a tls_client_auth client names exactly one thing its certificate must carry.
describe('tls_client_auth registration', () => {
  const mtls = (clientCertificateSans: boolean) => {
    provider = createProvider({
      interactionUrl: 'https://op.example.com/interaction',
      issuer: ISSUER,
      adapter,
      features: { dynamicRegistration: true },
      clientAuthMethods: ['tls_client_auth'],
      capabilities: { clientCertificate: true, clientCertificateSans }
    })
  }
  const asMtls = (names: Record<string, string>) => ({ ...valid, token_endpoint_auth_method: 'tls_client_auth', ...names })

  test('a SAN is stored and echoed', async () => {
    mtls(true)
    const response = await register(asMtls({ tls_client_auth_san_dns: 'rp.example.com' }))
    expect(response.status).toBe(201)
    const body = await response.json()
    expect(body.tls_client_auth_san_dns).toBe('rp.example.com')
    expect((await adapter.clients.find(body.client_id))?.tlsClientAuthSanDns).toBe('rp.example.com')
  })

  test('none, or more than one, is refused', async () => {
    mtls(true)
    const none = await register(asMtls({}))
    expect((await none.json()).error_description).toContain('exactly one')
    const two = await register(asMtls({ tls_client_auth_subject_dn: 'CN=rp', tls_client_auth_san_dns: 'rp.example.com' }))
    expect((await two.json()).error_description).toContain('exactly one')
  })

  test('a SAN is refused where the runtime supplies none, and the subject DN is not', async () => {
    mtls(false)
    expect((await (await register(asMtls({ tls_client_auth_san_uri: 'https://rp.example.com/id' }))).json()).error_description).toContain(
      'no certificate SANs'
    )
    expect((await register(asMtls({ tls_client_auth_subject_dn: 'CN=rp' }))).status).toBe(201)
  })

  test('an IP SAN must be an IP address', async () => {
    mtls(true)
    expect((await (await register(asMtls({ tls_client_auth_san_ip: 'rp.example.com' }))).json()).error_description).toContain(
      'not an IP address'
    )
  })
})
