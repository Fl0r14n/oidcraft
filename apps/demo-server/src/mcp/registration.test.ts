import { expect, test } from 'bun:test'
import { memoryAdapter } from '@oidcraft/adapter/memory'
import { createProvider } from '@oidcraft/provider'
import { registrationPolicy } from './registration'

const ISSUER = 'https://op.example.com'
const PORTAL = 'https://www.cursor.com/agents/mcp/oauth/callback'
const LOOPBACK = 'http://localhost:8787/callback'

const provider = createProvider({
  issuer: ISSUER,
  adapter: await memoryAdapter(),
  interactionUrl: `${ISSUER}/interaction`,
  features: { dynamicRegistration: true },
  registrationPolicy
})

const send = (body: string) => provider.handle(new Request(`${ISSUER}/register`, { method: 'POST', body }))
const register = (redirect_uris: unknown, over = {}) =>
  send(JSON.stringify({ client_name: 'Cursor', redirect_uris, token_endpoint_auth_method: 'none', ...over }))

test('Cursor registers as native, with both redirects and with the loopback it retries with', async () => {
  for (const uris of [[PORTAL, LOOPBACK], [LOOPBACK]]) {
    const response = await register(uris)
    expect(response.status).toBe(201)
    expect((await response.json()).application_type).toBe('native')
  }
})

test('no other client is let through, whatever it calls itself', async () => {
  for (const uris of [
    ['https://rp.example.com/cb', LOOPBACK],
    [PORTAL, 'http://localhost:3000/callback'],
    ['http://localhost:3000/callback']
  ]) {
    expect((await register(uris)).status).toBe(400)
  }
  expect((await register([PORTAL, LOOPBACK], { application_type: 'web' })).status).toBe(400)
  expect((await (await register([PORTAL])).json()).application_type).toBe('web')
})

test('a body that is not a registration is still the client error it was', async () => {
  for (const body of ['not json', 'null', '[]', '{"redirect_uris":"x"}']) {
    const response = await send(body)
    expect({ body, status: response.status }).toEqual({ body, status: 400 })
  }
})
