import { afterAll, beforeAll, describe, expect, test } from 'bun:test'
import { X509Certificate } from 'node:crypto'
import { createServer, request } from 'node:https'
import type { Client } from '@oidcraft/adapter'
import { memoryAdapter } from '@oidcraft/adapter/memory'
import { certificateThumbprint } from '../../binding/mtls'
import { createProvider } from '../../provider'
import { client } from '../../test-flow'
import { toNodeHandler } from './index'
import { type Identity, mint } from './test-pki'

// G-8: the certificate has to cross a real handshake, on whichever runtime runs this; Bun before 1.5 handed over an empty one.
const ISSUER = 'https://localhost'
const ca = mint('Test CA')
const listener = mint('localhost', { issuer: ca, dnsNames: ['localhost'] })
const signed = mint('rp', { issuer: ca, dnsNames: ['rp.example.com'] })
const other = mint('other', { issuer: ca })
const expired = mint('rp', { issuer: ca, days: -1 })
const impostor = mint('rp', { issuer: mint('Other CA') })
const selfSigned = mint('self')

const thumbprintOf = ({ cert }: Identity) => certificateThumbprint(new X509Certificate(cert).raw)

const adapter = await memoryAdapter()
const register = (over: Partial<Client>) =>
  adapter.clients.upsert?.(client({ grantTypes: ['client_credentials'], scopes: ['profile'], certificateBoundAccessTokens: true, ...over }))
await register({ clientId: 'by-name', tokenEndpointAuthMethod: 'tls_client_auth', tlsClientAuthSubjectDn: 'CN=rp' })
await register({ clientId: 'by-san', tokenEndpointAuthMethod: 'tls_client_auth', tlsClientAuthSanDns: 'rp.example.com' })
await register({
  clientId: 'by-key',
  tokenEndpointAuthMethod: 'self_signed_tls_client_auth',
  jwks: { keys: [{ 'x5t#S256': await thumbprintOf(selfSigned) }] }
})

const provider = createProvider({
  issuer: ISSUER,
  adapter,
  interactionUrl: `${ISSUER}/interaction`,
  capabilities: { clientCertificate: true, clientCertificateSans: true },
  clientAuthMethods: ['tls_client_auth', 'self_signed_tls_client_auth']
})

// rejectUnauthorized off, or the listener would refuse a self-signed certificate before the provider saw it (RFC 8705 §2.2).
const server = createServer(
  { key: listener.keyPem, cert: listener.cert, ca: ca.cert, requestCert: true, rejectUnauthorized: false },
  toNodeHandler(provider.handle, ISSUER)
)
let port = 0
beforeAll(async () => {
  await new Promise<void>(resolve => server.listen(0, 'localhost', resolve))
  port = (server.address() as { port: number }).port
})
afterAll(() => server.close())

const post = (path: string, body: Record<string, string>, identity?: Identity) =>
  new Promise<{ status: number; body: Record<string, unknown> }>((resolve, reject) => {
    const sent = request(
      {
        host: 'localhost',
        port,
        path,
        method: 'POST',
        agent: false,
        ca: ca.cert,
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        ...(identity && { cert: identity.cert, key: identity.keyPem })
      },
      async response => {
        let text = ''
        for await (const chunk of response) text += chunk
        resolve({ status: response.statusCode ?? 0, body: JSON.parse(text) })
      }
    )
    sent.on('error', reject)
    sent.end(new URLSearchParams(body).toString())
  })

const tokenFor = (clientId: string, identity?: Identity) =>
  post('/token', { grant_type: 'client_credentials', client_id: clientId }, identity)

describe('mTLS over a real handshake (RFC 8705, FR-C4, FR-C13)', () => {
  test('tls_client_auth authenticates by subject and by SAN', async () => {
    expect((await tokenFor('by-name', signed)).status).toBe(200)
    expect((await tokenFor('by-san', signed)).status).toBe(200)
  })

  test('self_signed_tls_client_auth authenticates by the registered certificate', async () => {
    expect((await tokenFor('by-key', selfSigned)).status).toBe(200)
    expect((await tokenFor('by-key', signed)).body.error).toBe('invalid_client')
  })

  test('the right name on a certificate the CA did not vouch for, or no longer does, is refused', async () => {
    expect((await tokenFor('by-name', impostor)).body.error).toBe('invalid_client')
    expect((await tokenFor('by-name', expired)).body.error).toBe('invalid_client')
  })

  test("another client's certificate, or none, is refused", async () => {
    expect((await tokenFor('by-name', other)).body.error).toBe('invalid_client')
    expect((await tokenFor('by-name')).body.error).toBe('invalid_client')
  })

  test('the token is bound to the certificate that crossed the wire', async () => {
    const { body } = await tokenFor('by-name', signed)
    const introspected = await post('/introspect', { token: String(body.access_token), client_id: 'by-name' }, signed)
    expect(introspected.body).toMatchObject({ active: true, cnf: { 'x5t#S256': await thumbprintOf(signed) } })
  })

  test('connections side by side each keep their own certificate', async () => {
    const clients = [
      ['by-name', signed],
      ['by-key', selfSigned]
    ] as const
    const answers = await Promise.all(
      Array.from({ length: 40 }, async (_, index) => {
        const [right, wrong] = index % 2 ? [clients[0], clients[1]] : [clients[1], clients[0]]
        return [(await tokenFor(right[0], right[1])).status, (await tokenFor(right[0], wrong[1])).status]
      })
    )
    expect(new Set(answers.map(String))).toEqual(new Set(['200,401']))
  })
})
