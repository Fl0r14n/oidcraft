import { afterAll, describe, expect, test } from 'bun:test'
import { X509Certificate } from 'node:crypto'
import { createServer } from 'node:http'
import { connect } from 'node:net'
import { memoryAdapter } from '@oidcraft/adapter/memory'
import { certificateThumbprint } from '../../binding/mtls'
import { createProvider } from '../../provider'
import { nodeContext, subjectAltNames, toNodeHandler, toRequest } from './index'
import { CA_SIGNED, SAN_CERTIFICATE, SELF_SIGNED } from './test-certificates'

const adapter = await memoryAdapter()
const provider = createProvider({ interactionUrl: 'https://op.example.com/interaction', issuer: 'http://127.0.0.1:0', adapter })

/** The bridge only proves anything against a real node:http server (FR-R3). */
const server = createServer(toNodeHandler(provider.handle, 'http://127.0.0.1'))
await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
const { port } = server.address() as { port: number }
const base = `http://127.0.0.1:${port}`

afterAll(() => server.close())

describe('node bridge', () => {
  test('serves discovery through node:http', async () => {
    const response = await fetch(`${base}/.well-known/openid-configuration`)
    expect(response.status).toBe(200)
    expect((await response.json()).issuer).toBe('http://127.0.0.1:0')
  })

  test('serves jwks and preserves response headers', async () => {
    const response = await fetch(`${base}/jwks`)
    expect(response.status).toBe(200)
    expect(response.headers.get('cache-control')).toContain('max-age')
    expect((await response.json()).keys).toHaveLength(2)
  })

  test('carries a POST body through to the handler', async () => {
    const response = await fetch(`${base}/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'grant_type=authorization_code&client_id=ghost'
    })
    expect(response.status).toBe(401)
    expect((await response.json()).error).toBe('invalid_client')
  })

  test('preserves the status and the OAuth error shape', async () => {
    const response = await fetch(`${base}/nope`)
    expect(response.status).toBe(404)
    expect((await response.json()).error).toBe('invalid_request')
  })

  test('preserves a 405 and its Allow header', async () => {
    const response = await fetch(`${base}/jwks`, { method: 'POST' })
    expect(response.status).toBe(405)
    expect(response.headers.get('allow')).toBe('GET')
  })

  // `fetch` cannot write these: each is a request `node:http` accepts and `Request` refuses.
  test.each(['GET //', 'GET //[', 'GET http://%'])('answers %s with a 400 rather than rejecting', async line => {
    const answer = await new Promise<string>((resolve, reject) => {
      let text = ''
      const socket = connect(port, '127.0.0.1', () => socket.write(`${line} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n`))
      socket.setEncoding('utf8')
      socket.on('data', chunk => {
        text += chunk
      })
      socket.on('end', () => resolve(text))
      socket.on('error', reject)
    })
    expect(answer).toStartWith('HTTP/1.1 400 ')
  })
})

describe('nodeContext', () => {
  const incoming = (forwardedFor?: string) =>
    ({ headers: forwardedFor ? { 'x-forwarded-for': forwardedFor } : {}, socket: { remoteAddress: '10.0.0.2' } }) as never

  // NFR-S6: everything left of the proxy's own entry was written by the client.
  test('with trustProxy, takes the address the proxy appended, not one the client wrote', () => {
    const context = nodeContext({ trustProxy: true })(incoming('6.6.6.6, 203.0.113.9'))
    expect(context.clientIp).toBe('203.0.113.9')
  })

  test('without trustProxy, the header is ignored', () => {
    expect(nodeContext()(incoming('6.6.6.6')).clientIp).toBe('10.0.0.2')
  })

  // A stand-in socket carrying the DER a TLS socket would; mtls.test.ts runs the real handshake.
  const presenting = (pem: string, authorized: boolean) =>
    ({
      headers: {},
      socket: { remoteAddress: '10.0.0.2', authorized, getPeerCertificate: () => ({ raw: new X509Certificate(pem).raw }) }
    }) as never

  test('a CA-verified certificate arrives verified, with its subject as an RFC 4514 name', async () => {
    const certificate = nodeContext()(presenting(CA_SIGNED, true)).clientCertificate
    expect(certificate).toEqual({
      thumbprint: await certificateThumbprint(new X509Certificate(CA_SIGNED).raw),
      verified: true,
      subjectDn: 'CN=rp,O=Acme\\, Inc.,C=US',
      issuerDn: 'CN=Test CA'
    })
  })

  // RFC 8705 §2.2: the listener cannot verify a self-signed certificate, and need not — the handshake proved its key.
  test('a certificate the listener did not verify still arrives, marked unverified', () => {
    const certificate = nodeContext()(presenting(SELF_SIGNED, false)).clientCertificate
    expect(certificate).toMatchObject({ verified: false, subjectDn: 'CN=self' })
  })

  // RFC 8705 §2.1.2: what a tls_client_auth client may register its certificate by, besides its subject.
  test('a certificate arrives with its SANs, a quoted one read whole', () => {
    expect(nodeContext()(presenting(SAN_CERTIFICATE, true)).clientCertificate).toMatchObject({
      verified: true,
      subjectDn: 'CN=rp-san',
      sanDnsNames: ['RP.Example.COM'],
      sanUris: ['https://rp.example.com/clients/a,b'],
      sanIps: ['2001:DB8:0:0:0:0:0:1', '192.0.2.7'],
      sanEmails: ['Ops@Example.COM']
    })
  })

  test('a SAN value with a comma or a quote is JSON-quoted, and read as one value', () => {
    expect(subjectAltNames('DNS:a.example, URI:"https://x.example/a\\u002cb", URI:"say \\"hi\\"", email:a@b.example')).toEqual([
      ['DNS', 'a.example'],
      ['URI', 'https://x.example/a,b'],
      ['URI', 'say "hi"'],
      ['email', 'a@b.example']
    ])
    expect(subjectAltNames(undefined)).toEqual([])
  })

  test('no certificate presented is none', () => {
    const plain = { headers: {}, socket: { authorized: false, getPeerCertificate: () => ({}) } } as never
    expect(nodeContext()(plain).clientCertificate).toBeUndefined()
  })
})

describe('toRequest', () => {
  test("rebuilds the whole path from Express's originalUrl when a mount stripped it", () => {
    const incoming = { url: '/token', originalUrl: '/oidc/token', method: 'GET', headers: {} } as unknown as Parameters<typeof toRequest>[0]
    expect(toRequest(incoming, 'https://op.example.com/oidc').url).toBe('https://op.example.com/oidc/token')
  })
})
