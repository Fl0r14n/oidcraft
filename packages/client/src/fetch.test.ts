import { beforeEach, describe, expect, it } from 'bun:test'
import { Readable } from 'node:stream'
import type { OAuth } from './module'
import { createOAuth, idToken, installStorage, mockOAuthFunctions, registerOAuthCleanup } from './test-utils'

const local = installStorage()
registerOAuthCleanup()

/** A real local server, so the assertions are about what was sent rather than about a mock's arguments. */
let server: ReturnType<typeof Bun.serve>
let seen: Array<{ url: string; authorization: string | null; contentType: string | null; accept: string | null }>
let respond: () => Response

const origin = () => `http://localhost:${server.port}`

describe('authorized transport', () => {
  let oauth: OAuth
  let refresh: ReturnType<typeof mockOAuthFunctions>['refresh']

  beforeEach(() => {
    local.clear()
    seen = []
    respond = () => Response.json({ ok: true })
    server ??= Bun.serve({
      port: 0,
      fetch: request => {
        seen.push({
          url: new URL(request.url).pathname,
          authorization: request.headers.get('authorization'),
          contentType: request.headers.get('content-type'),
          accept: request.headers.get('accept')
        })
        return respond()
      }
    })
    const functions = mockOAuthFunctions()
    refresh = functions.refresh
    oauth = createOAuth({ ignorePaths: [/public/], functions, resourceOrigins: [origin()] })
  })

  describe('authHeaders', () => {
    it('returns the bearer', async () => {
      oauth.setToken({ access_token: 'at', token_type: 'Bearer' })

      expect(await oauth.authHeaders('/api/orders')).toEqual({ Authorization: 'Bearer at' })
    })

    it('refreshes an expired token before answering', async () => {
      refresh.mockResolvedValue({ access_token: 'fresh', token_type: 'Bearer', expires_in: 60 })
      oauth.setConfig({ tokenPath: '/t', clientId: 'c' })
      oauth.setToken({ access_token: 'stale', token_type: 'Bearer', refresh_token: 'r', expiresAt: Date.now() - 10_000 })

      expect(await oauth.authHeaders('/api/orders')).toEqual({ Authorization: 'Bearer fresh' })
      expect(refresh).toHaveBeenCalled()
    })

    // FR-L6: these parse only against the page, and the browser sends them to another origin.
    it('is empty for a scheme-relative or backslashed URL to another host', async () => {
      oauth.setToken({ access_token: 'at', token_type: 'Bearer' })

      expect(await oauth.authHeaders('//evil.example/steal')).toEqual({})
      expect(await oauth.authHeaders('\\\\evil.example\\steal')).toEqual({})
      expect(await oauth.authHeaders('https://evil.example/steal')).toEqual({})
    })

    it('is empty for an ignored path', async () => {
      oauth.setToken({ access_token: 'at', token_type: 'Bearer' })

      expect(await oauth.authHeaders('/api/public/products')).toEqual({})
    })

    it('is empty without a token', async () => {
      expect(await oauth.authHeaders('/api/orders')).toEqual({})
    })
  })

  describe('oauth.fetch', () => {
    it('sends the bearer', async () => {
      oauth.setToken({ access_token: 'at', token_type: 'Bearer' })

      await oauth.fetch(`${origin()}/api/orders`)

      expect(seen[0]?.url).toBe('/api/orders')
      expect(seen[0]?.authorization).toBe('Bearer at')
    })

    // R-4: headers passed in `init` replace a Request's own, so a Request lost every header it carried.
    it('keeps the headers of a Request, and adds the bearer to them', async () => {
      oauth.setToken({ access_token: 'at', token_type: 'Bearer' })

      await oauth.fetch(new Request(`${origin()}/api/orders`, { headers: { accept: 'text/csv' } }))

      expect(seen[0]?.accept).toBe('text/csv')
      expect(seen[0]?.authorization).toBe('Bearer at')
    })

    it('does not send it to an ignored path', async () => {
      oauth.setToken({ access_token: 'at', token_type: 'Bearer' })

      await oauth.fetch(`${origin()}/api/public/products`)

      expect(seen[0]?.authorization).toBeNull()
    })

    it('defaults Content-Type to JSON for a string body', async () => {
      // the platform would label this text/plain, which a strict API answers 415 to
      await oauth.fetch(`${origin()}/api/orders`, { method: 'POST', body: '{}' })

      expect(seen[0]?.contentType).toBe('application/json')
    })

    it('sends no Content-Type on a bodyless request', async () => {
      // the header describes a body that is not there, and a strict gateway may reject it
      await oauth.fetch(`${origin()}/api/orders`)

      expect(seen[0]?.contentType).toBeNull()
    })

    it('defaults Accept to JSON, body or not', async () => {
      // Accept is what actually asks for JSON back — Content-Type never did
      await oauth.fetch(`${origin()}/api/orders`)

      expect(seen[0]?.accept).toBe('application/json')
    })

    it('does not override an Accept the caller set', async () => {
      await oauth.fetch(`${origin()}/api/report.pdf`, { headers: { Accept: 'application/pdf' } })

      expect(seen[0]?.accept).toBe('application/pdf')
    })

    it('does not override a Content-Type the caller set', async () => {
      await oauth.fetch(`${origin()}/api/orders`, { method: 'POST', headers: { 'Content-Type': 'text/csv' }, body: 'a,b' })

      expect(seen[0]?.contentType).toBe('text/csv')
    })

    it('leaves a FormData body to type itself, boundary included', async () => {
      const body = new FormData()
      body.set('file', 'contents')

      await oauth.fetch(`${origin()}/api/upload`, { method: 'POST', body })

      // defaulting to JSON here would strip the multipart boundary and break the upload — a non-string
      // body is left alone precisely so this cannot happen
      expect(seen[0]?.contentType).toContain('multipart/form-data')
      expect(seen[0]?.contentType).toContain('boundary=')
    })

    it('leaves a Blob to keep the type it was created with', async () => {
      await oauth.fetch(`${origin()}/api/upload`, { method: 'POST', body: new Blob(['a,b'], { type: 'text/csv' }) })

      expect(seen[0]?.contentType).toBe('text/csv')
    })

    it('leaves URLSearchParams to type itself', async () => {
      await oauth.fetch(`${origin()}/api/orders`, { method: 'POST', body: new URLSearchParams({ a: 'b' }) })

      expect(seen[0]?.contentType).toContain('application/x-www-form-urlencoded')
    })

    it('shares one refresh across concurrent calls', async () => {
      refresh.mockResolvedValue({ access_token: 'fresh', token_type: 'Bearer', expires_in: 60 })
      oauth.setConfig({ tokenPath: '/t', clientId: 'c' })
      oauth.setToken({ access_token: 'stale', token_type: 'Bearer', refresh_token: 'r', expiresAt: Date.now() - 10_000 })

      await Promise.all([oauth.fetch(`${origin()}/api/a`), oauth.fetch(`${origin()}/api/b`), oauth.fetch(`${origin()}/api/c`)])

      // three requests, one refresh — checkToken's in-flight guard is what stops a thundering herd of
      // refreshes each invalidating the last one's refresh_token
      expect(refresh).toHaveBeenCalledTimes(1)
      expect(seen.every(r => r.authorization === 'Bearer fresh')).toBe(true)
    })

    it('keeps the caller headers', async () => {
      oauth.setToken({ access_token: 'at', token_type: 'Bearer' })

      const response = await oauth.fetch(`${origin()}/api/orders`, {
        method: 'POST',
        headers: { 'X-Custom': 'kept' },
        body: '{}'
      })

      expect(response.ok).toBe(true)
      expect(seen[0]?.authorization).toBe('Bearer at')
    })

    it('records a 401 body on the token and still lets the caller read it', async () => {
      oauth.setToken({ access_token: 'at' })
      respond = () => Response.json({ error: 'invalid_token' }, { status: 401 })

      const response = await oauth.fetch(`${origin()}/api/orders`)

      // the body is cloned, so storing it must not consume it
      expect(await response.json()).toEqual({ error: 'invalid_token' })
      expect(oauth.token()).toEqual({ error: 'invalid_token' })
      expect(oauth.hasError()).toBe(true)
    })

    // FR-L6: the error says why the session ended; anything else a server put in the body is not token state.
    it('keeps only error and error_description from a 401 body', async () => {
      oauth.setToken({ access_token: 'at' })
      respond = () =>
        Response.json(
          { error: 'invalid_token', error_description: 'expired', access_token: 'planted', refresh_token: 'planted' },
          { status: 401 }
        )

      await oauth.fetch(`${origin()}/api/orders`)

      expect(oauth.token()).toEqual({ error: 'invalid_token', error_description: 'expired' })
    })

    // RFC 9700 §2.3: a token sent to every URL a call names is a token handed to whoever owns the URL.
    it('sends the bearer only to this page, the provider and the origins named, and heeds only their 401s', async () => {
      const elsewhere = createOAuth({ ignorePaths: [/public/], functions: mockOAuthFunctions() })
      elsewhere.setConfig({ issuerPath: 'https://op.example.com' })
      elsewhere.setToken({ access_token: 'at', token_type: 'Bearer' })
      respond = () => Response.json({ error: 'invalid_token' }, { status: 401 })

      await elsewhere.fetch(`${origin()}/api/orders`)

      expect(seen[0]?.authorization).toBeNull()
      expect(elsewhere.token().access_token).toBe('at')
      for (const url of ['/api/orders', `${globalThis.location.origin}/api`, 'https://op.example.com/userinfo']) {
        expect(await elsewhere.authHeaders(url)).toEqual({ Authorization: 'Bearer at' })
      }
      expect(await elsewhere.authHeaders('https://op.example.com.evil.test/x')).toEqual({})
    })

    it('clears the session on a 401 with no JSON body, without rejecting', async () => {
      oauth.setToken({ access_token: 'at' })
      // a gateway's HTML 401. There is no error to keep, and none is invented — but the unparseable body
      // must not turn the caller's request into a rejection
      respond = () => new Response('<html>401</html>', { status: 401, headers: { 'Content-Type': 'text/html' } })

      const response = await oauth.fetch(`${origin()}/api/orders`)

      expect(response.status).toBe(401)
      expect(oauth.token()).toEqual({})
      expect(oauth.isAuthorized()).toBe(false)
    })

    // FR-L6: a slow upload is checked once it is in, by when its token may have expired and been refreshed.
    describe('answered 401 for a token that lapsed while the request was under way', () => {
      const ada = { token_type: 'Bearer', id_token: idToken({ sub: 'ada' }), refresh_token: 'r' }
      const old = { ...ada, access_token: 'old', expiresAt: Date.now() + 600_000 }
      const fresh = { ...ada, access_token: 'fresh', expiresAt: Date.now() + 1_800_000 }
      /** The API as a buffering proxy leaves it: `meanwhile` is what happens before it looks at the first request's token. */
      const upload = async (meanwhile: () => void, init: RequestInit = { method: 'POST', body: 'file' }, over = {}) => {
        oauth.setConfig({ tokenPath: '/t', clientId: 'c' })
        oauth.setToken({ ...old, ...over })
        respond = () => {
          if (seen.length === 1) meanwhile()
          return seen.at(-1)?.authorization === 'Bearer fresh' ? Response.json({ ok: true }) : new Response(null, { status: 401 })
        }
        const response = await oauth.fetch(`${origin()}/api/upload`, init)
        return { status: response.status, sent: seen.map(({ authorization }) => authorization) }
      }

      it('sends it again with the token the session has by then', async () => {
        const { status, sent } = await upload(() => oauth.setToken(fresh))

        expect(status).toBe(200)
        expect(sent).toEqual(['Bearer old', 'Bearer fresh'])
        expect(oauth.token().access_token).toBe('fresh')
      })

      it('refreshes first where nothing else has', async () => {
        refresh.mockResolvedValue({ access_token: 'fresh', token_type: 'Bearer', expires_in: 600 })

        const { status, sent } = await upload(() => oauth.setToken({ ...old, expiresAt: Date.now() - 1 }))

        expect(status).toBe(200)
        expect(sent).toEqual(['Bearer old', 'Bearer fresh'])
        expect(refresh).toHaveBeenCalledTimes(1)
      })

      it('sends a Request without a body again, and keeps the session of one whose body is spent', async () => {
        const url = `${origin()}/api/upload`
        for (const [request, sent] of [
          [new Request(url), ['Bearer old', 'Bearer fresh']],
          [new Request(url, { method: 'POST', body: 'file' }), ['Bearer old']]
        ] as const) {
          seen = []
          oauth.setToken(old)
          respond = () => {
            oauth.setToken(fresh)
            return new Response(null, { status: seen.length === 1 ? 401 : 200 })
          }
          await oauth.fetch(request)

          expect(seen.map(({ authorization }) => authorization)).toEqual([...sent])
          expect(oauth.token().access_token).toBe('fresh')
        }
      })

      it("neither sends it under another person's token nor ends their session", async () => {
        const grace = { ...fresh, id_token: idToken({ sub: 'grace' }) }

        const { status, sent } = await upload(() => oauth.setToken(grace))

        expect(status).toBe(401)
        expect(sent).toEqual(['Bearer old'])
        expect(oauth.token()).toEqual(grace)
      })

      it('takes the same `sub` at another provider for another person', async () => {
        const one = { id_token: idToken({ iss: 'https://a.example', sub: '1' }) }
        const other = { ...fresh, id_token: idToken({ iss: 'https://b.example', sub: '1' }) }

        const { sent } = await upload(() => oauth.setToken(other), undefined, one)

        expect(sent).toEqual(['Bearer old'])
        expect(oauth.token()).toEqual(other)
      })

      it('does not send it from another storage key, whoever is signed in there', async () => {
        const { sent } = await upload(() => {
          oauth.setStorageKey('workspace-b')
          oauth.setToken(fresh)
        })

        expect(sent).toEqual(['Bearer old'])
        expect(oauth.token().access_token).toBe('fresh')
      })

      it('does not send twice what can be read once, and keeps the session', async () => {
        const once = async function* () {
          yield new TextEncoder().encode('file')
        }
        for (const body of [new Blob(['file']).stream(), once(), Readable.from(['file'])]) {
          seen = []
          const { status, sent } = await upload(() => oauth.setToken(fresh), { method: 'POST', body: body as BodyInit })

          expect(status).toBe(401)
          expect(sent).toEqual(['Bearer old'])
          expect(oauth.token().access_token).toBe('fresh')
        }
      })

      it('sends it again once, and ends the session when its new token is refused too', async () => {
        const { status, sent } = await upload(() => oauth.setToken({ ...fresh, access_token: 'refused' }))

        expect(status).toBe(401)
        expect(sent).toEqual(['Bearer old', 'Bearer refused'])
        expect(oauth.token()).toEqual({})
      })

      it('leaves whoever signed in while a request sent signed out was under way', async () => {
        const { status, sent } = await upload(() => oauth.setToken({ ...fresh, access_token: 'hers' }), undefined, {
          access_token: undefined
        })

        expect(status).toBe(401)
        expect(sent).toEqual([null])
        expect(oauth.token().access_token).toBe('hers')
      })

      it('leaves a sign-out as it was', async () => {
        await upload(() => oauth.setToken({}))

        expect(oauth.token()).toEqual({})
        expect(seen).toHaveLength(1)
      })

      it('ends the session whose token is refused while it is still the one', async () => {
        const { sent } = await upload(() => undefined)

        expect(sent).toEqual(['Bearer old'])
        expect(refresh).not.toHaveBeenCalled()
        expect(oauth.token()).toEqual({})
      })

      it('tells an HTTP client of its own the same, by the `Authorization` it sent', () => {
        oauth.setToken(fresh)
        oauth.onUnauthorized(`${origin()}/api`, undefined, undefined, 'Bearer old')
        expect(oauth.token().access_token).toBe('fresh')
        oauth.onUnauthorized(`${origin()}/api`, undefined, undefined, 'Bearer fresh')
        expect(oauth.token()).toEqual({})
      })
    })

    it('leaves the token alone on other statuses', async () => {
      const initial = { access_token: 'at' }
      oauth.setToken(initial)
      respond = () => new Response('boom', { status: 500 })

      const response = await oauth.fetch(`${origin()}/api/orders`)

      expect(response.status).toBe(500)
      expect(oauth.token()).toEqual(initial)
    })

    it('does not reject on a non-2xx — fetch semantics, not axios', async () => {
      respond = () => new Response('nope', { status: 403 })

      expect((await oauth.fetch(`${origin()}/api/orders`)).status).toBe(403)
    })
  })
})
