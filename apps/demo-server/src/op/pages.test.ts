/// <reference types="bun" />
import { afterAll, describe, expect, test } from 'bun:test'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pagePolicy, pageRoutes } from './pages'

const dir = await mkdtemp(join(tmpdir(), 'oidcraft-pages-'))
await Bun.write(join(dir, 'index.html'), '<!doctype html><title>An app</title><script type="module" src="./main.ts"></script>')
await Bun.write(join(dir, 'main.ts'), 'document.title = "started"')
const bundle = (await import(join(dir, 'index.html'))).default
afterAll(() => rm(dir, { recursive: true }))

describe.each([true, false])('an app page, development %p', development => {
  const serve = () =>
    Bun.serve({
      port: 0,
      development,
      routes: pageRoutes({ '/account': bundle }, ['https://id.example']),
      fetch: () => new Response(null, { status: 404 })
    })

  test.each(['/account', '/account/callback?code=x'])('%s comes unframeable and under the policy', async path => {
    await using server = serve()
    const response = await fetch(new URL(path, server.url))
    expect(response.status).toBe(200)
    expect(response.headers.get('content-type')).toContain('text/html')
    expect(await response.text()).toContain('<title>An app</title>')
    const policy = response.headers.get('content-security-policy') ?? ''
    expect(policy).toContain("default-src 'none'")
    expect(policy).toContain("frame-ancestors 'none'")
    expect(policy).toContain("connect-src 'self' https://id.example;")
    expect(policy).not.toContain('unsafe')
    expect(response.headers.get('x-frame-options')).toBe('DENY')
  })

  test('its script is served from the same origin', async () => {
    await using server = serve()
    const html = await (await fetch(new URL('/account', server.url))).text()
    const src = html.match(/<script[^>]* src="([^"]+)"/)?.[1] as string
    expect((await fetch(new URL(src, server.url))).status).toBe(200)
  })
})

test('a page with nothing inline allows nothing inline', () => {
  expect(pagePolicy('<script type="module" src="/a.js"></script>', [])).toContain("script-src 'self';")
})
