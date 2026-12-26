/// <reference types="bun" />
import type { HTMLBundle, Server } from 'bun'

const INLINE_SCRIPT = /<script>([\s\S]*?)<\/script>/g

const sha256 = (text: string) => new Bun.CryptoHasher('sha256').update(text).digest('base64')

/** FR-L4: a script injected into the page reads its tokens. `connect` is each other origin the page calls. */
export const pagePolicy = (html: string, connect: string[]) => {
  // Bun's dev server puts one inline script in the page; a production page has none, so nothing inline is allowed.
  const inline = [...html.matchAll(INLINE_SCRIPT)].map(([, script]) => `'sha256-${sha256(script as string)}'`)
  return [
    "default-src 'none'",
    ["script-src 'self'", ...inline].join(' '),
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self' data:",
    ["connect-src 'self'", ...connect].join(' '),
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'"
  ].join('; ')
}

/**
 * Each app at `path` and every path below it, under `pagePolicy`. `Bun.serve` sets no header on an HTML bundle, so the
 * bundle is mounted where only this process knows, and the public route adds the headers to what it reads there. A
 * fixed path would serve the same app frameable.
 */
export const pageRoutes = (pages: Record<string, HTMLBundle>, connect: string[] = []) => {
  const hidden = `/${crypto.randomUUID()}`
  const page = (path: string) => async (_: Request, server: Server<undefined>) => {
    // This process's own listener, whose certificate need not be one this process trusts.
    const bundled = await fetch(new URL(hidden + path, server.url), { tls: { rejectUnauthorized: false } })
    const html = await bundled.text()
    return new Response(html, {
      status: bundled.status,
      headers: {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-cache',
        'content-security-policy': pagePolicy(html, connect),
        'x-frame-options': 'DENY',
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'same-origin'
      }
    })
  }
  return Object.fromEntries(
    Object.entries(pages).flatMap(([path, bundle]) => [
      [hidden + path, bundle],
      [path, page(path)],
      [`${path}/*`, page(path)]
    ])
  )
}
