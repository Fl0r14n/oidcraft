/// <reference types="bun" />

import { bunContext } from '@oidcraft/provider/runtimes/bun'
import { ASSETS, assets } from '@oidcraft/ui'
import { serve, type Server } from 'bun'
import { accountApi } from './src/account/api'
import { adminApi } from './src/admin/api'
import { fapiDemoRoutes } from './src/fapi/demo'
import { brokerCallback } from './src/interaction/broker'
import { routesFor } from './src/interaction/routes'
import { mcpEnabled, mcpRoutes } from './src/mcp/server'
import { issuer, optional } from './src/op/env'
import { withFrontChannel } from './src/op/logout'
import { pageRoutes } from './src/op/pages'
import { control } from './src/op/provider'
import { realms, realmsEnabled, siteOf } from './src/op/realms'

const port = Number(Bun.env.SERVER_PORT ?? 3001)
// In development Bun serves an HTML bundle only to a Host of localhost or this name; 0.0.0.0 does not widen it.
const hostname = optional('SERVER_HOSTNAME')
// Discovery 1.0 §3 and RFC 8414 §2 require an https issuer even on loopback.
const cert = optional('SERVER_TLS_CERT')
// TLS 1.2 limited to the four suites FAPI 2.0 permits (BCP 195); TLS 1.3 suites are all acceptable.
const TLS12_CIPHERS = 'ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384'
const key = optional('SERVER_TLS_KEY')

// A route, not a file read: only the bundler substitutes the script and style tags.
const admin = (await import('./src/admin/index.html')).default
const account = (await import('./src/account/index.html')).default

// The issuer the apps were bundled with, which they call from whichever origin served them.
const publicIssuer = optional('OIDCRAFT_PUBLIC_ISSUER')
const issuerOrigin = publicIssuer && new URL(publicIssuer).origin

const server = serve({
  port,
  ...(hostname && { hostname }),
  ...(cert && key && { tls: { cert: Bun.file(cert), key: Bun.file(key), ciphers: TLS12_CIPHERS } }),
  routes: {
    // More specific than '/admin/*', so the API is not swallowed by the SPA shell.
    '/admin/api/*': request =>
      adminApi(control.provider, realms, request, new URL(request.url)).then(response => response ?? new Response(null, { status: 404 })),
    [ASSETS]: assets,
    '/account/api/*': request =>
      accountApi(request, new URL(request.url)).then(response => response ?? new Response(null, { status: 404 })),
    ...pageRoutes({ '/admin': admin, '/account': account }, issuerOrigin ? [issuerOrigin] : [])
  },
  fetch: (request, server) => withFrontChannel(() => route(request, server))
})

async function route(request: Request, server: Server<undefined>) {
  const url = new URL(request.url)
  const site = await siteOf(request)
  if (!site) return new Response('No such realm', { status: 404 })
  const { provider, screens } = site
  const routes = routesFor(site)
  const context = bunContext(server)(request)
  if (url.pathname.startsWith('/interaction/')) {
    const response = await routes.interactionRoutes(request, url, context.clientIp)
    if (response) return response
  }
  if (url.pathname === '/reset') return routes.resetRoutes(request, url, context.clientIp)
  if (url.pathname === '/email-sign-in') return routes.emailSignInRoutes(request, url)
  if (url.pathname === '/federation/callback' && site.brokering) {
    const response = await brokerCallback(request, url)
    if (response) return response
  }
  if (mcpEnabled && site === control) {
    const response = await mcpRoutes(provider, request, url)
    if (response) return response
  }
  if (url.pathname.startsWith('/fapi-demo') && site === control) {
    const response = await fapiDemoRoutes(provider, request, url)
    if (response) return response
  }
  if (url.pathname === '/device' || url.pathname === '/device/decide') {
    const response = await routes.deviceRoutes(request, url, context.clientIp)
    if (response) return response
  }
  const response = await provider.handle(request, context)
  const browserFacing = url.pathname === '/authorize' || url.pathname === provider.config.routes.endSession
  // D-9: the code alone; a description can carry what the request chose, a client id among it, onto this server's page.
  if (browserFacing && response.status >= 400 && response.headers.get('content-type')?.includes('json')) {
    const { error } = await response.json()
    return screens.error(error, undefined, response.status)
  }
  // The provider answers a logout with nowhere to go back to in plain text; a person is shown a page, its cookie still cleared.
  if (url.pathname === provider.config.routes.endSession && response.headers.get('content-type')?.startsWith('text/plain')) {
    const page = await screens.message('You are signed out', 'You can close this page.')
    for (const cookie of response.headers.getSetCookie()) page.headers.append('set-cookie', cookie)
    return page
  }
  return response
}

const base = issuer()
console.log(`op on ${server.url.origin}, issuer ${base}`)
console.log(`  discovery  ${base}/.well-known/openid-configuration`)
console.log(`  jwks       ${base}/jwks`)
console.log(`  admin      ${base}/admin`)
console.log(`  account    ${base}/account`)
console.log(`  device     ${base}/device`)
if (realmsEnabled) console.log(`  realms     http://<realm>.localhost:${server.port} — create them in the admin`)
