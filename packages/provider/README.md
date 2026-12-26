# @oidcraft/provider

An OpenID Provider library for TypeScript. You bring the server and the login screens; oidcraft
brings the protocol: authorization, tokens, sessions, logout, and signing people in through Google,
Microsoft or any other OpenID provider. One build runs on Bun, Node, Deno and Cloudflare Workers.

> **Status: early.** The OpenID Foundation conformance suite's `basic`, `config` and FAPI 2.0 plans
> pass in CI, which is a passing run, not a certification. No deployment has used it in production yet. See
> [PLAN.md](https://github.com/Fl0r14n/oidcraft/blob/main/PLAN.md) for exactly what that means.

- [Install](#install)
- [The smallest provider](#the-smallest-provider)
- [Your login screens](#your-login-screens)
- [Local accounts](#local-accounts)
- [Sign in with Google or Microsoft](#sign-in-with-google-or-microsoft)
- [Storage](#storage)
- [Node, Express, Fastify, Deno and Workers](#node-express-fastify-deno-and-workers)
- [Several issuers in one process](#several-issuers-in-one-process)
- [For MCP servers](#for-mcp-servers)
- [Before production](#before-production)
- [What it does](#what-it-does)

## Install

```sh
bun add @oidcraft/provider @oidcraft/adapter       # or npm install
bun add @oidcraft/drizzle drizzle-orm              # or @oidcraft/kysely, @oidcraft/typeorm, @oidcraft/redis
```

`@oidcraft/adapter` is the storage contract, with an in-memory adapter for development and tests.
Each database adapter is its own package, peering on the contract and on your database library, so
you install only the one you use. The provider depends on `jose` and nothing else from outside.

## The smallest provider

```ts
import { memoryAdapter } from '@oidcraft/adapter/memory'
import { createProvider } from '@oidcraft/provider'

const adapter = await memoryAdapter({
  accounts: {
    find: async accountId => ({ accountId, claims: {} }),
    claims: async accountId => ({ name: accountId })
  }
})

await adapter.clients.upsert?.({
  clientId: 'demo',
  redirectUris: ['http://localhost:3000/callback'],
  grantTypes: ['authorization_code', 'refresh_token'],
  responseTypes: ['code'],
  scopes: ['openid', 'profile'],
  tokenEndpointAuthMethod: 'none',
  createdAt: Date.now(),
  updatedAt: Date.now()
})

const provider = createProvider({
  issuer: 'http://localhost:3001',
  adapter,
  interactionUrl: 'http://localhost:3001/interaction'
})

Bun.serve({ port: 3001, fetch: request => provider.handle(request) })
```

That is a real provider: discovery at `/.well-known/openid-configuration`, keys at `/jwks`, and an
authorization endpoint for the client `demo`. The test suite runs this exact block from this file.

`provider.handle` takes a `Request` and returns a `Response`. It routes the protocol endpoints itself
and answers anything else with a 404, so you serve your own pages beside it. The one page it cannot
work without is the login screen.

## Your login screens

oidcraft renders no HTML. When the authorization endpoint needs a person (to sign in, or to agree
to what an application asks for), it redirects to `interactionUrl/<id>`. Your page reads what is
being asked and answers it:

```ts
// GET /interaction/:id — show the right screen
const view = await provider.interactions.find(id)
// view.kind is 'login', 'consent' or 'logout'; view.clientId, view.scopes and view.prompt say what is asked

// POST /interaction/:id/login — once you have checked who this is. The cookie proves this is the
// browser the provider sent here, not a page that posted someone else's credentials to it.
const cookie = request.headers.get('cookie')
const { redirectTo, setCookie } = await provider.interactions.complete(id, { login: { accountId: 'ada', amr: ['pwd'] } }, cookie)
const headers = new Headers({ location: redirectTo })
if (setCookie) headers.append('set-cookie', setCookie)
return new Response(null, { status: 303, headers })

// POST /interaction/:id/consent — the person agreed (or answer { error: { error: 'access_denied' } })
await provider.interactions.complete(id, { consent: { scopes: view.scopes, claims: view.claims } }, cookie)
```

The interaction routes have to be served on the issuer's host: the redirect there sets a
browser-binding cookie, and `complete` refuses an answer that does not carry it.

After each answer the provider re-evaluates the original request and may ask again. A person who
just signed in can still be asked for consent, so one interaction can be followed by another.
Consent is remembered per application, so a returning user is not asked twice.

## Local accounts

`@oidcraft/provider/accounts` gives you usernames and passwords, hashed with argon2id, plus passkeys, TOTP
authenticator apps, recovery codes, lockout after repeated failures, password reset, and sign-in by a link emailed to an
address:

```ts
import { createProvider } from '@oidcraft/provider'
import { createAccounts } from '@oidcraft/provider/accounts'
import { bunPasswordHasher } from '@oidcraft/provider/runtimes/bun' // nodePasswordHasher on Node

const accounts = createAccounts({
  adapter: storage,
  hasher: bunPasswordHasher,
  secretKey: Bun.env.TOTP_KEY as string, // generateSecretKey() makes one; it seals TOTP secrets and keys recovery codes
  issuer: 'My App', // the name an authenticator app and a passkey prompt show
  origin: 'https://auth.example.com' // passkeys only: the relying party is this host
})

const provider = createProvider({
  issuer: 'https://auth.example.com',
  adapter: { ...storage, accounts: accounts.store },
  interactionUrl: 'https://auth.example.com/interaction'
})

await accounts.signUp({ username: 'ada', password: 'correct horse battery', claims: { name: 'Ada Lovelace' } })

// in your login screen's POST handler
const result = await accounts.authenticate(username, password)
if (result.ok && !result.secondFactor) {
  await provider.interactions.complete(id, { login: { accountId: result.accountId, amr: ['pwd'] } }, request.headers.get('cookie'))
}
// result.secondFactor: ask for the code, then accounts.verifySecondFactor(result.accountId, code)
```

Passkeys (WebAuthn) are a sign-in of their own, offered in the username field's autofill, and a
second factor in place of a TOTP code. The library decodes no CBOR and asks for no attestation: it
stores the key the browser's `getPublicKey()` reports and checks each assertion's relying party,
origin, user verification, counter and signature with WebCrypto (ES256, RS256, EdDSA).

```ts
// the account page, signed in: hand the options to navigator.credentials.create, post back what it returns
const options = await accounts.passkeys.registrationOptions(accountId)
await accounts.passkeys.register(accountId, credential.toJSON(), 'Laptop')

// the login screen: options for navigator.credentials.get, bound to this interaction
const getOptions = await accounts.passkeys.authenticationOptions(interactionId) // { accountId } as a second factor
const signedIn = await accounts.passkeys.authenticate(interactionId, assertion.toJSON())
if (signedIn.ok) {
  await provider.interactions.complete(
    interactionId,
    { login: { accountId: signedIn.accountId, acr: 'mfa', amr: ['hwk', 'user'] } },
    request.headers.get('cookie')
  )
}
```

`list`, `rename` and `remove` manage them, each for one account only.

If you already have users somewhere else, skip this entry and pass your own `accounts`: two
functions, `find(accountId)` and `claims(accountId, scopes, claims)`, as in the smallest provider
above. The third argument names claims the person consented to one by one, through the `claims`
request parameter; release those too.

How a person signed in reaches clients as `acr` and `amr`, which your login answer sets: the demo
reports `acr: 'pwd'` for a password and `'mfa'` after a second factor or for a passkey. List the levels as
`acrValues` and discovery advertises them. A client asks for one with `acr_values`, and one login is
asked to meet it. Its registered `default_acr_values` are a softer hint: a login that happens is
shown them, but they never force one. To require a level, a client sends it as an essential `acr` in
the `claims` parameter, and a login that falls short is refused.

## Sign in with Google or Microsoft

oidcraft can broker: your applications sign in at oidcraft, and oidcraft signs the person in at an
upstream provider. Your applications never learn the upstream exists, and you can add or swap
upstreams without touching them.

```ts
import { createProvider } from '@oidcraft/provider'
import { createBroker, linkIdentity, localSubject, pickClaims, type UpstreamProvider } from '@oidcraft/provider/broker'

const google: UpstreamProvider = {
  id: 'google',
  label: 'Google',
  issuer: 'https://accounts.google.com',
  clientId: Bun.env.GOOGLE_CLIENT_ID as string,
  clientSecret: Bun.env.GOOGLE_CLIENT_SECRET as string,
  scopes: ['openid', 'email', 'profile'],
  domains: ['gmail.com'], // an email at this domain goes straight to Google
  claimMapper: pickClaims() // which upstream claims to keep; without one only `sub` is trusted
}

const provider = createProvider({
  issuer: 'https://auth.example.com',
  adapter: storage, // brokering needs its `identities` store; every shipped adapter has one
  interactionUrl: 'https://auth.example.com/interaction',
  upstreams: [{ id: 'google', label: 'Google', domains: ['gmail.com'] }] // no secrets here
})

const broker = createBroker({ adapter: storage, callbackUri: 'https://auth.example.com/broker/callback', providers: [google] })

// the "Sign in with Google" button on your login screen
const { url, setCookie } = await broker.start(id, 'google', { prompt: view.prompt })
// redirect to url, setting setCookie

// GET /broker/callback
const back = await broker.complete(new URL(request.url), request.headers.get('cookie'))
const linked = await linkIdentity(storage, back.identity, {
  createAccount: async identity => localSubject(identity.upstream, identity.subject)
})
if ('accountId' in linked) {
  await provider.interactions.complete(
    back.interactionId,
    {
      login: {
        accountId: linked.accountId,
        idp: back.identity.upstream,
        // what an upstream back-channel logout names, and what its own logout is found by
        upstreamSessionId: back.identity.upstreamSessionId,
        // when the person signed in upstream, which max_age is measured against (FR-F6, FR-F9)
        authTime: back.identity.authTime
      }
    },
    request.headers.get('cookie')
  )
}
```

Microsoft Entra ID is the same shape with `issuer: 'https://login.microsoftonline.com/<tenant>/v2.0'`.
The login screen offers the upstreams in `view.upstream`, already narrowed by the email domain or
login hint where one is known.

An upstream identity is linked to a local account by `(upstream, subject)` and nothing else. Linking
by email address is not the default, because an upstream that does not verify addresses would let
anyone take over the local account with that address.

Signing out of your application can sign the person out upstream too. Set `propagateLogout: true` on
the upstream, give the broker a `postLogoutRedirectUri` registered there, and hand the provider the
broker's `logoutUrl`:

```ts
const provider = createProvider({ ..., upstreamLogout: (session, then) => broker.logoutUrl(session, then) })
const broker = createBroker({
  ...,
  postLogoutRedirectUri: 'https://auth.example.com/broker/logged-out',
  sessionTtl: provider.config.ttl.session // the hint below is kept as long as a session lasts
})

// GET /broker/logged-out: the upstream is done, so carry on to where the logout was going
const then = await broker.completeLogout(new URL(request.url))
return then ? Response.redirect(then, 303) : new Response('You are signed out.')
```

The broker keeps that upstream's ID token from sign-in as the hint, which most upstreams need before
they send the browser back. Google offers no end-session endpoint, so for it there is nothing to do.

## Storage

Everything oidcraft keeps goes through an adapter. Pick the one that matches your stack:

```ts
import { memoryAdapter } from '@oidcraft/adapter/memory' // development and tests
import { drizzleAdapter } from '@oidcraft/drizzle' // Drizzle v1
import { kyselyAdapter } from '@oidcraft/kysely' // Kysely
import { redisAdapter } from '@oidcraft/redis' // any Redis client, through one command function
import { typeormAdapter } from '@oidcraft/typeorm' // a TypeORM DataSource
```

The SQL adapters ship their schema as migrations (`SQLITE_MIGRATIONS`, and `TYPEORM_SQLITE_MIGRATIONS`
for TypeORM), and you run them with your own tooling before you deploy. oidcraft never migrates on
startup, because several processes starting at once would all try. With Drizzle and SQLite on Bun:

```ts
import { Database } from 'bun:sqlite'
import { drizzleAdapter, SQLITE_MIGRATIONS } from '@oidcraft/drizzle'
import { drizzle } from 'drizzle-orm/bun-sqlite'

const sqlite = new Database('oidcraft.sqlite')
for (const statement of SQLITE_MIGRATIONS.flatMap(migration => migration.statements)) sqlite.run(statement) // once, in your migration step
const storage = drizzleAdapter({ db: drizzle({ client: sqlite }), keys })
```

Another backend needs only a `KvStore`: six methods, two of them atomic. `fromKv`, from
`@oidcraft/adapter`, builds a complete adapter from it.

## Node, Express, Fastify, Deno and Workers

`provider.handle` is the same everywhere. What differs is how a runtime tells you the client's IP
address and TLS client certificate, which no runtime puts on `Request`, so each has a small helper:

```ts
// Bun
import { bunContext } from '@oidcraft/provider/runtimes/bun'
Bun.serve({ fetch: (request, server) => provider.handle(request, bunContext(server)(request)) })

// Node: node:http, Express (mounted before any body parser), anything with (req, res)
import { createServer } from 'node:http'
import { toNodeHandler } from '@oidcraft/provider/runtimes/node'
createServer(toNodeHandler(provider.handle, issuer)).listen(3001)

// Fastify, Nest's Fastify adapter included: a plugin over the Node bridge, under the issuer's path
import { toFastifyPlugin } from '@oidcraft/provider/runtimes/fastify'
await app.register(toFastifyPlugin(provider.handle, issuer), { prefix: new URL(issuer).pathname })

// Deno
import { denoContext } from '@oidcraft/provider/runtimes/deno'
Deno.serve((request, info) => provider.handle(request, denoContext(request, info)))

// Cloudflare Workers
import { workerdContext } from '@oidcraft/provider/runtimes/workerd'
export default { fetch: (request: Request) => provider.handle(request, workerdContext(request, request.cf)) }
```

Behind a reverse proxy on Node, `toNodeHandler(provider.handle, issuer, { trustProxy: true })` reads
the client address from `X-Forwarded-For`. Turn that on only when the proxy is the only thing that
can reach the process. The issuer is always your configuration, never a request header.

## Several issuers in one process

Most deployments are one issuer, and need nothing from this section. A dedicated identity server
for several tenants, or for an organisation's separate apps, can run one issuer per _realm_. Each
realm is an ordinary provider with its own storage, keys, accounts and clients, built on first use:

```ts
import { createRealms } from '@oidcraft/provider'
import { bunContext } from '@oidcraft/provider/runtimes/bun'

const realms = createRealms({
  store: controlStorage.realms!, // where the list of realms lives
  realmOf: request => new URL(request.url).hostname.match(/^([a-z0-9-]+)\.id\.example\.com$/)?.[1],
  configure: async realm => ({
    issuer: `https://${realm.id}.id.example.com`,
    adapter: await storageFor(realm.id), // the realm's own storage and keys
    interactionUrl: `https://${realm.id}.id.example.com/interaction`
  }),
  provision: async realm => createStorageFor(realm.id), // runs before a new realm is served
  retire: async realm => dropStorageFor(realm.id) // runs after a removed realm stops being served
})

Bun.serve({
  async fetch(request, server) {
    const provider = await realms.resolve(request)
    if (!provider) return new Response('Not found', { status: 404 })
    return provider.handle(request, bunContext(server)(request))
  }
})

await realms.management.create({ id: 'acme', displayName: 'Acme Corp' }) // also update, enable, disable, remove
```

You choose the URL scheme: a subdomain, a path or a custom domain. A request only selects a realm:
an unknown or disabled one resolves to nothing, and a realm id must be a DNS label, so a forged
`Host` header cannot create an issuer. Each realm needs its own signing keys, and two realms
sharing one are refused.

## For MCP servers

oidcraft can be the authorization server for MCP servers, following the current MCP revision
(2026-07-28). List each MCP server as a resource: a token requested for it is addressed to it alone,
so a token issued for one MCP server is useless at another.

```ts
import { createProvider, protectedResourceMetadata, protectedResourceMetadataUrl } from '@oidcraft/provider'
import { safeFetch } from '@oidcraft/provider/runtimes/node' // or /bun, /deno, /workerd

const MCP = 'https://mcp.example.com/mcp'

const provider = createProvider({
  issuer: 'https://auth.example.com',
  adapter: storage,
  interactionUrl: 'https://auth.example.com/interaction',
  resources: [{ uri: MCP, resourceServer: 'mcp-server', scopes: ['tools'] }],
  // MCP clients identify themselves by a URL serving their metadata; fetching it is yours to do
  resolveClientMetadata: async clientId => {
    const response = await safeFetch(clientId, { maxBytes: 5120, timeoutMs: 3000 }).catch(() => undefined)
    return response?.ok ? response.json() : undefined
  }
})

// what the MCP server serves, so clients can find this provider
const url = protectedResourceMetadataUrl(MCP) // https://mcp.example.com/.well-known/oauth-protected-resource/mcp
const metadata = protectedResourceMetadata(provider.config, MCP)
```

The MCP server then checks each token. In the provider's own process, `verifyAccessToken` does every
check, a DPoP proof or a bound certificate included, and a refusal carries the 401 to send, its
challenge naming the metadata:

```ts
const verified = await provider.verifyAccessToken(request, { resource: MCP })
if (!verified.ok) return verified.response
const { clientId, subject, scopes } = verified.token
```

Behind a proxy, pass the URL the client called as `url`, which a DPoP proof is checked against.
Elsewhere, introspect the token as the `mcp-server` client, which only sees tokens issued for its own
resource, or verify a JWT access token's `aud` yourself and its binding with `checkTokenBinding` from `@oidcraft/core`. A resource can ask for JWT
access tokens whatever the client's own format, with a lifetime of its own, and be kept to the clients
it names; `accessTokenClaims` adds claims such as the grant id to them:

```ts
resources: [
  { uri: MCP, accessTokenFormat: 'jwt', accessTokenTtl: 900 },
  { uri: API, accessTokenFormat: 'jwt', accessTokenTtl: 1800, clients: ['web'] } // a self-registered client cannot ask for it
],
accessTokenClaims: ({ grantId }) => ({ grant_id: grantId })
```

`safeFetch` refuses anything but https, a name with any address inside your network (RFC 6890, cloud
metadata included), a redirect, a slow answer and a large body. Node's connects to the very address it
checked; Bun and Deno resolve the name again to connect, so a name that changes its answer in between
is not caught there, and a Worker cannot resolve names at all. A production `resolveClientMetadata`
should also cache documents as their HTTP headers allow. oidcraft validates whatever it returns, and the consent
screen shows the client's host and where the person will be sent back. Older MCP clients that
register dynamically are served by `features: { dynamicRegistration: true }`, and may register
`http://localhost` callbacks when they say they are `native`.

Cursor, now Grok Build, does not say so: as of December 2026 it registers an `https` callback beside
`http://localhost:8787/callback` with no `application_type`, which makes it a `web` client and refuses it.
MCP requires a client to send one, so the default stays as it is, and `registrationPolicy` can vouch for a
client you recognize. Its redirects are what to recognize it by, since any client can call itself Cursor:

```ts
const LOOPBACK = 'http://localhost:8787/callback'
const CURSOR = ['https://www.cursor.com/agents/mcp/oauth/callback', LOOPBACK]

createProvider({
  features: { dynamicRegistration: true },
  registrationPolicy: async request => {
    const body = await request.json().catch(() => undefined)
    const uris = body?.redirect_uris
    // its CLI retries with the loopback alone
    const isCursor = Array.isArray(uris) && uris.includes(LOOPBACK) && uris.every(uri => CURSOR.includes(uri))
    return isCursor ? { applicationType: 'native' } : undefined
  }
  // …
})
```

A client that says it is `web` is held to `https` whatever the policy answers.

### Enterprise-managed authorization

An organization's IdP can sign a person in to an MCP client and hand the client an identity assertion
for this provider, which it redeems here with no screen in between: MCP's Enterprise-Managed
Authorization, draft-ietf-oauth-identity-assertion-authz-grant. Which issuers to trust is yours, one
per workspace, and so is fetching their keys:

```ts
assertionTrust: async ({ iss }) => {
  const workspace = await workspaces.findByIssuer(iss) // the issuer it registered, matched exactly
  return workspace && { issuer: workspace.issuer, jwks: await resolveKeys(workspace.issuer), upstream: workspace.upstream }
}
```

The person is the account linked to the assertion's `sub` under `upstream`, the same link signing in
through that IdP as an upstream makes, and never the account an email matches (FR-C24). An assertion
for a subject with no link is refused, so link accounts ahead of time. The client must authenticate:
Claude redeems through its `https://claude.ai/oauth/mcp-oauth-client-metadata/confidential_client`
document with `private_key_jwt`, so keep that method offered and supply `resolveClientJwks`, and it
offers the sign-in only when the token endpoint is on the issuer's registrable domain. Assertions
Claude signs itself, in beta, carry an opaque `sub` and are not accepted. Each redemption is an
access token and nothing more: no refresh token, no ID token, no consent remembered for later.

## Signing keys

The first key of an algorithm signs and the others only verify, so a rotation signs nobody out. Where
the keys live is yours to choose, and both kinds can be in one set.

**In a secrets manager.** `reloadingKeyStore` reads them again every minute, so a change needs no
restart:

```ts
import { reloadingKeyStore } from '@oidcraft/adapter'

const keys = reloadingKeyStore(async () => JSON.parse(await readSecret('oidc-keys')), {
  every: 60, // seconds
  onError: error => alert('the signing keys could not be read; the last ones stay in use', error)
})
```

**In a KMS.** The private key never reaches your server, so nobody who breaks into it can copy the key.
`externalKey` takes the public key and a function that signs. With AWS KMS:

```ts
import { GetPublicKeyCommand, KMSClient, SignCommand } from '@aws-sdk/client-kms'
import { externalKey, staticKeyStore } from '@oidcraft/adapter'

const kms = new KMSClient()
const kmsKey = async (KeyId: string, alg: string, SigningAlgorithm: 'ECDSA_SHA_256' | 'RSASSA_PKCS1_V1_5_SHA_256') => {
  const { PublicKey } = await kms.send(new GetPublicKeyCommand({ KeyId }))
  return externalKey({
    alg,
    publicKey: PublicKey!,
    sign: async data => {
      // The digest, not the data: KMS takes at most 4096 bytes, and a token can be longer.
      const Message = new Uint8Array(await crypto.subtle.digest('SHA-256', data as BufferSource))
      return (await kms.send(new SignCommand({ KeyId, Message, MessageType: 'DIGEST', SigningAlgorithm }))).Signature!
    }
  })
}

const keys = staticKeyStore([
  await kmsKey(ES256_KEY_ID, 'ES256', 'ECDSA_SHA_256'), // key spec ECC_NIST_P256
  await kmsKey(RS256_KEY_ID, 'RS256', 'RSASSA_PKCS1_V1_5_SHA_256') // key spec RSA_2048
])
```

Name a key by its id or ARN, never an alias: an alias moved to a new key signs with one the published
set does not have, and oidcraft refuses to issue what its own public key does not verify. Each token
is one call to the KMS, so a sign-in with an ID token and a JWT access token is two. While it is down
sign-ins fail, but nothing is used up, and signing out still works: a refresh works again once it is back.

**Rotating**, in either: add the new key last, where it only verifies; once an hour or so has passed,
and with it every cached copy of `/jwks`, move it first, where it signs; remove the old one when the
longest-lived token it signed has expired. AWS does not rotate signing keys by itself, so this is a job
you schedule. **If a key leaked**, take it out at once instead: everything it signed stops verifying, and
people sign in again. A verifier that cached `/jwks` trusts it for up to that hour more.

To move from a secret to a KMS, do the same: the KMS key last, then first, then the old key out.

## Before production

- **Keys.** The memory adapter generates signing keys when you pass none, and every restart signs
  everyone out; the other adapters take a key store and generate nothing. Generate a key set once,
  keep it as a secret, and pass it in:
  `staticKeyStore([await generateKey('ES256'), await generateKey('RS256')])` from `@oidcraft/adapter`, persisted as JSON. An
  RS256 key is required: every OpenID provider must offer one. Rotating without a restart, and keys
  in a KMS, are under [Signing keys](#signing-keys).
- **https.** The issuer must be `https`, except on `localhost`.
- **Rate limiting.** oidcraft limits what only it can count: wrong device codes per address, and
  failed passwords and second-factor codes per account and address. Limiting requests per address at the token,
  authorization and registration endpoints is yours, in front of the provider, where the real peer
  address is known. Pass that address in as `clientIp` to `provider.device.*` and to
  `accounts.authenticate` and `verifySecondFactor`. Cap request body sizes there too: oidcraft reads
  whatever body arrives, refusing only one that is not form-encoded.
- **Logout delivery.** oidcraft never makes outbound requests itself. Back-channel logout hands you
  the notifications through `onLogout`, and you send them. `onSessionEnd` hears every session the
  provider ends, at the end-session endpoint or through the management API, for your own record of a
  sign-out. At an endpoint, a hook that throws is reported to `onError` and the logout it followed
  stands; through `provider.management`, every hook still runs and the first error reaches you.
- **Administration.** `provider.management` has functions, not routes, for clients, grants,
  sessions, accounts, keys and linked identities, with audit events through `onAudit`. Who may call them is
  your decision: oidcraft never decides who is an administrator.
- **Deleting an account.** `provider.management.accounts.destroy(accountId)` ends its sessions, consents
  and tokens in every client, and removes its credential, passkeys and linked identities where the
  adapter holds them. With an `AccountStore` of your own, delete your record first, so nobody signs in
  meanwhile. A JWT access token an API verifies offline works until it expires.
- **Security events.** `onAudit` also hears a replayed code or refresh token (`token.replay`, with
  the grant whose tokens it revoked and `detail.presentedBy`, the client that presented it) and a failed client authentication
  (`client.authentication_failed`). Route them to whatever alerts you.

## What it does

The authorization code grant with mandatory PKCE · consent remembered per application · refresh
tokens that rotate, with a replayed one revoking its family · UserInfo · revocation and introspection ·
RP-initiated, back-channel and front-channel logout · DPoP with nonces · PAR and JAR · the `claims`
parameter · dynamic client
registration · the device grant · CIBA · token exchange · identity assertion grants for MCP's
enterprise-managed authorization · rich authorization requests · step-up · pairwise subjects · brokering
with home-realm discovery · a management API.

## Why

[`oidc-provider`](https://github.com/panva/node-oidc-provider) is the reference for Node and oidcraft
owes a lot to it. It differs in three ways:

- **Runtime-portable.** The core never imports `node:http` or `node:crypto`; cryptography is WebCrypto.
- **The interaction half included.** Local accounts with TOTP, and reference screens and an admin UI
  in the repository's demo server to start from.
- **Brokering is a first-class mode.** A pure broker in front of Google or Entra, a local-account
  provider, or both at once.

## Documentation

[`ARCHITECTURE.md`](https://github.com/Fl0r14n/oidcraft/blob/main/ARCHITECTURE.md) — how it is built ·
[`REQUIREMENTS.md`](https://github.com/Fl0r14n/oidcraft/blob/main/REQUIREMENTS.md) — what it must do ·
[`PLAN.md`](https://github.com/Fl0r14n/oidcraft/blob/main/PLAN.md) — what is left

## License

MIT
