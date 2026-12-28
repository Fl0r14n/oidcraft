# @oidcraft/core

```sh
bun add @oidcraft/core
```

The OpenID Connect protocol: discovery, PKCE, the authorization round trip and ID token
verification. `jose` is its only dependency, it touches no framework, and it performs no redirect and
writes to no storage — where the handoff lives is the caller's decision, and that decision is the one
thing that differs between a browser app and a confidential client.

Its consumers are `@oidcraft/provider/broker`, which is a relying party at every upstream it brokers to,
and the framework bindings — `@oidcraft/vue`, `@oidcraft/react` and `@oidcraft/angular`, through
`@oidcraft/client`. One implementation of the protocol, not four. An API that verifies access tokens itself
uses it [to check who holds them](#an-api-that-verifies-access-tokens-itself).

**This package holds no state.** Storage, the token lifecycle, refresh and the derived profile are
`@oidcraft/client`, which builds on this and which the server never sees.

## The round trip

```ts
import { applyDiscovery, beginAuthorization, completeAuthorization, createDiscovery } from '@oidcraft/core'

const discover = createDiscovery()
const base = { issuerPath: 'https://accounts.google.com', clientId: '…', scope: 'openid email', pkce: true }
const config = applyDiscovery(base, await discover(base))

// send the user to `url`, keep `handoff` until they come back
const { url, handoff } = await beginAuthorization(config, {
  redirectUri: 'https://app.example/cb',
  responseType: 'code'
})

// on the callback, with the handoff you kept
const result = await completeAuthorization(config, window.location, handoff)
if (result?.ok) useTokens(result.token)
```

A callback that did not end in a token says which way it went, without a message to match:
`refused` is the provider's own answer, with its `error`; `invalid` names the check that failed —
`state`, `issuer`, `nonce` or `id_token` — and nothing from that callback is to be believed;
`unreachable` is a token endpoint that did not answer, worth trying again. `undefined` means the URL
was not a callback at all.

`handoff` carries the `state`, `nonce`, PKCE verifier and `redirect_uri`, the thumbprint of a DPoP key when there is one, and nothing else. It is passed back in
rather than looked up, which is what makes `completeAuthorization` safe to run concurrently — a
process-wide holder is another user's nonce.

Without a handoff there is nothing to answer, so a callback is refused as `invalid` on `state`: a
link carrying `#access_token=` or a `code` someone else obtained does not become a sign-in. The
redirect contributes its `code` and nothing else — `code_verifier` and `redirect_uri` come from the
handoff only.

## What it checks, and what it leaves to you

Checked, without a flag to turn any of it off:

|                                                   |                                                                                                                                                                                                                                                                             |
| ------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Every endpoint is https**                       | A code or a secret on the wire in clear is a code or a secret someone already has. `allowInsecure` exists for development and is the only way to say it — `localhost` is not exempt.                                                                                        |
| **The discovery document asserts its own issuer** | OIDC Discovery 1.0 §4.3. Without it, a host that will serve someone else's document hands over that issuer's endpoints. Entra's `{tenantid}` template is the one documented exception.                                                                                      |
| **`iss` on the authorization response**           | RFC 9207 §2.4, the mix-up defence. A provider that advertises `authorization_response_iss_parameter_supported` has promised to send it, so from that provider its absence is a failure too.                                                                                 |
| **`state`, `nonce`, `aud` and `azp`**             | RFC 6749 §10.12 and OIDC Core §3.1.3.7, including the rule that more than one audience requires `azp`.                                                                                                                                                                      |
| **The ID token's signature**                      | Against the provider's `jwks_uri`, with the algorithms its discovery advertises, and `iss`, `sub`, `aud`, `exp` and `iat` required. With no keys, issuer or audience known, the token is refused, not decoded. `strict: false` is the explicit way to decode one unchecked. |

DPoP is there for a caller that keeps a key: `generateDpopKeys`, `createDpopProof`, and `dpopSigner` in the
configuration, which token requests then prove possession through. `@oidcraft/client` does the keeping; here,
`dpop: true` without a signer is a sign-in refused.

Left to you, deliberately: where the handoff is stored, when to refresh, and what a token means to
your application. None of those have one right answer, and a library that picks one stops being
usable in the case it did not pick.

## An API that verifies access tokens itself

Verifying the JWT says the provider issued it, not that whoever sent it may use it. When the provider
binds tokens by DPoP, the API asks that as well:

```ts
import { accessTokenOf, checkTokenBinding } from '@oidcraft/core'
import { createRemoteJWKSet, jwtVerify } from 'jose'

const keys = createRemoteJWKSet(new URL('https://id.example.com/jwks'))

const authenticate = async (request: Request) => {
  const authorization = request.headers.get('authorization')
  const presented = accessTokenOf(authorization) // `Bearer …` or `DPoP …`
  if (!presented) return new Response(null, { status: 401 })

  // throws for a token that is not the provider's: answer that 401 too
  const { payload } = await jwtVerify(presented.token, keys, {
    issuer: 'https://id.example.com',
    audience: 'https://api.example.com',
    typ: 'at+jwt'
  })

  const { pathname } = new URL(request.url)
  const binding = await checkTokenBinding(
    {
      method: request.method,
      url: `https://api.example.com${pathname}`, // what the browser called, not what a proxy forwarded
      authorization,
      dpop: request.headers.get('dpop')
    },
    payload,
    { replay }
  )
  if (!binding.ok) return new Response(null, { status: 401, headers: { 'www-authenticate': binding.challenge } })
  return payload
}
```

Plain tokens pass as they did, so this can go in before any client binds one. `replay` records each proof
once, in a store every instance of the API shares; `Adapter.replay` of any `@oidcraft` adapter is one, and so is
Redis on its own:

```ts
const replay = {
  claim: async (namespace: string, value: string, seconds: number) =>
    (await redis.set(`${namespace}:${value}`, '1', { NX: true, EX: seconds })) === 'OK'
}
```

A proof is good for 60 seconds from when the browser made it, which is before it sends the body. Behind a proxy
that collects a whole upload before passing it on, a slow one arrives with a proof already too old. Give the
routes that take uploads longer: `checkTokenBinding(request, payload, { replay, maxAge: 600 })`.

**Choose `maxAge` by method and route, never by whether there is a body, its size or a header.** The proof names
the method and URL and nothing else, and `replay` remembers it for the `maxAge` it was first checked with. Were a
body to make it longer, a proof first used without one would be forgotten after a minute and accepted again with one.

The values are plain so that any framework's request will do: under Express or Fastify they are `req.method`,
`req.headers.authorization` and `req.headers.dpop`. An introspection answer does in place of a JWT's claims. A
token bound to a client certificate is refused, since this does not check one.

For a browser client on another origin, CORS allows the `dpop` request header and exposes `www-authenticate`
and `date`, by which a browser with a wrong clock corrects its proofs.

## Failure

Below `completeAuthorization`, a request that does not come back returns `undefined`, and a protocol
failure comes back as a token carrying `error`. A **misconfiguration** — an `http` endpoint, a document asserting the wrong issuer
— throws `InsecureEndpointError` or `IssuerMismatchError` instead. The split is on purpose: the first
two are the network's answer and the third is yours, and reporting a misconfiguration as an outage
sends you looking in the wrong place.

## Client authentication

`tokenEndpointAuthMethod` picks how credentials reach the token endpoint: `client_secret_post` (the body, the
default, and what most providers accept), `client_secret_basic` (the header, which some providers
require), or `none` for a public client. The Basic variant form-urlencodes each half before the
base64, per RFC 6749 §2.3.1 — which is the difference between working and not for any secret
containing `/`, `+`, `:` or a space.
