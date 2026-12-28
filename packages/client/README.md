# @oidcraft/client

```sh
bun add @oidcraft/client
```

The stateful half of an OpenID Connect client, on top of `@oidcraft/core`: storage, the token
lifecycle, refresh, the authorized `fetch` that retries a 401 into token state, and the profile
derived from the id_token or `userinfo`. It is what `@oidcraft/vue`, `@oidcraft/react` and `@oidcraft/angular`
are built on, and what a framework without a binding here builds on directly.

A sign-in in progress keeps its handoff — `state`, `nonce`, the PKCE verifier — under its own `state`
in `localStorage`, expiring after ten minutes, never in the token every tab shares: starting a
sign-in in one tab signs none of the others out, and the callback may land in any tab. A callback
that fails, or that nobody started, never ends a live session, and one carrying an error but no
`state` spends no sign-in in progress. Storage is the browser's only: a server runtime's
`localStorage` is one for the whole process, so while rendering on a server nothing is read or
written there.

Refresh is one at a time across tabs, not only within one: it runs under a Web Lock named after the
storage key, and reads storage again once it holds it, so a tab that waited takes the token another
tab just wrote instead of presenting the refresh token that tab spent. A provider that rotates
refresh tokens treats that as a replay and signs the browser out. The lock is held until the refresh
answers, up to five minutes, even after the caller has stopped waiting at a minute. Where Web Locks
are missing, as when rendering on a server, each instance queues its own refreshes.

The access token goes only to this page's origin, the provider's, and the origins named in
`resourceOrigins` — an API on another host is listed there (`resourceOrigins: ['https://api.example.com']`).
A call to anywhere else, through the authorized `fetch` or the axios interceptors, carries no token,
and its 401 leaves the session alone. A 401 from where the token did go ends the session, and of its
body only `error` and `error_description` become the token state. An HTTP client of your own reports
a 401 through `onUnauthorized(url, body, headers, sent)`, which applies the same rule; the axios interceptors do.

A slow upload may be answered 401 because its token expired on the way. `oauth.fetch` then refreshes and sends it
again, once, unless its body can be read only once (a stream, or a `Request` that carries one without DPoP) or someone
else has signed in meanwhile, and a session that has a new token by then keeps it. The axios clients do the second
half only: the 401 reaches the caller and the session stays. An HTTP client of your own does as they do by passing
the `Authorization` header it sent as `sent`, or `''` for a request that carried none.

## Tokens bound to this browser (DPoP)

A token in `localStorage` can be copied. Bound to a key (RFC 9449), the copy is useless: every request
carries a proof signed with a key that stays in this browser and that no script can export.

| `dpop` in `config` |                                                                                                                                 |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------- |
| left out           | follows the provider: bound when its discovery publishes ES256, plain otherwise                                                 |
| `true`             | bound, or the sign-in is refused, with a `DpopUnavailableError` where no key can be used; also tried where nothing is published |
| `false`            | never                                                                                                                           |

**Every API the token goes to must accept it.** A bound token arrives as `Authorization: DPoP …` with a
`DPoP` header. An API that knows only `Bearer` answers 401, and that signs the user out. Discovery speaks
for the provider alone, so set `dpop: false` until your APIs are ready. An API on another origin also
allows the `dpop` request header in CORS, and exposes `www-authenticate`, `dpop-nonce` and `date`.

Turning it on signs nobody out when done in this order:

1. Ship this version with `dpop: false`. A tab still running an older version cannot use a bound token.
2. Make the APIs accept DPoP beside `Bearer`, with `provider.verifyAccessToken` or, where they verify tokens
   themselves, `checkTokenBinding` from `@oidcraft/core`, and turn it on in the provider (`features: { dpop: true }`).
3. Remove `dpop: false`. Sessions already open are bound at their next refresh, where the provider allows
   it, as `@oidcraft/provider` does.
4. Later, register the client with `dpopBoundAccessTokens`, so the provider refuses it a plain token.

`oauth.fetch` and the axios clients do the rest. They repeat a request whose proof was refused for a nonce,
for a wrong clock or, on a GET, for a redirect; with axios older than 1.5 that refusal reaches the caller
instead. No refused proof ends the session.

An HTTP client of your own takes its headers from `authHeaders(url, method)`, anew for every request, and keeps the
object it answered. On a
401 it asks `needsNewProof(url, { status, headers, body, proof })` first, `url` being where the answer came
from after any redirect and `proof` the `DPoP` header that was sent. When it answers `true`, send the request there
again with the headers of `repeatHeadersFor(first, url, method)`, `first` being that object from the first attempt,
instead of calling `onUnauthorized`. Where that answers `undefined`, someone else has signed in or the session is over:
do not repeat it. `accessToken` alone is no longer enough to call an API.

The key belongs to one sign-in. Sites sharing an origin under different `storageKey`s each have their own,
and signing out of one leaves the others' alone. A browser that loses the key, but not the token, ends the
session with `login_required`. What this does not stop is a script running in the page, which can have the key sign
while it is there; a content security policy is what stands against that.

The ID token is verified against the provider's `jwks_uri`, issuer and client id, with the
algorithms discovery advertises, and refused when any is missing.
`strictJwt: false` is the explicit way to accept one unchecked, for a provider that publishes no keys.

Its consumers are those three and any other browser client. `@oidcraft/provider` uses `@oidcraft/core`
directly and must never reach this package, which is the entire reason the two are separate rather
than two entries of one.

## The reactive primitive

```ts
type Subscribable<S> = {
  getState: () => S
  subscribe: (listener: (state: S, previous: S) => void) => () => void
}

watchStore(store, selector, callback, { immediate })
```

That is all of it. Every `watch` in every binding is over an **explicit source list** rather than
auto-tracked, so a selector plus an equality check is the entire requirement — there is no dependency
graph here, and therefore no glitch and no diamond to get wrong. A binding adapts `Subscribable` from
outside: Vue with `shallowRef` plus a subscription, React with `useSyncExternalStore`, Angular with a
signal.

Nothing in this package imports a framework, and nothing may.

## The password form

`createOAuthForm(oauth, options)` is the resource-owner password form with no framework and no
markup: two fields, validation, the submit lifecycle, a dismissable flow error. It lives here so the
three bindings share one copy of the rules — when a field may show an error, what survives a
rejected attempt, when a dismissed error comes back.

Only the **stateful** half is here. The rules and the derivation — `oauthFieldError`,
`oauthFieldErrors`, `oauthFormView` — are in `@oidcraft/core`, because they are pure and the
provider's own server-rendered login screen validates against exactly the same ones. The split is by
whether a thing needs a browser, not by who consumes it.

Errors are codes — `'required'`, `'tooLong'` — never sentences. The wording belongs to whoever writes
the markup, and to their locale.

OAuth 2.1 removed the resource-owner password grant, so an `@oidcraft/provider` provider does not advertise it.
This is for the providers that still accept it.

## Notes worth keeping

- **A write is persisted before listeners run.** A listener commonly navigates — `authorize`,
  `logout` — and persisting at write time makes that safe by construction rather than by unload
  timing.
- **Construction is inert.** An instance is normally built at module scope, where a side effect runs
  on import: before a test can install its mocks, and during an SSR pass that may only need the type.
  `start()` arms it; `dispose()` disarms it and is what makes one instance per request safe.
- **The callback dedupe is permanent per instance, not per request.** A browser Back into the
  callback url would otherwise re-exchange a code the IdP has already consumed, and the
  `invalid_grant` that comes back ends a session that was working.
- **A stale `userinfo` response cannot land on the next session.** Every sync takes a ticket and drops
  its result if another started meanwhile.
