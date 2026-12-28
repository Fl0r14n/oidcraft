# Requirements

What oidcraft must do. `ARCHITECTURE.md` says how, `PLAN.md` says what is left.

**Requirement ids are stable and are how everything cites everything else.** `FR-*` is a functional
requirement, `NFR-*` a non-functional one, `G-*` an open question with no settled answer. When code,
a commit or the architecture refers to an id, look up the text — never work from a paraphrase.

## 1. Purpose

oidcraft is an OpenID Provider **library**, not a product. It gives a TypeScript application the
authorization-server half of OpenID Connect the way `oidc-provider` does for Node, with three
differences that are the reason it exists:

- **Runtime-portable.** One build runs on Bun, Node, Deno and any workerd-shaped host. The core
  never imports `node:http`, `node:crypto` or any runtime-private API (FR-R1).
- **Batteries included for the interaction half.** `oidc-provider` ships no login, consent or admin
  surface, so a team writes those before it authenticates anybody. oidcraft ships the policy layer —
  the rules those screens enforce, local accounts and a management API — and a reference deployment
  whose screens a host copies or replaces, closer to what Django's oauth-toolkit gives a Django
  project (FR-I*, FR-M*).
- **Federation is a first-class mode, not an application concern.** An oidcraft deployment can be a
  pure broker in front of Entra, Google or another OP, a local-account OP, or both at once (FR-F*).

### 1.1 Non-goals

- Not an IdP product with its own UI, themes or imposed realm model. The screens are reference
  implementations meant to be replaced, and several issuers in one process are possible without
  being a mode every deployment meets (FR-M4).
- Not a SAML IdP or SP. Upstream SAML is reachable only through the `UpstreamProvider` extension
  point, never in-tree (G-4).
- Not a user directory by default. Accounts belong to the host application behind `AccountStore`;
  `@oidcraft/provider/accounts` is an optional implementation of it (FR-I7).
- No OpenID4VC / verifiable-credential issuance.

## 2. Actors

| Actor                      | What it is                                                                        |
| -------------------------- | --------------------------------------------------------------------------------- |
| **Host application**       | The TypeScript app embedding the library. Owns accounts, storage and deployment.  |
| **Relying party (client)** | A registered OAuth client. Confidential, public, or dynamically registered.       |
| **End user**               | Authenticates at the OP, grants consent.                                          |
| **Upstream provider**      | An external OP oidcraft brokers to, where it is itself the relying party.         |
| **Resource server**        | Validates access tokens, by introspection or by verifying a JWT locally.          |
| **Operator**               | Runs the deployment; uses the admin surface to manage clients, keys and sessions. |

## 3. Protocol core — `FR-C*`

The core implements the following. Anything not listed is out of scope until it appears here.

**FR-C1 — Authorization endpoint.** The `code` response type only. `response_mode` of `query`,
`fragment`, `form_post`.

Implicit (`token`, `id_token`, `id_token token`) and hybrid (`code token`, `code id_token`,
`code id_token token`) are **not** implemented and not advertised: OAuth 2.1 removes them, RFC 9700
§2.1.2 says clients SHOULD NOT use the token-bearing ones, and an ID token returned through the front
channel lands in the browser's history and `Referer`. So oidcraft is not a Dynamic OpenID Provider
in the sense of OIDC Core §15.2, which must support `id_token` and `id_token token` (NFR-C1).

**FR-C2 — Token endpoint.** `authorization_code`, `refresh_token`, `client_credentials`,
`urn:ietf:params:oauth:grant-type:device_code`, `urn:ietf:params:oauth:grant-type:token-exchange`
(RFC 8693), and `urn:ietf:params:oauth:grant-type:jwt-bearer` (RFC 7523 §2.1) for identity assertion
grants only (FR-C24). `password` is **not** implemented, for the same reason as implicit.

**FR-C3 — PKCE (RFC 7636) is required on the code grant**, with exactly the one exemption OAuth 2.1
§7.5.1.1 and RFC 9700 §2.1.1 allow. `plain` is rejected; only `S256`.

- A **public** client never goes without it.
- A **confidential** client goes without it only when the host registered it with
  `requirePkce: false` **and** the request carries a `nonce`. The registration is the "reasonable
  assurance, in the specific deployment" OAuth 2.1 asks for; the `nonce` is the per-request half. A
  request without one is refused as if the client had never opted out.
- **Required is the default** on every path that creates a client. A dynamically registered client
  cannot opt itself out (FR-C9), since registering assures nothing, but the host's `registrationPolicy` may
  exempt a confidential one, vouching for it.
- A `code_challenge`, once sent, is enforced whether or not the client could have omitted it
  (RFC 9700 §2.1.1), and a `code_verifier` for a code issued without a challenge is refused — the
  PKCE downgrade defence (RFC 9700 §4.8.2, OAuth 2.1 §4.1.3).

**FR-C4 — Client authentication.** All of `none`, `client_secret_basic`, `client_secret_post`,
`client_secret_jwt`, `private_key_jwt` (RFC 7523), `tls_client_auth` and
`self_signed_tls_client_auth` (RFC 8705).

The mTLS methods need the host to pass the _verified_ client certificate in — the core never
terminates TLS (FR-R4), so it establishes which client presented a certificate, not whether to trust
it. Where the runtime cannot supply one, they are refused at construction and absent from discovery
(FR-R5, `G-8`). A `tls_client_auth` client registers exactly one name its certificate must carry:
its subject DN, or a DNS, URI, IP or email SAN (RFC 8705 §2.1.2). A SAN is refused where the
runtime supplies certificates without them.

A JWT assertion's `aud` is this provider's issuer identifier and nothing else — a string, or an array
holding only it — never the token endpoint URL (RFC 10070, updating RFC 7523); it carries a `jti` not
seen before and a lifetime under five minutes. The audience check is what stops an assertion made out
to one provider being replayed at another to impersonate the client, and accepting any other value is
what the audience-injection attack on `private_key_jwt` relies on.

**FR-C5 — UserInfo endpoint.** Claims resolved per request through `AccountStore.claims`, never
served from a copy cached at authentication time. Signed and/or encrypted responses when the
client asks for them. An access token restricted to a resource (FR-C19) is refused here: the
resource server holding it must not read the profile with it. The claims its scopes release then
travel in the ID token instead, OIDC Core §5.4's rule for a response with no access token to present
at UserInfo. Without a `resource`, the claims stay at UserInfo and out of the ID token.

**FR-C6 — Discovery.** `/.well-known/openid-configuration` (OIDC Discovery 1.0), advertising only
what the running configuration actually supports, and `/.well-known/oauth-authorization-server`
(RFC 8414). Protected-resource metadata (RFC 9728) is built for each configured resource for the
resource server to serve: the URL is the resource server's, not the provider's.

**FR-C7 — Device authorization grant** (RFC 8628), including the user-code verification interaction
(FR-I1), whose screen is a reference screen (FR-I3). A
poll never writes the request it reads, so an approval or denial that lands while the device is
polling is not lost. The same holds for a CIBA request (FR-C17).

**FR-C8 — Revocation (RFC 7009) and introspection (RFC 7662).** Introspection requires client or
resource-server authentication — a public client's `client_id`, which proves nothing, is not
authentication — and returns `active: false` rather than an error for anything the caller may not
see. Revoking a refresh token revokes its family (FR-T3), its access tokens included, or signing an
application out would mean nothing; the same application on another device keeps its
own family, and the grant, the consent, stays (FR-I4). Revoking an access token removes that token
alone. A resource server in the provider's own process verifies a presented access token instead,
with the checks UserInfo makes: its resource (FR-C19), its sender constraint (FR-C13), and a refusal
that is a 401 carrying its challenge (RFC 6750 §3, RFC 9449 §7.1), whichever check refused it.

**FR-C9 — Dynamic client registration** (OIDC DCR 1.0) with registration access tokens, gated by
an explicit policy: open, software-statement-gated, or disabled. **Disabled is the default.**
Offering it does not make oidcraft a Dynamic OpenID Provider (OIDC Core §15.2; FR-C1, FR-C12).
The request body is untrusted input: one that is not an object, a member of the wrong type, a
`jwks` that is not a key set or carries private members, or `jwks` together with `jwks_uri` is
`invalid_client_metadata`, never a 500. Gating it on an initial access token (RFC 7591 §3) or a
software statement is the host's `registrationPolicy`. A `web` client's redirect URIs are `https`;
loopback addresses and private-use schemes are a `native` client's (RFC 8252 §7, NFR-S2). A client that
names no `application_type` is `native` only when every redirect is one of those, a loopback meaning an IP
literal, or when `registrationPolicy` vouches that it is; one it names stands. An update
(RFC 7592) that changes how a client authenticates keeps nothing the operator granted it (FR-M1): what
was vouched for a client authenticating one way is not vouched for another.

**FR-C10 — JWKS endpoint and key rotation.** Multiple active keys; the first signing-capable key
of an algorithm signs, the rest only verify, so a rotation never invalidates live tokens (NFR-S7).
A key may sign where it is kept, in a KMS or an HSM, and the provider then never holds its private
half: it asks for the signature and refuses to issue one the key's own public half does not verify.
A host whose keys change where it keeps them serves them through a store that reads them again, so
a rotation, or the removal of a leaked key, needs no restart; a read that fails, or hangs, keeps the
last keys and is reported.

**FR-C11 — Logout.** RP-initiated logout, front-channel logout and back-channel logout. Session
Management 1.0's `check_session_iframe` is **not** implemented — third-party cookie blocking has
made it non-functional in current browsers. A client whose logout token cannot be signed is reported,
and never keeps the person signed in.

Every session the provider ends, at the end-session endpoint or through the management API, is reported
to the host's `onSessionEnd` with how it ended, for the host's own record of a sign-out. It is gone
by then: at the endpoint a hook that throws is reported and the logout stands (NFR-D5); through the
management API every event still runs and the first failure reaches the caller, as an audit
failure does (FR-M3). The accounts entry's password reset ends sessions through the adapter and
does not call it.

The provider mints logout tokens and front-channel URLs and delivers neither: sending to a URL a
client registered is the host's (`onLogout`, `onFrontChannelLogout`; FR-A1, NFR-S14). Each kind is
advertised in discovery, and a client registering for it accepted, only when the host supplies its
hook (FR-C6).

At the end-session endpoint a `client_id` sent with an `id_token_hint` must be the client the hint
was issued to, or the request is refused (OIDC RP-Initiated Logout 1.0 §2). A hint naming a session
or subject other than the browser's own proves nothing about this browser, so the person is asked to
confirm, as when there is no hint at all.

**FR-C12 — Request objects.** JAR (RFC 9101) **by value** (`request`) and PAR (RFC 9126), with
per-client `require_pushed_authorization_requests`. A request object must be signed: `alg: none` is
refused, since an unsigned one proves nothing a plain parameter does not. It carries `exp`, lives at
most 60 minutes from its `nbf` or `iat`, and is refused with either in the future beyond the clock
skew (RFC 9101 §10.8); a `typ` header, when present, is `oauth-authz-req+jwt`. Its `jti` is not
tracked: a replay inside that window starts an authorization that still needs the person, and PKCE
binds its code to the client's own verifier.

JAR _by reference_ — a `request_uri` pointing at the client's own server — is not implemented and
will not be in the core: resolving it means fetching a URL the client chose, outbound I/O the core
does not perform (FR-A1, FR-R4). A host that needs it resolves the reference itself and pushes the
result. A `request_uri` issued by PAR is different: it references this provider's own storage.

**FR-C13 — Sender-constrained tokens.** DPoP (RFC 9449) with nonce support and `dpop_jkt`, binding
the authorization code to the client's key, from the request or from a proof on its push (RFC 9449
§10); and mTLS certificate-bound tokens (RFC 8705 §3). A client registered for sender-constrained
tokens is refused at the token endpoint without its proof or its certificate, never served a bearer
token instead; where DPoP is off, a client requiring it is refused at registration and at the token
endpoint alike.

**FR-C14 — `iss` in the authorization response** (RFC 9207), always, unconditionally.

**FR-C15 — Rich authorization requests** (RFC 9396), with the host supplying the
`authorization_details` type schemas and their consent rendering.

**FR-C16 — Step-up authentication** (RFC 9470): a resource server can demand a higher `acr` or a
fresher `auth_time`, and the OP must honour the resulting `acr_values`/`max_age`.

**FR-C17 — CIBA** — OpenID Connect Client-Initiated Backchannel Authentication, poll and ping
modes. Push mode is out of scope. A ping is delivered by the host, as logout tokens are (FR-C11,
NFR-S14).

Identifying the user from a hint has no default and never will: the client never touches the user's
browser, so who to reach is entirely the provider's decision, and a library guessing which
`login_hint` means which account would be inventing an authentication decision. `resolveCibaUser`
is required, and CIBA is refused without it.

**FR-C18 — Pairwise subject identifiers** (`sector_identifier_uri`), alongside public ones. A
registered `sector_identifier_uri` is fetched through a host-supplied resolver (FR-A1) and
registration fails unless it lists every `redirect_uri` (OIDC DCR 1.0 §5); a pairwise client whose
redirect URIs span several hosts must register one (OIDC Core §8.1).

**FR-C19 — Resource indicators** (RFC 8707). The host configures the resources tokens may be issued
for — an MCP server, an API — each optionally tied to the resource-server client that introspects for
it. A `resource` on the authorization, token or refresh request must be one of them, or the request
fails with `invalid_target`. An authorization may name several; each access token is for one, its
audience that resource alone, and only that resource's server, or the client it was issued to, may
introspect it. A token request may narrow to any configured resource when the authorization named
none, only to those it named when it did, and must name one when it named several. A resource may
name the clients allowed to request it; any other client naming it fails with `invalid_target`, so an API kept to the
host's own application is out of reach of a client that registered itself. Without `resource`,
nothing changes.
So a token issued for one MCP server is useless at another, as an MCP authorization server owes an
MCP server (MCP 2026-07-28).

**FR-C20 — Client ID Metadata Documents** (draft-ietf-oauth-client-id-metadata-document), the way
MCP 2026-07-28 prefers a client be known: its `client_id` is an `https` URL serving its own metadata,
with no registration step. A stored client with the same id wins.

**FR-C20.1 — The host fetches it.** The core does not (FR-A1): the host's `resolveClientMetadata`
does, with its own size limit, caching and trust policy and never from a special-use address (RFC
6890; draft-ietf-oauth-client-id-metadata-document-03 §10.7, NFR-S14).

**FR-C20.2 — The core checks the result:** a canonical `https` URL with a path and nothing else,
refused before any fetch otherwise; a document whose `client_id` is that URL exactly; no shared
secret, so `none` or `private_key_jwt` only; redirect URIs that are the client's registration,
`http://localhost` among them unless it says it is `web`.

**FR-C20.3 — Its grants** are the code and refresh grants it lists, and the JWT bearer grant when it
lists it and the provider supports identity assertion grants (FR-C24); it must list the code grant.
Any other grant it lists is dropped, not refused: one document serves every server the client talks
to, and `grant_types` bounds what the client will use, not what a server must offer (RFC 7591 §2).
Its code grant always requires PKCE, `private_key_jwt` included: FR-C3's exemption is the host
vouching for a client, and a document is the client vouching for itself.

**FR-C20.4 — The consent screen says where it is from:** the client's host and the host the person
returns to, with a warning when that is this computer.

**FR-C21 — FAPI 2.0 Security Profile**, opt-in per provider or per client, never a change of the
defaults. Under it the provider refuses what it otherwise only supports: a public client; client
authentication other than `private_key_jwt` or mTLS; an authorization request not pushed (PAR,
`request_uri` under 600 s, codes living 60 s at most), or pushed without `redirect_uri` (§5.3.2.2); a
code grant without PKCE, FR-C3's exemption included; a token that is not sender-constrained (DPoP or
mTLS); signing algorithms other than PS256, ES256 and EdDSA, or an RSA key under 2048 bits or an EC
key under 224 (§5.4.1); a client assertion whose `aud` is not exactly the issuer, as a string; an
assertion whose `iat` or `nbf` is more than 10 s in the future (§5.3.2.1 allows refusing past 10 s and
requires it past 60 s); an `http` redirect for a client that is not native. `dpop_jkt` (FR-C13) is
supported but not required: the profile asks only that the server offer code binding. Refresh tokens follow FR-T3's exception. It is one switch, never
assembled from individual settings: under it the provider refuses to start on a configuration that
cannot meet it (NFR-D2) — save a key set without a PS256, ES256 or EdDSA key, or with a key too
short, refused at its first signature since keys are read asynchronously — a client that cannot meet it is refused at registration and upsert, and
discovery advertises only what it allows. Its conformance plan gates CI (NFR-C1). Message Signing
is a separate profile and not part of this.

**FR-C22 — The `claims` request parameter** (OIDC Core §5.5), by value, in a request object and
pushed.

**FR-C22.1 — Where each is released.** A claim named for `userinfo` is released at UserInfo and one
named for `id_token` in the ID token, beyond what the scopes release — at a token for a resource,
which UserInfo refuses, both in the ID token (FR-C5).

**FR-C22.2 — Only with consent.** Individually requested claims are consented as scopes are, all or
nothing, and remembered in the grant (FR-I4), so `prompt=none` without that consent is
`consent_required`.

**FR-C22.3 — Never past the scopes.** A claim that no scope the client may request releases is
ignored — naming a claim never gets around the client's scopes — as is a protocol claim but the two
FR-C22.4 names. A requested claim the account does not have is left out, essential or not, as §5.5
requires.

**FR-C22.4 — `acr` and `sub` are requirements on the login.** An essential `acr` with `value` or
`values` is one, as `acr_values` is (FR-C16), and a login that does not meet it is a failed
authentication, answered `access_denied` (§5.5.1.1). An `id_token` `sub` with a `value` is answered
only for that subject: another session is asked to sign in again, and a login as anyone else is
refused.

**FR-C23 — Authentication context classes.** The configuration may list the `acr` values its logins
report, advertised as `acr_values_supported` (OIDC Discovery 1.0 §3) beside the
`urn:oidcraft:idp:<id>` value naming each upstream, which home-realm discovery reads (FR-F4); unlisted,
nothing is advertised. A client's `default_acr_values` (OIDC DCR 1.0 §2) apply to a request that
names neither `acr_values` nor an `acr` in `claims`, which override them. As the specification says,
they request `acr` as a voluntary claim: a login that happens is shown them, and home-realm discovery
reads them, but they never ask for a login a session would not otherwise need, nor refuse
`prompt=none`. Asking for a level is `acr_values` (FR-C16); requiring one is an essential `acr` in
`claims` (FR-C22). When the configuration lists values, a client defaulting to any other is refused.

**FR-C24 — Identity assertion grants** (draft-ietf-oauth-identity-assertion-authz-grant, read at
-06), redeemed with the JWT bearer grant (RFC 7523 §2.1): MCP's Enterprise-Managed Authorization, in
which a person signs in to a client through their organization's IdP, the client gets an assertion
for this provider from that IdP, and redeems it here with no screen in between. Off unless the host
supplies `assertionTrust`, and only then supported and advertised: the bearer grant in
`grant_types_supported`, and `authorization_grant_profiles_supported` naming the ID-JAG profile
(§7.2), which never lists the trusted issuers (§9.7).

**FR-C24.1 — Trust is the host's, per issuer.** Accepting any well-formed JWT would be sign-in as
anyone. `assertionTrust` maps the assertion's unverified `iss`, `tenant` and `aud_tenant` to at most
one trusted issuer — its identifier, its key set, the upstream its subjects are linked under (FR-F5),
and for a multi-tenant issuer the tenant — or refuses it. The identifier must equal `iss` exactly
before a key is used. Fetching an issuer's metadata and keys is the host's (FR-A1).

**FR-C24.2 — Each check fails `invalid_grant`:** the signature, by a key from that set and never one
the header names or carries; an asymmetric algorithm, `RS256` or `ES256` unless the trust says
otherwise, never `none` or HMAC; `typ` `oauth-id-jag+jwt`; `aud` this issuer, a string or a
one-element array; the `client_id` claim the authenticated client (§4.4.1); `sub`, `jti`, `iat` and
`exp` present; `exp` not passed, `iat` and `nbf` not in the future, within 60 s of skew, and a
lifetime of at most 300 s; the trusted tenant's `tenant` claim, for a multi-tenant issuer (§6.1); no
`cnf`, which this provider does not yet bind an assertion to (§9.11). The `jti` is single-use per
issuer until `exp` plus the skew (NFR-S5), stricter than the draft's "can" (§4.4.4).

**FR-C24.3 — The client authenticates** (§4.4). A public client is `invalid_client`, whatever the
assertion: a leaked assertion is otherwise redeemable by anyone within its lifetime.

**FR-C24.4 — The account is `(upstream, sub)` and nothing else** — the same link brokering makes, so
a person who signed in through that IdP as an upstream is the same account here, as §5.2 requires the
IdP's `sub` to be (FR-F5). Never `email` or `aud_sub`, which only the issuing tenant's administrators
vouch for (§9.8, NFR-S8). A valid assertion for a subject no account is linked to is `access_denied`
(§4.4.3); provisioning is the host's, by linking ahead of time. It needs the `identities` store,
refused at construction without it (NFR-D2).

**FR-C24.5 — An access token, nothing else.** No refresh token (§4.4.4: the IdP decides each time)
and no ID token. Its scopes are the request's `scope`, else the assertion's, else the client's
defaults, within the client's scopes and, when the assertion names some, within those,
`offline_access` never; the granted ones are in the response. Its resource is the request's
`resource`, which must be among the assertion's when it names any, else the assertion's one; each is
a configured resource (FR-C19), and an assertion naming one that is not is `invalid_grant`. No
`Grant` is recorded (FR-I4): the organization authorized it, not the person on a screen here, and a
remembered consent would let a later browser sign-in skip its own. So the token is revoked with its
client (FR-T7) or by itself (FR-C8), not with the account's grants, and lives at most the
access-token lifetime. `authorization_details` in the assertion is not granted.

**FR-C25 — Token exchange** (RFC 8693). Off unless the host supplies `exchangePolicy`, which decides
who may act for whom: a library cannot know which impersonation or delegation a deployment considers
legitimate. The provider bounds what the policy can grant:

- A `subject_token` is an access token this provider issued, to any client — a service exchanges what
  a person presented to it — or a refresh token issued to the client exchanging it and to no other: a
  refresh token is a credential its client never hands on.
- A sender-constrained subject or actor token is accepted only with its proof, as everywhere else
  (FR-C13).
- The scopes granted are within the subject token's, the client's own and the policy's answer.
- What it issues is an access token naming its actor in `act`, in the subject's family and grant, so
  that revoking them revokes it however the two interleave (FR-T3, FR-T7).

**FR-C26 — Client credentials** (RFC 6749 §4.4). A confidential client only, its scopes within its
own and never `openid`, so neither an ID token nor a refresh token; its tokens are revoked with the
client (FR-T7).

## 4. Tokens — `FR-T*`

**FR-T1** — ID tokens are always JWS; `none` never. An `RS256` key is mandatory in every key set
and `RS256` is advertised (OIDC Core §15.1, Discovery 1.0 §3), except under a provider-wide FR-C21
profile, which forbids it. A client's registered `id_token_signed_response_alg` is honoured;
without one, a configured client gets the provider's first key (`ES256` by default) and a
dynamically registered one `RS256` (OIDC DCR 1.0 §2) — under FR-C21 the profile's first allowed key
instead, named in the registration response. Encrypting them, optional in OIDC Core §2, is not
implemented: an ID token travels only from the token endpoint, over TLS (FR-C1), and a browser client
could not hold the key that decrypts it.

**FR-T2** — Access tokens are opaque by default and JWT (RFC 9068) when a client or resource
server is configured for it, because a revoked opaque token stops working immediately and a revoked
JWT does not. A resource may set its own access-token lifetime. The host may add claims to a JWT
access token, such as the grant id a resource server looks an authorization up by, and never replace
one the provider sets: `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, `scope`, `client_id`, `cnf` and `act`
are the provider's. A JWT presented back to this provider is accepted only once its signature verifies,
and its `jti` is an identifier, never a credential: presenting the `jti` alone finds nothing
(NFR-S11).

**FR-T3** — Refresh tokens rotate on every use. Every authorization — a code redeemed, a device
or CIBA request approved — starts a _family_: every token issued based on it, through every
rotation, which is the set RFC 6749 §4.1.2 says to revoke when a code is replayed. A family is not
the `Grant`, the consent remembered for an account and client (FR-I4), which outlives it. Reuse of
a consumed refresh token revokes its family (RFC 9700 §4.14.2), never the `Grant`: there is one per
account and client, so revoking it would sign the same application out on every other device its
user has. This is not configurable. The one exception is a client under the FAPI 2.0 profile
(FR-C21): confidential, authenticating with a key, and holding sender-constrained tokens, so its
refresh token is useless without that key and rotation would only lose the authorization to a
dropped response (FAPI 2.0 Security Profile §5.3.2.1). Its refresh token does not rotate, but still
expires on the same two clocks as a rotating one (FR-T6) — each use restarts the `refreshToken` idle
lifetime, never past the `refreshTokenFamily` absolute one — and is still revoked with its family
or its `Grant`.

**FR-T4** — Authorization codes are single-use with the same consequence on replay: consuming a
code twice revokes the family it started (FR-T3).

**FR-T5** — Every artifact carries an absolute expiry that storage enforces, so a store that
misses a prune cycle still cannot serve an expired token.

**FR-T6** — A refresh token without `offline_access` is bound to the session it was issued in: it
expires no later than that session and dies when the session ends, logout included. Only the
authorization code grant issues one, to a client registered for `refresh_token`; a device or CIBA
approval's session is the approver's browser, not the client's, so those still need
`offline_access`. It rotates as FR-T3 says. One with `offline_access` outlives the session (OIDC
Core §11), within the `refreshToken` idle and `refreshTokenFamily` absolute lifetimes. So a browser
client renews without a third-party cookie, and a stolen session-bound token is good only while the
session lasts.

**FR-T7** — What ends, ends what depends on it. Revoking a grant revokes its tokens. Ending a
session, by a logout or through the management API, ends the sign-ins bound to it (FR-T6) in every
client: their refresh tokens and their access tokens. One with `offline_access` stays, and so does a
device or CIBA approval's. A session that only expires or idles out ends the refresh tokens, and
leaves an access token its own short lifetime. Completing a password reset ends the account's
sessions and revokes every token issued to it, `offline_access` ones included: a reset follows a
compromise, and a refresh token that outlives it is the compromise continuing. Deleting a client,
through registration or the management API, revokes its tokens and grants. Deleting an account
through the management API ends its sessions, as a logout does, its grants and every token issued to
it in every client, those no grant reaches included (FR-C24.5), and removes what the adapter holds of
it: credential, passkeys and linked identities. A host with an `AccountStore` of its own deletes its
own record and calls the same. A JWT access token verified offline lives until it expires (FR-T2).

## 5. Storage — `FR-A*`

**FR-A1** — Storage is reached only through the `Adapter` capability interfaces
(`ARCHITECTURE.md` §4). The core performs no I/O of its own and holds no in-process state that
survives a request, so two processes behind a load balancer behave identically to one.

**FR-A2** — An adapter is a set of narrow, typed stores (`ClientStore`, `ArtifactStore`,
`SessionStore`, `GrantStore`, `AccountStore`, `KeyStore`, `ReplayGuard`, and optionally
`LinkedIdentityStore` for brokering (FR-F5), `CredentialStore` for local accounts (FR-I7) and
`RealmStore` for realms (FR-M4)) — not one stringly-typed blob table keyed by model name.

**FR-A3** — A `KvStore` implementation (`find`/`upsert`/`destroy`/`create`/`destroyIf`/`scan`) is
sufficient to derive a complete `Adapter`. `create` must write only if the key is absent, and
`destroyIf` delete only while the key holds the value given, each atomically: single use (FR-T3,
FR-T4, NFR-S4) cannot be built from a read followed by a write, nor a lock's release from a read
followed by a delete, so an eventually consistent store cannot back a provider.

**FR-A4** — First-party adapters ship for **Drizzle**, **Kysely** and **TypeORM** (FR-A6), each on
Postgres, SQLite and MySQL, where MySQL means MySQL and MariaDB alike, held to both; **Redis** through one command function the host
supplies, plus an in-memory one for tests. Each SQL adapter ships its schema as migrations the host
runs, never as something the library applies at boot.

**FR-A5** — Adapters that own their schema must expose real columns and indexes for every value
the core queries by (`grant_id`, `family_id`, `client_id`, `account_id`, `expires_at`, upstream session id). A
JSON blob with no index is a correctness problem at revocation time, not just a slow one.

**FR-A6** — The TypeORM adapter is first-party: its own `@oidcraft/typeorm` package with `typeorm`
as a peer, passing the same conformance suite as the others (FR-A4). A third-party adapter is an
ordinary package peering on `@oidcraft/adapter`, the published contract, and implementing `Adapter`
exactly as the first-party ones do; nothing about the contract is internal, and no adapter depends
on `@oidcraft/provider`.

## 6. Federation — `FR-F*`

Two different things are called federation, and oidcraft means the first:

- **Identity brokering** (this section): oidcraft is the OP its clients see, and simultaneously a
  relying party at one or more upstream OPs. Downstream clients never learn the upstream exists.
- **OpenID Federation 1.0** — entity statements, trust chains, trust anchors, automatic
  registration across a multilateral trust fabric. A different protocol, deferred (`G-1`).

**FR-F1 — Upstream providers are configuration, not code.** An upstream is an issuer URL, client
credentials, scopes and an optional claim mapper. Discovery resolves its endpoints. Google, Entra
and Keycloak are examples of the same generic path, not special cases.

**FR-F2 — Brokering mode is per-deployment and per-client.** A deployment may hold local accounts
only, broker only (no local credentials at all), or both. A client may be restricted to a subset
of upstreams (`Client.allowedUpstreams`).

**FR-F3 — The upstream round trip suspends and resumes one interaction.** The handoff carries
`state`, `nonce`, the PKCE verifier and the id of the downstream interaction it resumes. It is
single-use, expires, and is bound to the browser it started in.

**FR-F4 — Home-realm discovery.** The client's allowed list narrows the candidates first. Among
those, the upstream is chosen by, in order: an explicit choice the person made, an `acr_values`
entry naming one, the email domain of `login_hint`, being the only candidate left. When none
decides it, the person is asked to choose among the candidates; one is never guessed.

**FR-F5 — Account linking is by `(upstream, subject)` and nothing else, by default.** Other
policies (`verified-email`, `interactive`) exist and must be chosen deliberately, because they
are the difference between a safe broker and an account-takeover primitive (NFR-S8). An account id
names one account however it was made: a brokered account is never created under an id that has
local credentials (FR-I7), nor a local one under an id that has linked identities, so no username
chosen at sign-up lands in someone's brokered account.

**FR-F6 — Provenance reaches the ID token.** A brokered session records the upstream that
authenticated it, and the `idp`, `acr`, `amr` and `auth_time` claims reflect the upstream's
answer rather than being invented locally.

**FR-F7 — Claim mapping is explicit.** Nothing from an upstream becomes a local claim without a
mapper saying so. A linked identity is keyed by the upstream `sub` and nothing else; the local
`sub` is never the upstream's.

**FR-F8 — Logout propagates in both directions.** An upstream back-channel logout terminates the
local sessions it produced, which in turn triggers this OP's own back-channel logout to its
clients. RP-initiated logout optionally propagates upward, per upstream: once the local session
has ended, the browser goes on to the upstream's end-session endpoint with the upstream's ID token
as its hint, and comes back to where the downstream logout was going. That destination is held
here and never travels through the upstream.

**FR-F9 — Re-authentication passes through.** `prompt=login`, `max_age` and a raised `acr_values`
force a fresh upstream authentication rather than being satisfied by the local session.

**FR-F10 — Upstream tokens are not retained by default.** Retaining them turns the deployment into
a credential store for another system, so it is opted into per provider. The library then hands
them to the host with the brokered identity and keeps none itself: it has no store for them, and
no endpoint or claim that returns them to a downstream client (NFR-S9). The one thing it keeps is
an upstream's ID token, for a provider that propagates logout, as that logout's hint (FR-F8) — an
assertion of who signed in, not a credential for the upstream's APIs — spent by the logout or
expiring with the sessions it could end.

**FR-F11 — An upstream failure is an OAuth error, not a stack trace.** A dead or misbehaving
upstream produces a well-formed error response to the downstream client and a logged diagnostic.

## 7. Interaction — `FR-I*`

**FR-I1** — When the authorization endpoint cannot decide alone, it produces an
`InteractionRequest` and redirects to the interaction app. Authorization parameters beyond the
standard ones reach it only by name, from the host's `extraParameters`; the rest stay unread. The core renders no HTML beyond the
self-submitting `form_post` response (FR-C1).

**FR-I2** — The interaction app answers with an `InteractionResult`; the core re-evaluates the
original authorization request against it and is free to demand another interaction. An answer is
accepted only from the browser the interaction was started in: knowing its id is not enough, or a
page could sign someone in as an attacker by posting the attacker's credentials to the attacker's
interaction.

**FR-I3** — The library ships the rules the screens enforce (`@oidcraft/provider/interaction`) and no
markup. Reference screens for login, consent, account selection, upstream selection, device-code
entry and logout confirmation live in the reference deployment, which a host replaces wholesale.

**FR-I4** — Consent is remembered as a durable `Grant`, so a returning user is not asked again for
scopes already granted, and revoking the grant re-asks. Consent is all or nothing: an answer covers
every requested scope not already granted, and names none the request did not ask for, or it is
refused; declining is `access_denied`. A device or CIBA approval follows the same rule.

**FR-I5** — `prompt=none`, `prompt=login`, `prompt=consent`, `prompt=select_account` are all
honoured, including the error responses when `none` cannot be satisfied. `prompt=create`
(Initiating User Registration via OpenID Connect 1.0) is not implemented: offering sign-up is the
host's screen (FR-I7).

**FR-I6** — `ui_locales` selects the screen language; the reference screens ship English and are
structured for translation.

**FR-I7** — An optional `@oidcraft/provider/accounts` entry implements `AccountStore` over the
`Adapter`'s `credentials` store. A host that brings its own `AccountStore` pulls none of it, and
nothing in the core assumes it. It covers:

- **Passwords**, hashed with argon2id by a `PasswordHasher` the host passes in. The library ships
  one per runtime that has a native argon2 (`./runtimes/bun`, `./runtimes/node`) and none in the
  entry itself, so no runtime's global leaks into it. An unknown username costs the same hash as a
  known one. A password is at least 15 characters by default, as NIST SP 800-63B-4 §3.1.1.2 asks of
  one used alone, which the host may lower, and at most 128, checked at sign-in too, after the hash
  an unknown username would cost. A blocklist is the host's, through `rejectPassword`: no list ships
  without a dependency (NFR-D4).
- **TOTP** (RFC 6238) as a second factor: begin, confirm with a first code, verify, remove. A code is
  accepted once (NFR-S5). The secret is stored encrypted with AES-GCM under a key the host
  configures, bound to its account, so a database dump alone yields no second factor.
- **Recovery codes**, issued when TOTP is confirmed or an account is made with a passkey alone
  (FR-I8), stored hashed and each usable once.
- **Throttling**: failed passwords and codes are counted per account and peer address, and lock
  that address out of that account for a while (NIST SP 800-63B-4 §3.2.2); a higher count per account
  alone locks it for everyone, so a guess spread over many addresses still stops (`G-9`).
- **Password reset**: single-use tokens with a short lifetime, stored hashed, which set a password
  or add a passkey (FR-I8). Delivering one is I/O, so the host sends it (FR-A1), whether the person
  asked or an administrator did for them. Completing a reset ends sessions and revokes tokens (FR-T7),
  and voids every other reset and email sign-in token the account holds (FR-I9), so a second link
  sent to a mailbox someone else read is spent too. One that adds a passkey replaces the password,
  leaving a passkey account with recovery codes (FR-I8): after a compromise, a password left beside
  the new passkey is the one the intruder knows. A reset lifts the lockouts wrong guesses caused, never
  a suspension: a credential's `lock` is the host's, honoured by every way in and cleared by
  nothing in the library.
- **Self-service sign-up**, with a password or a passkey, which the host may leave unmounted. An
  account gets a random id unless the host maps usernames to ids itself, and never one that has
  linked identities (FR-F5).

**FR-I8 — Passkeys** (WebAuthn Level 3), in the same entry as FR-I7, as a sign-in of their own —
username-less, offered through the browser's autofill — and as a second factor after a password.
An account holds any number, each named, stored through the adapter and found by its credential id.
Attestation is not requested (`none`), so any authenticator is accepted, and the public key is the
one the browser's `getPublicKey()` reports, so the library decodes no CBOR (NFR-D4). Each ceremony's
challenge is single-use, short-lived and bound to the interaction that asked for it (FR-I2, NFR-S5);
an assertion is accepted only for the issuer's host as relying party ID and the issuer's origin, with
user verification, and a signature counter that goes backwards refuses it. A passkey sign-in reports
`acr` `mfa` and `amr` `hwk` and `user` (RFC 8176): possession of the key, verified by the person. The
login screens still work as posting forms without script; the passkey button is the one enhancement
that needs it.

An account may be made with a passkey and **no password**. It never signs in with a password, takes
no TOTP, and cannot remove its last passkey, so it always has a way in. Its sign-up issues recovery
codes; a recovery code, or a reset token the host delivers, leads only to adding a new passkey or
setting a password, never to a session, and ends the sessions and tokens the lost credential opened
(FR-T7). Unlocking an account by removing its passkeys so its next sign-in can enrol one is never a
recovery path: until then, whoever names it first would.

**FR-I9 — Email sign-in**, in the same entry as FR-I7: a person gives an email address and signs in
by following a URL sent to it. The address is the account's username, and following the URL proves
it, so the account's `email` is that address with `email_verified` true. An email sign-in reports
`amr` `email`, which RFC 8176 does not register, and the single-factor `acr` `pwd`.

**FR-I9.1 — The token** is single-use, short-lived, stored hashed (NFR-S11) and bound to the
interaction that asked for it, and outlives it by nothing; delivering it is I/O, so the host sends it
(FR-A1). No code to type is sent (NFR-S3); a host that wants one builds it.

**FR-I9.2 — Every address gets the same answer** — one with no account, one that cannot sign in this
way, one already sent too many — and the library caps the tokens issued per address (NFR-S12).

**FR-I9.3 — Who may sign in this way.** It is a first factor: an account with TOTP is still asked for
a code. **An account with a passkey never signs in by email**, and that is not configuration: the
inbox would be a silent way around the phishing resistance its owner chose, where a reset at least
ends every session (FR-I8, FR-T7). An account with a password signs in by email only once its
`email` claim is that address and verified, or whoever signed up with someone else's address would
keep their password beside the owner's inbox. The host is told which case it is, so it can send a
message saying so in place of a URL. An address with no account makes one only where the host mounts
sign-up (FR-I7).

**FR-I9.4 — It finishes in the browser that opens it.** In the browser the sign-in started in, it
completes that interaction. In any other — a mail app's own browser, another device — it ends that
interaction and starts its authorization request again in this browser, signed in, so the response
reaches the client's redirect URI from there and the original interaction is never answered from
elsewhere (FR-I2): whoever started it gains nothing from the person following the URL. A device
sign-in is not offered one, as it cannot move browsers.

**FR-I9.5 — Only a person's click spends it.** Opening the URL shows a page naming the address, and
only its button spends the token: mail scanners open URLs, and must not spend them. The page names
the address because FR-I9.4's reverse holds too — a URL someone else asked for signs this browser in
as them — and the button is accepted only from the issuer's own pages: the token alone signs in any
browser, so a page elsewhere posting it would sign its visitor in as whoever asked, page unseen.

**FR-I10 — The provider's session.** A browser holds at most one session per issuer, through the
session cookie, `__Host-` prefixed on an https issuer. It lives the configured absolute lifetime and,
when the host sets one, ends after an idle lifetime without use; unset, there is none. A login in a
browser that already has a session never leaves that session where no logout can reach it. For the
same account the session is updated in place — `auth_time`, `acr` and `amr` renewed, the client
added, its id and `sid` kept — so the person's other applications stay signed in and their logouts
still match (FR-T6, FR-C11). For another account the old session is ended first, exactly as a logout
ends it, then the new one starts. Every sign-in, in place or not, sets the cookie with a new secret,
so a copy of an earlier cookie gains nothing a later sign-in proved, a step-up least of all; the
secret is apart from the session's id, so the `sid` survives it (NFR-S11). How
many sessions an account may hold across browsers is the host's policy, through the management API
(FR-M1), and so is how many sign-ins it may hold with one client. Each authorization a client
redeems, FR-T3's family, is reported to the host as a sign-in, and the management API ends that
client's earlier ones for the account: their tokens revoked, and the client sent a back-channel logout
for each other session one was granted in. Only earlier ones, so two sign-ins ending each other at once
leave the newer, and one already ended ends nothing. The person's sessions, and other clients' tokens,
stay.

## 8. Administration — `FR-M*`

**FR-M1** — A management API over clients, grants, sessions, accounts, keys and upstream providers, exposed
as functions on the provider, not as routes: the host calls them from handlers it puts behind its
own authentication. **The library never decides who is an administrator.** A client written
through it is checked as one written through registration is (FR-C3, FR-C18, FR-C21), on create
and on update alike.

**FR-M2** — A reference admin UI covering client CRUD, the active keys, the configured upstreams,
session inspection and grant revocation. Keys and upstreams are shown, not edited: keys are the
host's `KeyStore` and are rotated where it keeps them (FR-C10), and an upstream is deployment
configuration (FR-F1).

**FR-M3** — Every write through the management API or registration emits an audit event, and so does
every attack the provider detects and answers on its own: a replayed authorization code or refresh
token, and the family it revoked (FR-T3, FR-T4), and a failed client authentication. What the host
calls and is answered — a locked account, a wrong device code — it already sees. The host decides
where audit events go; the library does not persist them. A failing audit hook changes no HTTP
answer and is reported through `onError` (NFR-D5); called through the management API, its failure
reaches the host that called.

**FR-M4** — Several issuers in one process are possible and never imposed. `createRealms` builds an
ordinary provider per realm on first use, from a realm record and a host-supplied `configure`; a
single-issuer deployment uses `createProvider` alone and meets no realm, default realm or URL
convention. The library owns the records (an optional `RealmStore`) and their lifecycle — create,
update, enable, disable, remove, each audited — and calls the host's `provision` and `retire`, since
creating and dropping a realm's storage is the host's. A request only selects a realm: an id is a
DNS label, and an unknown or disabled one resolves to nothing. Each realm has its own storage and
keys, and two realms sharing a signing key are refused.

## 9. Runtime — `FR-R*`

**FR-R1** — The core's only inputs are a WHATWG `Request` and configuration; its only output is a
`Response`. No `node:*` import anywhere in its graph.

**FR-R2** — All cryptography goes through WebCrypto (`crypto.subtle`, `crypto.getRandomValues`)
via `jose`. No `node:crypto`, no native addon, no dependency on a C++ build.

**FR-R3** — Supported hosts: Bun ≥ 1.5, Node ≥ 24.7, Deno, and workerd-shaped runtimes. Bun 1.5 is the
first whose `node:https` hands over a client certificate (`G-8`). Node 24.7 is the first with argon2 in
`node:crypto`, which `./runtimes/node`'s password hasher needs (FR-I7).

Only **Node** needs an HTTP bridge, because `node:http` speaks `IncomingMessage`/`ServerResponse`
rather than `Request`/`Response`. Bun, Deno and workerd hand the core a `Request` and take a
`Response`, so it mounts into their servers directly. **Fastify**, a framework on `node:http`, gets a
plugin over the Node bridge: it parses bodies before its routes run, so the plugin's scope leaves the
body unread for the bridge, and `fastify` is an optional peer of that entry alone.

Every runtime still needs a small **context provider**, because what FR-R4 requires is carried by
`Request` on none of them and each exposes it differently. One entry per runtime under
`@oidcraft/provider/runtimes/*`, each touching only its own globals and containing no protocol logic.

**FR-R4** — Everything the core cannot learn from the `Request` — the verified client TLS
certificate, the real client IP — arrives as an explicit `RequestContext`. The deployment's public
origin is not among them: it is configuration (FR-R1, NFR-S6). The core never reads `X-Forwarded-*`
on its own authority.

**FR-R5** — A feature needing a capability the running runtime cannot supply is refused at
construction, never at the first request (NFR-D2). The mTLS client-authentication
methods (FR-C4) and certificate-bound tokens (FR-C13) require `RequestContext.clientCertificate`;
where no provider can supply one, advertising them in discovery would be a lie (`G-8`).

## 10. Client libraries — `FR-L*`

`@oidcraft/core`, `@oidcraft/client` and the bindings on them are the relying-party half. They work
against any OpenID Provider, not only this one, so they may drive what this provider refuses:
`oauthForm()` and its counterparts drive the password grant FR-C2 leaves out, for the providers that
still accept it. `@oidcraft/core` also serves an API that takes a provider's tokens (FR-L10).

**FR-L1** — `@oidcraft/core` is the protocol and nothing else: discovery, the authorization request,
the code exchange, refresh, revocation, ID token verification. No storage, no `location`, no
framework, so the same code runs in a browser and in `@oidcraft/provider/broker`. A discovery
document asserting another issuer than the one it was fetched from is refused, and every endpoint
is https unless `allowInsecure` says otherwise.

**FR-L2** — A callback is checked before it is believed: `state` against the one sent, `iss` when
the provider advertises it (RFC 9207), the ID token's signature, issuer, audience and `azp`, and its
`nonce`. The caller can tell a refused sign-in, a failed check and an unreachable endpoint apart
without matching on message text.

**FR-L3** — PKCE with `S256` is sent whenever discovery says the provider supports it, and is a
configuration option otherwise: `pkce: true` forces it for a provider that supports it without
advertising it, as Entra has. A public client should always end up with it on — it has no other
protection for its code (RFC 9700 §2.1.1).

**FR-L4** — Tokens are kept in `localStorage`, because a session has to survive a reload and reach
the other tabs, which session storage and memory do not. The README says what that costs: a script
injected into the page reads the refresh token. RFC 10017 (BCP 212) prefers a backend-for-frontend
for applications handling personal data and finds `localStorage` no protection against injected
script; what it asks of the server — refresh tokens rotated or sender-constrained, with an absolute
and an idle lifetime that rotation never extends — this provider does (FR-T3, FR-T6).
FR-L9 makes a token copied out of there useless.

**FR-L5** — One refresh at a time, across tabs as within one. Two tabs presenting the same refresh
token is a replay to a provider that rotates (FR-T3), and signs that browser out.

**FR-L6** — The access token is sent only to the page's own origin, the provider's, and the origins
the application names (RFC 9700 §2.3): a call to any other URL carries none. A `401` from one of
those ends the session, and its `error` and `error_description` become the token state, so the
application renders why it was signed out from the same place it reads the token; nothing else in
the body is kept, and a body that is not a JSON object leaves an empty token. A `401` from anywhere
else is not about this token and changes nothing. Nor does one about a token the session has
replaced, since a slow upload may be answered after its token expired, nor one for a request that
carried no token once there is a session. The instance's `fetch` and the axios clients refresh a
token that has expired by then and send the request again, once, where its body can be read again.
They repeat no request, for this or for a refused proof, but in the session it was first sent for:
under the same storage key, with the same token or key, or an ID token of the same `iss` and `sub`.
A `401` to what an axios client sent again is the application's to read and ends nothing, since the
application may have put the old token elsewhere in the request. Never under another person's token,
nor does a request an application sends again itself through an axios client keep a token it was
given before.

**FR-L7** — No module-level instance. Every binding resolves its instance through its framework's
injection, so one instance per request is isolated under concurrent server rendering, and
`dispose()` ends its subscriptions.

**FR-L8** — A binding is a reactive view over `@oidcraft/client` and holds no protocol or state of
its own: `@oidcraft/vue` as refs, `@oidcraft/react` through `useSyncExternalStore` with a server
snapshot, `@oidcraft/angular` as signals. What one binding does, the others do.

**FR-L9** — Tokens are bound to a key the browser holds (DPoP, RFC 9449), as `dpop` in the client's
configuration says: `true` refuses a sign-in that does not end in a bound token, `false` never binds
one, and left out it follows discovery's `dpop_signing_alg_values_supported`. Every API the token is
sent to must accept DPoP too, which discovery cannot say: one that does not answers `401`, and that
ends the session (FR-L6). The key is ES256, made for one sign-in, kept in IndexedDB and never
exportable; it binds the authorization code as well (`dpop_jkt`). The stored token names its key, so
several sessions on one origin, each under its own storage key, never share, use or delete one
another's, and it is the token and not the setting that decides whether a request carries a proof.
A session that began plain moves to a key at a refresh where the provider binds it, and stays plain
where it does not; a bound one never turns plain, and one whose key is gone ends with
`login_required`. A proof refused for its nonce, or for the browser's clock where the answer's `Date`
can be read, is made again and the request repeated. No refused proof ends the session, whatever it was
refused for, since it says nothing of the token; nor does a key store that fails, as opposed to one without
the key. A script running in the page can still have the key sign: this stops a token being taken away, not
used in place.

**FR-L10** — An API that verifies an access token itself, by the provider's keys or by introspection,
checks who holds it with `@oidcraft/core`: `checkTokenBinding` takes the request as plain values and the
verified token's `cnf`. A token bound by DPoP is accepted only under the DPoP scheme with a fresh proof
for this method, URL and token, signed by its key (RFC 9449 §7.1) and never seen before; the store that
remembers proofs is the host's to supply, because one kept in a process is no replay check for two. A token
bound any other way is refused, not taken for a plain one, and a plain one is accepted as a Bearer. The URL
is what the client called, which the host states (NFR-S6). A proof is fresh for 60 seconds unless the host says
longer (`maxAge`), for a route whose bodies a proxy collects first, and it is remembered for as long as it is
fresh. The host chooses by method and route, which the proof names, and by nothing else the sender picks. The provider checks proofs by the same code, at 60 seconds.

## 11. Non-functional

### Security — `NFR-S*`

**NFR-S1** — RFC 9700 (BCP 240) is the baseline, not a later hardening pass. Where it and OIDC
Core disagree, RFC 9700 wins and the deviation is documented here. OAuth 2.1
(`draft-ietf-oauth-v2-1`, read at -17) binds the server too, though still a draft, and wins over
OIDC Core the same way. The one deviation that costs anything: a confidential client sending neither
PKCE nor a `nonce` is refused (FR-C3, OAuth 2.1 §7.5.1.1), which OIDC Core would allow.

**NFR-S2** — Redirect URIs match by exact string comparison. No wildcards, no prefix matching. The
one exception is the port of an `http` loopback IP literal (`127.0.0.1`, `[::1]`), which a native app
chooses per request (RFC 8252 §7.3, RFC 9700 §2.1). A client registered as `application_type: native`
may also use `http://localhost` redirect URIs, with the same port exception, because MCP clients
register a portless `http://localhost/callback` and listen on a port picked per sign-in (MCP
2026-07-28). A `web` client, the default, may not use `localhost` at all — save a Client ID Metadata
Document client, native unless it says `web` (FR-C20).

**NFR-S3** — Every token, code and identifier is generated with `crypto.getRandomValues` at ≥ 256
bits of entropy and compared in constant time where compared at all — except a code a person types
(the device `user_code`, FR-C7), which follows RFC 8628 §6.1 and is protected by rate limiting and a
short lifetime instead (RFC 8628 §5.1).

**NFR-S4** — Replay of a single-use artifact revokes the family it belongs to, never the `Grant`
(FR-T3, FR-T4).

**NFR-S5** — Client assertion and identity assertion `jti`s, DPoP proofs, upstream logout tokens, TOTP codes, recovery
codes and single-use redemptions are checked against `ReplayGuard` within their validity window.

**NFR-S6** — The issuer identifier is configuration. It is never derived from the `Host` or
`X-Forwarded-Host` header, which would let a request rewrite the issuer of the tokens it receives.

**NFR-S7** — Key rotation never invalidates a live token: verification keys outlive the signing
key by at least the longest token TTL. Keys are the host's `KeyStore`, so keeping a retired key
listed that long is the host's to do; the library signs with the first key of an algorithm,
verifies against all of them (FR-C10), and cannot see a key removed too early.

**NFR-S8** — No implicit account linking on an unverified email address. The default linking
policy matches on `(upstream, subject)` only.

**NFR-S9** — Upstream access and refresh tokens leave the broker only when a provider opts in, and
only to the host (FR-F10). The library never stores them and never returns them to a downstream
client. A host that keeps them encrypts them at rest.

**NFR-S10** — The library logs no secret; the reference deployment's console reset link is a demo
stand-in for email. Tokens appear in logs as a prefix and a hash, if at all.

**NFR-S11** — No bearer credential is stored as itself. Authorization codes, access and refresh
tokens, device codes, pushed-request references, CIBA `auth_req_id`s, interaction ids, stored
authorization responses, registration access tokens, password-reset and email sign-in tokens and the session cookie are stored under a SHA-256 of their value, so a copy of the database
yields no usable token. The session cookie carries the session's id beside its secret; the id is
the `sid` clients are told, and only the secret's hash is stored. A client secret used with `client_secret_basic` or `client_secret_post` is stored hashed
the same way. `client_secret_jwt` is the necessary exception — the secret is the HMAC key — and a
reason to prefer `private_key_jwt`. The device `user_code` is the other: short enough to type is
short enough that a hash hides nothing, and it lives minutes (NFR-S3).

**NFR-S12** — The library limits what only it can count: wrong device user codes per address
(FR-C7), failed passwords and second-factor codes per account (FR-I7) and email sign-in tokens issued
per address, whether or not an account has it (FR-I9). Limiting requests per
address at the token, authorization and registration endpoints is the host's, in front of the
provider, where the real peer address is known (FR-R4).

**NFR-S13** — A page a person acts on — sign-in, consent, logout and device confirmation, every
reference screen — refuses to be framed: `frame-ancestors 'none'` and `X-Frame-Options: DENY`
(RFC 9700 §4.16). The `form_post` response page has no interface and is exempt (FR-C1).

**NFR-S14** — A URL a client chose that the host fetches or delivers to — `jwks_uri`,
`sector_identifier_uri`, a metadata document's `client_id`, `backchannel_logout_uri`, a CIBA
`client_notification_endpoint` — reaches the host only as `https`, with no address literal, no
`localhost` and no credentials; the core refuses anything else first, every one alike. Refusing a name
that resolves to a special-use address (RFC 6890) is the host's, at the moment it fetches, since only
it resolves names (FR-A1).

### Conformance — `NFR-C*`

**NFR-C1** — The OpenID Foundation conformance suite runs in CI against the reference deployment,
for the `basic`, `config`, Form Post, RP-Initiated Logout, Front-Channel Logout and Back-Channel
Logout OP profiles, and for the FAPI 2.0 Security Profile plan against the same
deployment under FR-C21. A red suite is a failed build, except for the modules
`conformance/README.md` lists as refused on purpose, each with the clause that requires the refusal.
`dynamic` is not a target: it tests a Dynamic OpenID Provider, which FR-C1 rules out.

**NFR-C2** — The FAPI 2.0 Security Profile is opt-in, per provider or per client (FR-C21, `G-3`),
and its conformance plan gates CI (NFR-C1). It is not a default: a provider that does not opt in
keeps serving public clients.

**NFR-C3** — Every `FR-C*` requirement has at least one test that exercises the wire format, not
just the internal function.

### Performance — `NFR-P*`

**NFR-P1** — A request performs a bounded number of storage operations, each by key or by an
index, whatever the store holds. No request path scans — not the token endpoint, not the
authorization endpoint's grant lookup — in any first-party adapter, Redis included. A scan is
acceptable only where an operator asked for a list.

**NFR-P2** — Discovery and JWKS responses are cacheable, and read nothing but the `KeyStore`,
which a host keeps in memory.

**NFR-P3** — Pruning what has expired is a bounded sweep the host schedules, and it reaches every
table that grows: artifacts, sessions and replay entries. The library starts no timers and no
background tasks of its own.

### Developer experience — `NFR-D*`

**NFR-D1** — A working OP, in memory, in under 30 lines and with no database.

**NFR-D2** — Configuration is type-checked. An unsupported combination — an advertised algorithm
with no key, DPoP required with no nonce store — fails at construction, not at the first request.
The one exception is what only the asynchronous `KeyStore` can say: FR-C21's allowed algorithms.

**NFR-D3** — Errors carry the OAuth error code, the specification clause and what the caller must
change.

**NFR-D4** — Zero third-party runtime dependencies beyond `jose`. `drizzle-orm`, `kysely` and
`typeorm` are peers of the adapter packages that use them, never of the provider, so installing the
provider pulls none. The relying-party code `@oidcraft/provider/broker` needs is `@oidcraft/core`,
this workspace's own and published from it, so brokering adds no third-party package either.

**NFR-D5** — A failure the provider did not expect is reported to the host, with its cause, through
an `onError` hook, and answered as `server_error` with nothing of the cause in the response. This
is the diagnostic FR-F11 promises; without it a 500 leaves no trace the host can find.

**NFR-D6** — A stored artifact missing what the running release expects is refused, never read as
`undefined`: a rolling deploy over live storage may cost a sign-in, never silently lift a restriction
or extend a token.

**NFR-D7** — A request that fails spends nothing. What the client presented — a code, a refresh token,
a device or CIBA approval, an identity assertion — is used up only once the tokens it buys are made
and signed, so a key service or an account store that is down costs a retry. Spent first, a refresh
token would come back as a replay and end the sign-in (FR-T3). A failed write after it still costs
the sign-in: that is storage's own failure.

## 12. Open questions and decisions — `G-*`

**G-1 — OpenID Federation 1.0 (trust chains, not brokering).** Not identity brokering ("sign in
with Google"), which is FR-F* and built. OpenID Federation lets parties that never registered with
each other trust one another through signed entity statements and a trust anchor — Italy's
SPID/CIE, EU identity wallets, research federations. Decided: not planned unless a deployment in one
of those ecosystems needs it. Resolving a trust chain is outbound fetching the core does not do
(FR-A1), so it would arrive as its own entry with a host-supplied fetcher, and nothing in the core
assumes it away.

**G-3 — FAPI 2.0.** Decided: the Security Profile as FR-C21. Its conflict with FR-T3 — §5.3.2.1
says the server "shall not use refresh token rotation except in extraordinary circumstances" — is
resolved by FR-T3's exception for exactly the clients the profile allows, which RFC 9700 §4.14.2
permits (rotation or sender-constraining, and only of public clients), not by FAPI's alternative of
rotation with a retry window, which would weaken reuse detection for everyone in the profile.

**G-4 — Upstream SAML.** Decided against, in-tree. Validating XML signatures is a history of
signature-wrapping and canonicalisation vulnerabilities, it would bring a large XML-crypto
dependency, and the enterprise IdPs that once needed it (ADFS, Entra ID, Okta, Ping) speak OIDC. A
host that must accept SAML puts a SAML-to-OIDC bridge upstream and brokers to it as an OIDC
provider, or implements `UpstreamProvider` itself.

**G-6 — Multi-tenancy.** Answered by FR-M4, with storage per realm. Shared tables — a realm column
in every table and query — are decided against: isolation would rest on every query of five
adapters remembering a filter, and one that forgets serves another realm's clients, grants or
identities. Per-realm storage makes that structural. A deployment with more realms than it wants
databases scopes one backend instead: a Redis `prefix`, a Postgres schema, a SQLite file each.

**G-8 — mTLS on Bun.** `Bun.serve` accepts `tls.requestCert`, so the handshake can ask for a client
certificate and verifies it, but hands the handler nothing. `node:https` on Bun hands over the
certificate and whether it verified since Bun 1.5.0 (oven-sh/bun#16834); before that it reported
`authorized: true` with an empty one. Decided: `tls_client_auth`, `self_signed_tls_client_auth`
(FR-C4) and certificate-bound tokens (FR-C13) are available on Bun through `./runtimes/node`
on a `node:https` server, where the host declares the capability as it does on Node, and stay
unavailable under `Bun.serve` (FR-R5) until it exposes the certificate. There, DPoP (FR-C13's
alternative) and `private_key_jwt` cover sender-constraining and client authentication, as FAPI 2.0
itself accepts. A certificate header from a trusted mTLS-terminating proxy is not built: every host
enabling it must make the proxy overwrite that header, and a misconfiguration is client
impersonation the library cannot detect. Node and workerd are unaffected.

**G-9 — Account lockout as denial of service.** FR-I7 locks an account after failed attempts, as
NIST SP 800-63B-4 §3.2.2 asks, which also lets anyone who knows a username lock its owner out, and
lets a locked answer confirm the username exists. Decided: failures are counted per account and
peer address together, so someone guessing locks out only their own address, with a higher ceiling
per account alone, so a guess spread over many addresses still ends in a lock. Without a peer
address from the host, the count is per account alone. Whether a locked answer looks different
from a wrong password is the screen's choice; the reference screen makes them the same.

**G-10 — Enterprise-managed authorization (ID-JAG).** MCP's Enterprise-Managed Authorization
extension, stable and offered by Claude to Team and Enterprise organizations since 2026-08-24: a
person signs in to the MCP client through their company's IdP, the client gets an Identity
Assertion JWT Authorization Grant (draft-ietf-oauth-identity-assertion-authz-grant) for this
provider from that IdP, and redeems it here with the JWT bearer grant (RFC 7523 §2.1,
`urn:ietf:params:oauth:grant-type:jwt-bearer`), with no screen in between. Answered by FR-C24.
Where the sources disagree it follows the IETF draft: the client must authenticate, which Claude's
`private_key_jwt` metadata-document client does, and the account is `(iss, sub)` through a link,
never the email Claude's own beta assertions would need.
