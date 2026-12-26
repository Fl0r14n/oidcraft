import type { Adapter, Client, ClientAuthMethod, EpochMillis, Seconds, Session } from '@oidcraft/adapter'
import { ConfigurationError, toPlainAdapter } from '@oidcraft/adapter'
import { fapiProviderProblems } from './profile/fapi'
import type { ExchangePolicy } from './token/exchange'
import type { AssertionTrust } from './token/identity-assertion'
import type { UpstreamDescriptor } from './upstreams/selection'

export type Routes = {
  discovery: string
  oauthMetadata: string
  jwks: string
  authorization: string
  token: string
  userinfo: string
  revocation: string
  introspection: string
  registration: string
  endSession: string
  deviceAuthorization: string
  deviceVerification: string
  pushedAuthorizationRequest: string
  backchannelAuthentication: string
}

export const DEFAULT_ROUTES: Routes = {
  discovery: '/.well-known/openid-configuration',
  oauthMetadata: '/.well-known/oauth-authorization-server',
  jwks: '/jwks',
  authorization: '/authorize',
  token: '/token',
  userinfo: '/userinfo',
  revocation: '/revoke',
  introspection: '/introspect',
  registration: '/register',
  endSession: '/session/end',
  deviceAuthorization: '/device/authorize',
  deviceVerification: '/device',
  pushedAuthorizationRequest: '/request',
  backchannelAuthentication: '/backchannel'
}

/** What the host vouches for in a client that registers itself: each lifts one default (FR-C3, FR-C9). */
export type RegistrationDecision = {
  requirePkce?: boolean
  /** For a client known to run on the user's machine that names no `application_type`; one it names stands. */
  applicationType?: 'native'
}

export type Ttl = {
  authorizationCode: Seconds
  accessToken: Seconds
  /** Idle lifetime: each rotation starts it again. */
  refreshToken: Seconds
  /** Absolute lifetime of a refresh token family, from the first one; rotation never extends it. */
  refreshTokenFamily: Seconds
  idToken: Seconds
  session: Seconds
  /** Unset, a session lives its absolute `session` lifetime however long it goes unused; set, it also ends this long after its last use (FR-I10). */
  sessionIdle?: Seconds | undefined
  /** From landing on the sign-in screen to finishing it: long enough for a passkey ceremony begun inside it (FR-I8). */
  interaction: Seconds
  deviceCode: Seconds
  dpopNonce: Seconds
  backchannelRequest: Seconds
  pushedAuthorizationRequest: Seconds
}

export const DEFAULT_TTL: Ttl = {
  authorizationCode: 60,
  accessToken: 900,
  refreshToken: 1_209_600,
  refreshTokenFamily: 7_776_000,
  idToken: 900,
  session: 1_209_600,
  interaction: 1800,
  deviceCode: 600,
  dpopNonce: 300,
  backchannelRequest: 600,
  pushedAuthorizationRequest: 60
}

/**
 * What the host runtime can actually supply. A feature whose capability is missing is disabled
 * rather than advertised, because advertising it in discovery would be a lie (FR-R5).
 */
export type Capabilities = {
  /** Whether a `RequestContext.clientCertificate` can ever arrive. False under `Bun.serve` (`G-8`). */
  clientCertificate: boolean
  /** Whether that certificate arrives with its SANs: true from `./runtimes/node`, false on Workers (RFC 8705 §2.1.2). */
  clientCertificateSans: boolean
}

export const DEFAULT_CAPABILITIES: Capabilities = { clientCertificate: false, clientCertificateSans: false }

export type Features = {
  dynamicRegistration: boolean
  deviceFlow: boolean
  pushedAuthorizationRequests: boolean
  introspection: boolean
  revocation: boolean
  dpop: boolean
  /** Demand a server-issued nonce on every DPoP proof (RFC 9449 §8). */
  dpopNonces: boolean
  /** CIBA, poll and ping (FR-C17). */
  ciba: boolean
}

export const DEFAULT_FEATURES: Features = {
  // FR-C9: registration is off unless a deployment opts in.
  dynamicRegistration: false,
  deviceFlow: false,
  pushedAuthorizationRequests: false,
  introspection: true,
  revocation: true,
  dpop: false,
  dpopNonces: false,
  ciba: false
}

export type ProviderSettings = {
  issuer: string
  adapter: Adapter
  /**
   * The FAPI 2.0 Security Profile for every client (FR-C21); unset, a client opts in by its own `profile`. Either way
   * the provider refuses what the profile forbids, and its clients' refresh tokens do not rotate (FR-T3).
   */
  profile?: 'fapi2'

  /** Where the authorization endpoint sends a browser when it cannot decide alone (FR-I1). An absolute URL. */
  interactionUrl: string
  routes?: Partial<Routes>
  ttl?: Partial<Ttl>
  scopes?: string[]
  /** scope → the claims it releases (FR-C5). */
  claims?: Record<string, string[]>
  /**
   * The `acr` values this deployment's logins report, advertised as `acr_values_supported`; a client's
   * `default_acr_values` must come from them. Unset, none is advertised and any is accepted (FR-C23).
   */
  acrValues?: string[]
  clientAuthMethods?: ClientAuthMethod[]
  features?: Partial<Features>
  capabilities?: Partial<Capabilities>
  /**
   * The upstreams this deployment brokers to, for home-realm discovery (FR-F4). Descriptions only:
   * the credentials live with the broker in `@oidcraft/provider/broker`, because using them is I/O.
   */
  upstreams?: UpstreamDescriptor[]
  /**
   * What tokens may be issued for (RFC 8707): an MCP server, an API. A request that names one gets a
   * token whose audience is that resource alone; one naming anything else is refused (FR-C19).
   */
  resources?: ResourceDescriptor[]
  /**
   * Authorization request parameters, beyond the standard ones, carried to the interaction app in
   * `InteractionRequest.extraParameters` (FR-I1). Only these names are carried; anything else stays unread.
   */
  extraParameters?: string[]
  /** Default subject type for clients that declare none. @default 'public' */
  subjectType?: 'public' | 'pairwise'
  /**
   * The `authorization_details` types this deployment understands (FR-C15). Only the host knows
   * what its types mean, so an undeclared one is refused rather than silently granted.
   */
  authorizationDetailTypes?: string[]
  /**
   * Secret that scopes pairwise subjects. Without it the mapping is a pure function of account and
   * sector, which two colluding relying parties can recompute and correlate (FR-C18, OIDC Core §8.1).
   */
  pairwiseSalt?: string
  /**
   * How many wrong user codes the device flow takes in ten minutes before it answers 429 (RFC 8628 §5.1): per address
   * (an IPv6 /64), from callers with no address, and from everyone together. The last is what bounds a guess spread over
   * many addresses, and also what anyone with that many can spend to refuse every user for the window: raise it where
   * the device flow matters more than the odds of a guess (G-9).
   */
  userCodeAttempts?: Partial<UserCodeAttempts>
}

export type UserCodeAttempts = { perAddress: number; anonymous: number; all: number }

export const DEFAULT_USER_CODE_ATTEMPTS: UserCodeAttempts = { perAddress: 5, anonymous: 50, all: 1000 }

/** Asked during a request: the answer, or a throw, is the outcome. Each one that fetches does so for a URL the core will not fetch (FR-A1). */
export type ProviderHooks = {
  /**
   * Decides who may act as whom in a token exchange. There is no default, because a library cannot
   * know which impersonation a deployment considers legitimate (FR-C2, RFC 8693).
   */
  exchangePolicy?: ExchangePolicy
  /**
   * The issuers whose identity assertions this provider redeems (FR-C24.1): from an assertion's unverified `iss`,
   * `tenant` and `aud_tenant`, at most one trusted issuer, its keys and the upstream its subjects are linked under.
   * Without it the JWT bearer grant type is neither supported nor advertised.
   */
  assertionTrust?: AssertionTrust
  /**
   * Claims added to a JWT access token, such as an id the resource server looks the authorization up by. The
   * registered claims (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, `scope`, `client_id`, `cnf`, `act`) always win (FR-T2).
   */
  accessTokenClaims?: (token: AccessTokenContext) => Record<string, unknown> | undefined | Promise<Record<string, unknown> | undefined>
  /**
   * Turns a CIBA hint into an account. No default: guessing which hint means which account would invent an authentication (FR-C17).
   * An `id_token_hint` has been verified as one this provider issued to this client; its `sub` is the one that client was given.
   * A `login_hint` or `login_hint_token` is the client's word, unverified.
   */
  resolveCibaUser?: (input: {
    client: Client
    hint: { kind: string; value: string }
    scopes: string[]
    bindingMessage: string | undefined
  }) => Promise<{ accountId: string } | undefined> | { accountId: string } | undefined
  /**
   * Fetches the key set behind a client's `jwks_uri`, for request objects and private_key_jwt.
   * The core will not fetch it: that is outbound I/O to a URL the client chose (FR-A1, FR-R4).
   */
  resolveClientJwks?: (client: Client) => Promise<{ keys: unknown[] }>
  /**
   * RP-initiated logout of a brokered session, continued at its upstream (FR-F8): given the session
   * just ended and where the browser would go next, the URL to send it to instead, or undefined to
   * stop here. `createBroker`'s `logoutUrl` is one. The core makes no request of its own (FR-A1).
   */
  upstreamLogout?: (session: Session, then: string | undefined) => Promise<string | undefined>
  /**
   * Fetches the JSON behind a registering client's `sector_identifier_uri`, which registration must
   * check against its redirect URIs (OIDC DCR 1.0 §5). Without it, such a registration is refused:
   * the core does not fetch a URL the client chose (FR-A1).
   */
  resolveSectorIdentifier?: (uri: string) => Promise<unknown>
  /**
   * Fetches the metadata document behind an `https` client_id (FR-C20.1), or undefined to refuse it.
   * Yours because it is outbound I/O to a URL a stranger chose (FR-A1): block private addresses,
   * cap the body at a few kilobytes, honour HTTP caching, apply any trust policy. oidcraft checks
   * what comes back. Without it, such client ids are unknown.
   */
  resolveClientMetadata?: (clientId: string) => Promise<unknown>
  /**
   * Gates open registration: an initial access token, a software statement, a rate limit. Throwing an OAuthError
   * refuses it; without it, and with the feature on, anyone may register (FR-C9). `{ requirePkce: false }` vouches
   * for a confidential client, the only PKCE exemption for a dynamic one (FR-C3). `{ applicationType: 'native' }`
   * vouches for a native app that does not say it is one, so it may mix `https` with loopback redirects. An RFC 7592
   * update runs it too, with `existing` set and the registration access token in its `Authorization` header.
   */
  registrationPolicy?: (
    request: Request,
    context: { existing: Client | undefined }
  ) => RegistrationDecision | undefined | Promise<RegistrationDecision | undefined>
}

/**
 * Told after the fact; the return value is ignored. At an endpoint a throw is reported to `onError` and the answer
 * stands (NFR-D5); through the management API every event still runs and the first throw reaches the caller (FR-M3).
 */
export type ProviderEvents = {
  /** Delivers back-channel logout tokens. The core mints them; it never POSTs them (FR-A1, FR-C11). */
  onLogout?: (notifications: { clientId: string; uri: string; logoutToken: string }[]) => void | Promise<void>
  /** Front-channel logout URLs for the host to load in iframes; the core renders no HTML (FR-C11). */
  onFrontChannelLogout?: (targets: { clientId: string; uri: string }[]) => void | Promise<void>
  /** A session this provider ended, at the end-session endpoint or through the management API, for the host's own record of a sign-out (FR-C11). */
  onSessionEnd?: (session: Session, cause: 'logout' | 'management') => void | Promise<void>
  /**
   * A client issued its first tokens on an authorization: a code redeemed, a device or CIBA request approved (FR-T3).
   * For a host limiting sign-ins per account and client, which `management.grants.endOtherSignIns` enforces (FR-I10).
   */
  onClientSignIn?: (signIn: ClientSignIn) => void | Promise<void>
  /** Every write through registration or the management API, every replay and every failed client authentication (FR-M3). */
  onAudit?: (event: AuditEvent) => void | Promise<void>
  /**
   * A failure the provider did not expect, with its cause: a store that threw, a key that would not
   * import. The response says `server_error` and nothing more, so this is where the host finds out
   * why (NFR-D5). A refusal the provider meant — a bad token, a wrong secret — is not reported.
   */
  onError?: (error: unknown, context: { request: Request }) => void | Promise<void>
}

export type ProviderConfig = ProviderSettings & ProviderHooks & ProviderEvents

export type ResourceDescriptor = {
  /** The resource indicator exactly as clients send it: an absolute URI without a fragment. */
  uri: string
  /** The resource-server client that introspects tokens for it, when it does not verify JWTs itself. */
  resourceServer?: string
  /** Advertised in its protected-resource metadata (RFC 9728). */
  scopes?: string[]
  /** `jwt` makes every access token for it a JWT, whatever the client's own format (FR-T2). */
  accessTokenFormat?: 'opaque' | 'jwt'
  /** Its access tokens' lifetime, in place of `ttl.accessToken` (FR-T2). */
  accessTokenTtl?: Seconds
  /** The clients that may name it; unset, any client may. Another client's request for it fails with `invalid_target` (FR-C19). */
  clients?: string[]
}

/** What `accessTokenClaims` is told about the token being minted. */
export type AccessTokenContext = {
  clientId: string
  accountId: string | undefined
  grantId: string | undefined
  familyId: string | undefined
  resource: string | undefined
  scopes: string[]
}

/** One authorization a client holds tokens on, for one account: FR-T3's family, in the session it was granted in. */
export type ClientSignIn = {
  accountId: string
  clientId: string
  grantId: string
  familyId: string
  sessionId: string
}

export type AuditEvent = {
  action: string
  at: EpochMillis
  clientId?: string
  accountId?: string
  sessionId?: string
  grantId?: string
  detail?: Record<string, unknown>
}

/** What has a default, resolved; every hook and the rest carried through as configured (NFR-D2). */
type Defaulted = {
  routes: Routes
  ttl: Ttl
  scopes: string[]
  claims: Record<string, string[]>
  clientAuthMethods: ClientAuthMethod[]
  features: Features
  capabilities: Capabilities
  upstreams: UpstreamDescriptor[]
  resources: ResourceDescriptor[]
  extraParameters: string[]
  subjectType: 'public' | 'pairwise'
  authorizationDetailTypes: string[]
  userCodeAttempts: UserCodeAttempts
}

export type ResolvedConfig = Omit<ProviderConfig, keyof Defaulted> & Defaulted & { issuerUrl: URL }

export const MTLS_METHODS: ClientAuthMethod[] = ['tls_client_auth', 'self_signed_tls_client_auth']

const DEFAULT_SCOPES = ['openid', 'profile', 'email', 'offline_access']

const DEFAULT_CLAIMS: Record<string, string[]> = {
  profile: ['name', 'family_name', 'given_name', 'preferred_username', 'picture', 'locale', 'updated_at'],
  email: ['email', 'email_verified']
}

const DEFAULT_CLIENT_AUTH: ClientAuthMethod[] = [
  'client_secret_basic',
  'client_secret_post',
  'client_secret_jwt',
  'private_key_jwt',
  'none'
]

// An issuer path prefix may or may not already be stripped by the host that mounted the provider, so both resolve.
export const routePath = (config: ResolvedConfig, pathname: string) => {
  const base = config.issuerUrl.pathname.replace(/\/$/, '')
  return base && pathname.startsWith(`${base}/`) ? pathname.slice(base.length) : pathname
}

/** Where a route is published: the issuer plus the route, whatever URL the request arrived on (NFR-S6). */
export const publicUrl = (config: ResolvedConfig, request: Request) => `${config.issuer}${routePath(config, new URL(request.url).pathname)}`

/** What the contract makes required of each store the provider reads: checked at construction, not at the first request (NFR-D2). */
const REQUIRED_METHODS: Record<string, string[]> = {
  clients: ['find'],
  artifacts: ['find', 'upsert', 'destroy', 'consume', 'destroyByGrantId', 'destroyByFamilyId', 'destroyByClientId'],
  sessions: ['find', 'upsert', 'destroy', 'update', 'listForAccount', 'addClient'],
  grants: ['find', 'upsert', 'destroy', 'findByAccountAndClient', 'listForAccount', 'destroyByClientId', 'merge'],
  accounts: ['find', 'claims'],
  keys: ['list'],
  replay: ['claim']
}

export const resolveConfig = (config: ProviderConfig): ResolvedConfig => {
  const problems: string[] = []

  let issuerUrl: URL | undefined
  try {
    issuerUrl = new URL(config.issuer)
  } catch {
    problems.push(`issuer ${JSON.stringify(config.issuer)} is not an absolute URL`)
  }

  if (issuerUrl) {
    if (issuerUrl.search || issuerUrl.hash) problems.push('issuer must not carry a query string or fragment (OIDC Discovery 1.0 §3)')
    if (issuerUrl.protocol !== 'https:' && !isLoopback(issuerUrl)) {
      problems.push(`issuer ${config.issuer} must be https outside loopback — tokens are bearer credentials (NFR-S1)`)
    }
  }

  // A1: the provider wraps stores by spreading them, which drops a class's prototype methods; made plain first, they survive.
  const adapter = config.adapter && toPlainAdapter(config.adapter)
  if (!adapter) problems.push('adapter is required: the core performs no I/O of its own (FR-A1)')
  for (const [store, methods] of Object.entries(adapter ? REQUIRED_METHODS : {})) {
    const held = (adapter as unknown as Record<string, Record<string, unknown> | undefined>)[store]
    const missing = methods.filter(method => typeof held?.[method] !== 'function')
    if (missing.length) problems.push(`adapter.${store} has no ${missing.join(', ')}, which every provider calls (FR-A1)`)
  }

  const routes = { ...DEFAULT_ROUTES, ...config.routes }
  for (const [name, path] of Object.entries(routes)) {
    if (!path.startsWith('/')) problems.push(`route ${name} must be an absolute path, got ${JSON.stringify(path)}`)
  }
  const collisions = duplicates(Object.values(routes))
  if (collisions.length) problems.push(`routes must be distinct; ${collisions.join(', ')} is used more than once`)

  const ttl = { ...DEFAULT_TTL, ...config.ttl }
  for (const [name, seconds] of Object.entries(ttl)) {
    if (seconds === undefined) continue
    if (!Number.isInteger(seconds) || seconds <= 0) problems.push(`ttl.${name} must be a positive whole number of seconds, got ${seconds}`)
  }

  const userCodeAttempts = { ...DEFAULT_USER_CODE_ATTEMPTS, ...config.userCodeAttempts }
  for (const [name, limit] of Object.entries(userCodeAttempts)) {
    if (!Number.isInteger(limit) || limit <= 0) problems.push(`userCodeAttempts.${name} must be a positive whole number, got ${limit}`)
  }

  const scopes = config.scopes ?? DEFAULT_SCOPES
  if (!scopes.includes('openid'))
    problems.push('scopes must include "openid" — without it this is not an OpenID Provider (OIDC Core §3.1.2.1)')

  const features = { ...DEFAULT_FEATURES, ...config.features }
  const capabilities = { ...DEFAULT_CAPABILITIES, ...config.capabilities }
  const clientAuthMethods = config.clientAuthMethods ?? DEFAULT_CLIENT_AUTH

  if (!clientAuthMethods.length) problems.push('clientAuthMethods must not be empty')

  const resources = config.resources ?? []
  for (const { uri, accessTokenTtl, clients } of resources) {
    const url = URL.canParse(uri) ? new URL(uri) : undefined
    if (!url || url.hash) problems.push(`resource ${uri} must be an absolute URI without a fragment (RFC 8707 §2)`)
    else if (url.protocol !== 'https:' && !isLoopback(url)) problems.push(`resource ${uri} must be https outside loopback (NFR-S1)`)
    if (accessTokenTtl !== undefined && (!Number.isInteger(accessTokenTtl) || accessTokenTtl <= 0))
      problems.push(`resource ${uri} accessTokenTtl must be a positive whole number of seconds, got ${accessTokenTtl}`)
    if (clients && !clients.length) problems.push(`resource ${uri} clients must not be empty; leave it unset to allow every client`)
  }
  const extraParameters = config.extraParameters ?? []
  if (extraParameters.some(name => typeof name !== 'string' || !name)) problems.push('extraParameters must be non-empty parameter names')
  if (config.acrValues?.some(value => typeof value !== 'string' || !value || /\s/.test(value)))
    problems.push('acrValues must be non-empty strings without spaces, as acr_values carries them space-separated (OIDC Core §3.1.2.1)')

  const duplicate = resources.find((resource, index) => resources.findIndex(other => other.uri === resource.uri) !== index)
  if (duplicate) problems.push(`resource ${duplicate.uri} is listed twice`)

  const mtls = clientAuthMethods.filter(method => MTLS_METHODS.includes(method))
  if (mtls.length && !capabilities.clientCertificate) {
    problems.push(
      `${mtls.join(' and ')} cannot work here: this runtime supplies no RequestContext.clientCertificate. ` +
        'Remove the method, or set capabilities.clientCertificate once the host can provide one (FR-R5, G-8)'
    )
  }

  if (features.dynamicRegistration && !adapter?.clients.upsert) {
    problems.push('features.dynamicRegistration needs an adapter whose clients store implements upsert (FR-C9)')
  }

  if ((config.subjectType === 'pairwise' || config.pairwiseSalt !== undefined) && !config.pairwiseSalt) {
    problems.push('subjectType "pairwise" needs a pairwiseSalt; without one the subjects are trivially correlated (FR-C18)')
  }

  // NFR-D2: each of these would otherwise surface as a 500 on the first request that needs it.
  if (!config.interactionUrl) {
    problems.push('interactionUrl is required: a login or consent the provider cannot decide alone is handed there (FR-I1)')
  } else if (!URL.canParse(config.interactionUrl)) {
    problems.push(`interactionUrl ${JSON.stringify(config.interactionUrl)} is not an absolute URL`)
  }
  if (features.ciba && !config.resolveCibaUser) {
    problems.push('features.ciba needs a resolveCibaUser; the provider will not guess which hint means which account (FR-C17)')
  }
  if (config.assertionTrust && !adapter?.identities) {
    problems.push("assertionTrust needs an adapter with an identities store: an assertion's subject is found through its link (FR-C24.4)")
  }
  if (config.upstreams?.length && (!adapter?.identities || !adapter.sessions.listByUpstreamSession)) {
    problems.push(
      'upstreams need an adapter with an identities store and sessions.listByUpstreamSession, ' +
        'or linking and upstream logout have nowhere to go (FR-F5, FR-F8)'
    )
  }

  if (config.profile !== undefined && config.profile !== 'fapi2')
    problems.push(`profile ${String(config.profile)} is not one this provider knows`)
  if (config.profile === 'fapi2') {
    problems.push(...fapiProviderProblems({ features, ttl, clientAuthMethods, clientCertificate: capabilities.clientCertificate }))
  }

  if (features.deviceFlow && !adapter?.artifacts.findByUserCode) {
    problems.push('features.deviceFlow needs an adapter whose artifacts store implements findByUserCode (FR-C7)')
  }

  if (problems.length) throw new ConfigurationError(problems)

  return {
    ...config,
    adapter,
    issuer: stripTrailingSlash(config.issuer),
    issuerUrl: issuerUrl as URL,
    routes,
    ttl,
    scopes,
    claims: config.claims ?? DEFAULT_CLAIMS,
    clientAuthMethods,
    features,
    capabilities,
    upstreams: config.upstreams ?? [],
    resources,
    extraParameters,
    subjectType: config.subjectType ?? 'public',
    authorizationDetailTypes: config.authorizationDetailTypes ?? [],
    userCodeAttempts
  }
}

// RFC 6761 §6.3: every name under .localhost is loopback, which is what lets a realm per subdomain run on one machine.
const isLoopback = (url: URL) =>
  url.hostname === 'localhost' || url.hostname.endsWith('.localhost') || url.hostname === '127.0.0.1' || url.hostname === '[::1]'

const stripTrailingSlash = (value: string) => (value.endsWith('/') ? value.slice(0, -1) : value)

const duplicates = (values: string[]) => [...new Set(values.filter((value, i) => values.indexOf(value) !== i))]
