import type { Client, EpochMillis } from '@oidcraft/adapter'
import { randomString } from '@oidcraft/core'
import { createLocalJWKSet, type JSONWebKeySet, jwtVerify } from 'jose'
import type { ResolvedConfig } from '../config'
import { OAuthError } from '../errors'
import { jwksResponseBody } from '../keys/keys'
import { signerFor } from '../keys/signer'
import { readArtifact, type Stored, writeArtifact } from '../payloads'
import { assertFamilyLive } from './family'

export const JWT_ACCESS_TOKEN_TYPE = 'at+jwt'

/** What a token is sender-constrained to: a DPoP key (RFC 9449), a client certificate (RFC 8705), or both. */
export type Binding = { jkt?: string | undefined; x5t?: string | undefined }

export const confirmationOf = ({ jkt, x5t }: Binding) => (jkt || x5t ? { ...(jkt && { jkt }), ...(x5t && { 'x5t#S256': x5t }) } : undefined)

/** A token bound to a key or certificate is usable only by a request proving that same key or certificate (RFC 9449 §5, RFC 8705 §4). */
export const assertBoundTo = (
  cnf: { jkt?: string; 'x5t#S256'?: string } | undefined,
  binding: Binding,
  what: string,
  code: 'invalid_grant' | 'invalid_request' = 'invalid_grant'
) => {
  if (cnf?.jkt && cnf.jkt !== binding.jkt) {
    throw new OAuthError(code, { description: `${what} is bound to a key this request did not prove`, spec: 'RFC 9449 §5' })
  }
  if (cnf?.['x5t#S256'] && cnf['x5t#S256'] !== binding.x5t) {
    throw new OAuthError(code, { description: `${what} is bound to a certificate this request did not present`, spec: 'RFC 8705 §4' })
  }
}

export type AccessTokenRequest = {
  client: Client
  scopes: string[]
  binding: Binding
  accountId?: string | undefined
  grantId?: string | undefined
  familyId?: string | undefined
  sessionId?: string | undefined
  /** FR-C18: what this client was told the user is called. */
  subject?: string | undefined
  /** A cap on the access token lifetime; an exchange caps it at its subject token's. */
  expiresAt?: EpochMillis | undefined
  authorizationDetails?: unknown[] | undefined
  /** RFC 8693 §4.1: who is acting, so a resource server can tell delegation from the real thing. */
  actor?: { client_id: string } | undefined
  resource?: string | undefined
  audience?: string | undefined
  /** Names released at UserInfo beyond the scopes (FR-C22). */
  claims?: string[] | undefined
}

/**
 * The one place an access token is made (FR-T2); the stored record is the authority, which keeps a JWT revocable. Signed
 * here and stored by `store`, so that what the client presented is spent between the two (NFR-D7).
 */
export const prepareAccessToken = async (config: ResolvedConfig, request: AccessTokenRequest) => {
  const id = randomString()
  const resource = config.resources.find(candidate => candidate.uri === request.audience)
  // FR-C19: every grant reaches here, a token exchange whose policy chose the target included.
  const barred = config.resources.find(
    candidate =>
      (candidate.uri === request.audience || candidate.uri === request.resource) &&
      candidate.clients &&
      !candidate.clients.includes(request.client.clientId)
  )
  if (barred)
    throw new OAuthError('invalid_target', {
      description: `client ${request.client.clientId} may not request resource ${barred.uri}`,
      spec: 'RFC 8707 §2'
    })
  const jwt = request.client.accessTokenFormat === 'jwt' || resource?.accessTokenFormat === 'jwt'
  const lifetime = Date.now() + (resource?.accessTokenTtl ?? config.ttl.accessToken) * 1000
  const expiresAt = request.expiresAt && request.expiresAt < lifetime ? request.expiresAt : lifetime
  // RFC 9449 §6: the confirmation claim is what makes the token useless without the key.
  const cnf = confirmationOf(request.binding)
  const artifact: Stored<'access_token'> = {
    id,
    kind: 'access_token',
    clientId: request.client.clientId,
    ...(request.accountId && { accountId: request.accountId }),
    ...(request.grantId && { grantId: request.grantId }),
    ...(request.familyId && { familyId: request.familyId }),
    payload: {
      iat: Math.floor(Date.now() / 1000),
      scopes: request.scopes,
      ...(request.sessionId && { sessionId: request.sessionId }),
      ...(request.subject && { subject: request.subject }),
      ...(request.authorizationDetails && { authorizationDetails: request.authorizationDetails }),
      ...(request.actor && { act: request.actor }),
      ...(request.resource && { resource: request.resource }),
      ...(request.audience && { aud: request.audience }),
      ...(cnf && { cnf }),
      ...(jwt && { format: 'jwt' as const }),
      ...(request.claims?.length && { claims: request.claims })
    },
    expiresAt
  }

  const extra = jwt
    ? await config.accessTokenClaims?.({
        clientId: request.client.clientId,
        accountId: request.accountId,
        grantId: request.grantId,
        familyId: request.familyId,
        resource: request.audience,
        scopes: request.scopes
      })
    : undefined
  const token = jwt
    ? await mintJwtAccessToken(config, {
        client: request.client,
        id,
        extra,
        subject: request.subject,
        scopes: request.scopes,
        expiresAt,
        audience: request.audience,
        actor: request.actor,
        ...(cnf && { confirmation: cnf })
      })
    : id

  return {
    token,
    tokenType: request.binding.jkt ? 'DPoP' : 'Bearer',
    expiresIn: Math.max(0, Math.floor((expiresAt - Date.now()) / 1000)),
    async store() {
      await writeArtifact(config.adapter.artifacts, artifact)
      // After the write, so every grant type writing into a family meets a revocation that raced it (FR-T3, FR-T7).
      if (request.familyId && request.grantId) await assertFamilyLive(config, request.familyId, request.grantId)
    }
  }
}

export const issueAccessToken = async (config: ResolvedConfig, request: AccessTokenRequest) => {
  const access = await prepareAccessToken(config, request)
  await access.store()
  return access
}

export type AccessTokenInput = {
  client: Client
  /** The `jti`, which the artifact is stored under a hash of, and is how revocation still reaches it. */
  id: string
  subject: string | undefined
  scopes: string[]
  expiresAt: EpochMillis
  audience?: string | undefined
  confirmation?: Record<string, string> | undefined
  actor?: { client_id: string } | undefined
  extra?: Record<string, unknown> | undefined
}

const REGISTERED = new Set(['iss', 'sub', 'aud', 'exp', 'nbf', 'iat', 'jti', 'scope', 'client_id', 'cnf', 'act'])

// FR-T2: a host claim never stands in for one the provider sets, nor asserts a binding (`cnf`) the token does not have.
const hostClaims = (extra: Record<string, unknown> | undefined) =>
  extra ? Object.fromEntries(Object.entries(extra).filter(([name]) => !REGISTERED.has(name))) : {}

// RFC 9068, opt-in per client or resource: a JWT verified offline outlives its revocation. Stored either way, so introspection still sees it.
export const mintJwtAccessToken = async (config: ResolvedConfig, input: AccessTokenInput) => {
  const signer = await signerFor(config, input.client)
  if (!signer) throw new Error('no signing key is available for a JWT access token')

  return signer.sign(
    {
      ...hostClaims(input.extra),
      sub: input.subject ?? input.client.clientId,
      aud: input.audience ?? config.issuer,
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(input.expiresAt / 1000),
      scope: input.scopes.join(' '),
      client_id: input.client.clientId,
      jti: input.id,
      ...(input.confirmation && { cnf: input.confirmation }),
      ...(input.actor && { act: input.actor })
    },
    JWT_ACCESS_TOKEN_TYPE
  )
}

/** An access token by whichever form it was presented in; any other kind by its id. */
export const findPresented = (
  config: ResolvedConfig,
  kind: 'access_token' | 'refresh_token',
  presented: string
): Promise<Stored<'access_token' | 'refresh_token'> | undefined> =>
  kind === 'access_token' ? resolveAccessToken(config, presented) : readArtifact(config.adapter.artifacts, kind, presented)

const looksLikeJwt = (value: string) => value.split('.').length === 3

/**
 * The stored record behind a presented access token, whatever its format: a revoked JWT stops working here.
 * A `jti` finds it only once the JWT's signature verifies, never bare: it is in every resource server's logs (FR-T2).
 */
export const resolveAccessToken = async (config: ResolvedConfig, presented: string) => {
  if (!looksLikeJwt(presented)) {
    const opaque = await readArtifact(config.adapter.artifacts, 'access_token', presented)
    return opaque?.payload.format === 'jwt' ? undefined : opaque
  }

  try {
    const keys = createLocalJWKSet(jwksResponseBody(await config.adapter.keys.list()) as JSONWebKeySet)
    const { payload } = await jwtVerify(presented, keys, { issuer: config.issuer, typ: JWT_ACCESS_TOKEN_TYPE })
    return typeof payload.jti === 'string' ? await readArtifact(config.adapter.artifacts, 'access_token', payload.jti) : undefined
  } catch {
    return undefined
  }
}
