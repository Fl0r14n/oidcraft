import type { Client, Expiring, Grant, Session } from '@oidcraft/adapter'
import { randomString } from '@oidcraft/core'
import type { RequestedClaims } from '../authorize/claims'
import type { ResolvedConfig } from '../config'
import { OAuthError } from '../errors'
import { type SignIn, type Stored, writeArtifact } from '../payloads'
import { findLiveSession } from '../session/session'
import { type Binding, confirmationOf, prepareAccessToken } from './access-token'
import { assertFamilyLive } from './family'
import { mintIdToken } from './id-token'
import { subjectFor } from './subjects'

export { type Binding, confirmationOf } from './access-token'

export const issueTokens = async (
  config: ResolvedConfig,
  client: Client,
  grant: Grant,
  session: Session,
  scopes: string[],
  {
    familyId,
    spend,
    nonce,
    binding = {},
    authorizationDetails,
    refreshScopes = scopes,
    sessionBound = false,
    keepRefreshToken,
    family,
    audience,
    resources = [],
    claims
  }: {
    /** FR-T3: the authorization these tokens descend from, carried through every rotation. */
    familyId: string
    /** NFR-D7: uses up what the client presented, once everything that can fail short of storage has succeeded. */
    spend?: () => Promise<void>
    nonce?: string | undefined
    binding?: Binding
    authorizationDetails?: unknown[] | undefined
    /** RFC 6749 §6: a rotated refresh token keeps its own scope even when the access token is narrowed. */
    refreshScopes?: string[]
    /** FR-T6: a refresh token that dies with the session; code grant only, as a device or CIBA session is the approver's. */
    sessionBound?: boolean
    /** FR-T3's one exception: the refresh token presented stays the client's, and no new one is minted. */
    keepRefreshToken?: string | undefined
    /** Carried from the token being rotated so the family's lifetime never slides. */
    family?: Expiring | undefined
    /** RFC 8707: the one resource this access token is for (FR-C19). */
    audience?: string | undefined
    /** The resources the authorization covered, so a refresh can name only those. */
    resources?: string[]
    /** Asked for by name and consented to (FR-C22). */
    claims?: RequestedClaims | undefined
  }
) => {
  // FR-C18: what this client is told the user is called, which may not be the local account id.
  const subject = await subjectFor(config, client, session.accountId)
  const access = await prepareAccessToken(config, {
    client,
    scopes,
    binding,
    accountId: session.accountId,
    grantId: grant.id,
    familyId,
    sessionId: session.id,
    subject,
    authorizationDetails,
    audience,
    claims: claims?.userinfo
  })
  const accessToken = access.token

  // No ID token without openid (OIDC Core §3.1.2.1); one for a resource carries the scope claims UserInfo cannot release (§5.4, FR-C5).
  // A token for a resource cannot be presented at UserInfo, so what was named for UserInfo travels here too (FR-C22.1).
  const named = audience ? [...new Set([...(claims?.idToken ?? []), ...(claims?.userinfo ?? [])])] : (claims?.idToken ?? [])
  const released =
    scopes.includes('openid') && (audience || named.length)
      ? await config.adapter.accounts.claims(session.accountId, audience ? scopes : [], named)
      : undefined
  const idToken = scopes.includes('openid')
    ? await mintIdToken(config, { client, session, subject, nonce, accessToken, claims: released })
    : undefined

  const offline = refreshScopes.includes('offline_access')
  // Only for a client registered for the grant: a refresh token nobody asked for is a credential nobody guards.
  const minted =
    !keepRefreshToken && (offline || sessionBound) && client.grantTypes.includes('refresh_token')
      ? refreshTokenFor(config, client, grant, session, { familyId, scopes: refreshScopes, offline, family, resources, binding, claims })
      : undefined
  const refreshToken = keepRefreshToken ?? minted?.id

  await spend?.()
  await Promise.all([
    // FR-C11: logout notifies the session's clients, so each one signed in is listed; addClient never revives an ended session.
    session.clients.includes(client.clientId) ? undefined : config.adapter.sessions.addClient(session.id, client.clientId),
    access.store(),
    minted && writeArtifact(config.adapter.artifacts, minted)
  ])
  // After the last write, so a revocation that raced any of them is met here (FR-T3, FR-T7, RFC 9700 §4.14.2).
  await assertFamilyLive(config, familyId, grant.id)
  return {
    access_token: accessToken,
    token_type: access.tokenType,
    expires_in: access.expiresIn,
    scope: scopes.join(' '),
    ...(authorizationDetails && { authorization_details: authorizationDetails }),
    ...(idToken && { id_token: idToken }),
    ...(refreshToken && { refresh_token: refreshToken })
  }
}

const refreshTokenFor = (
  config: ResolvedConfig,
  client: Client,
  grant: Grant,
  session: Session,
  issue: {
    familyId: string
    scopes: string[]
    offline: boolean
    family: Expiring | undefined
    resources: string[]
    binding: Binding
    claims: RequestedClaims | undefined
  }
): Stored<'refresh_token'> => {
  const now = Date.now()
  const { offline, resources, claims } = issue
  const { expiresAt: familyEnd } = issue.family ?? { expiresAt: now + config.ttl.refreshTokenFamily * 1000 }
  // Kept across rotation; only a public client's is bound, as authentication holds a confidential one (RFC 9449 §5, RFC 8705 §4).
  const cnf = client.tokenEndpointAuthMethod === 'none' ? confirmationOf(issue.binding) : undefined
  return {
    id: randomString(),
    kind: 'refresh_token',
    clientId: client.clientId,
    accountId: session.accountId,
    grantId: grant.id,
    familyId: issue.familyId,
    payload: {
      iat: Math.floor(now / 1000),
      scopes: issue.scopes,
      sessionId: session.id,
      // FR-T6: offline_access carries the sign-in it rests on; without it the token dies with the session.
      ...(offline ? { signIn: snapshotOf(session) } : { sessionBound: true }),
      family: { expiresAt: familyEnd },
      ...(resources.length && { resources }),
      ...(cnf && { cnf }),
      ...(claims && { claims })
    },
    expiresAt: Math.min(now + config.ttl.refreshToken * 1000, familyEnd, offline ? familyEnd : session.expiresAt)
  }
}

const snapshotOf = (session: Session): SignIn => ({
  id: session.id,
  accountId: session.accountId,
  authTime: session.authTime,
  ...(session.acr && { acr: session.acr }),
  ...(session.amr && { amr: session.amr }),
  ...(session.idp && { idp: session.idp })
})

// Offline access must not die with the browser session (OIDC Core §11); revoking the grant still ends it.
export const loadGrantAndSignIn = async (config: ResolvedConfig, artifact: Stored<'refresh_token'>) => {
  const [grant, live] = await Promise.all([
    artifact.grantId ? config.adapter.grants.find(artifact.grantId) : undefined,
    // A refresh is the session in use, so under an idle lifetime it keeps the session alive (FR-I10).
    findLiveSession(config, artifact.payload.sessionId, { use: true })
  ])
  if (!grant) throw new OAuthError('invalid_grant', { description: 'the grant behind this token no longer exists', spec: 'RFC 6749 §5.2' })
  if (live) return { grant, session: live }
  const { signIn } = artifact.payload
  if (!signIn) throw new OAuthError('invalid_grant', { description: 'the session behind this token has ended', spec: 'RFC 6749 §5.2' })
  const session: Session = { ...signIn, clients: [], expiresAt: Date.now() }
  return { grant, session }
}

/** FR-T6, FR-T7: a refresh token without offline access is over when its session is, wherever it is presented. */
export const outlivedItsSession = async (config: ResolvedConfig, artifact: Stored<'access_token' | 'refresh_token'>) =>
  artifact.kind === 'refresh_token' && !artifact.payload.signIn && !(await findLiveSession(config, artifact.payload.sessionId))

export const loadGrantAndSession = async (config: ResolvedConfig, artifact: Stored<'authorization_code'>) => {
  const [grant, session] = await Promise.all([
    artifact.grantId ? config.adapter.grants.find(artifact.grantId) : undefined,
    findLiveSession(config, artifact.payload.sessionId)
  ])
  if (!grant) throw new OAuthError('invalid_grant', { description: 'the grant behind this token no longer exists', spec: 'RFC 6749 §5.2' })
  if (!session) throw new OAuthError('invalid_grant', { description: 'the session behind this token has ended', spec: 'RFC 6749 §5.2' })

  return { grant, session }
}
