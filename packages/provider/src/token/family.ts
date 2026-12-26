import type { Artifact, Session } from '@oidcraft/adapter'
import type { ClientSignIn, ResolvedConfig } from '../config'
import { OAuthError } from '../errors'
import { type RefreshTokenPayload, readArtifact, type Stored, writeArtifact } from '../payloads'

/** A refresh token's family; one issued before `family` holds `familyExpiresAt` in seconds, and lives long enough to be read (NFR-D6). */
export const familyOf = (payload: Partial<RefreshTokenPayload> & { familyExpiresAt?: unknown }) =>
  payload.family ?? (typeof payload.familyExpiresAt === 'number' ? { expiresAt: payload.familyExpiresAt * 1000 } : undefined)

/** Everything issued from the authorization this artifact descends from; one without a family takes its whole grant (FR-T3). */
export const revokeFamily = async (config: ResolvedConfig, artifact: Pick<Artifact, 'familyId' | 'grantId'>) => {
  if (artifact.familyId) {
    // Marked before the sweep: a write the sweep misses finds the mark instead (see `assertFamilyLive`).
    await writeArtifact(config.adapter.artifacts, {
      id: artifact.familyId,
      kind: 'revoked_family',
      payload: {},
      expiresAt: Date.now() + config.ttl.refreshTokenFamily * 1000
    })
    await config.adapter.artifacts.destroyBy('familyId', artifact.familyId)
  } else if (artifact.grantId) await config.adapter.artifacts.destroyBy('grantId', artifact.grantId)
}

/**
 * After writing into a family: a revocation that ran meanwhile, of the family or of its grant, takes
 * what was just written too. Either this sees its mark, or its sweep, which follows the mark, saw the write.
 */
export const assertFamilyLive = async (config: ResolvedConfig, familyId: string, grantId: string) => {
  const [revoked, grant] = await Promise.all([
    readArtifact(config.adapter.artifacts, 'revoked_family', familyId),
    config.adapter.grants.find(grantId)
  ])
  if (!revoked && grant) return
  await config.adapter.artifacts.destroyBy('familyId', familyId)
  throw new OAuthError('invalid_grant', { description: 'this authorization was revoked while it was being used', spec: 'RFC 9700 §4.14.2' })
}

// FR-I10: recorded before a token is written into it, so ending a client's other sign-ins finds it or `assertFamilyLive` catches it.
export const startFamily = async (
  config: ResolvedConfig,
  signIn: ClientSignIn,
  { sessionBound = false }: { sessionBound?: boolean } = {}
) => {
  await writeArtifact(config.adapter.artifacts, {
    id: signIn.familyId,
    kind: 'family',
    clientId: signIn.clientId,
    accountId: signIn.accountId,
    grantId: signIn.grantId,
    familyId: signIn.familyId,
    payload: { sessionId: signIn.sessionId, createdAt: Date.now(), ...(sessionBound && { sessionBound }) },
    expiresAt: Date.now() + config.ttl.refreshTokenFamily * 1000
  })
  // After the write: a session ended meanwhile is either gone here, or its sweep saw this family (FR-T7).
  if (!sessionBound || (await config.adapter.sessions.find(signIn.sessionId))) return
  await revokeFamily(config, signIn)
  throw new OAuthError('invalid_grant', {
    description: 'the session behind this authorization ended while it was being used',
    spec: 'FR-T7'
  })
}

/**
 * Every sign-in bound to a session, access tokens included; one with `offline_access` stays, and so does a device or CIBA
 * approval's, whose session is the approver's (FR-T6, FR-T7).
 */
export const endSignIns = async (config: ResolvedConfig, session: Pick<Session, 'id' | 'accountId'>) => {
  const families = (await config.adapter.artifacts.listBy('accountId', session.accountId, 'family')) as Stored<'family'>[]
  const bound = families.filter(({ payload }) => payload.sessionBound && payload.sessionId === session.id)
  await Promise.all(bound.map(family => revokeFamily(config, family)))
}

/**
 * Ends a session after its sign-ins, so a failure leaves it there to end again. The caller runs `endSignIns` once more among
 * its events: one that started meanwhile is found by that, or finds its session gone (`startFamily`).
 */
export const destroySession = async (config: ResolvedConfig, session: Pick<Session, 'id' | 'accountId'>) => {
  await endSignIns(config, session)
  await config.adapter.sessions.destroy(session.id)
}
