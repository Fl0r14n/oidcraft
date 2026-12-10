import type { Artifact } from '@oidcraft/adapter'
import type { ClientSignIn, ResolvedConfig } from '../config'
import { OAuthError } from '../errors'
import { type RefreshTokenPayload, readArtifact, writeArtifact } from '../payloads'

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
      clientId: '',
      payload: {},
      expiresAt: Date.now() + config.ttl.refreshTokenFamily * 1000
    })
    await config.adapter.artifacts.destroyByFamilyId(artifact.familyId)
  } else if (artifact.grantId) await config.adapter.artifacts.destroyByGrantId(artifact.grantId)
}

/**
 * After writing into a family: a revocation that ran meanwhile, of the family or of its grant, takes
 * what was just written too. Either this sees its mark, or its sweep, which follows the mark, saw the write.
 */
export const assertFamilyLive = async (config: ResolvedConfig, familyId: string, grantId: string) => {
  const revoked = await readArtifact(config.adapter.artifacts, 'revoked_family', familyId)
  if (!revoked && (await config.adapter.grants.find(grantId))) return
  await config.adapter.artifacts.destroyByFamilyId(familyId)
  throw new OAuthError('invalid_grant', { description: 'this authorization was revoked while it was being used', spec: 'RFC 9700 §4.14.2' })
}

// FR-I10: recorded before a token is written into it, so ending a client's other sign-ins finds it or `assertFamilyLive` catches it.
export const startFamily = async (config: ResolvedConfig, signIn: ClientSignIn) => {
  await writeArtifact(config.adapter.artifacts, {
    id: signIn.familyId,
    kind: 'family',
    clientId: signIn.clientId,
    accountId: signIn.accountId,
    grantId: signIn.grantId,
    familyId: signIn.familyId,
    payload: { sessionId: signIn.sessionId, createdAt: Date.now() },
    expiresAt: Date.now() + config.ttl.refreshTokenFamily * 1000
  })
  return signIn
}
