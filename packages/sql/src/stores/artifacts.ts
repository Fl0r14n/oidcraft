import type { Artifact, ArtifactKey, ArtifactKind, ArtifactStore } from '@oidcraft/adapter'
import { type Database, live } from '../database'
import { json, parse } from '../encoding'
import type { ArtifactRow, Read } from '../rows'

const KEY_COLUMNS = {
  grantId: 'grant_id',
  familyId: 'family_id',
  clientId: 'client_id',
  accountId: 'account_id'
} as const satisfies Record<ArtifactKey, keyof ArtifactRow>

const toRow = (artifact: Artifact): ArtifactRow => ({
  kind: artifact.kind,
  id: artifact.id,
  // The column is `not null` since the first migration; an artifact of no client holds an empty one (NFR-D6).
  client_id: artifact.clientId ?? '',
  account_id: artifact.accountId ?? null,
  grant_id: artifact.grantId ?? null,
  family_id: artifact.familyId ?? null,
  payload: json(artifact.payload),
  consumed_at: artifact.consumedAt ?? null,
  expires_at: artifact.expiresAt
})

const toArtifact = (row: Read<ArtifactRow>): Artifact => ({
  id: row.id,
  kind: row.kind as ArtifactKind,
  ...(row.client_id && { clientId: row.client_id }),
  ...(row.account_id && { accountId: row.account_id }),
  ...(row.grant_id && { grantId: row.grant_id }),
  ...(row.family_id && { familyId: row.family_id }),
  payload: parse<Record<string, unknown>>(row.payload),
  ...(row.consumed_at && { consumedAt: Number(row.consumed_at) }),
  expiresAt: Number(row.expires_at)
})

export const createArtifactStore = (db: Database): ArtifactStore => ({
  // FR-T5: enforced by the query, so a missed prune still cannot serve an expired token.
  async find(kind, id) {
    const row = await db.one('oidc_artifacts', { kind, id, expires_at: live() })
    return row && toArtifact(row)
  },

  async listBy(key, id, kind) {
    const rows = await db.many('oidc_artifacts', { [KEY_COLUMNS[key]]: id, kind, expires_at: live() })
    return rows.map(toArtifact)
  },

  async upsert(artifact) {
    const row = toRow(artifact)
    const { kind: _, id: __, consumed_at: ___, ...set } = row
    await db.upsert('oidc_artifacts', row, ['kind', 'id'], set)
  },

  consume: (kind, id) =>
    db.swap('oidc_artifacts', { kind, id, consumed_at: { absent: true }, expires_at: live() }, { consumed_at: Date.now() }),

  destroy: (kind, id) => db.destroy('oidc_artifacts', { kind, id }),

  // One indexed statement, not a scan (FR-A5).
  destroyBy: (key, id) => db.destroy('oidc_artifacts', { [KEY_COLUMNS[key]]: id })
})
