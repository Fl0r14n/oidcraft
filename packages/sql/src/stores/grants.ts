import { type Grant, grantExpired, type GrantStore, MERGE_ROUNDS, mergedGrant } from '@oidcraft/adapter'
import type { Database } from '../database'
import { json, parse } from '../encoding'
import type { GrantRow, Read } from '../rows'

const toRow = (grant: Grant): GrantRow => ({
  id: grant.id,
  account_id: grant.accountId,
  client_id: grant.clientId,
  scopes: json(grant.scopes),
  claims: json(grant.claims),
  resources: json(grant.resources),
  created_at: grant.createdAt,
  expires_at: grant.expiresAt ?? null
})

const toGrant = (row: Read<GrantRow>): Grant => ({
  id: row.id,
  accountId: row.account_id,
  clientId: row.client_id,
  scopes: parse<string[]>(row.scopes),
  claims: parse<string[]>(row.claims),
  resources: parse<Record<string, string[]>>(row.resources),
  createdAt: Number(row.created_at),
  ...(row.expires_at && { expiresAt: Number(row.expires_at) })
})

// FR-T5: a grant may carry an expiry, which the query enforces as it does an artifact's.
const live = () => ({ absentOrGt: Date.now() })

export const createGrantStore = (db: Database): GrantStore => ({
  async find(id) {
    const row = await db.one('oidc_grants', { id, expires_at: live() })
    return row && toGrant(row)
  },

  async findByAccountAndClient(accountId, clientId) {
    const row = await db.one('oidc_grants', { account_id: accountId, client_id: clientId, expires_at: live() })
    return row && toGrant(row)
  },

  async listForAccount(accountId) {
    const rows = await db.many('oidc_grants', { account_id: accountId, expires_at: live() })
    return rows.map(toGrant)
  },

  // FR-I4: compare-and-swap on the stored text, so a consent landing between the read and the write is never overwritten.
  async merge(grant) {
    for (let round = 0; round < MERGE_ROUNDS; round++) {
      const row = await db.one('oidc_grants', { account_id: grant.accountId, client_id: grant.clientId })
      if (!row) {
        if (await db.insertIfAbsent('oidc_grants', toRow(grant))) return grant
        continue
      }
      const held = toGrant(row)
      if (grantExpired(held)) {
        await db.destroy('oidc_grants', { id: held.id, expires_at: { lte: Date.now() } })
        continue
      }
      const merged = mergedGrant(held, grant)
      const { scopes, claims, resources } = toRow(merged)
      // Nothing new: an update that changes nothing counts no row without CLIENT_FOUND_ROWS, and would look like a lost race.
      if (scopes === row.scopes && claims === row.claims && resources === row.resources) return held
      const read = { id: row.id, scopes: row.scopes, claims: row.claims, resources: row.resources }
      if (await db.swap('oidc_grants', read, { scopes, claims, resources })) return merged
    }
    throw new Error(`the grant for ${grant.accountId} and ${grant.clientId} kept changing under the merge`)
  },

  destroy: id => db.destroy('oidc_grants', { id }),

  destroyByClientId: clientId => db.destroy('oidc_grants', { client_id: clientId })
})
