import type { LinkedIdentity, LinkedIdentityStore } from '@oidcraft/adapter'
import type { Database } from '../database'
import { json, parse } from '../encoding'
import type { IdentityRow, Read } from '../rows'

const toRow = (identity: LinkedIdentity): IdentityRow => ({
  provider: identity.upstream,
  subject: identity.subject,
  account_id: identity.accountId,
  email: identity.email ?? null,
  claims: json(identity.claims),
  linked_at: identity.createdAt
})

const toIdentity = (row: Read<IdentityRow>): LinkedIdentity => ({
  accountId: row.account_id,
  upstream: row.provider,
  subject: row.subject,
  ...(row.email && { email: row.email }),
  claims: parse<Record<string, unknown>>(row.claims),
  createdAt: Number(row.linked_at)
})

export const createLinkedIdentityStore = (db: Database): LinkedIdentityStore => ({
  async find(upstream, subject) {
    const row = await db.one('oidc_identities', { provider: upstream, subject })
    return row && toIdentity(row)
  },

  async listForAccount(accountId) {
    const rows = await db.many('oidc_identities', { account_id: accountId })
    return rows.map(toIdentity)
  },

  async upsert(identity) {
    const row = toRow(identity)
    const { provider: _, subject: __, ...set } = row
    await db.upsert('oidc_identities', row, ['provider', 'subject'], set)
  },

  destroy: (upstream, subject) => db.destroy('oidc_identities', { provider: upstream, subject })
})
