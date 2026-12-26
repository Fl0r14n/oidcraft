import type { Client, ClientStore } from '@oidcraft/adapter'
import type { Database } from '../database'
import { json, parse } from '../encoding'
import type { ClientRow, Read } from '../rows'

const toRow = (client: Client): ClientRow => ({
  client_id: client.clientId,
  data: json(client),
  created_at: client.createdAt,
  updated_at: client.updatedAt
})

const toClient = (row: Read<ClientRow>): Client => ({
  ...parse<Client>(row.data),
  createdAt: Number(row.created_at),
  updatedAt: Number(row.updated_at)
})

export const createClientStore = (db: Database): ClientStore => ({
  async find(clientId) {
    const row = await db.one('oidc_clients', { client_id: clientId })
    return row && toClient(row)
  },

  async list(cursor, limit) {
    const after = cursor === undefined ? {} : { client_id: { gt: cursor } }
    // One past the page, which says whether there is another.
    const rows = await db.many('oidc_clients', after, { by: 'client_id', limit: limit === undefined ? undefined : limit + 1 })
    const clients = rows.slice(0, limit).map(toClient)
    const last = clients.at(-1)
    return { clients, ...(last && rows.length > clients.length && { cursor: last.clientId }) }
  },

  async upsert(client) {
    const row = toRow(client)
    await db.upsert('oidc_clients', row, ['client_id'], { data: row.data, updated_at: row.updated_at })
  },

  destroy: clientId => db.destroy('oidc_clients', { client_id: clientId })
})
