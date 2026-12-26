import type { ClientStore } from '../adapter'
import type { Client } from '../types'
import type { Access } from './access'

const clientKey = (clientId: string) => `client/${clientId}`

const byClientId = (a: Client, b: Client) => (a.clientId < b.clientId ? -1 : 1)

export const createClientStore = ({ records }: Access): ClientStore => ({
  find: clientId => records.find<Client>(clientKey(clientId)),

  async list(cursor, limit = Number.POSITIVE_INFINITY) {
    const every = await records.list<Client>('client/')
    const after = every.filter(({ clientId }) => cursor === undefined || clientId > cursor).sort(byClientId)
    const clients = after.slice(0, limit)
    const last = clients.at(-1)
    return { clients, ...(last && after.length > limit && { cursor: last.clientId }) }
  },

  upsert: client => records.upsert(clientKey(client.clientId), client),

  destroy: clientId => records.destroy(clientKey(clientId))
})
