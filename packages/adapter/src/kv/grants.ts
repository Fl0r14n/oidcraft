import type { GrantStore } from '../adapter'
import { grantExpired, mergedGrant } from '../grants'
import type { Grant } from '../types'
import type { Access } from './access'
import { part, present, secondsUntil } from './encoding'

const grantKey = (id: string) => `grant/${id}`

// The pair is its own key, so the grant lookup every authorization makes reads one key (NFR-P1).
const accountGrants = (accountId: string) => `grant-by/${part(accountId)}/`
const pairKey = (accountId: string, clientId: string) => `${accountGrants(accountId)}${part(clientId)}`

const clientGrants = (clientId: string) => `grant-by-client/${part(clientId)}/`

export const createGrantStore = ({ records, pointers, locked }: Access): GrantStore => {
  // FR-T5: a TTL rounds up to a second, so the expiry is checked as an artifact's is.
  const find = async (id: string) => {
    const grant = await records.find<Grant>(grantKey(id))
    return grant && !grantExpired(grant) ? grant : undefined
  }

  const write = async (grant: Grant) => {
    const ttl = grant.expiresAt && secondsUntil(grant.expiresAt)
    await records.upsert(grantKey(grant.id), grant, ttl)
    await pointers.upsert(pairKey(grant.accountId, grant.clientId), grant.id, ttl)
    await pointers.upsert(`${clientGrants(grant.clientId)}${part(grant.id)}`, grant.id, ttl)
  }

  const destroy = async (id: string) => {
    const grant = await find(id)
    await records.destroy(grantKey(id))
    if (!grant) return
    // Only its own pointer: a later grant for the same pair may have taken the key over.
    await pointers.destroyIf(pairKey(grant.accountId, grant.clientId), id)
    await pointers.destroy(`${clientGrants(grant.clientId)}${part(id)}`)
  }

  return {
    find,

    async findByAccountAndClient(accountId, clientId) {
      const id = await pointers.find(pairKey(accountId, clientId))
      return id === undefined ? undefined : find(id)
    },

    listForAccount: async accountId => present(await Promise.all((await pointers.values(accountGrants(accountId))).map(find))),

    // FR-I4: a store with no compare-and-swap serializes consents to one pair by an atomic create, released when done.
    merge: grant =>
      locked(`grant-lock/${part(grant.accountId)}/${part(grant.clientId)}`, async () => {
        const pair = pairKey(grant.accountId, grant.clientId)
        const id = await pointers.find(pair)
        const held = id === undefined ? undefined : await find(id)
        if (id !== undefined && !held) {
          await records.destroy(grantKey(id))
          await pointers.destroy(pair)
        }
        const stored = held ? mergedGrant(held, grant) : grant
        await write(stored)
        return stored
      }),

    destroy,

    // R-1: by the client's own index, as its artifacts are, never by reading every grant.
    async destroyByClientId(clientId) {
      for await (const { key, value } of pointers.scan(clientGrants(clientId))) {
        await destroy(value)
        await pointers.destroy(key)
      }
    }
  }
}
